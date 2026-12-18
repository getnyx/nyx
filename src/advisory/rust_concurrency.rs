//! Resolved blocking Rust APIs and synchronous lock guards across suspension.
//!
//! Rust await tokens and destructor scopes are analyzed on the syntax tree.
//! Guard ownership follows local bindings, known containers, and resolved
//! synchronous helpers. Unresolved calls, macro expansions, and captures require
//! type or expansion information outside this pass.

use super::{Confidence, Diag, diagnostic};
use crate::rust_resolve::{RustUseMap, parse_scope_uses};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use tree_sitter::Node;

const HOLDING_LOCK: &str = "perf.rust.await_holding_lock";
const BLOCKING: &str = "perf.rust.blocking_in_async";
const MAX_DEPTH: usize = 128;
const MAX_TRACKED_SLOTS: usize = 64;
const MAX_BORROW_TARGETS: usize = 8;

pub(super) fn scan(root: Node<'_>, bytes: &[u8], path: &Path, lang: &str) -> Vec<Diag> {
    if lang != "rust" || !bytes.windows(5).any(|word| word == b"async") {
        return Vec::new();
    }
    let mut findings = BTreeMap::new();
    Scanner::run(
        root,
        bytes,
        Output::Direct {
            path,
            findings: &mut findings,
        },
    );
    findings.into_values().collect()
}

/// Only fold configuration predicates with a target-independent answer.
/// Attributes are siblings of statements and items in the Rust syntax tree.
/// Keep direct diagnostics and helper edges on the same execution paths.
pub(crate) fn disabled_by_cfg(mut node: Node<'_>, bytes: &[u8]) -> bool {
    let compact = |n: Node<'_>| {
        if n.end_byte() - n.start_byte() > 128 {
            return String::new();
        }
        n.utf8_text(bytes)
            .unwrap_or_default()
            .split_ascii_whitespace()
            .collect::<String>()
    };
    while let Some(parent) = node.parent() {
        if matches!(parent.kind(), "block" | "source_file" | "declaration_list") {
            let mut before = node.prev_named_sibling();
            while let Some(attr) = before {
                if attr.kind() == "attribute_item" {
                    if matches!(
                        compact(attr).as_str(),
                        "#[cfg(any())]" | "#[cfg(not(all()))]"
                    ) {
                        return true;
                    }
                } else if !attr.is_extra() {
                    break;
                }
                before = attr.prev_named_sibling();
            }
        }
        if matches!(parent.kind(), "if_expression" | "while_expression")
            && let Some(test) = parent.child_by_field_name("condition")
            && node != test
        {
            let then_branch = parent
                .child_by_field_name("consequence")
                .or_else(|| parent.child_by_field_name("body"))
                == Some(node);
            let disabled = match compact(unparenthesized(test)).as_str() {
                "cfg!(any())" | "!cfg!(all())" | "cfg!(not(all()))" => then_branch,
                "cfg!(all())" | "!cfg!(any())" | "cfg!(not(any()))" => !then_branch,
                _ => false,
            };
            if disabled {
                return true;
            }
        }
        node = parent;
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum BlockingKind {
    File,
    Http,
    Sleep,
    Park,
    Join,
    Channel,
    Lock,
}

/// Blocking calls executed by synchronous functions on the current syntax tree.
/// The project pass decides whether an async driver reaches each function.
#[derive(Default)]
pub(crate) struct BlockingSites(HashMap<usize, BlockingKind>);

impl BlockingSites {
    pub(crate) fn collect(root: Node<'_>, bytes: &[u8]) -> Self {
        let mut sites = Self::default();
        // Even aliases need the source path or method name somewhere in this file.
        if std::str::from_utf8(bytes).is_ok_and(|source| {
            source.contains("thread") || source.contains("fs") || source.contains("blocking")
        }) {
            Scanner::run(root, bytes, Output::Helpers(&mut sites));
        }
        sites
    }

    pub(crate) fn get(&self, node: Node<'_>) -> Option<BlockingKind> {
        self.0.get(&node.id()).copied()
    }
}

enum Output<'src> {
    Direct {
        path: &'src Path,
        findings: &'src mut BTreeMap<(usize, &'static str), Diag>,
    },
    Helpers(&'src mut BlockingSites),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LockType {
    Mutex,
    RwLock,
    TokioMutex,
    TokioRwLock,
}

impl LockType {
    fn from_path(path: &str) -> Option<Self> {
        match path {
            "std::sync::Mutex" => Some(Self::Mutex),
            "std::sync::RwLock" => Some(Self::RwLock),
            "tokio::sync::Mutex" => Some(Self::TokioMutex),
            "tokio::sync::RwLock" => Some(Self::TokioRwLock),
            _ => None,
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Mutex => "std::sync::Mutex",
            Self::RwLock => "std::sync::RwLock",
            Self::TokioMutex => "tokio::sync::Mutex",
            Self::TokioRwLock => "tokio::sync::RwLock",
        }
    }

    fn returns_sync_guard(self, method: &str) -> bool {
        match self {
            Self::Mutex => matches!(method, "lock" | "try_lock"),
            Self::RwLock => matches!(method, "read" | "try_read" | "write" | "try_write"),
            _ => false,
        }
    }

    fn explicitly_blocks(self, method: &str) -> bool {
        match self {
            Self::TokioMutex => matches!(method, "blocking_lock" | "blocking_lock_owned"),
            Self::TokioRwLock => matches!(method, "blocking_read" | "blocking_write"),
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Receiver<'tree> {
    Lock(LockType),
    Blocking(BlockingReceiver),
    ChannelPair(Option<BlockingReceiver>, BlockingReceiver),
    Struct(Node<'tree>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockingReceiver {
    Thread,
    ScopedThread,
    HttpClient,
    RequestBuilder,
    OneshotReceiver,
    BoundedSender,
    BoundedReceiver,
    UnboundedReceiver,
}

impl BlockingReceiver {
    fn from_path(path: &str) -> Option<Self> {
        [
            Self::Thread,
            Self::ScopedThread,
            Self::HttpClient,
            Self::RequestBuilder,
            Self::OneshotReceiver,
            Self::BoundedSender,
            Self::BoundedReceiver,
            Self::UnboundedReceiver,
        ]
        .into_iter()
        .find(|receiver| receiver.path() == path)
    }

    fn path(self) -> &'static str {
        match self {
            Self::Thread => "std::thread::JoinHandle",
            Self::ScopedThread => "std::thread::ScopedJoinHandle",
            Self::HttpClient => "reqwest::blocking::Client",
            Self::RequestBuilder => "reqwest::blocking::RequestBuilder",
            Self::OneshotReceiver => "tokio::sync::oneshot::Receiver",
            Self::BoundedSender => "tokio::sync::mpsc::Sender",
            Self::BoundedReceiver => "tokio::sync::mpsc::Receiver",
            Self::UnboundedReceiver => "tokio::sync::mpsc::UnboundedReceiver",
        }
    }

    fn blocks(self, method: &str) -> bool {
        match self {
            Self::Thread | Self::ScopedThread => method == "join",
            Self::HttpClient => method == "execute",
            Self::RequestBuilder => method == "send",
            Self::OneshotReceiver => method == "blocking_recv",
            Self::BoundedSender => method == "blocking_send",
            Self::BoundedReceiver | Self::UnboundedReceiver => {
                matches!(method, "blocking_recv" | "blocking_recv_many")
            }
        }
    }

    // Creating and configuring a request does not perform network I/O.
    fn result(self, method: &str) -> Option<Self> {
        match (self, method) {
            (Self::HttpClient, "new" | "default") => Some(Self::HttpClient),
            (
                Self::HttpClient,
                "request" | "get" | "post" | "put" | "patch" | "delete" | "head",
            )
            | (
                Self::RequestBuilder,
                "query" | "header" | "headers" | "basic_auth" | "bearer_auth" | "timeout" | "body"
                | "json" | "form" | "multipart" | "version",
            ) => Some(Self::RequestBuilder),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Guard<'tree> {
    lock_path: &'static str,
    site: Node<'tree>,
    parameter: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Projection<'src> {
    Index(usize),
    UnknownIndex(usize),
    Field(&'src str),
    Some,
    Ok,
    Err,
    Poisoned,
    Boxed,
    Pinned,
    Shared,
    Once,
    Mapped,
}

impl Projection<'_> {
    fn index_lower_bound(self) -> Option<usize> {
        match self {
            Self::Index(index) | Self::UnknownIndex(index) => Some(index),
            _ => None,
        }
    }

    fn exact_index(self, length: Option<usize>) -> Option<usize> {
        match self {
            Self::Index(index) => Some(index),
            Self::UnknownIndex(index)
                if length.and_then(|len| len.checked_sub(1)) == Some(index) =>
            {
                Some(index)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Owner<'src, 'tree> {
    guard: Guard<'tree>,
    // Outermost projection last so wrapping and unwrapping use the same end.
    path: Vec<Projection<'src>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Container {
    Array(Option<usize>),
    Boxed,
    IndexedIter(Option<usize>),
    Once,
    PinnedBox,
    Vector(Option<usize>),
}

#[derive(Clone, Copy, Default)]
struct VectorRange {
    start: Option<usize>,
    end: Option<usize>,
    to_end: bool,
}

impl Container {
    fn merge(self, other: Self) -> Option<Self> {
        match (self, other) {
            (left, right) if left == right => Some(left),
            (Self::Array(_), Self::Array(_)) => Some(Self::Array(None)),
            (Self::IndexedIter(_), Self::IndexedIter(_)) => Some(Self::IndexedIter(None)),
            (Self::Vector(_), Self::Vector(_)) => Some(Self::Vector(None)),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ContainerSlot<'src> {
    kind: Container,
    path: Vec<Projection<'src>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Place<'src> {
    frame: usize,
    slot: usize,
    path: Vec<Projection<'src>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ContainerBorrow<'src> {
    targets: Vec<Place<'src>>,
    complete: bool,
}

impl<'src> ContainerBorrow<'src> {
    fn direct(place: Place<'src>) -> Self {
        Self {
            targets: vec![place],
            complete: true,
        }
    }

    fn merge(mut self, other: Self) -> Self {
        self.complete &= other.complete;
        for place in other.targets {
            if !self.targets.contains(&place) {
                if self.targets.len() == MAX_BORROW_TARGETS {
                    self.complete = false;
                    break;
                }
                self.targets.push(place);
            }
        }
        self
    }

    fn choices(&self) -> impl Iterator<Item = Option<&Place<'src>>> {
        self.targets
            .iter()
            .map(Some)
            .chain((!self.complete).then_some(None))
    }

    fn merge_optional(left: Option<Self>, right: Option<Self>) -> Option<Self> {
        match (left, right) {
            (Some(left), Some(right)) => Some(left.merge(right)),
            (Some(mut borrow), None) | (None, Some(mut borrow)) => {
                borrow.complete = false;
                Some(borrow)
            }
            (None, None) => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Value<'src, 'tree> {
    receiver: Option<Receiver<'tree>>,
    owners: Vec<Owner<'src, 'tree>>,
    // Container identity can be known before a slot holds a guard.
    containers: Vec<ContainerSlot<'src>>,
    vector_borrow: Option<ContainerBorrow<'src>>,
    iterator_borrow: Option<ContainerBorrow<'src>>,
}

impl<'src, 'tree> Value<'src, 'tree> {
    fn merge(mut self, other: Self) -> Self {
        self.receiver = self.receiver.filter(|_| self.receiver == other.receiver);
        self.containers.retain_mut(|slot| {
            let Some(kind) = other
                .container_at(&slot.path)
                .and_then(|other| slot.kind.merge(other))
            else {
                return false;
            };
            slot.kind = kind;
            true
        });
        self.vector_borrow =
            ContainerBorrow::merge_optional(self.vector_borrow, other.vector_borrow);
        self.iterator_borrow =
            ContainerBorrow::merge_optional(self.iterator_borrow, other.iterator_borrow);
        self.add_owners(other.owners);
        self
    }

    fn add_contents(&mut self, value: Self) {
        self.add_owners(value.owners);
        self.containers.extend(
            value
                .containers
                .into_iter()
                .take(MAX_TRACKED_SLOTS.saturating_sub(self.containers.len())),
        );
    }

    fn add_owners(&mut self, owners: Vec<Owner<'src, 'tree>>) {
        for owner in owners {
            // One guard witness per slot is enough for diagnostics.
            if let Some(prior) = self
                .owners
                .iter_mut()
                .find(|prior| prior.path == owner.path)
            {
                if owner.guard.site.start_byte() < prior.guard.site.start_byte() {
                    prior.guard = owner.guard;
                }
            } else if self.owners.len() < MAX_TRACKED_SLOTS {
                self.owners.push(owner);
            }
        }
    }

    fn container(&self) -> Option<Container> {
        self.container_at(&[])
    }

    fn container_at(&self, path: &[Projection<'src>]) -> Option<Container> {
        let mut kinds = self
            .containers
            .iter()
            .filter(|slot| slot.path == path)
            .map(|slot| slot.kind);
        // Distinct candidate elements can project to the same slot after
        // removal. Use only container facts shared by every candidate.
        let first = kinds.next()?;
        kinds.try_fold(first, Container::merge)
    }

    fn set_container(&mut self, kind: Container) {
        let mut replaced = false;
        self.containers.retain_mut(|slot| {
            if !slot.path.is_empty() {
                return true;
            }
            if replaced {
                return false;
            }
            slot.kind = kind;
            replaced = true;
            true
        });
        if !replaced {
            self.containers.truncate(MAX_TRACKED_SLOTS - 1);
            self.containers.insert(
                0,
                ContainerSlot {
                    kind,
                    path: Vec::new(),
                },
            );
        }
    }

    fn has_contents(&self) -> bool {
        !self.owners.is_empty() || !self.containers.is_empty()
    }

    fn retain_paths(&mut self, mut keep: impl FnMut(&[Projection<'src>]) -> bool) {
        self.owners.retain(|owner| keep(&owner.path));
        self.containers.retain(|slot| keep(&slot.path));
    }

    fn update_paths(&mut self, mut update: impl FnMut(&mut Vec<Projection<'src>>)) {
        for owner in &mut self.owners {
            update(&mut owner.path);
        }
        for slot in &mut self.containers {
            update(&mut slot.path);
        }
    }

    fn extend_paths(&mut self, path: &[Projection<'src>]) {
        self.update_paths(|slot| slot.extend_from_slice(path));
    }

    fn wrapped(mut self, projection: Projection<'src>) -> Self {
        self.vector_borrow = None;
        self.iterator_borrow = None;
        let container = match (projection, self.container()) {
            (Projection::Boxed, _) => Some(Container::Boxed),
            (Projection::Pinned, Some(Container::Boxed)) => Some(Container::PinnedBox),
            _ => None,
        };
        self.extend_paths(&[projection]);
        if let Some(container) = container {
            self.set_container(container);
        }
        self
    }

    fn project(mut self, projection: Projection<'src>) -> Self {
        self.vector_borrow = None;
        self.iterator_borrow = None;
        self.retain_paths(|path| path.last() == Some(&projection));
        for owner in &mut self.owners {
            owner.path.pop();
        }
        for slot in &mut self.containers {
            slot.path.pop();
        }
        self.receiver = None;
        self
    }

    fn is_pinned_box(&self) -> bool {
        self.container() == Some(Container::PinnedBox)
            || self.owners.iter().any(|owner| {
                owner
                    .path
                    .ends_with(&[Projection::Boxed, Projection::Pinned])
            })
    }

    fn take_projection(&mut self, projection: Projection<'src>) -> Self {
        let projected = self.clone().project(projection);
        self.retain_paths(|path| path.last() != Some(&projection));
        projected
    }

    fn into_indexed_iter(mut self, accepts_array: bool) -> Option<Self> {
        let length = match self.container()? {
            Container::Vector(length) => length,
            Container::Array(length) if accepts_array => length,
            _ => return None,
        };
        self.set_container(Container::IndexedIter(length));
        Some(self)
    }

    fn advance_indexed_iter(
        &mut self,
        length: Option<usize>,
        skip: usize,
        from_back: bool,
    ) -> Self {
        if length.is_some_and(|length| skip >= length) {
            self.exhaust_indexed_iter();
            return Self::default();
        }
        let length = match (from_back, length) {
            (_, _) if skip == 0 => length,
            (false, length) => {
                self.vector_extract(
                    length,
                    VectorRange {
                        start: Some(0),
                        end: Some(skip),
                        to_end: false,
                    },
                );
                length.map(|length| length - skip)
            }
            (true, Some(length)) => {
                let kept = length - skip;
                self.vector_extract(
                    Some(length),
                    VectorRange {
                        start: Some(kept),
                        end: None,
                        to_end: true,
                    },
                );
                Some(kept)
            }
            // Without the length, a tracked slot may be before or among the
            // items skipped from the back. Keep it as a possible remainder.
            (true, None) => None,
        };
        let item = if from_back {
            self.vector_pop(length)
        } else {
            self.vector_remove(length, Some(0), false)
        };
        self.set_container(Container::IndexedIter(length.map(|len| len - 1)));
        item
    }

    fn exhaust_indexed_iter(&mut self) {
        self.retain_paths(|path| path.is_empty());
        self.set_container(Container::IndexedIter(Some(0)));
    }

    fn vector_mutation(
        &mut self,
        length: Option<usize>,
        method: &str,
        argument: Self,
        range: VectorRange,
    ) -> Self {
        match method {
            "push" => {
                let index = length.map_or(Projection::UnknownIndex(0), Projection::Index);
                self.add_contents(argument.wrapped(index));
                self.set_container(Container::Vector(length.and_then(|len| len.checked_add(1))));
            }
            "insert" => {
                let index = range.start.or_else(|| (length == Some(0)).then_some(0));
                if index.zip(length).is_some_and(|(index, len)| index > len) {
                    return Self::default();
                }
                self.update_paths(|path| {
                    if let Some(slot) = path.last_mut() {
                        *slot = match (*slot, index) {
                            (Projection::Index(actual), Some(index)) => Projection::Index(
                                actual.saturating_add(usize::from(actual >= index)),
                            ),
                            (Projection::UnknownIndex(min), Some(index)) => {
                                Projection::UnknownIndex(
                                    min.saturating_add(usize::from(min >= index)),
                                )
                            }
                            (Projection::Index(min), None) => Projection::UnknownIndex(min),
                            _ => *slot,
                        };
                    }
                });
                self.add_contents(
                    argument.wrapped(index.map_or(Projection::UnknownIndex(0), Projection::Index)),
                );
                self.set_container(Container::Vector(length.and_then(|len| len.checked_add(1))));
            }
            "pop" => return self.vector_pop(length).wrapped(Projection::Some),
            "clear" | "truncate" => {
                let limit = if method == "clear" {
                    Some(0)
                } else {
                    range.start
                };
                if let Some(limit) = limit {
                    self.retain_paths(|path| {
                        path.last()
                            .and_then(|slot| slot.index_lower_bound())
                            .is_none_or(|index| index < limit)
                    });
                }
                let remaining = match (length, limit) {
                    (Some(0), _) | (_, Some(0)) => Some(0),
                    (Some(len), Some(limit)) => Some(len.min(limit)),
                    _ => None,
                };
                self.set_container(Container::Vector(remaining));
            }
            "remove" | "swap_remove" => {
                return self.vector_remove(length, range.start, method == "swap_remove");
            }
            "split_off" | "drain" => {
                let range = VectorRange {
                    to_end: range.to_end || method == "split_off",
                    ..range
                };
                let (mut extracted, length) = self.vector_extract(length, range);
                let container = if method == "split_off" {
                    Container::Vector(length)
                } else {
                    Container::IndexedIter(length)
                };
                extracted.set_container(container);
                return extracted;
            }
            "append" | "extend" => {
                let mut source = argument;
                let source_length = match (method, source.container()) {
                    (_, Some(Container::Vector(length)))
                    | ("extend", Some(Container::Array(length) | Container::IndexedIter(length))) => {
                        length
                    }
                    ("extend", kind)
                        if kind == Some(Container::Once)
                            || source.has_projection(Projection::Once) =>
                    {
                        source = source
                            .project(Projection::Once)
                            .wrapped(Projection::Index(0));
                        (kind == Some(Container::Once)).then_some(1)
                    }
                    _ => {
                        self.set_container(Container::Vector(None));
                        return Self::default();
                    }
                };
                source.retain_paths(|path| !path.is_empty());
                source.update_paths(|path| {
                    let Some(slot) = path.last_mut() else { return };
                    *slot = match (*slot, length) {
                        (Projection::Index(index), Some(offset)) => {
                            Projection::Index(index.saturating_add(offset))
                        }
                        (Projection::Index(index) | Projection::UnknownIndex(index), offset) => {
                            Projection::UnknownIndex(index.saturating_add(offset.unwrap_or(0)))
                        }
                        _ => Projection::UnknownIndex(0),
                    };
                });
                self.set_container(Container::Vector(
                    length
                        .zip(source_length)
                        .and_then(|(left, right)| left.checked_add(right)),
                ));
                self.add_contents(source);
            }
            _ => unreachable!(),
        }
        Self::default()
    }

    fn vector_item(&self, mut select: impl FnMut(Projection<'src>) -> bool) -> Self {
        let mut item = self.clone();
        item.receiver = None;
        item.retain_paths(|path| path.last().is_some_and(|slot| select(*slot)));
        item.update_paths(|path| {
            path.pop();
        });
        item
    }

    fn vector_pop(&mut self, length: Option<usize>) -> Self {
        // With unknown length, any tracked item could be last. The indices
        // of the items that remain do not change.
        match length {
            Some(0) => Self::default(),
            Some(len) => self.vector_remove(length, Some(len - 1), false),
            None => self.vector_item(|slot| slot.index_lower_bound().is_some()),
        }
    }

    fn vector_remove(&mut self, length: Option<usize>, index: Option<usize>, swap: bool) -> Self {
        if length == Some(0) || index.zip(length).is_some_and(|(index, len)| index >= len) {
            return Self::default();
        }
        // Every successful removal from a one-element vector selects slot zero.
        let index = index.or_else(|| (length == Some(1)).then_some(0));
        let exact_index = |slot: Projection<'src>| slot.exact_index(length);
        let item = self.vector_item(|slot| match (index, exact_index(slot)) {
            (Some(index), Some(actual)) => index == actual,
            (Some(index), None) => slot.index_lower_bound().is_some_and(|min| min <= index),
            (None, _) => true,
        });
        if let Some(index) = index {
            self.retain_paths(|path| {
                path.last().and_then(|slot| exact_index(*slot)) != Some(index)
            });
        }
        self.update_paths(|path| {
            let Some(slot) = path.last_mut() else { return };
            *slot = match (*slot, index) {
                (slot, index) if swap => {
                    let Some(min) = slot.index_lower_bound() else {
                        return;
                    };
                    let last = length.map(|len| len - 1);
                    match (exact_index(slot), index) {
                        (Some(actual), Some(index)) if last == Some(actual) => {
                            Projection::Index(index)
                        }
                        (Some(actual), _) if last.is_some_and(|last| actual < last) => {
                            Projection::Index(actual)
                        }
                        (Some(0), None) => Projection::Index(0),
                        (Some(actual), Some(index)) if actual < index => Projection::Index(actual),
                        (_, index) => Projection::UnknownIndex(min.min(index.unwrap_or(0))),
                    }
                }
                (Projection::Index(actual), Some(index)) => {
                    Projection::Index(actual - usize::from(actual > index))
                }
                (Projection::UnknownIndex(min), Some(index)) => {
                    Projection::UnknownIndex(min - usize::from(min > index))
                }
                (Projection::Index(0), None) => Projection::Index(0),
                (Projection::Index(min) | Projection::UnknownIndex(min), None) => {
                    Projection::UnknownIndex(min.saturating_sub(1))
                }
                _ => *slot,
            };
        });
        self.set_container(Container::Vector(length.map(|len| len - 1)));
        item
    }

    fn vector_extract(
        &mut self,
        length: Option<usize>,
        range: VectorRange,
    ) -> (Self, Option<usize>) {
        let VectorRange { start, end, to_end } = range;
        let end = if to_end { length } else { end };
        if length == Some(0)
            || end == Some(0)
            || start.zip(end).is_some_and(|(start, end)| start >= end)
            || end.zip(length).is_some_and(|(end, len)| end > len)
            || start.zip(length).is_some_and(|(start, len)| start >= len)
        {
            return (Self::default(), Some(0));
        }

        let width = start.zip(end).map(|(start, end)| end - start);
        let mut extracted = self.clone();
        extracted.receiver = None;
        extracted.retain_paths(|path| {
            path.last().is_some_and(|slot| {
                slot.index_lower_bound()
                    .is_some_and(|min| end.or(length).is_none_or(|end| min < end))
                    && slot
                        .exact_index(length)
                        .zip(start)
                        .is_none_or(|(index, start)| index >= start)
            })
        });
        extracted.update_paths(|path| {
            let slot = path.last_mut().unwrap();
            *slot = match (slot.exact_index(length), start) {
                (Some(index), Some(start)) => Projection::Index(index - start),
                _ => Projection::UnknownIndex(
                    slot.index_lower_bound()
                        .unwrap()
                        .saturating_sub(start.unwrap_or(usize::MAX)),
                ),
            };
        });

        // When a candidate can be on either side of an unknown boundary,
        // preserve the witness in both the original and extracted ranges.
        self.retain_paths(|path| {
            path.last().is_some_and(|slot| {
                let Some(min) = slot.index_lower_bound() else {
                    return false;
                };
                !(start.is_some_and(|start| min >= start)
                    && (to_end
                        || slot
                            .exact_index(length)
                            .or(length.map(|len| len - 1))
                            .zip(end)
                            .is_some_and(|(max, end)| max < end)))
            })
        });
        if !to_end {
            let max_width = end.or(length).unwrap_or(usize::MAX) - start.unwrap_or(0);
            self.update_paths(|path| {
                let slot = path.last_mut().unwrap();
                let min = slot.index_lower_bound().unwrap();
                *slot = match (slot.exact_index(length), start, width) {
                    (Some(index), Some(start), _) if index < start => Projection::Index(index),
                    (Some(index), _, Some(width)) => Projection::Index(index - width),
                    _ => Projection::UnknownIndex(
                        min.saturating_sub(max_width)
                            .max(min.min(start.unwrap_or(0))),
                    ),
                };
            });
        }
        let remaining = if to_end {
            start
        } else {
            length.zip(width).map(|(length, width)| length - width)
        };
        self.set_container(Container::Vector(remaining));
        (extracted, width)
    }

    fn has_projection(&self, projection: Projection<'src>) -> bool {
        self.owners
            .iter()
            .map(|owner| &owner.path)
            .chain(self.containers.iter().map(|slot| &slot.path))
            .any(|path| path.last() == Some(&projection))
    }

    fn keep_temporaries(&self, state: &mut State<'src, 'tree>) {
        state
            .temporaries
            .extend(self.owners.iter().map(|owner| owner.guard));
    }
}

type Binding<'src, 'tree> = (&'src str, Value<'src, 'tree>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct State<'src, 'tree> {
    frames: Vec<Vec<Binding<'src, 'tree>>>,
    first_visible_frame: usize,
    temporaries: Vec<Guard<'tree>>,
    is_async: bool,
    reachable: bool,
}

impl Default for State<'_, '_> {
    fn default() -> Self {
        Self {
            frames: vec![Vec::new()],
            first_visible_frame: 0,
            temporaries: Vec::new(),
            is_async: false,
            reachable: true,
        }
    }
}

impl<'src, 'tree> State<'src, 'tree> {
    fn binding(&mut self, name: &str) -> Option<&mut Value<'src, 'tree>> {
        self.frames
            .iter_mut()
            .skip(self.first_visible_frame)
            .rev()
            .flat_map(|frame| frame.iter_mut().rev())
            .find_map(|(local, value)| (*local == name).then_some(value))
    }

    fn bind(&mut self, name: &'src str, value: Value<'src, 'tree>) {
        // A shadowed binding keeps its own Rust drop scope.
        self.frames.last_mut().unwrap().push((name, value));
    }

    fn local_place(&self, name: &str, path: Vec<Projection<'src>>) -> Option<Place<'src>> {
        let (frame, slot) = self
            .frames
            .iter()
            .enumerate()
            .skip(self.first_visible_frame)
            .rev()
            .find_map(|(frame, bindings)| {
                bindings
                    .iter()
                    .rposition(|(local, _)| *local == name)
                    .map(|slot| (frame, slot))
            })?;
        Some(Place { frame, slot, path })
    }

    fn read_place(&self, place: &Place<'src>) -> Option<Value<'src, 'tree>> {
        let mut value = self.frames.get(place.frame)?.get(place.slot)?.1.clone();
        for projection in place.path.iter().rev() {
            value = value.project(*projection);
        }
        Some(value)
    }

    fn write_place(&mut self, place: &Place<'src>, mut value: Value<'src, 'tree>) {
        let Some((_, binding)) = self
            .frames
            .get_mut(place.frame)
            .and_then(|frame| frame.get_mut(place.slot))
        else {
            return;
        };
        binding.retain_paths(|slot| !slot.ends_with(&place.path));
        if place.path.is_empty() {
            binding.receiver = value.receiver.or(binding.receiver);
            binding.vector_borrow = value.vector_borrow.take();
            binding.iterator_borrow = value.iterator_borrow.take();
        }
        value.extend_paths(&place.path);
        binding.add_contents(value);
    }

    fn forget_borrow_layout(&mut self, borrow: &ContainerBorrow<'src>) {
        for place in &borrow.targets {
            self.forget_vector_layout(place);
        }
    }

    fn forget_vector_layout(&mut self, place: &Place<'src>) {
        self.forget_container_layout(place, |kind| {
            matches!(kind, Container::Vector(_)).then_some(Container::Vector(None))
        });
    }

    fn forget_iterator_borrow_layout(&mut self, borrow: &ContainerBorrow<'src>) {
        for place in &borrow.targets {
            self.forget_container_layout(place, |kind| {
                matches!(kind, Container::IndexedIter(_)).then_some(Container::IndexedIter(None))
            });
        }
    }

    fn forget_container_layout(
        &mut self,
        place: &Place<'src>,
        forget: impl Fn(Container) -> Option<Container>,
    ) {
        let Some((_, binding)) = self
            .frames
            .get_mut(place.frame)
            .and_then(|frame| frame.get_mut(place.slot))
        else {
            return;
        };
        let mut containers: Vec<_> = binding
            .containers
            .iter_mut()
            .filter_map(|slot| {
                if !slot.path.ends_with(&place.path) {
                    return None;
                }
                slot.kind = forget(slot.kind)?;
                Some(slot.path.clone())
            })
            .collect();
        // Visit inner containers while their original outer projections still
        // identify their slots.
        containers.sort_by_key(|path| std::cmp::Reverse(path.len()));
        for container in containers {
            binding.update_paths(|path| {
                let element = path
                    .strip_suffix(container.as_slice())
                    .and_then(|prefix| prefix.len().checked_sub(1));
                if let Some(element) = element {
                    path[element] = Projection::UnknownIndex(0);
                }
            });
        }
    }

    fn mutate_borrowed_iterators(
        &mut self,
        borrow: &ContainerBorrow<'src>,
        mutate: impl Fn(&mut Value<'src, 'tree>, Option<usize>) -> Value<'src, 'tree>,
    ) -> Value<'src, 'tree> {
        let update = |state: &mut Self, target: &Place<'src>| {
            if let Some(mut iterator) = state.read_place(target)
                && let Some(Container::IndexedIter(length)) = iterator.container()
            {
                let result = mutate(&mut iterator, length);
                state.write_place(target, iterator);
                return result;
            }
            Value::default()
        };
        if borrow.complete
            && let [target] = borrow.targets.as_slice()
        {
            return update(self, target);
        }
        if let Some((next, result)) = borrow
            .choices()
            .map(|target| {
                let mut candidate = self.clone();
                let result =
                    target.map_or_else(Value::default, |target| update(&mut candidate, target));
                (candidate, result)
            })
            .reduce(|(left, left_items), (right, right_items)| {
                (left.merge(right), left_items.merge(right_items))
            })
        {
            *self = next;
            return result;
        }
        Value::default()
    }

    fn merge(mut self, other: Self) -> Self {
        if !self.reachable {
            return other;
        }
        if other.reachable {
            for (frame, other_frame) in self.frames.iter_mut().zip(other.frames) {
                for ((_, value), (_, alternative)) in frame.iter_mut().zip(other_frame) {
                    *value = std::mem::take(value).merge(alternative);
                }
            }
        }
        self
    }

    fn live_guard(&self) -> Option<Guard<'tree>> {
        self.frames
            .iter()
            .flatten()
            .flat_map(|(_, value)| value.owners.iter().map(|owner| owner.guard))
            .chain(self.temporaries.iter().copied())
            .min_by_key(|guard| guard.site.start_byte())
    }
}

#[derive(Default)]
struct Scope<'src, 'tree> {
    imports: RustUseMap,
    items: HashMap<&'src str, Node<'tree>>,
}

struct Break<'src, 'tree> {
    state: State<'src, 'tree>,
    value: Value<'src, 'tree>,
}

impl<'src, 'tree> Break<'src, 'tree> {
    fn join(target: &mut Option<Self>, incoming: Self) {
        *target = Some(match target.take() {
            Some(prior) => Self {
                state: prior.state.merge(incoming.state),
                value: prior.value.merge(incoming.value),
            },
            None => incoming,
        });
    }
}

struct ReturnTarget<'src, 'tree> {
    exits: Option<Break<'src, 'tree>>,
}

impl<'src, 'tree> ReturnTarget<'src, 'tree> {
    fn record(&mut self, state: &State<'src, 'tree>, mut value: Value<'src, 'tree>) {
        let caller_frames = state.first_visible_frame;
        for alias in [&mut value.vector_borrow, &mut value.iterator_borrow] {
            if let Some(borrow) = alias {
                let all_in_scope = borrow
                    .targets
                    .iter()
                    .all(|place| place.frame < caller_frames);
                if !all_in_scope {
                    borrow.targets.retain(|place| place.frame < caller_frames);
                    borrow.complete = false;
                }
                if borrow.targets.is_empty() {
                    *alias = None;
                }
            }
        }
        Break::join(
            &mut self.exits,
            Break {
                state: State {
                    frames: state.frames[..caller_frames].to_vec(),
                    ..State::default()
                },
                value,
            },
        );
    }
}

struct BreakTarget<'src, 'tree> {
    label: Option<&'src str>,
    is_loop: bool,
    frames: usize,
    temporaries: usize,
    breaks: Option<Break<'src, 'tree>>,
    continues: Option<State<'src, 'tree>>,
}

impl<'src, 'tree> BreakTarget<'src, 'tree> {
    fn new(state: &State<'src, 'tree>, label: Option<&'src str>, is_loop: bool) -> Self {
        Self {
            label,
            is_loop,
            frames: state.frames.len(),
            temporaries: state.temporaries.len(),
            breaks: None,
            continues: None,
        }
    }
}

struct Scanner<'src, 'tree> {
    bytes: &'src [u8],
    output: Output<'src>,
    scopes: HashMap<usize, Scope<'src, 'tree>>,
    break_targets: Vec<BreakTarget<'src, 'tree>>,
    helpers: Vec<Node<'tree>>,
    returned: Option<ReturnTarget<'src, 'tree>>,
}

impl<'src, 'tree> Scanner<'src, 'tree> {
    fn run(root: Node<'tree>, bytes: &'src [u8], output: Output<'src>) {
        let mut scanner = Self {
            bytes,
            output,
            scopes: HashMap::new(),
            break_targets: Vec::new(),
            helpers: Vec::new(),
            returned: None,
        };
        let mut functions = Vec::new();
        scanner.index_scopes(root, 0, &mut functions);
        match scanner.output {
            Output::Direct { .. } => {
                scanner.eval(root, &mut State::default(), false, 0);
            }
            Output::Helpers(_) => {
                // Visit even local functions declared inside async bodies, but
                // never attribute a deferred closure or future to its creator.
                for function in functions {
                    scanner.eval_body(function, &State::default(), 0);
                }
            }
        }
    }

    fn text(&self, node: Node<'_>) -> &'src str {
        node.utf8_text(self.bytes).unwrap_or_default()
    }

    fn index_scopes(&mut self, node: Node<'tree>, depth: usize, functions: &mut Vec<Node<'tree>>) {
        if depth >= MAX_DEPTH {
            return;
        }
        if matches!(self.output, Output::Helpers(_))
            && node.kind() == "function_item"
            && !is_async_body(node)
        {
            functions.push(node);
        }
        if matches!(node.kind(), "source_file" | "declaration_list" | "block") {
            let mut scope = Scope {
                imports: parse_scope_uses(self.bytes, node),
                items: HashMap::new(),
            };
            for child in children(node) {
                if child.kind() == "extern_crate_declaration"
                    && let Some(alias) = child.child_by_field_name("alias")
                {
                    scope.items.insert(self.text(alias), child);
                } else if matches!(
                    child.kind(),
                    "mod_item"
                        | "struct_item"
                        | "enum_item"
                        | "type_item"
                        | "trait_item"
                        | "function_item"
                        | "const_item"
                        | "static_item"
                ) && let Some(name) = child.child_by_field_name("name")
                {
                    scope.items.insert(self.text(name), child);
                }
            }
            if !scope.items.is_empty() || !scope.imports.is_empty() {
                self.scopes.insert(node.id(), scope);
            }
        }
        for child in children(node) {
            self.index_scopes(child, depth + 1, functions);
        }
    }

    fn lookup(
        &self,
        node: Node<'tree>,
        name: &str,
    ) -> (Option<Node<'tree>>, Option<(&str, Node<'tree>)>) {
        for ancestor in std::iter::successors(Some(node), |node| node.parent()) {
            if let Some(parameters) = ancestor.child_by_field_name("type_parameters")
                && let Some(parameter) = children(parameters).find(|parameter| {
                    parameter
                        .child_by_field_name("name")
                        .is_some_and(|param| self.text(param) == name)
                })
            {
                return (Some(parameter), None);
            }
            if let Some(scope) = self.scopes.get(&ancestor.id()) {
                if let Some(item) = scope.items.get(name) {
                    return (Some(*item), None);
                }
                if let Some(import) = scope.imports.aliases.get(name) {
                    return (None, Some((import, ancestor)));
                }
            }
            if ancestor.kind() == "mod_item" {
                break;
            }
        }
        (None, None)
    }

    fn path_segments(&self, node: Node<'tree>, path: &mut String, depth: usize) -> Option<()> {
        if depth >= MAX_DEPTH {
            return None;
        }
        match node.kind() {
            "generic_function" => {
                self.path_segments(node.child_by_field_name("function")?, path, depth + 1)?;
            }
            "generic_type" => {
                self.path_segments(node.child_by_field_name("type")?, path, depth + 1)?;
            }
            "scoped_identifier" | "scoped_type_identifier" => {
                if let Some(outer) = node.child_by_field_name("path") {
                    self.path_segments(outer, path, depth + 1)?;
                }
                path.push_str("::");
                path.push_str(self.text(node.child_by_field_name("name")?));
            }
            "identifier" | "type_identifier" | "crate" | "self" | "super" => {
                path.push_str(self.text(node));
            }
            _ => return None,
        }
        Some(())
    }

    fn resolved_path(&self, node: Node<'tree>) -> Option<String> {
        let mut path = String::new();
        self.path_segments(node, &mut path, 0)?;
        if path.starts_with("::") {
            return Some(path.trim_start_matches("::").to_string());
        }
        let (head, rest) = path.split_once("::").unwrap_or((&path, ""));
        let (local, imported) = self.lookup(node, head);
        if local.is_some() {
            return None;
        }
        if let Some((imported, scope)) = imported {
            // A local module or another import can supply a lookalike path
            // even when its definitions are in a different file.
            let root = imported.split("::").next()?;
            let (item, alias) = self.lookup(scope, root);
            if (item.is_some() || alias.is_some_and(|(name, _)| name != root))
                && !self.absolute_import(scope, head)
            {
                return None;
            }
            return Some(if rest.is_empty() {
                imported.to_owned()
            } else {
                format!("{imported}::{rest}")
            });
        }
        Some(path)
    }

    fn local_item(&self, node: Node<'tree>) -> Option<Node<'tree>> {
        // Helper sites are local to their function. The project pass handles
        // all interprocedural propagation, including same-file calls.
        let Output::Direct { path: file, .. } = &self.output else {
            return None;
        };
        let mut path = String::new();
        self.path_segments(node, &mut path, 0)?;
        let mut segments = path.split("::");
        let head = segments.next()?;
        let module = std::iter::successors(Some(node), |node| node.parent()).find(|ancestor| {
            matches!(ancestor.kind(), "declaration_list" | "source_file")
                && ancestor
                    .parent()
                    .is_none_or(|parent| parent.kind() == "mod_item")
        })?;
        let mut item = match head {
            "self" => *self.scopes.get(&module.id())?.items.get(segments.next()?)?,
            "super" => {
                let parent = module.parent()?.parent()?;
                *self.scopes.get(&parent.id())?.items.get(segments.next()?)?
            }
            "crate" if matches!(file.file_name()?.to_str()?, "lib.rs" | "main.rs") => {
                let root = std::iter::successors(Some(module), |node| node.parent()).last()?;
                *self.scopes.get(&root.id())?.items.get(segments.next()?)?
            }
            _ => {
                let (item, imported) = self.lookup(node, head);
                if let Some(item) = item {
                    item
                } else {
                    let (import, scope) = imported?;
                    if let Some(path) = import.strip_prefix("self::") {
                        let mut path = path.split("::");
                        let mut item = *self.scopes.get(&module.id())?.items.get(path.next()?)?;
                        for name in path {
                            item = self.module_item(item, name)?;
                        }
                        item
                    } else {
                        self.lexical_import(scope, head, import)?
                    }
                }
            }
        };
        for name in segments {
            item = self.module_item(item, name)?;
        }
        Some(item)
    }

    fn lexical_import(&self, scope: Node<'tree>, alias: &str, import: &str) -> Option<Node<'tree>> {
        let (head, path) = import.split_once("::")?;
        let mut item = self.lookup(scope, head).0?;
        if self.absolute_import(scope, alias) {
            return None;
        }
        for name in path.split("::") {
            item = self.module_item(item, name)?;
        }
        Some(item)
    }

    fn absolute_import(&self, scope: Node<'tree>, alias: &str) -> bool {
        children(scope)
            .filter(|node| node.kind() == "use_declaration")
            .filter_map(|node| node.child_by_field_name("argument"))
            .any(|node| self.absolute_import_alias(node, alias, None, 0))
    }

    fn absolute_import_alias(
        &self,
        node: Node<'tree>,
        alias: &str,
        prefix: Option<(&str, bool)>,
        depth: usize,
    ) -> bool {
        if depth >= MAX_DEPTH {
            return false;
        }
        let absolute = prefix.is_some_and(|(_, absolute)| absolute);
        let is_absolute = |path| self.text(path).starts_with("::");
        match node.kind() {
            "scoped_use_list" => {
                let Some(path) = node.child_by_field_name("path") else {
                    return false;
                };
                let name = path.child_by_field_name("name").unwrap_or(path);
                let prefix = Some((self.text(name), absolute || is_absolute(path)));
                node.child_by_field_name("list")
                    .is_some_and(|list| self.absolute_import_alias(list, alias, prefix, depth + 1))
            }
            "use_list" => children(node)
                .any(|child| self.absolute_import_alias(child, alias, prefix, depth + 1)),
            "use_as_clause" => {
                node.child_by_field_name("alias")
                    .is_some_and(|name| self.text(name) == alias)
                    && (absolute || node.child_by_field_name("path").is_some_and(is_absolute))
            }
            "scoped_identifier" => {
                node.child_by_field_name("name")
                    .is_some_and(|name| self.text(name) == alias)
                    && (absolute || is_absolute(node))
            }
            "identifier" => absolute && self.text(node) == alias,
            "self" => prefix == Some((alias, true)),
            _ => false,
        }
    }

    fn module_item(&self, module: Node<'tree>, name: &str) -> Option<Node<'tree>> {
        if module.kind() != "mod_item" {
            return None;
        }
        let body = module.child_by_field_name("body")?;
        self.scopes.get(&body.id())?.items.get(name).copied()
    }

    fn receiver_type(&self, node: Node<'tree>, depth: usize) -> Option<Receiver<'tree>> {
        if depth >= 12 {
            return None;
        }
        match node.kind() {
            "reference_type" | "parenthesized_type" => {
                let inner = node
                    .child_by_field_name("type")
                    .or_else(|| node.named_child(0))?;
                return self.receiver_type(inner, depth + 1);
            }
            "generic_type" => {
                let head = node.child_by_field_name("type")?;
                if self
                    .resolved_path(head)
                    .as_deref()
                    .is_some_and(is_pointer_wrapper)
                {
                    let inner = node.child_by_field_name("type_arguments")?.named_child(0)?;
                    return self.receiver_type(inner, depth + 1);
                }
                return self.receiver_type(head, depth + 1);
            }
            "type_identifier" => {
                let name = self.text(node);
                if name == "Self" {
                    let implementation = std::iter::successors(node.parent(), |node| node.parent())
                        .find(|node| node.kind() == "impl_item")?;
                    return self
                        .receiver_type(implementation.child_by_field_name("type")?, depth + 1);
                }
                if let (Some(item), _) = self.lookup(node, name) {
                    return match item.kind() {
                        "struct_item" => Some(Receiver::Struct(item)),
                        "type_item" => {
                            self.receiver_type(item.child_by_field_name("type")?, depth + 1)
                        }
                        _ => None,
                    };
                }
            }
            _ => {}
        }
        let path = self.resolved_path(node)?;
        LockType::from_path(&path)
            .map(Receiver::Lock)
            .or_else(|| BlockingReceiver::from_path(&path).map(Receiver::Blocking))
    }

    fn guard_type(&self, node: Node<'tree>, depth: usize) -> Option<LockType> {
        if depth >= 12 {
            return None;
        }
        match self.resolved_path(node).as_deref() {
            Some("std::sync::MutexGuard" | "std::sync::MappedMutexGuard") => Some(LockType::Mutex),
            Some(
                "std::sync::RwLockReadGuard"
                | "std::sync::RwLockWriteGuard"
                | "std::sync::MappedRwLockReadGuard"
                | "std::sync::MappedRwLockWriteGuard",
            ) => Some(LockType::RwLock),
            _ => {
                let alias = self.local_item(node)?;
                if alias.kind() != "type_item" {
                    return None;
                }
                self.guard_type(alias.child_by_field_name("type")?, depth + 1)
            }
        }
    }

    fn bind_parameter(&self, node: Node<'tree>, state: &mut State<'src, 'tree>) {
        if node.kind() == "self_parameter" {
            let receiver = std::iter::successors(node.parent(), |node| node.parent())
                .find(|node| node.kind() == "impl_item")
                .and_then(|node| node.child_by_field_name("type"))
                .and_then(|node| self.receiver_type(node, 0));
            state.bind(
                "self",
                Value {
                    receiver,
                    ..Value::default()
                },
            );
        } else if node.kind() == "parameter" {
            let ty = node.child_by_field_name("type");
            let receiver = ty.and_then(|ty| self.receiver_type(ty, 0));
            let owners = if let Some(lock) = ty
                .filter(|_| state.is_async)
                .and_then(|ty| self.guard_type(ty, 0))
            {
                vec![Owner {
                    guard: Guard {
                        lock_path: lock.path(),
                        site: node,
                        parameter: true,
                    },
                    path: Vec::new(),
                }]
            } else {
                Vec::new()
            };
            let remaining = self.bind_pattern(
                node.child_by_field_name("pattern"),
                Value {
                    receiver,
                    owners,
                    ..Value::default()
                },
                state,
            );
            if !remaining.owners.is_empty() {
                state.bind("", remaining);
            }
        } else {
            self.bind_pattern(Some(node), Value::default(), state);
        }
    }

    fn bind_pattern(
        &self,
        pattern: Option<Node<'tree>>,
        mut value: Value<'src, 'tree>,
        state: &mut State<'src, 'tree>,
    ) -> Value<'src, 'tree> {
        let Some(pattern) = pattern else { return value };
        if self.guardless_pattern(pattern) {
            value.owners.clear();
            value.containers.clear();
            return value;
        }
        if let Some(name) = simple_binding(pattern) {
            state.bind(self.text(name), value);
            return Value::default();
        }
        let ty = pattern.child_by_field_name("type");
        match pattern.kind() {
            "tuple_pattern" | "slice_pattern" | "tuple_struct_pattern" => {
                if let Some(Receiver::ChannelPair(sender, receiver)) = value.receiver {
                    let mut elements = pattern_children(pattern);
                    if let (Some(first), Some(second), None) =
                        (elements.next(), elements.next(), elements.next())
                        && first.kind() != "remaining_field_pattern"
                        && second.kind() != "remaining_field_pattern"
                    {
                        for (child, receiver) in [(first, sender), (second, Some(receiver))] {
                            self.bind_pattern(
                                Some(child),
                                Value {
                                    receiver: receiver.map(Receiver::Blocking),
                                    ..Value::default()
                                },
                                state,
                            );
                        }
                        return Value::default();
                    }
                }
                if let Some(variant) = ty
                    .and_then(|ty| self.resolved_path(ty))
                    .as_deref()
                    .and_then(wrapper_variant)
                {
                    let payload = value.project(variant);
                    let child = pattern_children(pattern).find(|child| Some(*child) != ty);
                    return self.bind_pattern(child, payload, state).wrapped(variant);
                }
                let mut elements = pattern_children(pattern).filter(|child| Some(*child) != ty);
                for (index, child) in elements.by_ref().enumerate() {
                    if child.kind() == "remaining_field_pattern" {
                        break;
                    }
                    let projection = Projection::Index(index);
                    let projected = value.take_projection(projection);
                    let remaining = self.bind_pattern(Some(child), projected, state);
                    value.add_contents(remaining.wrapped(projection));
                }
                for child in elements {
                    self.bind_pattern(Some(child), Value::default(), state);
                }
            }
            "struct_pattern" => {
                for field in children(pattern).filter(|child| child.kind() == "field_pattern") {
                    let Some(name) = field.child_by_field_name("name") else {
                        continue;
                    };
                    let projection = self.field_projection(name);
                    let projected = value.take_projection(projection);
                    let inner = field.child_by_field_name("pattern").unwrap_or(name);
                    let remaining = if child_kind(field, "ref").is_some() {
                        self.bind_pattern(Some(inner), Value::default(), state);
                        projected
                    } else {
                        self.bind_pattern(Some(inner), projected, state)
                    };
                    value.add_contents(remaining.wrapped(projection));
                }
            }
            "reference_pattern" | "ref_pattern" | "captured_pattern" | "or_pattern" => {
                for child in children(pattern) {
                    self.bind_pattern(Some(child), Value::default(), state);
                }
            }
            _ => {}
        }
        value
    }

    fn emit(
        &mut self,
        site: Node<'tree>,
        id: &'static str,
        message: String,
        lock_origin_line: Option<usize>,
    ) {
        let Output::Direct { path, findings } = &mut self.output else {
            return;
        };
        if disabled_by_cfg(site, self.bytes) {
            return;
        }
        let point = site.start_position();
        findings.entry((site.start_byte(), id)).or_insert_with(|| {
            let mut diag = diagnostic(
                path,
                point.row + 1,
                point.column + 1,
                id,
                Confidence::High,
                message,
            );
            if let Some(line) = lock_origin_line {
                diag.evidence = Some(crate::evidence::Evidence {
                    lock_origin_line: Some(line),
                    ..Default::default()
                });
            }
            diag
        });
    }

    fn blocking(
        &mut self,
        state: &State<'src, 'tree>,
        call: Node<'tree>,
        site: Node<'tree>,
        kind: BlockingKind,
        message: impl FnOnce() -> String,
    ) {
        match &mut self.output {
            Output::Helpers(sites) => {
                sites.0.insert(call.id(), kind);
            }
            Output::Direct { .. } if state.is_async => self.emit(site, BLOCKING, message(), None),
            Output::Direct { .. } => {}
        }
    }

    fn field_projection(&self, field: Node<'tree>) -> Projection<'src> {
        let name = self.text(field);
        name.parse()
            .map_or(Projection::Field(name), Projection::Index)
    }

    fn place(&self, mut node: Node<'tree>) -> Option<(&'src str, Vec<Projection<'src>>)> {
        let mut path = Vec::new();
        for _ in 0..MAX_DEPTH {
            node = unparenthesized(node);
            match node.kind() {
                "identifier" | "self" => return Some((self.text(node), path)),
                "field_expression" => {
                    path.push(self.field_projection(node.child_by_field_name("field")?));
                    node = node.child_by_field_name("value")?;
                }
                "unary_expression" if child_kind(node, "*").is_some() => {
                    path.push(Projection::Boxed);
                    node = first(node)?;
                }
                _ => return None,
            }
        }
        None
    }

    fn set_place(
        &self,
        place: Node<'tree>,
        value: Value<'src, 'tree>,
        state: &mut State<'src, 'tree>,
    ) {
        if let Some(borrow) = self
            .borrowed_binding(place, state, false)
            .and_then(|binding| {
                binding
                    .vector_borrow
                    .as_ref()
                    .or(binding.iterator_borrow.as_ref())
            })
            .cloned()
        {
            let definite = borrow.complete && borrow.targets.len() == 1;
            for target in &borrow.targets {
                if let Some(previous) = state.read_place(target) {
                    let replacement = if definite {
                        value.clone()
                    } else {
                        previous.merge(value.clone())
                    };
                    state.write_place(target, replacement);
                }
            }
        } else if let Some(place) = self.local_place(place, state) {
            if !place.path.is_empty()
                && let Some(borrow) = &value.vector_borrow
            {
                state.forget_borrow_layout(borrow);
            }
            state.write_place(&place, value);
        } else if let Some(borrow) = &value.vector_borrow {
            state.forget_borrow_layout(borrow);
        }
    }

    fn local_place(&self, node: Node<'tree>, state: &State<'src, 'tree>) -> Option<Place<'src>> {
        let (name, path) = self.place(node)?;
        state.local_place(name, path)
    }

    fn borrowed_binding<'state>(
        &self,
        node: Node<'tree>,
        state: &'state State<'src, 'tree>,
        autoderef: bool,
    ) -> Option<&'state Value<'src, 'tree>> {
        let (name, path) = self.place(node)?;
        if path != [Projection::Boxed] && !(autoderef && path.is_empty()) {
            return None;
        }
        let root = state.local_place(name, Vec::new())?;
        Some(&state.frames[root.frame][root.slot].1)
    }

    fn borrowed_vector(
        &self,
        node: Node<'tree>,
        state: &State<'src, 'tree>,
        autoderef: bool,
    ) -> Option<ContainerBorrow<'src>> {
        self.borrowed_binding(node, state, autoderef)?
            .vector_borrow
            .clone()
    }

    fn iterator_place(
        &self,
        node: Node<'tree>,
        state: &State<'src, 'tree>,
        autoderef: bool,
    ) -> Option<ContainerBorrow<'src>> {
        if let Some(borrow) = self
            .borrowed_binding(node, state, autoderef)
            .and_then(|binding| binding.iterator_borrow.clone())
        {
            return Some(borrow);
        }
        let place = self.local_place(node, state)?;
        let binding = &state.frames[place.frame][place.slot].1;
        matches!(
            binding.container_at(&place.path),
            Some(Container::IndexedIter(_))
        )
        .then(|| ContainerBorrow::direct(place))
    }

    fn vector_place(
        &self,
        node: Node<'tree>,
        state: &State<'src, 'tree>,
        autoderef: bool,
    ) -> Option<ContainerBorrow<'src>> {
        if let Some(borrow) = self.borrowed_vector(node, state, autoderef) {
            return Some(borrow);
        }
        let place = self.local_place(node, state)?;
        let binding = &state.frames[place.frame][place.slot].1;
        matches!(
            binding.container_at(&place.path),
            Some(Container::Vector(_))
        )
        .then(|| ContainerBorrow::direct(place))
    }

    fn forget_vector_layout(&self, place: Node<'tree>, state: &mut State<'src, 'tree>) {
        if let Some(borrow) = self.borrowed_vector(place, state, true) {
            state.forget_borrow_layout(&borrow);
        } else if let Some(place) = self.local_place(place, state) {
            state.forget_vector_layout(&place);
        }
    }

    fn eval_reference(
        &mut self,
        node: Node<'tree>,
        state: &mut State<'src, 'tree>,
        depth: usize,
        may_mutate: bool,
    ) -> Value<'src, 'tree> {
        let operand = node.child_by_field_name("value").map(unparenthesized);
        if child_kind(node, "mutable_specifier").is_some()
            && let Some(operand) = operand
        {
            if let Some(borrow) = self.vector_place(operand, state, false) {
                return Value {
                    vector_borrow: Some(borrow),
                    ..Value::default()
                };
            }
            if let Some(borrow) = self.iterator_place(operand, state, false) {
                return Value {
                    iterator_borrow: Some(borrow),
                    ..Value::default()
                };
            }
            if may_mutate {
                // Borrowing the reference itself can let opaque code rebind
                // it. The original vector remains a possible target.
                if let Some((name, path)) = self.place(operand)
                    && path.is_empty()
                    && let Some(binding) = state.binding(name)
                {
                    for borrow in [&mut binding.vector_borrow, &mut binding.iterator_borrow]
                        .into_iter()
                        .flatten()
                    {
                        borrow.complete = false;
                    }
                }
                self.forget_vector_layout(operand, state);
            }
        }
        let borrowed = operand.and_then(|operand| {
            if operand.kind() == "unary_expression" && child_kind(operand, "*").is_some() {
                first(operand)
            } else {
                Some(operand)
            }
        });
        let mut value = self.eval_optional(borrowed, state, false, depth);
        value.containers.clear();
        value.vector_borrow = None;
        value.iterator_borrow = None;
        if borrowed.is_some_and(|node| self.place(node).is_some()) {
            value.owners.clear();
        }
        value
    }

    fn eval(
        &mut self,
        node: Node<'tree>,
        state: &mut State<'src, 'tree>,
        take: bool,
        depth: usize,
    ) -> Value<'src, 'tree> {
        if depth >= MAX_DEPTH || !state.reachable {
            return Value::default();
        }
        let depth = depth + 1;
        match node.kind() {
            "block" => self.eval_block(node, state, take, depth),
            "function_item" | "closure_expression" | "async_block" => {
                if matches!(self.output, Output::Direct { .. }) {
                    self.eval_body(node, state, depth);
                }
                Value::default()
            }
            "identifier" | "self" => {
                let name = self.text(node);
                if let Some(local) = state.binding(name) {
                    let value = local.clone();
                    if take {
                        local.owners.clear();
                        local.containers.clear();
                        local.vector_borrow = None;
                        local.iterator_borrow = None;
                    }
                    value
                } else {
                    let receiver = self
                        .lookup(node, name)
                        .0
                        .filter(|item| matches!(item.kind(), "static_item" | "const_item"))
                        .and_then(|item| item.child_by_field_name("type"))
                        .and_then(|ty| self.receiver_type(ty, 0));
                    Value {
                        receiver,
                        ..Value::default()
                    }
                }
            }
            "let_declaration" => {
                let pattern = node.child_by_field_name("pattern");
                let initializer = node.child_by_field_name("value");
                let mut value = self.eval_optional(initializer, state, true, depth);
                if initializer
                    .is_some_and(|node| unparenthesized(node).kind() == "reference_expression")
                    && !value.owners.is_empty()
                {
                    // The reference's drop and the borrowed temporary's
                    // extended lifetime are independent.
                    state.bind(
                        "",
                        Value {
                            owners: std::mem::take(&mut value.owners),
                            ..Value::default()
                        },
                    );
                }
                if let Some(ty) = node.child_by_field_name("type") {
                    value.receiver = self.receiver_type(ty, 0);
                }
                if let Some(alternative) = node.child_by_field_name("alternative") {
                    let mut failure = state.clone();
                    if let Some(place) = initializer.filter(|node| self.place(*node).is_some()) {
                        // A failed pattern does not move from the original place.
                        let mut unmatched = value.clone();
                        self.exclude_variant(pattern, &mut unmatched);
                        self.set_place(place, unmatched, &mut failure);
                    }
                    self.eval(alternative, &mut failure, false, depth);
                }
                state.frames.push(Vec::new());
                let remaining = self.bind_pattern(pattern, value, state);
                let bindings = state.frames.pop().unwrap();
                if let Some(initializer) = initializer
                    && remaining.has_contents()
                {
                    self.set_place(initializer, remaining, state);
                }
                state.frames.last_mut().unwrap().extend(bindings);
                Value::default()
            }
            "assignment_expression" => {
                let value =
                    self.eval_optional(node.child_by_field_name("right"), state, true, depth);
                if let Some(left) = node.child_by_field_name("left") {
                    if self.place(left).is_none() {
                        self.eval(left, state, false, depth);
                    }
                    self.set_place(left, value, state);
                }
                Value::default()
            }
            "field_expression" => {
                let base =
                    self.eval_optional(node.child_by_field_name("value"), state, false, depth);
                let field = node.child_by_field_name("field");
                let name = field.map(|field| self.text(field));
                let receiver = match base.receiver {
                    Some(Receiver::Struct(item)) => item
                        .child_by_field_name("body")
                        .and_then(|fields| {
                            children(fields).find(|field| {
                                field
                                    .child_by_field_name("name")
                                    .map(|node| self.text(node))
                                    == name
                            })
                        })
                        .and_then(|field| field.child_by_field_name("type"))
                        .and_then(|ty| self.receiver_type(ty, 0)),
                    Some(Receiver::ChannelPair(sender, receiver)) => match name {
                        Some("0") => sender.map(Receiver::Blocking),
                        Some("1") => Some(Receiver::Blocking(receiver)),
                        _ => None,
                    },
                    _ => None,
                };
                let mut value = field.map_or_else(Value::default, |field| {
                    base.project(self.field_projection(field))
                });
                value.receiver = receiver;
                if take {
                    self.set_place(node, Value::default(), state);
                }
                value
            }
            "tuple_expression" | "array_expression" | "struct_expression" => {
                self.eval_aggregate(node, state, depth)
            }
            "call_expression" => self.eval_call(node, state, depth),
            "await_expression" => {
                let temporary = self.eval_optional(first(node), state, true, depth);
                if state.is_async
                    && state.reachable
                    && let Some(guard) = state
                        .live_guard()
                        .or_else(|| temporary.owners.first().map(|owner| owner.guard))
                {
                    let site = child_kind(node, "await").unwrap_or(node);
                    let origin = if guard.parameter {
                        "declared as a parameter on"
                    } else {
                        "acquired on"
                    };
                    self.emit(site, HOLDING_LOCK, format!(
                        "A synchronous lock guard from `{}` {origin} line {} can remain live across this await. Release the guard before suspending.",
                        guard.lock_path, guard.site.start_position().row + 1
                    ), Some(guard.site.start_position().row + 1));
                }
                Value::default()
            }
            "try_expression" => {
                let value = self.eval_optional(first(node), state, true, depth);
                if state.reachable
                    && state.first_visible_frame != 0
                    && let Some(target) = &mut self.returned
                {
                    target.record(state, Value::default());
                }
                unwrap_success(value)
            }
            "parenthesized_expression" => self.eval_optional(first(node), state, take, depth),
            "expression_statement" => self.eval_optional(
                first(node),
                state,
                take || child_kind(node, ";").is_some(),
                depth,
            ),
            "else_clause" | "unsafe_block" => self.eval_optional(first(node), state, take, depth),
            "reference_expression" => self.eval_reference(node, state, depth, true),
            "unary_expression" => {
                if let Some(borrow) =
                    self.borrowed_binding(node, state, false)
                        .and_then(|binding| {
                            binding
                                .vector_borrow
                                .as_ref()
                                .or(binding.iterator_borrow.as_ref())
                        })
                {
                    return borrow
                        .targets
                        .iter()
                        .filter_map(|target| state.read_place(target))
                        .reduce(Value::merge)
                        .unwrap_or_default();
                }
                let operand = self.eval_optional(last(node), state, false, depth);
                let value = if child_kind(node, "*").is_some() {
                    operand.clone().project(Projection::Boxed)
                } else {
                    Value::default()
                };
                if take && value.has_contents() {
                    self.set_place(node, Value::default(), state);
                }
                Value {
                    receiver: operand.receiver,
                    ..value
                }
            }
            "if_expression" => self.eval_if(node, state, take, depth),
            "match_expression" => self.eval_match(node, state, take, depth),
            "loop_expression" | "for_expression" | "while_expression" => {
                self.eval_loop(node, state, depth)
            }
            "return_expression" | "break_expression" | "continue_expression" => {
                self.eval_exit(node, state, depth);
                Value::default()
            }
            "binary_expression" => {
                self.eval_binary(node, state, depth);
                Value::default()
            }
            // Macros carry unparsed token trees, and type syntax is not executable.
            "macro_invocation" | "use_declaration" | "type_item" | "struct_item" | "enum_item"
            | "attribute_item" | "token_tree" => Value::default(),
            _ => {
                for child in children(node) {
                    self.eval(child, state, false, depth);
                }
                Value::default()
            }
        }
    }

    fn eval_optional(
        &mut self,
        node: Option<Node<'tree>>,
        state: &mut State<'src, 'tree>,
        take: bool,
        depth: usize,
    ) -> Value<'src, 'tree> {
        node.map_or_else(Value::default, |node| self.eval(node, state, take, depth))
    }

    fn eval_aggregate(
        &mut self,
        node: Node<'tree>,
        state: &mut State<'src, 'tree>,
        depth: usize,
    ) -> Value<'src, 'tree> {
        let mut value = Value::default();
        let temporary_count = state.temporaries.len();
        if let Some(body) = node.child_by_field_name("body") {
            let mut explicit = Vec::new();
            for initializer in children(body) {
                if initializer.kind() == "base_field_initializer" {
                    let mut base = self.eval_optional(first(initializer), state, true, depth);
                    base.retain_paths(|path| {
                        path.last().is_some_and(|field| !explicit.contains(field))
                    });
                    value.add_contents(base);
                    continue;
                }
                let (name, source) = match initializer.kind() {
                    "field_initializer" => (
                        initializer.child_by_field_name("field"),
                        initializer.child_by_field_name("value"),
                    ),
                    "shorthand_field_initializer" => (first(initializer), first(initializer)),
                    _ => continue,
                };
                if let Some(name) = name {
                    let projection = self.field_projection(name);
                    let field = self.eval_optional(source, state, true, depth);
                    if let Some(borrow) = &field.vector_borrow {
                        state.forget_borrow_layout(borrow);
                    }
                    field.keep_temporaries(state);
                    value.add_contents(field.wrapped(projection));
                    explicit.push(projection);
                }
            }
            value.receiver = node
                .child_by_field_name("name")
                .and_then(|name| self.receiver_type(name, 0));
        } else {
            let length = node.child_by_field_name("length");
            let repeat_count =
                length.and_then(|length| self.text(length).trim_end_matches("usize").parse().ok());
            let mut element_count = 0;
            for (index, element) in children(node)
                .filter(|child| !child.is_extra() && Some(*child) != length)
                .enumerate()
            {
                let element = self.eval(element, state, true, depth);
                if let Some(borrow) = &element.vector_borrow {
                    state.forget_borrow_layout(borrow);
                }
                element.keep_temporaries(state);
                if repeat_count != Some(0) {
                    value.add_contents(element.wrapped(Projection::Index(index)));
                }
                element_count += 1;
            }
            if node.kind() == "array_expression" {
                let length = if length.is_some() {
                    repeat_count
                } else {
                    Some(element_count)
                };
                value.set_container(Container::Array(length));
            }
        }
        state.temporaries.truncate(temporary_count);
        value
    }

    fn eval_block(
        &mut self,
        node: Node<'tree>,
        state: &mut State<'src, 'tree>,
        take: bool,
        depth: usize,
    ) -> Value<'src, 'tree> {
        let label = child_kind(node, "label").map(|label| self.text(label));
        if label.is_some() {
            self.break_targets
                .push(BreakTarget::new(state, label, false));
        }
        state.frames.push(Vec::new());
        let mut value = Value::default();
        let tail = last(node);
        for child in children(node) {
            if child.kind() != "label"
                && child.kind() != "line_comment"
                && child.kind() != "block_comment"
            {
                value = self.eval(child, state, take && Some(child) == tail, depth);
                // The value of a terminated statement is dropped before its successor.
                if child.kind() == "expression_statement" && self.text(child).ends_with(';') {
                    value = Value::default();
                }
            }
        }
        state.frames.pop();
        if label.is_some()
            && let Some(exit) = self.break_targets.pop().unwrap().breaks
        {
            value = if state.reachable {
                value.merge(exit.value)
            } else {
                exit.value
            };
            *state = exit.state.merge(state.clone());
        }
        value
    }

    fn eval_body(&mut self, node: Node<'tree>, outer: &State<'src, 'tree>, depth: usize) {
        let is_function = node.kind() == "function_item";
        let mut state = if is_function {
            State::default()
        } else {
            outer.clone()
        };
        state.is_async = is_async_body(node);
        state.temporaries.clear();
        // An independent future or closure has its own capture and drop scopes.
        // Only copy receiver type facts into it without capture analysis.
        for (_, binding) in state.frames.iter_mut().flatten() {
            binding.owners.clear();
            binding.containers.clear();
            binding.vector_borrow = None;
            binding.iterator_borrow = None;
        }
        state.frames.push(Vec::new());
        if let Some(parameters) = node.child_by_field_name("parameters") {
            for parameter in children(parameters) {
                self.bind_parameter(parameter, &mut state);
            }
        }
        let break_targets = std::mem::take(&mut self.break_targets);
        let returned = self.returned.take();
        self.eval_optional(
            node.child_by_field_name("body")
                .or_else(|| child_kind(node, "block")),
            &mut state,
            false,
            depth,
        );
        self.break_targets = break_targets;
        self.returned = returned;
    }

    fn eval_call(
        &mut self,
        node: Node<'tree>,
        state: &mut State<'src, 'tree>,
        depth: usize,
    ) -> Value<'src, 'tree> {
        let Some(callee) = node.child_by_field_name("function") else {
            return Value::default();
        };
        let function = callee.child_by_field_name("function").unwrap_or(callee);
        let method_call = function.kind() == "field_expression";
        let receiver_site = function.child_by_field_name("value");
        let method_name = function
            .child_by_field_name("field")
            .map(|field| self.text(field));
        let shadowed =
            function.kind() == "identifier" && state.binding(self.text(function)).is_some();
        let resolved = (!shadowed && !method_call)
            .then(|| self.resolved_path(function))
            .flatten();
        let resolved = resolved.as_deref();
        let associated = resolved.and_then(|path| path.rsplit_once("::"));
        let drops_reference = matches!(
            resolved,
            Some("drop" | "std::mem::drop" | "core::mem::drop")
        );
        let consumes_reference = drops_reference
            || matches!(
                associated,
                Some(("std::convert" | "core::convert", "identity"))
            );
        let vector_ufcs = associated
            .filter(|(owner, method)| {
                is_standard_vec(owner) && is_vec_mutation(method)
                    || *method == "extend" && is_standard_extend(owner)
            })
            .map(|(_, method)| method);
        let vector_method = vector_ufcs.or(method_name.filter(|method| is_vec_mutation(method)));
        let receiver_operand = receiver_site.map(unparenthesized).and_then(|site| {
            if vector_method.is_some()
                && site.kind() == "reference_expression"
                && child_kind(site, "mutable_specifier").is_some()
            {
                site.child_by_field_name("value")
            } else {
                Some(site)
            }
        });
        let receiver = self.eval_optional(receiver_operand, state, false, depth);
        let receiver_vector = receiver_operand
            .filter(|_| vector_method.is_some())
            .and_then(|node| self.vector_place(node, state, true));
        let skips_once_item = matches!(method_name, Some("nth" | "nth_back"))
            && receiver.has_projection(Projection::Once)
            && node
                .child_by_field_name("arguments")
                .and_then(first)
                .filter(|argument| argument.kind() == "integer_literal")
                .is_some_and(|argument| {
                    self.text(argument)
                        .trim_end_matches("usize")
                        .parse::<usize>()
                        .is_ok_and(|index| index > 0)
                });
        let effect = if skips_once_item {
            Some((true, Value::default()))
        } else if method_name == Some("collect") && self.collects_standard_vec(node, callee) {
            if let Some(Container::IndexedIter(length)) = receiver.container() {
                let mut collected = receiver.clone();
                collected.set_container(Container::Vector(length));
                Some((true, collected))
            } else if receiver.has_projection(Projection::Once) {
                let mut collected = receiver
                    .clone()
                    .project(Projection::Once)
                    .wrapped(Projection::Index(0));
                collected.set_container(Container::Vector(Some(1)));
                Some((true, collected))
            } else {
                None
            }
        } else {
            method_name.and_then(|method| container_method(&receiver, method))
        };
        let removes_owner = effect.as_ref().is_some_and(|(remove, _)| *remove);
        if removes_owner && let Some(place) = receiver_site {
            self.set_place(place, Value::default(), state);
        }
        let temporary_count = state.temporaries.len();
        if removes_owner || receiver_operand.is_some_and(|site| self.place(site).is_none()) {
            receiver.keep_temporaries(state);
        }
        let mut arguments_values = Vec::new();
        let mut shared_clone = Value::default();
        let mem_operation = associated.and_then(|(owner, method)| {
            matches!(owner, "std::mem" | "core::mem").then_some(method)
        });
        let pin_set = matches!(
            associated,
            Some(("std::pin::Pin" | "core::pin::Pin", "set"))
        );
        let vector_argument = usize::from(vector_ufcs.is_some());
        let mut mutable_places = [None; 2];
        let mut vector_range = VectorRange::default();
        if let Some(arguments) = node.child_by_field_name("arguments") {
            for (index, argument) in children(arguments)
                .filter(|node| !node.is_extra())
                .enumerate()
            {
                let expression = unparenthesized(argument);
                if index == vector_argument {
                    match vector_method {
                        Some("insert" | "remove" | "swap_remove" | "truncate" | "split_off") => {
                            vector_range.start = self.usize_literal(expression);
                        }
                        Some("drain") => vector_range = self.vector_range(expression),
                        _ => {}
                    }
                }
                let vector_borrow = index == 0 && vector_ufcs.is_some()
                    || index == vector_argument && vector_method == Some("append");
                let mut vector_operand = None;
                if index < mutable_places.len() && expression.kind() == "reference_expression" {
                    let operand = expression.child_by_field_name("value");
                    let place = operand.filter(|place| self.place(*place).is_some());
                    if index == 0
                        && let Some(place) = place
                        && associated.is_some_and(|(owner, method)| {
                            method == "clone" && is_pointer_wrapper(owner)
                        })
                    {
                        shared_clone = self.eval(place, state, false, depth);
                        shared_clone
                            .owners
                            .retain(|owner| owner.path.last() == Some(&Projection::Shared));
                    }
                    if child_kind(expression, "mutable_specifier").is_some()
                        && (matches!(mem_operation, Some("take" | "replace" | "swap"))
                            || index == 0 && pin_set
                            || vector_borrow)
                    {
                        mutable_places[index] = place;
                        if vector_borrow {
                            vector_operand = operand;
                        }
                    }
                }
                let argument = if let Some(operand) = vector_operand {
                    if let Some(borrow) = self.vector_place(operand, state, true) {
                        Value {
                            vector_borrow: Some(borrow),
                            ..Value::default()
                        }
                    } else {
                        self.eval(operand, state, false, depth)
                    }
                } else if mutable_places.get(index).is_some_and(Option::is_some)
                    || (drops_reference && expression.kind() == "reference_expression")
                {
                    self.eval_reference(expression, state, depth, false)
                } else {
                    // A mutable reference passed to a typed parameter can be
                    // reborrowed. Keep its place unless the call consumes it.
                    let reborrow = !consumes_reference
                        && self
                            .borrowed_binding(expression, state, true)
                            .is_some_and(|binding| {
                                binding.vector_borrow.is_some() || binding.iterator_borrow.is_some()
                            });
                    self.eval(argument, state, !reborrow, depth)
                };
                argument.keep_temporaries(state);
                arguments_values.push(argument);
            }
        }
        state.temporaries.truncate(temporary_count);
        if !state.reachable {
            return Value::default();
        }
        let borrowed_iterator = receiver.iterator_borrow.as_ref();
        if method_name == Some("by_ref")
            && let Some(borrow) = borrowed_iterator.cloned().or_else(|| {
                receiver_operand.and_then(|operand| self.iterator_place(operand, state, true))
            })
        {
            return Value {
                iterator_borrow: Some(borrow),
                ..Value::default()
            };
        }
        let indexed_length = match receiver.container() {
            Some(Container::IndexedIter(length)) => Some(length),
            _ => None,
        };
        if indexed_length.is_some() || borrowed_iterator.is_some() {
            let advance = match method_name {
                Some("next") => Some((0, false)),
                Some("next_back") => Some((0, true)),
                Some(method @ ("nth" | "nth_back")) => node
                    .child_by_field_name("arguments")
                    .and_then(|arguments| children(arguments).find(|argument| !argument.is_extra()))
                    .and_then(|argument| self.usize_literal(argument))
                    .map(|skip| (skip, method == "nth_back")),
                _ => None,
            };
            if let Some((skip, from_back)) = advance {
                let item = if let Some(borrow) = borrowed_iterator {
                    state.mutate_borrowed_iterators(borrow, |iterator, length| {
                        iterator.advance_indexed_iter(length, skip, from_back)
                    })
                } else {
                    let mut remaining = receiver;
                    let item =
                        remaining.advance_indexed_iter(indexed_length.unwrap(), skip, from_back);
                    if let Some(site) = receiver_site {
                        self.set_place(site, remaining, state);
                    }
                    item
                };
                return item.wrapped(Projection::Some);
            }
        }
        if let Some(borrow) = borrowed_iterator {
            match method_name {
                Some("into_iter") => return receiver,
                Some("count") => {
                    state.mutate_borrowed_iterators(borrow, |iterator, _| {
                        iterator.exhaust_indexed_iter();
                        Value::default()
                    });
                    return Value::default();
                }
                // Methods on an iterator reference may update the original.
                Some("len" | "size_hint" | "is_empty") => {}
                _ => state.forget_iterator_borrow_layout(borrow),
            }
        }
        if matches!(mem_operation, Some("take" | "replace"))
            && let Some(place) = mutable_places[0]
        {
            let previous = self.eval(place, state, false, depth);
            let mut replacement = arguments_values.into_iter().nth(1).unwrap_or_default();
            if mem_operation == Some("take")
                && matches!(previous.container(), Some(Container::Vector(_)))
            {
                replacement.set_container(Container::Vector(Some(0)));
            }
            self.set_place(place, replacement, state);
            return previous;
        }
        if mem_operation == Some("swap")
            && let [Some(left), Some(right)] = mutable_places
        {
            let left_value = self.eval(left, state, false, depth);
            let right_value = self.eval(right, state, false, depth);
            self.set_place(left, right_value, state);
            self.set_place(right, left_value, state);
            return Value::default();
        }
        if let Some(method) = vector_method {
            let vector = if vector_ufcs.is_some() {
                arguments_values.first().cloned().unwrap_or_default()
            } else {
                Value {
                    vector_borrow: receiver_vector.or_else(|| receiver.vector_borrow.clone()),
                    ..receiver.clone()
                }
            };
            let argument = arguments_values
                .get(vector_argument + usize::from(method == "insert"))
                .cloned()
                .unwrap_or_default();
            if method != "append"
                && let Some(borrow) = &argument.vector_borrow
            {
                state.forget_borrow_layout(borrow);
            }
            if let Some(returned) =
                Self::eval_vector_mutation(state, method, vector, argument, vector_range)
            {
                return returned;
            }
        }
        let has_tracked_argument = arguments_values.iter().any(Value::has_contents);
        let has_lock_or_borrow = arguments_values.iter().any(|value| {
            value.vector_borrow.is_some()
                || value.iterator_borrow.is_some()
                || matches!(
                    value.receiver,
                    Some(Receiver::Lock(LockType::Mutex | LockType::RwLock))
                )
        });
        let local = (!shadowed && !method_call && (has_tracked_argument || has_lock_or_borrow))
            .then(|| self.local_item(function))
            .flatten();
        if let Some(helper) = local.filter(|item| item.kind() == "function_item")
            && let Some(result) = self.eval_helper(helper, &mut arguments_values, state, depth)
        {
            return result;
        }
        if !consumes_reference {
            for argument in &arguments_values {
                if let Some(borrow) = &argument.vector_borrow {
                    state.forget_borrow_layout(borrow);
                }
                if let Some(borrow) = &argument.iterator_borrow {
                    state.forget_iterator_borrow_layout(borrow);
                }
            }
        }
        if effect.is_none() {
            // A method can mutate its receiver through a borrow.
            if let Some(borrow) = &receiver.vector_borrow {
                state.forget_borrow_layout(borrow);
            } else if let Some(place) = receiver_operand {
                self.forget_vector_layout(place, state);
            }
        }
        let updated_pin = if pin_set {
            mutable_places[0]
        } else {
            receiver_site.filter(|_| method_name == Some("set"))
        };
        if let Some(place) = updated_pin.filter(|place| self.place(*place).is_some())
            && self.eval(place, state, false, depth).is_pinned_box()
        {
            let replacement = arguments_values
                .into_iter()
                .nth(usize::from(pin_set))
                .unwrap_or_default()
                .wrapped(Projection::Boxed)
                .wrapped(Projection::Pinned);
            self.set_place(place, replacement, state);
            return Value::default();
        }

        let blocking_method = match (receiver.receiver, method_name) {
            (Some(Receiver::Blocking(receiver)), Some(method)) => Some((receiver, method)),
            _ => associated.and_then(|(owner, method)| {
                BlockingReceiver::from_path(owner).map(|receiver| (receiver, method))
            }),
        };
        if let Some((receiver, method)) = blocking_method
            && receiver.blocks(method)
        {
            self.blocking(
                state,
                node,
                function.child_by_field_name("field").unwrap_or(function),
                match receiver {
                    BlockingReceiver::Thread | BlockingReceiver::ScopedThread => BlockingKind::Join,
                    BlockingReceiver::HttpClient | BlockingReceiver::RequestBuilder => {
                        BlockingKind::Http
                    }
                    _ => BlockingKind::Channel,
                },
                || {
                    format!(
                        "`{}::{method}` uses synchronous blocking in async execution.",
                        receiver.path()
                    )
                },
            );
        }
        let lock_method = if let (Some(Receiver::Lock(lock)), Some(method)) =
            (receiver.receiver, method_name)
        {
            Some((lock, method))
        } else {
            associated
                .and_then(|(owner, method)| LockType::from_path(owner).map(|lock| (lock, method)))
        };
        if let Some((lock, method)) = lock_method {
            if lock.explicitly_blocks(method) {
                self.blocking(state, node, node, BlockingKind::Lock, || {
                    format!(
                        "`{}::{method}` uses synchronous blocking in async execution.",
                        lock.path()
                    )
                });
            }
            if lock.returns_sync_guard(method) {
                let guard = Guard {
                    lock_path: lock.path(),
                    site: node,
                    parameter: false,
                };
                let mut error_path = vec![Projection::Poisoned];
                if method.starts_with("try_") {
                    error_path.push(Projection::Poisoned);
                }
                error_path.push(Projection::Err);
                return Value {
                    owners: vec![
                        Owner {
                            guard,
                            path: vec![Projection::Ok],
                        },
                        Owner {
                            guard,
                            path: error_path,
                        },
                    ],
                    ..Value::default()
                };
            }
        }
        if let Some(path) = resolved
            && let Some(kind) = blocking_function(path)
        {
            self.blocking(state, node, node, kind, || {
                format!("`{path}` can block the thread running this async code.")
            });
        }
        if has_tracked_argument
            && let Some(local) = local.filter(|item| item.kind() == "struct_item")
            && child_kind(local, "ordered_field_declaration_list").is_some()
        {
            let mut value = Value {
                receiver: Some(Receiver::Struct(local)),
                ..Value::default()
            };
            for (index, argument) in arguments_values.into_iter().enumerate() {
                value.add_contents(argument.wrapped(Projection::Index(index)));
            }
            return value;
        }
        let first_argument = arguments_values.into_iter().next().unwrap_or_default();
        let receiver = match associated {
            Some(("std::thread", "spawn")) => Some(Receiver::Blocking(BlockingReceiver::Thread)),
            Some(("tokio::sync::oneshot", "channel")) => Some(Receiver::ChannelPair(
                None,
                BlockingReceiver::OneshotReceiver,
            )),
            Some(("tokio::sync::mpsc", "channel")) => Some(Receiver::ChannelPair(
                Some(BlockingReceiver::BoundedSender),
                BlockingReceiver::BoundedReceiver,
            )),
            Some(("tokio::sync::mpsc", "unbounded_channel")) => Some(Receiver::ChannelPair(
                None,
                BlockingReceiver::UnboundedReceiver,
            )),
            Some((owner, "new" | "const_new" | "default"))
                if LockType::from_path(owner).is_some() =>
            {
                LockType::from_path(owner).map(Receiver::Lock)
            }
            Some((owner, "new" | "clone")) if is_pointer_wrapper(owner) => first_argument.receiver,
            Some(("Box" | "std::boxed::Box" | "alloc::boxed::Box", "pin" | "into_pin"))
            | Some((
                "std::pin::Pin" | "core::pin::Pin",
                "new" | "new_unchecked" | "into_inner" | "into_inner_unchecked",
            )) => first_argument.receiver,
            _ if method_call && matches!(method_name, Some("clone" | "as_ref" | "borrow")) => {
                receiver.receiver
            }
            _ => blocking_method
                .and_then(|(receiver, method)| receiver.result(method))
                .map(Receiver::Blocking),
        };
        let guards = if let Some((_, value)) = effect {
            value
        } else if let Some(projection) = resolved.and_then(wrapper_variant) {
            first_argument.wrapped(projection)
        } else {
            match associated {
                Some(("std::iter" | "core::iter", "once")) => {
                    let mut once = first_argument.wrapped(Projection::Once);
                    once.set_container(Container::Once);
                    once
                }
                Some(("std::convert" | "core::convert", "identity")) => first_argument,
                Some(("Box" | "std::boxed::Box" | "alloc::boxed::Box", "new")) => {
                    first_argument.wrapped(Projection::Boxed)
                }
                Some(("Box" | "std::boxed::Box" | "alloc::boxed::Box", "pin")) => first_argument
                    .wrapped(Projection::Boxed)
                    .wrapped(Projection::Pinned),
                Some(("Box" | "std::boxed::Box" | "alloc::boxed::Box", "into_pin"))
                | Some(("std::pin::Pin" | "core::pin::Pin", "new" | "new_unchecked")) => {
                    first_argument.wrapped(Projection::Pinned)
                }
                Some((
                    "std::pin::Pin" | "core::pin::Pin",
                    "into_inner" | "into_inner_unchecked",
                )) => first_argument.project(Projection::Pinned),
                Some((owner, "from")) if is_standard_vec(owner) => {
                    let mut vector = first_argument;
                    if let Some(Container::Array(length)) = vector.container() {
                        vector.set_container(Container::Vector(length));
                        vector
                    } else {
                        Value::default()
                    }
                }
                Some((owner, "into_iter"))
                    if is_standard_vec(owner) || is_standard_into_iter(owner) =>
                {
                    first_argument
                        .into_indexed_iter(is_standard_into_iter(owner))
                        .unwrap_or_default()
                }
                Some((owner, "new" | "with_capacity" | "default")) if is_standard_vec(owner) => {
                    let mut vector = Value::default();
                    vector.set_container(Container::Vector(Some(0)));
                    vector
                }
                Some((owner, "new")) if is_pointer_wrapper(owner) => {
                    first_argument.wrapped(Projection::Shared)
                }
                Some((owner, "clone")) if is_pointer_wrapper(owner) => shared_clone,
                Some((owner, "into_inner")) if is_pointer_wrapper(owner) => first_argument
                    .project(Projection::Shared)
                    .wrapped(Projection::Some),
                _ => Value::default(),
            }
        };
        Value {
            receiver: receiver.or(guards.receiver),
            ..guards
        }
    }

    fn eval_vector_mutation(
        state: &mut State<'src, 'tree>,
        method: &str,
        vector: Value<'src, 'tree>,
        argument: Value<'src, 'tree>,
        range: VectorRange,
    ) -> Option<Value<'src, 'tree>> {
        let receivers: Vec<_> = vector
            .vector_borrow
            .as_ref()
            .map_or_else(|| vec![None], |borrow| borrow.choices().collect());
        let sources: Vec<_> = argument
            .vector_borrow
            .as_ref()
            .filter(|_| method == "append")
            .map_or_else(|| vec![None], |borrow| borrow.choices().collect());
        if let ([receiver], [source]) = (receivers.as_slice(), sources.as_slice()) {
            return Self::mutate_vector(
                state,
                method,
                (&vector, *receiver),
                (&argument, *source),
                range,
            );
        }

        let mut exits = None;
        let mut result = None;
        for receiver in receivers {
            for source in &sources {
                let mut branch = state.clone();
                let returned = Self::mutate_vector(
                    &mut branch,
                    method,
                    (&vector, receiver),
                    (&argument, *source),
                    range,
                );
                if let Some(returned) = returned {
                    result = Some(
                        result.map_or(returned.clone(), |prior: Value<'src, 'tree>| {
                            prior.merge(returned)
                        }),
                    );
                }
                join(&mut exits, branch);
            }
        }
        if result.is_some()
            && let Some(exit) = exits
        {
            *state = exit;
        }
        result
    }

    fn mutate_vector(
        state: &mut State<'src, 'tree>,
        method: &str,
        (vector, receiver): (&Value<'src, 'tree>, Option<&Place<'src>>),
        (argument, source): (&Value<'src, 'tree>, Option<&Place<'src>>),
        range: VectorRange,
    ) -> Option<Value<'src, 'tree>> {
        let mut vector = receiver
            .and_then(|place| state.read_place(place))
            .unwrap_or_else(|| vector.clone());
        let Some(Container::Vector(length)) = vector.container() else {
            return None;
        };
        if receiver.is_some() && receiver == source {
            return None;
        }
        let argument = source
            .and_then(|place| state.read_place(place))
            .unwrap_or_else(|| argument.clone());
        if let Some(source) = source
            && matches!(argument.container(), Some(Container::Vector(_)))
        {
            let mut empty = Value::default();
            empty.set_container(Container::Vector(Some(0)));
            state.write_place(source, empty);
        }
        let returned = vector.vector_mutation(length, method, argument, range);
        if let Some(receiver) = receiver {
            state.write_place(receiver, vector);
        }
        Some(returned)
    }

    fn collects_standard_vec(&self, call: Node<'tree>, callee: Node<'tree>) -> bool {
        let explicit = callee.child_by_field_name("type_arguments").and_then(first);
        let target = explicit.filter(|ty| self.text(*ty) != "_").or_else(|| {
            let expression = std::iter::successors(Some(call), |node| node.parent())
                .take_while(|node| *node == call || node.kind() == "parenthesized_expression")
                .last()?;
            let statement = expression.parent()?;
            if statement.kind() == "let_declaration"
                && statement.child_by_field_name("value") == Some(expression)
            {
                statement.child_by_field_name("type")
            } else {
                None
            }
        });
        target
            .and_then(|ty| self.resolved_path(ty))
            .as_deref()
            .is_some_and(is_standard_vec)
    }

    fn eval_helper(
        &mut self,
        function: Node<'tree>,
        arguments: &mut [Value<'src, 'tree>],
        caller: &mut State<'src, 'tree>,
        depth: usize,
    ) -> Option<Value<'src, 'tree>> {
        if self.helpers.len() >= 8 || self.helpers.contains(&function) || is_async_body(function) {
            return None;
        }
        let parameters = function.child_by_field_name("parameters")?;
        let parameters: Vec<_> = children(parameters)
            .filter(|node| !node.is_extra())
            .collect();
        if parameters.len() != arguments.len()
            || parameters.iter().any(|param| param.kind() != "parameter")
        {
            return None;
        }
        // Keep caller place indices for explicitly passed borrows. Only the
        // helper's own frames participate in lexical name lookup.
        let mut state = State::default();
        if arguments
            .iter()
            .any(|value| value.vector_borrow.is_some() || value.iterator_borrow.is_some())
        {
            state.frames.clone_from(&caller.frames);
            state.first_visible_frame = state.frames.len();
            state.frames.push(Vec::new());
        }
        for (parameter, argument) in parameters.into_iter().zip(arguments) {
            let mut argument = std::mem::take(argument);
            argument.receiver = parameter
                .child_by_field_name("type")
                .and_then(|ty| self.receiver_type(ty, 0))
                .or(argument.receiver);
            self.bind_pattern(
                parameter.child_by_field_name("pattern"),
                argument,
                &mut state,
            );
        }
        let outer_break_targets = std::mem::take(&mut self.break_targets);
        let outer_returned = self.returned.replace(ReturnTarget { exits: None });
        self.helpers.push(function);
        let tail = self.eval_optional(
            function.child_by_field_name("body"),
            &mut state,
            true,
            depth,
        );
        let mut returned = std::mem::replace(&mut self.returned, outer_returned).unwrap();
        self.helpers.pop();
        self.break_targets = outer_break_targets;
        if state.reachable {
            returned.record(&state, tail);
        }
        let Some(exit) = returned.exits else {
            return Some(Value::default());
        };
        if state.first_visible_frame != 0 {
            caller.frames = exit.state.frames;
        }
        Some(exit.value)
    }

    fn eval_if(
        &mut self,
        node: Node<'tree>,
        state: &mut State<'src, 'tree>,
        take: bool,
        depth: usize,
    ) -> Value<'src, 'tree> {
        let condition = node.child_by_field_name("condition");
        let mut consequence;
        let mut alternative;
        if let Some(condition) = condition.filter(|node| node.kind() == "let_condition") {
            let scrutinee = condition.child_by_field_name("value");
            let value = self.eval_optional(scrutinee, state, false, depth);
            consequence = state.clone();
            alternative = state.clone();
            consequence.frames.push(Vec::new());
            let pattern = condition.child_by_field_name("pattern");
            self.exclude_variant_from_place(pattern, scrutinee, value.clone(), &mut alternative);
            self.bind_match(pattern, scrutinee, value, &mut consequence);
        } else {
            self.eval_optional(condition, state, false, depth);
            consequence = state.clone();
            alternative = state.clone();
            consequence.frames.push(Vec::new());
            match condition.and_then(|node| self.boolean(node)) {
                Some(true) => alternative.reachable = false,
                Some(false) => consequence.reachable = false,
                None => {}
            }
        }
        let yes = self.eval_optional(
            node.child_by_field_name("consequence"),
            &mut consequence,
            take,
            depth,
        );
        consequence.frames.pop();
        consequence.temporaries.truncate(state.temporaries.len());
        let no = self.eval_optional(
            node.child_by_field_name("alternative"),
            &mut alternative,
            take,
            depth,
        );
        let value = match (consequence.reachable, alternative.reachable) {
            (true, true) => yes.merge(no),
            (true, false) => yes,
            _ => no,
        };
        *state = consequence.merge(alternative);
        value
    }

    fn eval_match(
        &mut self,
        node: Node<'tree>,
        state: &mut State<'src, 'tree>,
        take: bool,
        depth: usize,
    ) -> Value<'src, 'tree> {
        let scrutinee = node.child_by_field_name("value");
        let mut value = self.eval_optional(scrutinee, state, false, depth);
        let mut branches = None;
        let mut result: Option<Value<'src, 'tree>> = None;
        if let Some(body) = node.child_by_field_name("body") {
            for arm in children(body).filter(|node| node.kind() == "match_arm") {
                let Some(pattern) = arm.child_by_field_name("pattern") else {
                    continue;
                };
                let condition = pattern.child_by_field_name("condition");
                let inner = first(pattern).filter(|inner| Some(*inner) != condition);
                let matches_literal = scrutinee
                    .and_then(|node| self.boolean(node))
                    .zip(inner.and_then(|node| self.boolean(node)))
                    .map(|(actual, expected)| actual == expected);
                if matches_literal == Some(false) {
                    continue;
                }
                let mut branch = state.clone();
                branch.frames.push(Vec::new());
                let temporary_count = branch.temporaries.len();
                self.bind_match(inner, scrutinee, value.clone(), &mut branch);
                self.eval_optional(condition, &mut branch, false, depth);
                if condition.and_then(|node| self.boolean(node)) != Some(false) {
                    let alternative = self.eval_optional(
                        arm.child_by_field_name("value"),
                        &mut branch,
                        take,
                        depth,
                    );
                    branch.frames.pop();
                    branch.temporaries.truncate(temporary_count);
                    if branch.reachable {
                        result = Some(match result {
                            Some(prior) => prior.merge(alternative),
                            None => alternative,
                        });
                    }
                    join(&mut branches, branch);
                    if condition.is_none()
                        || condition.and_then(|node| self.boolean(node)) == Some(true)
                    {
                        if inner.is_none() || matches_literal == Some(true) {
                            break;
                        }
                        self.exclude_variant(inner, &mut value);
                    }
                }
            }
        }
        if let Some(branches) = branches {
            *state = branches;
        }
        result.unwrap_or_default()
    }

    fn bind_match(
        &self,
        pattern: Option<Node<'tree>>,
        scrutinee: Option<Node<'tree>>,
        value: Value<'src, 'tree>,
        state: &mut State<'src, 'tree>,
    ) {
        let remaining = self.bind_pattern(pattern, value, state);
        if let Some(place) = scrutinee.filter(|node| self.place(*node).is_some()) {
            let bindings = state.frames.pop().unwrap();
            self.set_place(place, remaining, state);
            state.frames.push(bindings);
        } else {
            // A temporary scrutinee owns any parts that were not moved out.
            remaining.keep_temporaries(state);
        }
    }

    fn exclude_variant(
        &self,
        pattern: Option<Node<'tree>>,
        value: &mut Value<'src, 'tree>,
    ) -> bool {
        if !value.has_contents() {
            return false;
        }
        if let Some(pattern) = pattern.filter(|pattern| pattern.kind() == "tuple_struct_pattern")
            && let Some(ty) = pattern.child_by_field_name("type")
            && let Some(variant) = self.resolved_path(ty).as_deref().and_then(wrapper_variant)
        {
            let mut fields = pattern_children(pattern).filter(|child| *child != ty);
            if let (Some(field), None) = (fields.next(), fields.next())
                && (field.kind() == "_" || simple_binding(field).is_some())
            {
                value.retain_paths(|path| path.last() != Some(&variant));
                return true;
            }
        }
        false
    }

    fn exclude_variant_from_place(
        &self,
        pattern: Option<Node<'tree>>,
        scrutinee: Option<Node<'tree>>,
        mut value: Value<'src, 'tree>,
        state: &mut State<'src, 'tree>,
    ) {
        if let Some(place) = scrutinee.filter(|node| self.place(*node).is_some())
            && self.exclude_variant(pattern, &mut value)
        {
            self.set_place(place, value, state);
        }
    }

    fn guardless_pattern(&self, pattern: Node<'tree>) -> bool {
        match pattern.kind() {
            "tuple_struct_pattern" => {
                let ty = pattern.child_by_field_name("type");
                let name = ty.and_then(|ty| self.resolved_path(ty));
                matches!(
                    name.as_deref(),
                    Some(
                        "Err"
                            | "Result::Err"
                            | "std::result::Result::Err"
                            | "core::result::Result::Err"
                    )
                ) && children(pattern)
                    .find(|child| Some(*child) != ty)
                    .and_then(|variant| self.resolved_path(variant))
                    .as_deref()
                    == Some("std::sync::TryLockError::WouldBlock")
            }
            "identifier" | "scoped_identifier" => matches!(
                self.resolved_path(pattern).as_deref(),
                Some(
                    "None"
                        | "Option::None"
                        | "std::option::Option::None"
                        | "core::option::Option::None"
                )
            ),
            _ => false,
        }
    }

    fn eval_loop(
        &mut self,
        node: Node<'tree>,
        state: &mut State<'src, 'tree>,
        depth: usize,
    ) -> Value<'src, 'tree> {
        let condition = node.child_by_field_name("condition");
        let label = child_kind(node, "label").map(|label| self.text(label).trim_end_matches(':'));
        let mut iterator =
            self.eval_optional(node.child_by_field_name("value"), state, true, depth);
        let borrowed_iterator = iterator.iterator_borrow.take();
        if borrowed_iterator.as_ref().is_some_and(|borrow| {
            borrow.complete
                && borrow.targets.iter().all(|target| {
                    state.read_place(target).is_some_and(|iterator| {
                        iterator.container() == Some(Container::IndexedIter(Some(0)))
                    })
                })
        }) {
            return Value::default();
        }
        let (item, iterator_remainder) = match iterator.container() {
            Some(
                Container::Array(length)
                | Container::Vector(length)
                | Container::IndexedIter(length),
            ) => {
                if length == Some(0) {
                    return Value::default();
                }
                let item = iterator.vector_item(|slot| slot.index_lower_bound().is_some());
                // The first item has already been yielded by the time the body
                // runs. Later iterations can retain only a subset of these slots.
                iterator.vector_remove(length, Some(0), false);
                (item, Some(iterator))
            }
            _ => (iterator.project(Projection::Once), None),
        };
        let entry = state.clone();
        let mut header = entry.clone();
        let mut exits = None;
        let mut breaks = None;
        // Join a back edge until the tracked binding facts stabilize. The
        // bound also caps analysis of unusually large or nested loops.
        for _ in 0..3 {
            self.break_targets
                .push(BreakTarget::new(&entry, label, true));
            let mut iteration = header.clone();
            iteration.frames.push(Vec::new());
            let fixed_condition = condition.and_then(|node| self.boolean(node));
            if let Some(condition) = condition.filter(|node| node.kind() == "let_condition") {
                let scrutinee = condition.child_by_field_name("value");
                let value = self.eval_optional(scrutinee, &mut iteration, false, depth);
                let mut exit = iteration.clone();
                exit.frames.pop();
                let pattern = condition.child_by_field_name("pattern");
                self.exclude_variant_from_place(pattern, scrutinee, value.clone(), &mut exit);
                join(&mut exits, exit);
                self.bind_match(pattern, scrutinee, value, &mut iteration);
            } else {
                self.eval_optional(condition, &mut iteration, false, depth);
                if node.kind() != "loop_expression" && fixed_condition != Some(true) {
                    let mut exit = iteration.clone();
                    exit.frames.pop();
                    if let Some(borrow) = &borrowed_iterator {
                        // A normal for-loop exit has reached the end. A break
                        // takes a separate exit with its unyielded items.
                        exit.mutate_borrowed_iterators(borrow, |iterator, _| {
                            iterator.exhaust_indexed_iter();
                            Value::default()
                        });
                    }
                    join(&mut exits, exit);
                }
                let item = borrowed_iterator.as_ref().map_or_else(
                    || item.clone(),
                    |borrow| {
                        iteration.mutate_borrowed_iterators(borrow, |iterator, length| {
                            iterator.advance_indexed_iter(length, 0, false)
                        })
                    },
                );
                let remaining =
                    self.bind_pattern(node.child_by_field_name("pattern"), item, &mut iteration);
                remaining.keep_temporaries(&mut iteration);
                if let Some(iterator) = &iterator_remainder {
                    iterator.keep_temporaries(&mut iteration);
                }
            }
            if fixed_condition != Some(false) {
                self.eval_optional(
                    node.child_by_field_name("body"),
                    &mut iteration,
                    false,
                    depth,
                );
            }
            let transfers = self.break_targets.pop().unwrap();
            if let Some(exit) = transfers.breaks {
                Break::join(&mut breaks, exit);
            }
            if fixed_condition == Some(false) {
                break;
            }
            iteration.frames.pop();
            iteration.temporaries.truncate(entry.temporaries.len());
            let back_edge = transfers
                .continues
                .map_or(iteration.clone(), |cont| iteration.merge(cont));
            let next = entry.clone().merge(back_edge);
            if next == header {
                break;
            }
            header = next;
        }
        let value = if let Some(exit) = breaks {
            join(&mut exits, exit.state);
            exit.value
        } else {
            Value::default()
        };
        *state = exits.unwrap_or(State {
            reachable: false,
            ..entry
        });
        value
    }

    fn eval_exit(&mut self, node: Node<'tree>, state: &mut State<'src, 'tree>, depth: usize) {
        let label_node = child_kind(node, "label");
        let value = children(node).find(|child| Some(*child) != label_node && !child.is_extra());
        let value = self.eval_optional(value, state, true, depth);
        if !state.reachable {
            return;
        }
        if node.kind() == "return_expression" {
            if let Some(target) = &mut self.returned {
                target.record(state, value);
            }
        } else {
            let label = label_node.map(|label| self.text(label));
            let Some(target) =
                self.break_targets.iter_mut().rev().find(|target| {
                    label.map_or(target.is_loop, |label| target.label == Some(label))
                })
            else {
                return;
            };
            let mut transfer = state.clone();
            transfer.frames.truncate(target.frames);
            transfer.temporaries.truncate(target.temporaries);
            if node.kind() == "break_expression" {
                Break::join(
                    &mut target.breaks,
                    Break {
                        state: transfer,
                        value,
                    },
                );
            } else {
                join(&mut target.continues, transfer);
            }
        }
        state.reachable = false;
    }

    fn eval_binary(&mut self, node: Node<'tree>, state: &mut State<'src, 'tree>, depth: usize) {
        let left = node.child_by_field_name("left");
        self.eval_optional(left, state, false, depth);
        let right = node.child_by_field_name("right");
        let operator = node
            .child_by_field_name("operator")
            .map(|operator| self.text(operator));
        if let Some(op @ ("&&" | "||")) = operator {
            match left.and_then(|left| self.boolean(left)) {
                Some(value) if value != (op == "&&") => {}
                Some(_) => {
                    self.eval_optional(right, state, false, depth);
                }
                None => {
                    let mut branch = state.clone();
                    self.eval_optional(right, &mut branch, false, depth);
                    *state = state.clone().merge(branch);
                }
            }
        } else {
            self.eval_optional(right, state, false, depth);
        }
    }

    fn boolean(&self, node: Node<'tree>) -> Option<bool> {
        let mut node = node;
        let mut inverted = false;
        for _ in 0..MAX_DEPTH {
            match node.kind() {
                "parenthesized_expression" => node = first(node)?,
                "unary_expression" if child_kind(node, "!").is_some() => {
                    inverted = !inverted;
                    node = first(node)?;
                }
                "boolean_literal" => return Some(inverted != (self.text(node) == "true")),
                _ => return None,
            }
        }
        None
    }

    fn usize_literal(&self, node: Node<'tree>) -> Option<usize> {
        let node = unparenthesized(node);
        if node.kind() != "integer_literal" {
            return None;
        }
        let text = self.text(node).trim_end_matches("usize").replace('_', "");
        let (digits, radix) = if let Some(digits) = text.strip_prefix("0x") {
            (digits, 16)
        } else if let Some(digits) = text.strip_prefix("0o") {
            (digits, 8)
        } else if let Some(digits) = text.strip_prefix("0b") {
            (digits, 2)
        } else {
            (text.as_str(), 10)
        };
        usize::from_str_radix(digits, radix).ok()
    }

    fn vector_range(&self, node: Node<'tree>) -> VectorRange {
        // Tree-sitter parses a prefix inclusive range as an assignment to `..`.
        if node.kind() == "assignment_expression"
            && let Some(left) = node.child_by_field_name("left")
            && self.text(left) == ".."
            && child_kind(node, "=").is_some_and(|equal| left.end_byte() == equal.start_byte())
        {
            return VectorRange {
                start: Some(0),
                end: node
                    .child_by_field_name("right")
                    .and_then(|bound| self.usize_literal(bound))
                    .and_then(|end| end.checked_add(1)),
                to_end: false,
            };
        }
        if node.kind() != "range_expression" {
            return VectorRange::default();
        }
        let Some(operator) = child_kind(node, "..").or_else(|| child_kind(node, "..=")) else {
            return VectorRange::default();
        };
        let start = first(node)
            .filter(|bound| bound.end_byte() <= operator.start_byte())
            .map_or(Some(0), |bound| self.usize_literal(bound));
        let end = last(node).filter(|bound| bound.start_byte() >= operator.end_byte());
        let exclusive_end = end
            .and_then(|bound| self.usize_literal(bound))
            .and_then(|index| index.checked_add(usize::from(operator.kind() == "..=")));
        VectorRange {
            start,
            end: exclusive_end,
            to_end: end.is_none(),
        }
    }
}

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count()).filter_map(move |index| node.named_child(index as u32))
}

fn child_kind<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    (0..node.child_count()).find_map(|index| {
        node.child(index as u32)
            .filter(|child| child.kind() == kind)
    })
}

fn is_async_body(node: Node<'_>) -> bool {
    match node.kind() {
        "async_block" => true,
        "closure_expression" => child_kind(node, "async").is_some(),
        _ => child_kind(node, "function_modifiers")
            .is_some_and(|modifiers| child_kind(modifiers, "async").is_some()),
    }
}

fn first(node: Node<'_>) -> Option<Node<'_>> {
    children(node).find(|child| !child.is_extra())
}

fn pattern_children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.child_count())
        .filter_map(move |index| node.child(index as u32))
        .filter(|child| !child.is_extra() && (child.is_named() || child.kind() == "_"))
}

fn last(node: Node<'_>) -> Option<Node<'_>> {
    children(node).filter(|child| !child.is_extra()).last()
}

fn unparenthesized(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(child) = first(node) else { break };
        node = child;
    }
    node
}

fn simple_binding(mut node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "mut_pattern" {
        node = last(node)?;
    }
    matches!(
        node.kind(),
        "identifier" | "self" | "shorthand_field_identifier"
    )
    .then_some(node)
}

fn join<'src, 'tree>(target: &mut Option<State<'src, 'tree>>, incoming: State<'src, 'tree>) {
    *target = Some(match target.take() {
        Some(prior) => prior.merge(incoming),
        None => incoming,
    });
}

fn is_pointer_wrapper(path: &str) -> bool {
    matches!(
        path,
        "std::sync::Arc"
            | "alloc::sync::Arc"
            | "std::rc::Rc"
            | "alloc::rc::Rc"
            | "Box"
            | "std::boxed::Box"
            | "alloc::boxed::Box"
    )
}

fn is_standard_vec(path: &str) -> bool {
    matches!(path, "Vec" | "std::vec::Vec" | "alloc::vec::Vec")
}

fn is_standard_extend(path: &str) -> bool {
    matches!(path, "Extend" | "std::iter::Extend" | "core::iter::Extend")
}

fn is_standard_into_iter(path: &str) -> bool {
    matches!(
        path,
        "IntoIterator" | "std::iter::IntoIterator" | "core::iter::IntoIterator"
    )
}

fn is_vec_mutation(method: &str) -> bool {
    matches!(
        method,
        "push"
            | "insert"
            | "pop"
            | "clear"
            | "append"
            | "extend"
            | "remove"
            | "swap_remove"
            | "truncate"
            | "split_off"
            | "drain"
    )
}

fn wrapper_variant(path: &str) -> Option<Projection<'static>> {
    match path {
        "Some" | "Option::Some" | "std::option::Option::Some" | "core::option::Option::Some" => {
            Some(Projection::Some)
        }
        "Ok" | "Result::Ok" | "std::result::Result::Ok" | "core::result::Result::Ok" => {
            Some(Projection::Ok)
        }
        "Err" | "Result::Err" | "std::result::Result::Err" | "core::result::Result::Err" => {
            Some(Projection::Err)
        }
        "std::sync::TryLockError::Poisoned" => Some(Projection::Poisoned),
        _ => None,
    }
}

fn unwrap_success<'src, 'tree>(value: Value<'src, 'tree>) -> Value<'src, 'tree> {
    let projection = if value.has_projection(Projection::Some) {
        Projection::Some
    } else {
        Projection::Ok
    };
    value.project(projection)
}

fn container_method<'src, 'tree>(
    receiver: &Value<'src, 'tree>,
    method: &str,
) -> Option<(bool, Value<'src, 'tree>)> {
    use Projection::{Err, Mapped, Ok, Once, Poisoned, Shared, Some as Present};
    if method == "into_iter"
        && let Some(iterator) = receiver.clone().into_indexed_iter(false)
    {
        return Some((true, iterator));
    }
    if let Some(Container::IndexedIter(length)) = receiver.container() {
        let value = match method {
            "into_iter" => receiver.clone(),
            "enumerate" => {
                let mut enumerated = receiver.clone();
                enumerated.update_paths(|path| {
                    if let Some(element) = path.pop() {
                        path.extend([Projection::Index(1), element]);
                    }
                });
                enumerated
            }
            "last" => receiver.clone().vector_pop(length).wrapped(Present),
            "count" | "for_each" | "fold" => Value::default(),
            "collect" => {
                let mut collected = receiver.clone();
                collected.retain_paths(|path| !path.is_empty());
                collected
            }
            _ => return None,
        };
        return Some((true, value));
    }
    let result = receiver.has_projection(Ok) || receiver.has_projection(Err);
    let option = receiver.has_projection(Present);
    let once = receiver.has_projection(Once);
    let mapped = receiver.has_projection(Mapped);
    let project = |projection| receiver.clone().project(projection);
    let value = match method {
        "unwrap" | "expect" | "unwrap_or_else" | "unwrap_or_default" if result || option => {
            unwrap_success(receiver.clone())
        }
        "unwrap_err" | "expect_err" if result => project(Err),
        "ok" if result => project(Ok).wrapped(Present),
        "err" if result => project(Err).wrapped(Present),
        "into_inner" if receiver.has_projection(Poisoned) => project(Poisoned),
        "take" if option => receiver.clone(),
        "into_iter" if result || option => unwrap_success(receiver.clone()).wrapped(Once),
        "into_iter" if once || mapped => receiver.clone(),
        "map" if once => project(Once).wrapped(Mapped),
        "map" if mapped => receiver.clone(),
        "next" | "next_back" | "nth" | "nth_back" | "last" | "reduce" if once => {
            project(Once).wrapped(Present)
        }
        "count" | "for_each" | "try_for_each" | "fold" | "try_fold" | "collect" if once => {
            Value::default()
        }
        "next" | "next_back" | "nth" | "nth_back" | "last" | "reduce" | "count" | "for_each"
        | "try_for_each" | "fold" | "try_fold" | "collect"
            if mapped =>
        {
            Value::default()
        }
        "clone" if receiver.has_projection(Shared) => {
            return Some((false, project(Shared).wrapped(Shared)));
        }
        _ => return None,
    };
    Some((true, value))
}

fn blocking_function(path: &str) -> Option<BlockingKind> {
    Some(match path {
        "std::thread::sleep" => BlockingKind::Sleep,
        "std::thread::park" | "std::thread::park_timeout" => BlockingKind::Park,
        "std::fs::read"
        | "std::fs::read_to_string"
        | "std::fs::write"
        | "std::fs::copy"
        | "std::fs::read_dir"
        | "std::fs::File::open"
        | "std::fs::File::create"
        | "std::fs::File::create_new" => BlockingKind::File,
        "reqwest::blocking::get" => BlockingKind::Http,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(src: &str) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        tree
    }

    fn findings(src: &str) -> Vec<Diag> {
        let tree = parse(src);
        scan(
            tree.root_node(),
            src.as_bytes(),
            Path::new("src/lib.rs"),
            "rust",
        )
    }

    fn helper_calls(src: &str) -> Vec<&str> {
        let tree = parse(src);
        let sites = BlockingSites::collect(tree.root_node(), src.as_bytes());
        let mut nodes = vec![tree.root_node()];
        let mut calls = Vec::new();
        while let Some(node) = nodes.pop() {
            nodes.extend(children(node));
            if sites.get(node).is_some() {
                assert_eq!(node.kind(), "call_expression");
                calls.push(&src[node.byte_range()]);
            }
        }
        calls.reverse();
        calls
    }

    fn assert_marked(src: &str) {
        let expected: Vec<_> = src
            .lines()
            .enumerate()
            .filter_map(|(line, text)| {
                if text.contains("// guard") {
                    Some((line + 1, HOLDING_LOCK))
                } else if text.contains("// blocking") {
                    Some((line + 1, BLOCKING))
                } else {
                    None
                }
            })
            .collect();
        let actual = findings(src);
        let locations: Vec<_> = actual
            .iter()
            .map(|diag| (diag.line, diag.id.as_str()))
            .collect();
        assert_eq!(locations, expected, "{actual:#?}");
    }

    #[test]
    fn tracks_resolved_standard_guards_and_reports_acquisition() {
        let src = r#"use std::sync::{Arc, Mutex as SyncMutex, RwLock};
struct Shared { lock: Arc<SyncMutex<u32>> }
impl Shared {
    async fn process(&self, lock: &RwLock<u32>) {
        let guard = self.lock.lock().unwrap();
        pause().await; // guard
        drop(guard);
        let read = lock.read()?;
        pause().await; // guard
        drop(read);
        let owned = Arc::new(SyncMutex::new(0));
        let attempt = SyncMutex::try_lock(&owned).expect("free");
        pause().await; // guard
        drop(attempt);
        pause().await;
    }
}"#;
        assert_marked(src);
        let first = &findings(src)[0];
        assert_eq!(first.col, 17);
        assert_eq!(first.evidence.as_ref().unwrap().lock_origin_line, Some(5));
        assert!(
            first
                .message
                .as_deref()
                .unwrap()
                .contains("acquired on line 5")
        );
    }

    #[test]
    fn honors_guard_moves_and_drop_scopes() {
        assert_marked(
            r#"
use std::{mem::drop as release, sync::Mutex};
async fn process(lock: &Mutex<u32>) {
    { let _held = lock.lock().unwrap(); }
    pause().await;
    let _ = lock.lock().unwrap();
    pause().await;
    let scalar = *lock.lock().unwrap();
    pause().await;
    let guard = lock.lock().unwrap();
    let _ = guard;
    drop(&guard);
    pause().await; // guard
    let moved = guard;
    release(moved);
    pause().await;
    {
        let borrowed = &*lock.lock().unwrap();
        drop(borrowed);
        pause().await; // guard
    }
    pause().await;
    let guard = lock.lock().unwrap();
    let guard = 5;
    drop(guard);
    pause().await; // guard
}
"#,
        );
    }

    #[test]
    fn joins_only_reachable_branch_predecessors() {
        assert_marked(
            r#"
use std::sync::Mutex;
async fn all_paths(lock: &Mutex<u32>, choice: bool) {
    let guard = lock.lock().unwrap();
    if choice { drop(guard); } else { core::mem::drop(guard); }
    pause().await;

    let guard = lock.lock().unwrap();
    if choice { return; }
    drop(guard);
    pause().await;

    let guard = lock.lock().unwrap();
    match choice { true => drop(guard), false => drop(guard) }
    pause().await;
    let guard = lock.lock().unwrap();
    match true { true => drop(guard), _ => pause().await }

    if false { let _guard = lock.lock().unwrap(); pause().await; }
}
async fn one_path(lock: &Mutex<u32>, choice: bool) {
    let guard = lock.lock().unwrap();
    if choice { drop(guard); } else {
        pause().await; // guard
    }
    pause().await; // guard
}
"#,
        );
    }

    #[test]
    fn tracks_success_patterns_and_loop_transfers() {
        assert_marked(
            r#"
use std::sync::RwLock;
async fn process(lock: &RwLock<u32>, choice: bool) {
    if let Ok(guard) = lock.try_write() {
        pause().await; // guard
        drop(guard);
    }
    pause().await;
    if let Ok(_) = lock.try_write() {
        pause().await; // guard
    }
    pause().await;
    let Ok(guard) = lock.try_read() else { return };
    loop {
        if choice { drop(guard); break; }
        pause().await; // guard
        continue;
    }
    pause().await;
}
"#,
        );
    }

    #[test]
    fn tracks_guard_values_and_reachability_through_breaks() {
        assert_marked(
            r#"
use std::sync::Mutex;
async fn pause() {}
async fn run(lock: &Mutex<u32>, choice: bool) {
    let guard = loop {
        if let Ok(guard) = lock.try_lock() { break guard; }
        if !choice { return; }
        std::thread::yield_now();
    };
    pause().await; // guard
    drop(guard);
    pause().await;

    let guard = 'outer: {
        if choice {
            loop { break 'outer lock.lock().unwrap(); }
        }
        lock.lock().unwrap()
    };
    pause().await; // guard
    'exit: {
        break 'exit;
        pause().await;
    }
    pause().await; // guard
    'condition: while { break 'condition } {}
    pause().await; // guard
    drop(guard);
    pause().await;

    let guard = loop { { break lock.lock().unwrap(); } };
    loop { break guard; };
    pause().await;
}
"#,
        );
    }

    #[test]
    fn preserves_guards_in_unmatched_let_else_places() {
        assert_marked(
            r#"
use std::sync::Mutex;
async fn pause() {}
async fn run(lock: &Mutex<u32>) {
    let result = lock.try_lock();
    let Ok(guard) = result else {
        pause().await; // guard on the poisoned path
        return;
    };
    drop(guard);
    pause().await;

    let result = lock.try_lock().ok();
    let Some(guard) = result else {
        pause().await;
        return;
    };
    drop(guard);
    pause().await;

    let Ok(guard) = lock.try_lock() else {
        pause().await;
        return;
    };
    drop(guard);
    pause().await;
}
"#,
        );
    }

    #[test]
    fn ignores_proven_failed_try_lock_acquisitions() {
        assert_marked(
            r#"
use std::sync::{Mutex, TryLockError};
async fn process(lock: &Mutex<u32>) {
    match lock.try_lock() {
        Err(TryLockError::WouldBlock) => pause().await,
        Err(TryLockError::Poisoned(error)) => drop(error),
        Ok(guard) => pause().await, // guard
    }
    let attempt = lock.try_lock().ok();
    match attempt {
        Some(guard) => drop(guard),
        None => pause().await,
    }
    match lock.try_lock().ok() {
        Some(guard) => drop(guard),
        _ => pause().await,
    }
    let attempt = lock.try_lock().ok();
    match attempt {
        Some(_) if check() => {},
        _ => pause().await, // guard
    }
    drop(attempt);
}
"#,
        );
    }

    #[test]
    fn tracks_evaluation_order_for_a_guard_temporary() {
        assert_marked(
            r#"
use std::sync::Mutex;
async fn process(lock: &Mutex<u32>) {
    consume(lock.lock().unwrap(), load().await); // guard
    pause().await;
    consume(load().await, lock.lock().unwrap());
    pause().await;
}
"#,
        );
    }

    #[test]
    fn tracks_guards_owned_by_standard_wrappers_until_consumed() {
        assert_marked(
            r#"
use std::{iter::once as retain, rc::Rc, sync::Mutex};
async fn run(lock: &Mutex<u32>) {
    let guard = lock.lock().unwrap();
    let borrowed = std::iter::once(guard);
    pause().await; // guard
    drop(borrowed);
    pause().await;

    let mut iterator = retain(Box::new(lock.lock().unwrap()));
    let boxed = iterator.next().unwrap();
    drop(iterator);
    pause().await; // guard
    drop(*boxed);
    pause().await;

    let mut slot = core::option::Option::Some(Ok::<_, ()>(lock.lock().unwrap()));
    let guard = slot.take().unwrap().unwrap();
    drop(guard);
    pause().await;

    let owner = Rc::new(lock.lock().unwrap());
    let copy = Rc::clone(&owner);
    let alias = &copy;
    drop(alias);
    drop(owner);
    pause().await; // guard
    drop(copy);
    pause().await;

    retain(lock.lock().unwrap()).count();
    pause().await;

    let mut slot = Some(lock.lock().unwrap());
    drop(std::mem::take(&mut slot));
    pause().await;

    let slot = Some(lock.lock().unwrap());
    if let Some(guard) = slot { drop(guard); }
    pause().await;

    let retained = retain(lock.lock().unwrap()).collect::<Vec<_>>();
    pause().await; // guard
    drop(retained);
    pause().await;

    let mut retained: std::vec::Vec<_> = retain(lock.lock().unwrap()).collect();
    pause().await; // guard
    retained.clear();
    pause().await;

    let skipped = retain(lock.lock().unwrap()).nth(1);
    pause().await;
    drop(skipped);

    let mapped = retain(lock.lock().unwrap()).map(|held| drop(held));
    pause().await; // guard
    drop(mapped);
    pause().await;

    let items = retain(lock.lock().unwrap());
    for held in items {
        pause().await; // guard
        drop(held);
        pause().await;
    }
    pause().await;
}
"#,
        );
    }

    #[test]
    fn tracks_vectors_constructed_from_owned_arrays() {
        assert_marked(
            r#"
use std::sync::Mutex;
use std::vec::Vec as Slots;

async fn pause() {}

async fn run(lock: &Mutex<u32>) {
    let values = [lock.lock().unwrap()];
    let mut held = Slots::from(values);
    pause().await; // guard
    held.clear();
    pause().await;

    let held = Vec::from([lock.lock().unwrap()]);
    drop(held);
    pause().await;

    {
        struct Vec;
        impl Vec {
            fn from<T>(values: [T; 1]) { drop(values); }
        }
        Vec::from([lock.lock().unwrap()]);
        pause().await;
    }
}
"#,
        );
    }

    #[test]
    fn tracks_guard_transfers_into_and_out_of_vectors() {
        assert_marked(
            r#"
use std::{sync::Mutex, vec::Vec as Slots};

async fn pause() {}

async fn run(left: &Mutex<u32>, right: &Mutex<u32>, choose: bool) {
    let mut held = Vec::from([left.lock().unwrap()]);
    drop(held.pop());
    pause().await;

    let mut held = (Slots::with_capacity(2),);
    held.0.push(left.lock().unwrap());
    Slots::push(&mut held.0, right.lock().unwrap());
    drop(Slots::pop(&mut held.0));
    pause().await; // guard
    let removed = held.0.pop();
    drop(held);
    pause().await; // guard
    drop(removed);
    pause().await;

    let mut held = Vec::new();
    held.push(left.lock().unwrap());
    pause().await; // guard
    held.clear();
    pause().await;
    held.push(right.lock().unwrap());
    pause().await; // guard
    drop(held.pop());
    pause().await;

    let mut held = Vec::from([Some(left.lock().unwrap())]);
    if choose {
        held.push(None);
    }
    drop(held.pop());
    pause().await; // guard
    held.clear();
    pause().await;

    let mut held = Vec::from([Some(left.lock().unwrap())]);
    held.insert(1, None);
    drop(held.pop());
    pause().await; // guard
    drop(held);
    pause().await;

    async fn optional() -> Option<()> { None }
    let mut held = Vec::from([Some(left.lock().unwrap())]);
    held.push(optional().await.map(|_| unreachable!())); // guard
    drop(held);
    pause().await;
}
"#,
        );
    }

    #[test]
    fn preserves_vector_guard_positions_when_inserting() {
        assert_marked(
            r#"
use std::sync::Mutex;

async fn pause() {}

async fn insert(lock: &Mutex<u32>, index: usize) {
    let mut source = Vec::from([None]);
    let alias = &mut source;
    Vec::insert(alias, 0, Some(lock.lock().unwrap()));
    drop(alias.pop());
    pause().await; // guard
    drop(alias.pop());
    pause().await;

    let mut source = Vec::from([Some(lock.lock().unwrap())]);
    source.insert(0, None);
    drop(source.remove(0));
    pause().await; // guard
    source.clear();
    pause().await;

    let mut source = Vec::from([None]);
    source.insert(index, Some(lock.lock().unwrap()));
    pause().await; // guard
    source.clear();
    pause().await;
}
"#,
        );
    }

    #[test]
    fn tracks_append_remove_and_truncate_on_vectors() {
        assert_marked(
            r#"
use std::{sync::Mutex, vec::Vec as Slots};

async fn pause() {}

async fn transfer(left: &Mutex<u32>, right: &Mutex<u32>) {
    let mut source = (Slots::from([Some(right.lock().unwrap())]),);
    let mut held = Slots::from([Some(left.lock().unwrap())]);
    Slots::append(&mut held, &mut source.0);
    pause().await; // guard
    drop(source);
    drop(held.remove(0x0_usize));
    pause().await; // guard
    let removed = Slots::remove(&mut held, 0);
    drop(held);
    pause().await; // guard
    drop(removed);
    pause().await;

    let mut held = Slots::from([None, Some(left.lock().unwrap()), None]);
    Slots::truncate(&mut held, 0b1);
    pause().await;
    held.push(Some(right.lock().unwrap()));
    drop(held.remove(0));
    pause().await; // guard
    held.truncate(0);
    pause().await;

    let mut source = Slots::from([left.lock().unwrap()]);
    let mut held = Slots::new();
    (&mut held).append(&mut source);
    drop(held);
    pause().await;
    source.push(right.lock().unwrap());
    drop(source.pop());
    pause().await;

    let mut held = Slots::new();
    held.append(&mut Slots::from([left.lock().unwrap()]));
    pause().await; // guard
    drop(held.remove(0));
    pause().await;

    let mut source = Slots::from([left.lock().unwrap()]);
    Slots::append(&mut Slots::new(), &mut source);
    pause().await;
}
"#,
        );
    }

    #[test]
    fn tracks_split_and_swap_remove_owners_on_both_sides() {
        assert_marked(
            r#"
use std::{sync::Mutex, vec::Vec as Slots};

async fn pause() {}

async fn transfer(left: &Mutex<u32>, right: &Mutex<u32>, choose: bool, index: usize) {
    let mut source = Slots::from([left.lock().unwrap()]);
    let suffix = source.split_off(0);
    drop(source);
    pause().await; // guard
    drop(suffix);
    pause().await;

    let mut source = (Slots::from([Some(left.lock().unwrap()), Some(right.lock().unwrap())]),);
    let alias = &mut source.0;
    let mut suffix = Slots::split_off(alias, 1);
    drop(suffix.swap_remove(0));
    pause().await; // guard
    drop(source.0.swap_remove(0));
    pause().await;

    let mut source = Slots::from([None, None, Some(left.lock().unwrap())]);
    drop(source.swap_remove(0));
    pause().await; // guard
    let removed = Slots::swap_remove(&mut source, 0);
    drop(source);
    pause().await; // guard
    drop(removed);
    pause().await;

    let mut first = Slots::from([left.lock().unwrap()]);
    let mut second = Slots::from([right.lock().unwrap()]);
    let alias = if choose { &mut first } else { &mut second };
    let mut suffix = alias.split_off(0);
    drop(first);
    drop(second);
    pause().await; // guard
    suffix.clear();
    pause().await;

    let mut source = Slots::from([None, Some(left.lock().unwrap())]);
    let suffix = source.split_off(index);
    pause().await; // guard
    drop(source);
    pause().await; // guard
    drop(suffix);
    pause().await;

    let mut source = Slots::from([left.lock().unwrap()]);
    drop(source.swap_remove(index));
    pause().await;
}
"#,
        );
    }

    #[test]
    fn moves_drained_guards_into_the_iterator_and_compacts_survivors() {
        assert_marked(
            r#"
use std::{sync::Mutex, vec::Vec as Slots};

async fn pause() {}

async fn drain(left: &Mutex<u32>, right: &Mutex<u32>, end: usize) {
    let mut source = Slots::from([left.lock().unwrap()]);
    drop(source.drain(..));
    pause().await;

    let mut source = Slots::from([left.lock().unwrap()]);
    let drain = source.drain(..);
    pause().await; // guard
    drop(drain);
    pause().await;

    let mut source = Slots::from([None, Some(left.lock().unwrap()), Some(right.lock().unwrap())]);
    let alias = &mut source;
    drop(Slots::drain(alias, 0x1..=1_usize));
    pause().await; // guard
    drop(source.remove(1));
    pause().await;

    let mut source = Slots::from([Some(left.lock().unwrap()), None]);
    drop(source.drain(1..));
    pause().await; // guard
    {
        let drain = source.drain(..=0);
        pause().await; // guard
        let _ = &drain;
    }
    pause().await;

    let mut source = Slots::from([Some(left.lock().unwrap()), None]);
    drop(source.drain(0..0));
    pause().await; // guard
    let drain = source.drain(..end);
    pause().await; // guard
    drop(drain);
    pause().await; // guard
    drop(source);
    pause().await;

    let mut source = Slots::from([None, Some(left.lock().unwrap())]);
    let mut drain = source.drain(..);
    drop(drain.next());
    pause().await; // guard
    let removed = drain.next_back();
    drop(drain);
    pause().await; // guard
    drop(removed);
    pause().await;

    let mut source = Slots::from([left.lock().unwrap()]);
    let collected = source.drain(..).collect::<Slots<_>>();
    pause().await; // guard
    drop(collected);
    pause().await;
}
"#,
        );
    }

    #[test]
    fn tracks_yielded_and_retained_guards_in_drain_loops() {
        assert_marked(
            r#"
use std::sync::Mutex;

async fn pause() {}

async fn drain(left: &Mutex<u32>, right: &Mutex<u32>) {
    let mut source = Vec::from([left.lock().unwrap()]);
    for guard in source.drain(..) {
        pause().await; // guard
        drop(guard);
        pause().await;
    }
    pause().await;

    let mut source = Vec::from([left.lock().unwrap(), right.lock().unwrap()]);
    for guard in source.drain(..) {
        drop(guard);
        pause().await; // guard
        break;
    }
    pause().await;

    let mut source = Vec::from([Some(left.lock().unwrap()), None]);
    let drain = source.drain(..);
    for guard in drain {
        drop(guard);
        pause().await;
        continue;
    }
    pause().await;

    let guard = left.lock().unwrap();
    for _ in source.drain(..) {
        pause().await;
    }
    drop(guard);
}
"#,
        );
    }

    #[test]
    fn transfers_guard_ownership_to_vector_iterators_and_yielded_items() {
        assert_marked(
            r#"
use std::{iter::IntoIterator as Iterable, sync::Mutex};

async fn pause() {}

async fn iterators(lock: &Mutex<u32>) {
    let source = Vec::from([lock.lock().unwrap()]);
    let iterator = source.into_iter();
    pause().await; // guard
    drop(iterator);
    pause().await;

    let mut iterator = Vec::from([Some(lock.lock().unwrap()), None]).into_iter();
    drop(iterator.next_back());
    pause().await; // guard
    let item = iterator.next();
    drop(iterator);
    pause().await; // guard
    drop(item);
    pause().await;

    let mut iterator = Iterable::into_iter(Vec::from([lock.lock().unwrap()]));
    drop(iterator.next());
    pause().await;
    drop(iterator);

    let collected = Vec::into_iter(Vec::from([lock.lock().unwrap()])).collect::<Vec<_>>();
    pause().await; // guard
    drop(collected);
    pause().await;

    let mut target = Vec::new();
    target.extend(Vec::from([lock.lock().unwrap()]).into_iter());
    pause().await; // guard
    target.clear();
    pause().await;

    let mut source = Vec::from([lock.lock().unwrap()]);
    let mut borrowed = (&mut source).into_iter();
    let _reference = borrowed.next();
    drop(borrowed);
    pause().await; // guard
    drop(source);
    pause().await;
}
"#,
        );
    }

    #[test]
    fn retains_unyielded_items_in_owned_collection_loops() {
        assert_marked(
            r#"
use std::sync::Mutex;

async fn pause() {}

async fn loops(lock: &Mutex<u32>) {
    for guard in Vec::from([lock.lock().unwrap()]) {
        pause().await; // guard
        drop(guard);
        pause().await;
    }
    pause().await;

    for item in Vec::from([None, Some(lock.lock().unwrap())]).into_iter() {
        drop(item);
        pause().await; // guard
        break;
    }
    pause().await;

    for item in [Some(lock.lock().unwrap()), None] {
        drop(item);
        pause().await;
    }
    pause().await;
}
"#,
        );
    }

    #[test]
    fn enumerated_iterators_own_items_in_the_second_tuple_field() {
        assert_marked(
            r#"
use std::sync::Mutex;

async fn pause() {}

async fn enumerated(lock: &Mutex<u32>) {
    let mut source = Vec::from([lock.lock().unwrap()]);
    for (_, guard) in source.drain(..).enumerate() {
        pause().await; // guard
        drop(guard);
        pause().await;
    }
    pause().await;

    for (_, item) in Vec::from([None, Some(lock.lock().unwrap())]).into_iter().enumerate() {
        drop(item);
        pause().await; // guard
        break;
    }
    pause().await;

    let iter = Vec::from([lock.lock().unwrap()]).into_iter();
    drop(iter.enumerate());
    pause().await;

    let mut iter = Vec::from([lock.lock().unwrap()]).into_iter().enumerate();
    let (_, item) = iter.next().unwrap();
    drop(iter);
    pause().await; // guard
    drop(item);
    pause().await;

    let mut source = Vec::from([lock.lock().unwrap()]);
    let mut iter = source.iter_mut().enumerate();
    let _reference = iter.next();
    drop(iter);
    pause().await; // guard
    drop(source);
    pause().await;
}
"#,
        );
    }

    #[test]
    fn advances_indexed_iterators_by_literal_offsets() {
        assert_marked(
            r#"
use std::sync::Mutex;

async fn pause() {}

async fn advance(lock: &Mutex<u32>, extra: bool) {
    let mut iter = Vec::from([Some(lock.lock().unwrap()), None]).into_iter();
    drop(iter.nth(1));
    pause().await;

    let mut iter = Vec::from([None, Some(lock.lock().unwrap())]).into_iter();
    drop(iter.nth_back(0x1usize));
    pause().await;

    let item = Vec::from([None, Some(lock.lock().unwrap()), None]).into_iter().nth(1);
    pause().await; // guard
    drop(item);
    pause().await;

    let mut iter = Vec::from([Some(lock.lock().unwrap()), None]).into_iter();
    let item = iter.nth_back(1);
    drop(iter);
    pause().await; // guard
    drop(item);
    pause().await;

    let mut iter = Vec::from([None, Some(lock.lock().unwrap())]).into_iter();
    drop(iter.nth_back(8));
    pause().await;

    let mut source = Vec::from([None, None, Some(lock.lock().unwrap())]);
    if extra {
        source.push(None);
    }
    let mut iter = source.into_iter();
    drop(iter.nth(1));
    pause().await; // guard
    drop(iter.next());
    pause().await;
}
"#,
        );
    }

    #[test]
    fn advances_owning_iterators_through_mutable_references() {
        assert_marked(
            r#"
use std::sync::Mutex;

async fn pause() {}

async fn borrowed(lock: &Mutex<u32>) {
    let mut iter = Vec::from([None, Some(lock.lock().unwrap())]).into_iter();
    drop((&mut iter).next());
    pause().await; // guard
    drop((&mut iter).next());
    pause().await;

    let mut iter = Vec::from([lock.lock().unwrap()]).into_iter();
    let borrowed = iter.by_ref();
    let _length = borrowed.len();
    pause().await; // guard
    let yielded = borrowed.next().unwrap();
    drop(iter);
    pause().await; // guard
    drop(yielded);
    pause().await;

    let mut source = Vec::from([lock.lock().unwrap()]);
    let mut drain = source.drain(..);
    let reference = &mut drain;
    drop(reference.next());
    pause().await;
    drop(drain);
}
"#,
        );
    }

    #[test]
    fn borrowed_iterator_loops_release_all_items_only_on_exhaustion() {
        assert_marked(
            r#"
use std::sync::Mutex;

async fn pause() {}

async fn borrowed(lock: &Mutex<u32>) {
    let mut iter = Vec::from([None, Some(lock.lock().unwrap())]).into_iter();
    for item in iter.by_ref() {
        drop(item);
        continue;
    }
    pause().await;

    let mut iter = Vec::from([None, Some(lock.lock().unwrap())]).into_iter();
    for item in &mut iter {
        drop(item);
        break;
    }
    pause().await; // guard
    drop(iter);
    pause().await;

    let mut iter = Vec::from([lock.lock().unwrap()]).into_iter();
    for item in iter.by_ref() {
        drop(item);
        break;
    }
    pause().await;

    let mut iter = Vec::from([lock.lock().unwrap()]).into_iter();
    let _count = iter.by_ref().count();
    pause().await;
}
"#,
        );
    }

    #[test]
    fn extends_standard_vectors_with_owned_items_in_order() {
        assert_marked(
            r#"
use std::{sync::Mutex, vec::Vec as Slots};

async fn pause() {}

async fn extend(left: &Mutex<u32>, right: &Mutex<u32>) {
    let mut destination = (Slots::new(),);
    let alias = &mut destination.0;
    std::iter::Extend::extend(alias, [left.lock().unwrap()]);
    pause().await; // guard
    drop(alias.pop());
    pause().await;

    let mut destination = Slots::from([None]);
    let source = Slots::from([Some(left.lock().unwrap())]);
    Slots::extend(&mut destination, source);
    drop(destination.pop());
    pause().await;

    let mut source = Slots::from([None, Some(left.lock().unwrap())]);
    let mut destination = Slots::from([Some(right.lock().unwrap())]);
    destination.extend(source.drain(1..));
    pause().await; // guard
    drop(destination.remove(1));
    pause().await; // guard
    drop(destination.pop());
    pause().await;

    let mut destination = Slots::new();
    destination.extend(std::iter::once(Some(left.lock().unwrap())));
    destination.extend(std::iter::once(None));
    drop(destination.pop());
    pause().await; // guard
    drop(destination.pop());
    pause().await;
}

struct Sink;
impl Sink {
    fn extend<T>(&mut self, items: [T; 1]) { drop(items); }
}

async fn sink(lock: &Mutex<u32>) {
    Sink.extend([lock.lock().unwrap()]);
    pause().await;
}

mod shadow {
    use std::sync::Mutex;

    trait Extend<T> {
        fn extend(&mut self, items: [T; 1]);
    }
    impl<T> Extend<T> for Vec<T> {
        fn extend(&mut self, items: [T; 1]) { drop(items); }
    }

    async fn custom(lock: &Mutex<u32>) {
        let mut destination = Vec::new();
        Extend::extend(&mut destination, [lock.lock().unwrap()]);
        super::pause().await;
    }
}
"#,
        );
    }

    #[test]
    fn keeps_vector_guard_ownership_when_a_slot_or_length_is_uncertain() {
        assert_marked(
            r#"
use std::sync::Mutex;

async fn pause() {}

async fn uncertain(lock: &Mutex<u32>, choice: bool, index: usize) {
    let mut held = Vec::from([Some(lock.lock().unwrap()), None]);
    let removed = held.remove(index);
    pause().await; // guard
    held.truncate(0);
    pause().await; // guard
    drop(removed);
    pause().await;

    let mut held = Vec::from([lock.lock().unwrap()]);
    drop(held.remove(index));
    pause().await;

    let mut held = Vec::from([None, Some(lock.lock().unwrap())]);
    held.truncate(index);
    pause().await; // guard
    held.truncate(1);
    pause().await;

    let mut held = Vec::from([None]);
    if choice { held.push(None); }
    let mut source = Vec::from([Some(lock.lock().unwrap())]);
    held.append(&mut source);
    drop(source);
    pause().await; // guard
    held.truncate(0);
    pause().await;

    let mut source = Vec::from([Some(lock.lock().unwrap())]);
    if choice { source.push(None); }
    let mut held = Vec::from([None]);
    held.append(&mut source);
    drop(source);
    held.truncate(1);
    pause().await;

    let mut held = Vec::from([Some(lock.lock().unwrap())]);
    held.insert(0, None);
    drop(held.remove(0));
    pause().await; // guard
    held.truncate(0);
    pause().await;

    let mut source = Vec::from([lock.lock().unwrap()]);
    let mut held = Vec::new();
    if choice { held.append(&mut source); }
    drop(held);
    pause().await; // guard
    source.truncate(0);
    pause().await;
}
"#,
        );
    }

    #[test]
    fn follows_named_mutable_vector_borrows_to_their_owner() {
        assert_marked(
            r#"
use std::{sync::{Mutex, MutexGuard}, vec::Vec as Slots};

async fn pause() {}

fn opaque(values: &mut Vec<Option<MutexGuard<'_, u32>>>) { values.insert(0, None); }
fn rebind<'a, 'b>(slot: &mut &'a mut Vec<MutexGuard<'b, u32>>, target: &'a mut Vec<MutexGuard<'b, u32>>) {
    *slot = target;
}

async fn transfer(left: &Mutex<u32>, right: &Mutex<u32>, choice: bool) {
    let mut source = Slots::from([left.lock().unwrap()]);
    let source_alias = &mut source;
    let mut target = Slots::new();
    let target_alias = &mut target;
    Slots::append(target_alias, source_alias);
    drop(source);
    pause().await; // guard
    target_alias.truncate(0);
    drop(target_alias);
    pause().await;

    let mut first = Slots::from([left.lock().unwrap()]);
    let mut second = Slots::from([right.lock().unwrap()]);
    let selected = if choice { &mut first } else { &mut second };
    let mut target = Slots::new();
    target.append(selected);
    drop(first);
    drop(second);
    pause().await; // guard
    drop(target.remove(0));
    pause().await;

    let mut source = Slots::from([left.lock().unwrap()]);
    let mut first = Slots::new();
    let mut second = Slots::new();
    let selected = if choice { &mut first } else { &mut second };
    selected.append(&mut source);
    drop(source);
    pause().await; // guard
    drop(first);
    drop(second);
    pause().await;

    let mut source = Slots::from([left.lock().unwrap()]);
    let source_alias = { let reborrow = &mut source; &mut *reborrow };
    let mut source = Slots::from([right.lock().unwrap()]);
    let mut target = Slots::new();
    target.append(source_alias);
    drop(target);
    pause().await; // guard
    source.clear();
    pause().await;

    let mut first = Slots::from([left.lock().unwrap()]);
    let mut second = Slots::from([right.lock().unwrap()]);
    let mut alias = &mut first;
    alias = &mut second;
    *alias = Slots::new();
    pause().await; // guard
    drop(first);
    pause().await;

    let mut held = Slots::from([Some(left.lock().unwrap())]);
    let alias = &mut held;
    opaque(alias);
    drop(alias.remove(0));
    pause().await; // guard
    alias.truncate(0);
    pause().await;

    let mut held = Slots::from([None, Some(left.lock().unwrap())]);
    let alias = &mut held;
    drop(alias);
    held.truncate(1);
    pause().await;

    let mut first = Slots::from([left.lock().unwrap()]);
    let mut second = Slots::new();
    let mut alias = &mut first;
    rebind(&mut alias, &mut second);
    alias.truncate(0);
    pause().await; // guard
    drop(first);
    pause().await;
}
"#,
        );
    }

    #[test]
    fn tracks_guard_ownership_through_standard_pinning() {
        assert_marked(
            r#"
use core::pin::Pin as Pinned;
use std::sync::Mutex;

fn hold<T>(value: T) -> Pinned<Box<T>> {
    Box::pin(value)
}

async fn pause() {}

async fn run(lock: &Mutex<u32>) {
    let held = hold(lock.lock().unwrap());
    pause().await; // guard
    drop(held);
    pause().await;

    let boxed = Pinned::into_inner(Box::into_pin(Box::new(lock.lock().unwrap())));
    pause().await; // guard
    drop(*boxed);
    pause().await;

    let held = Pinned::new(Box::new(lock.lock().unwrap()));
    drop(held);
    pause().await;

    let mut held = Box::pin(Some(lock.lock().unwrap()));
    held.set(None);
    pause().await;

    let mut held = Box::pin(Some(lock.lock().unwrap()));
    Pinned::set(&mut held, None);
    pause().await;

    let empty = Box::pin(None);
    let mut held = empty;
    held.set(Some(lock.lock().unwrap()));
    pause().await; // guard
    Pinned::set(&mut held, None);
    pause().await;
    Pinned::set(&mut held, Some(lock.lock().unwrap()));
    pause().await; // guard
    drop(held);
    pause().await;

    let mut boxed = Box::new(lock.lock().unwrap());
    let borrowed = Pinned::new(&mut boxed);
    drop(borrowed);
    pause().await; // guard
    drop(boxed);
    pause().await;

    let mut tuple = (Box::pin(None),);
    tuple.0.set(Some(lock.lock().unwrap()));
    pause().await; // guard
    tuple.0.set(None);
    pause().await;
    let (mut pinned,) = tuple;
    pinned.set(Some(lock.lock().unwrap()));
    pause().await; // guard
    drop(pinned);
    pause().await;

    struct Named<T> { pinned: T }
    let mut fields = Named { pinned: Pinned::new(Box::new(None)) };
    Pinned::set(&mut fields.pinned, Some(lock.lock().unwrap()));
    pause().await; // guard
    drop(fields.pinned);
    pause().await;
}
"#,
        );
    }

    #[test]
    fn distinguishes_projected_owners_from_other_fields_and_borrows() {
        assert_marked(
            r#"
use std::sync::Mutex;
struct Named<T> { owned: T, tag: u8 }
struct Tuple<T>(u8, T);
async fn run(left: &Mutex<u32>, right: &Mutex<u32>) {
    let overlap = (left.lock().unwrap(), (0, right.lock().unwrap()));
    drop(overlap.0);
    pause().await; // guard
    let (_, remaining) = overlap.1;
    drop(remaining);
    pause().await;

    let wrapped = Named { owned: Tuple(0, left.lock().unwrap()), tag: 0 };
    let named_ref = &wrapped.owned;
    drop(named_ref);
    pause().await; // guard
    let Named { owned: Tuple(_, guard), .. } = wrapped;
    drop(guard);
    pause().await;

    let wrapped = (left.lock().unwrap(), 0);
    let (ref borrowed, _) = wrapped;
    drop(borrowed);
    pause().await; // guard
    drop(wrapped);
    pause().await;
}
"#,
        );
    }

    #[test]
    fn follows_guard_arguments_through_resolved_synchronous_helpers() {
        assert_marked(
            r#"
use std::sync::Mutex;
mod wrappers {
    pub fn retain<T>(value: T, select: bool) -> impl Iterator<Item = T> {
        if select { return std::iter::once(value); }
        std::iter::once(value)
    }
}
use self::wrappers::retain as keep;
fn release<T, U>(pair: (T, U)) -> U {
    drop(pair.0);
    pair.1
}
fn return_value<T>(value: T) -> T {
    let borrowed = &value;
    inspect(borrowed);
    value
}
fn release_wrapped<T>(value: T) { drop(value); }
async fn run(left: &Mutex<u32>, right: &Mutex<u32>, select: bool) {
    let retained = keep(return_value(left.lock().unwrap()), select);
    pause().await; // guard
    release_wrapped(retained);
    pause().await;

    let empty = release((left.lock().unwrap(), 0));
    pause().await;
    let retained = self::release((left.lock().unwrap(), right.lock().unwrap()));
    pause().await; // guard
    drop(retained);
    pause().await;
}
"#,
        );
    }

    #[test]
    fn follows_guards_owned_by_array_iterators_returned_from_helpers() {
        assert_marked(
            r#"
use std::sync::Mutex;

async fn pause() {}

async fn run(lock: &Mutex<u32>) {
    mod wrappers {
        pub fn retain<T>(value: T) -> impl Iterator<Item = T> {
            IntoIterator::into_iter([value])
        }
    }
    use wrappers::retain as keep;
    {
        mod wrappers {
            pub fn retain<T>(value: T) { drop(value); }
        }
        let mut retained = keep(lock.lock().unwrap());
        pause().await; // guard
        drop(retained.next());
        pause().await;
    }
}
"#,
        );
    }

    #[test]
    fn applies_resolved_helper_effects_to_borrowed_guard_containers() {
        assert_marked(
            r#"
use std::sync::Mutex;

async fn pause() {}

fn push<T>(target: &mut Vec<T>, item: T) { target.push(item); }
fn keep<T>(target: &mut Vec<T>, item: T) { push(target, item); }
fn pop<T>(target: &mut Vec<T>) -> Option<T> { return target.pop(); }
fn next<T>(target: &mut impl Iterator<Item = T>) -> Option<T> { target.next() }
fn clear<T>(target: &mut Vec<T>) { target.clear(); }
fn maybe_clear<T>(target: &mut Vec<T>, skip: bool) {
    if skip { return; }
    clear(target);
}
fn clear_after_try<T>(target: &mut Vec<T>, gate: Result<(), ()>) -> Result<(), ()> {
    gate?;
    target.clear();
    Ok(())
}

async fn run(lock: &Mutex<u32>, skip: bool, gate: Result<(), ()>) {
    let mut owner = (Vec::new(),);
    let alias = &mut owner.0;
    keep(alias, lock.lock().unwrap());
    pause().await; // guard
    let returned = pop(alias);
    drop(owner);
    pause().await; // guard
    drop(returned);
    pause().await;

    let mut owner = Vec::from([lock.lock().unwrap()]);
    maybe_clear(&mut owner, skip);
    pause().await; // guard
    let _ = clear_after_try(&mut owner, gate);
    pause().await; // guard
    clear(&mut owner);
    pause().await;

    let mut iter = Vec::from([lock.lock().unwrap()]).into_iter();
    drop(next(&mut iter));
    pause().await;
}
"#,
        );
    }

    #[test]
    fn resolves_local_imports_without_shadowing_absolute_imports() {
        assert_marked(
            r#"
use ::std::sync::Mutex;

mod std {
    pub mod iter {
        pub fn once<T>(value: T) { drop(value); }
    }
}

async fn pause() {}

async fn run(lock: &Mutex<u32>) {
    use std::iter::once as discard;
    use ::std::iter::{once as retain};
    discard(lock.lock().unwrap());
    pause().await;

    let owner = retain(lock.lock().unwrap());
    pause().await; // guard
    drop(owner);
    pause().await;
}
"#,
        );
    }

    #[test]
    fn follows_guard_acquisition_helpers_and_owned_guard_parameters() {
        assert_marked(
            r#"
use std::sync::{Mutex, MutexGuard as SyncGuard, RwLockReadGuard};
type Read<'a> = RwLockReadGuard<'a, u32>;
fn acquire(lock: &Mutex<u32>) -> SyncGuard<'_, u32> { lock.lock().unwrap() }
fn read_copy(lock: &Mutex<u32>) -> u32 { *lock.lock().unwrap() }
async fn pause() {}
async fn via_helper(lock: &Mutex<u32>) {
    let guard = acquire(lock);
    pause().await; // guard
    drop(guard);
    let _ = read_copy(lock);
    pause().await;
}
async fn via_parameter(guard: SyncGuard<'_, u32>) {
    pause().await; // guard
    drop(guard);
    pause().await;
}
async fn wildcard_parameter(_: Read<'_>) {
    pause().await; // guard
}
async fn borrowed_parameter(_: &Read<'_>) {
    pause().await;
}
"#,
        );
    }

    #[test]
    fn transfers_projected_owners_with_standard_mem_swap() {
        assert_marked(
            r#"
use std::{mem::swap as exchange, sync::Mutex};
async fn pause() {}
async fn run(lock: &Mutex<u32>) {
    let mut pair = (Some(lock.lock().unwrap()), None);
    exchange(&mut pair.0, &mut pair.1);
    drop(pair.0);
    pause().await; // guard
    drop(pair.1);
    pause().await;

    let mut original = Some(lock.lock().unwrap());
    let mut target = None;
    core::mem::swap(&mut original, &mut target);
    drop(target);
    pause().await;
    drop(original);
}
"#,
        );
    }

    #[test]
    fn requires_resolved_ownership_and_respects_shadowing() {
        assert_marked(
            r#"
use std::{iter::once, sync::Mutex};
fn release<T>(item: T) { drop(item); }
async fn run(lock: &Mutex<u32>) {
    let guard = lock.lock().unwrap();
    other::inspect(&guard);
    pause().await; // guard
    let value = other::unresolved(guard);
    pause().await;

    let value = core::convert::identity(lock.lock().unwrap());
    pause().await; // guard
    drop(value);
    pause().await;

    let once = release;
    let ignored = once(lock.lock().unwrap());
    pause().await;
    {
        struct Vec<T>(T);
        let ignored = ::std::iter::once(lock.lock().unwrap()).collect::<Vec<_>>();
        pause().await;
    }
    {
        mod std { pub mod iter { pub fn once<T>(value: T) { drop(value); } } }
        let ignored = std::iter::once(lock.lock().unwrap());
        pause().await;
        let retained = ::std::iter::once(lock.lock().unwrap());
        pause().await; // guard
        drop(retained);
    }
    pause().await;
}
"#,
        );
    }

    #[test]
    fn helper_sites_keep_exact_blocking_calls_in_synchronous_files() {
        let src = r#"
use std::{fs as disk, thread::{self, sleep as pause}};
fn load(path: &str, lock: &tokio::sync::Mutex<()>) {
    pause(duration());
    disk::read_to_string(path).unwrap();
    thread::spawn(|| pause(duration())).join().unwrap();
    let (_, mut rx) = tokio::sync::mpsc::channel::<u8>(1);
    rx.blocking_recv().unwrap();
    lock.blocking_lock();
    if false { disk::read(path); }
    return;
    thread::park();
}
"#;
        assert_eq!(
            helper_calls(src),
            [
                "pause(duration())",
                "disk::read_to_string(path)",
                "thread::spawn(|| pause(duration())).join()",
                "rx.blocking_recv()",
                "lock.blocking_lock()",
            ]
        );
        assert_marked(src);
    }

    #[test]
    fn helper_sites_exclude_shadowed_calls_and_independent_execution_contexts() {
        let src = r#"
use std::thread::sleep;
fn helper() {
    let deferred = || sleep(duration());
    let future = async { sleep(duration()); }; // blocking
    tokio::task::spawn_blocking(move || std::fs::read(path));
    tokio::task::block_in_place(|| sleep(duration()));
    let sleep = other;
    sleep(duration());
}
fn shadow(sleep: fn(Duration)) {
    sleep(duration());
    mod std { pub mod fs { pub fn read(_: &str) {} } }
    std::fs::read(path);
    ::std::fs::read(path);
}
async fn driver() {
    fn local() { std::thread::park(); }
    sleep(duration()); // blocking
    tokio::time::sleep(duration()).await;
    local();
}
"#;
        assert_eq!(
            helper_calls(src),
            ["::std::fs::read(path)", "std::thread::park()"]
        );
        assert_marked(src);
    }

    #[test]
    fn distinguishes_shadowed_crate_imports_from_absolute_imports() {
        let src = r#"
use crate::fake as reqwest;
use reqwest::blocking::get as mock;
use ::reqwest::blocking::get as real;
fn load() {
    mock(url);
    real(url);
}
mod adapters {
    extern crate mock_http as reqwest;
    fn download() { reqwest::blocking::get(url); }
}
async fn driver() {
    mock(url);
    real(url); // blocking
}
"#;
        assert_eq!(helper_calls(src), ["real(url)"]);
        assert_marked(src);
    }

    #[test]
    fn blocking_http_requires_a_resolved_executed_request() {
        let src = r#"
use reqwest::blocking::{get as fetch, Client as Http};
fn download(client: &Http, url: &str) {
    fetch(url).unwrap();
    let request = client.get(url).query(&params);
    request.header("name", "value").send().unwrap();
    Http::new().post(url).body(payload).send();
    client.execute(req);
    client.get(url).build();
    reqwest::Client::new().get(url).send();
    let client = custom();
    client.get(url).send();
    { use crate::fake as reqwest; reqwest::blocking::get(url); }
}
async fn driver(url: &str) {
    reqwest::blocking::get(url); // blocking
    Http::default().get(url).send(); // blocking
    Http::default().get(url);
    reqwest::get(url).await;
    reqwest::Client::new().get(url).send().await;
    tokio::task::spawn_blocking(|| fetch(url)).await;
}
"#;
        assert_eq!(
            helper_calls(src),
            [
                "fetch(url)",
                r#"request.header("name", "value").send()"#,
                "Http::new().post(url).body(payload).send()",
                "client.execute(req)",
            ]
        );
        assert_marked(src);
    }

    #[test]
    fn separates_function_and_closure_execution_contexts() {
        assert_marked(
            r#"
use std::{sync::Mutex, thread};
fn make_futures(lock: &Mutex<u32>) {
    thread::sleep(duration());
    let future = async {
        let guard = lock.lock().unwrap();
        pause().await; // guard
    };
    let closure = async move || {
        let guard = lock.lock().unwrap();
        pause().await; // guard
    };
}
async fn perform() {
    fn sync_helper() { thread::sleep(duration()); }
    tokio::task::spawn_blocking(|| thread::sleep(duration())).await.unwrap();
    let _ = || thread::sleep(duration());
    let _ = async { thread::sleep(duration()); }; // blocking
}
"#,
        );
    }

    #[test]
    fn flags_only_resolved_blocking_apis_and_skips_async_locks() {
        assert_marked(
            r#"
use std::{fs as sync_fs, thread::{self, sleep as pause}};
use tokio::sync::{Mutex, RwLock};
async fn run(lock: &Mutex<u32>, rw: &RwLock<u32>) {
    pause(duration()); // blocking
    thread::park(); // blocking
    sync_fs::File::open("input"); // blocking
    lock.blocking_lock(); // blocking
    RwLock::blocking_read(rw); // blocking
    let guard = lock.lock().await;
    let other = rw.try_read().unwrap();
    tokio::fs::read("input").await;
    tokio::time::sleep(duration()).await;
    let pause = || {};
    pause();
}
mod own {
    struct Mutex;
    impl Mutex { fn lock(&self) {} }
    async fn run(mutex: &Mutex) {
        let guard = mutex.lock();
        work().await;
    }
}
"#,
        );
    }

    #[test]
    fn distinguishes_blocking_thread_joins_and_tokio_channel_operations() {
        assert_marked(
            r#"
use std::thread::{self, JoinHandle};
use tokio::sync::{mpsc, oneshot as single};

async fn run(join: JoinHandle<()>, mut typed: mpsc::Receiver<u8>) {
    thread::spawn(|| {})
        .join(); // blocking
    join.join(); // blocking
    tokio::spawn(async {}).await;

    let (_, rx) = single::channel::<u8>();
    rx.blocking_recv(); // blocking
    let (_tx, rx) = single::channel::<u8>();
    rx.await;
    let (tx, mut rx) = mpsc::channel::<u8>(4);
    tx.blocking_send(1); // blocking
    rx.blocking_recv_many(&mut Vec::new(), 1); // blocking
    let pair = mpsc::unbounded_channel::<u8>();
    pair.1.blocking_recv(); // blocking
    mpsc::Receiver::blocking_recv(&mut typed); // blocking
    typed.recv().await;

    let (_, rx) = app::channel();
    rx.blocking_recv();
}

fn regular_thread(rx: single::Receiver<u8>) {
    rx.blocking_recv();
    thread::spawn(|| {}).join();
}

mod shadow {
    mod tokio { pub mod sync { pub mod oneshot { pub fn channel() {} } } }
    async fn fixture() {
        let (_, rx) = tokio::sync::oneshot::channel();
        rx.blocking_recv();
    }
}
"#,
        );
    }

    #[test]
    fn resolves_block_local_imports_and_respects_type_shadowing() {
        assert_marked(
            r#"
use std::sync::Mutex;
async fn generic<Mutex>(lock: &Mutex) {
    let guard = lock.lock();
    pause().await;
}
async fn local() {
    use std::sync::{Mutex as Real, RwLock};
    let guard = Real::<u32>::new(0);
    let guard = guard.lock().unwrap();
    pause().await; // guard
    drop(guard);
    let lock: RwLock<u32> = new_lock();
    let guard = lock.write().unwrap();
    pause().await; // guard
}
"#,
        );
    }
}
