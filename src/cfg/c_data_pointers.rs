//! Resolve local C and C++ data-pointer dereferences to the storage used by SSA.
//!
//! Facts describe addresses, so an alias observes the current value of its
//! target even if the target is assigned after the alias was created. A join
//! retains a rewrite address only when every incoming path agrees. Possible
//! targets survive disagreement and are used for write and escape effects.

use super::fast_kind::FastKind;
use super::helpers::{collect_idents, collect_idents_with_paths, text_of};
use super::{Cfg, NodeInfo, StmtKind, is_c_unevaluated_operand, unwrap_parens};
use petgraph::graph::NodeIndex;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;
use tree_sitter::Node;

const MAX_DEPTH: usize = 24;
const MAX_FACTS: usize = 64;

type Addresses = BTreeMap<String, String>;
type Places = BTreeSet<String>;
type PossibleAddresses = BTreeMap<String, Places>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AliasPlace {
    Local(String),
    Array {
        receiver: String,
        index: Option<u64>,
    },
}

impl AliasPlace {
    fn from_storage(storage: &str) -> Self {
        if let Some((receiver, index)) = storage.strip_suffix(']').and_then(|s| s.rsplit_once('['))
            && let Ok(index) = index.parse()
        {
            return Self::Array {
                receiver: receiver.to_owned(),
                index: Some(index),
            };
        }
        Self::Local(storage.to_owned())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AliasAccesses {
    loads: Vec<(Range<usize>, AliasPlace)>,
    store: Option<(Range<usize>, AliasPlace)>,
}

impl AliasAccesses {
    pub(super) fn load(&self, expr: Node<'_>) -> Option<&AliasPlace> {
        self.loads
            .iter()
            .find(|(span, _)| *span == unwrap_parens(expr).byte_range())
            .map(|(_, place)| place)
    }

    pub(super) fn store(&self, expr: Node<'_>) -> Option<&AliasPlace> {
        self.store
            .as_ref()
            .filter(|(span, _)| *span == unwrap_parens(expr).byte_range())
            .map(|(_, place)| place)
    }
}

#[derive(Clone, Default)]
struct State {
    addresses: Addresses,
    possible: PossibleAddresses,
    escaped: Places,
    deferred: Places,
}

impl State {
    fn merge(&mut self, other: &Self) -> bool {
        let previous = self.sizes();
        self.addresses
            .retain(|name, place| other.addresses.get(name) == Some(place));
        for (name, places) in &other.possible {
            self.possible
                .entry(name.clone())
                .or_default()
                .extend(places.iter().cloned());
        }
        self.escaped.extend(other.escaped.iter().cloned());
        self.deferred.extend(other.deferred.iter().cloned());
        self.sizes() != previous
    }

    fn sizes(&self) -> (usize, usize, usize, usize) {
        (
            self.addresses.len(),
            self.possible.values().map(Places::len).sum(),
            self.escaped.len(),
            self.deferred.len(),
        )
    }

    fn within_limits(&self) -> bool {
        let (exact, possible, escaped, deferred) = self.sizes();
        exact <= MAX_FACTS && possible <= MAX_FACTS && escaped <= MAX_FACTS && deferred <= MAX_FACTS
    }

    fn invalidate_write(&mut self, place: &str) {
        // Without a layout proof, two fields can overlap in a union.
        let aggregate = place.split_once('.').map(|(base, _)| base);
        self.addresses.retain(|name, pointee| {
            if in_storage(name, aggregate.unwrap_or(place)) {
                return false;
            }
            !aggregate.is_some_and(|aggregate| {
                in_storage(pointee, aggregate)
                    && !in_storage(pointee, place)
                    && !in_storage(place, pointee)
            })
        });
    }

    fn set_address(&mut self, name: String, exact: Option<String>, possible: Places) {
        // These are proven locations. An exact first-level struct field
        // does not overlap its siblings.
        self.addresses.retain(|old, _| !in_storage(old, &name));
        self.possible.retain(|old, _| !in_storage(old, &name));
        self.remember_possible(name.clone(), possible);
        if let Some(exact) = exact
            && self
                .deferred
                .iter()
                .all(|place| !in_storage(&name, place) && !in_storage(&exact, place))
        {
            self.addresses.insert(name, exact);
        }
    }

    fn remember_possible(&mut self, name: String, targets: Places) {
        if targets.is_empty() {
            return;
        }
        if self.deferred.iter().any(|place| in_storage(&name, place)) {
            self.defer(targets.iter().cloned());
        }
        self.possible.entry(name).or_default().extend(targets);
    }

    fn reachable(&self, places: impl IntoIterator<Item = String>) -> Places {
        let mut pending: Vec<_> = places.into_iter().collect();
        let mut reached = Places::new();
        while let Some(place) = pending.pop() {
            // Sibling elements are reachable by arithmetic, and fields can
            // overlap when the containing layout is not known.
            let place = root(&place).to_owned();
            if !reached.insert(place.clone()) {
                continue;
            }
            pending.extend(
                self.possible
                    .iter()
                    .filter(|(name, _)| in_storage(name, &place))
                    .flat_map(|(_, targets)| targets.iter().cloned()),
            );
        }
        reached
    }

    fn escape(&mut self, places: impl IntoIterator<Item = String>) {
        let reachable = self.reachable(places);
        self.escaped.extend(reachable);
    }

    fn defer(&mut self, places: impl IntoIterator<Item = String>) {
        let reachable = self.reachable(places);
        self.addresses.retain(|name, target| {
            reachable
                .iter()
                .all(|place| !in_storage(name, place) && !in_storage(target, place))
        });
        self.escaped.extend(reachable.iter().cloned());
        self.deferred.extend(reachable);
    }
}

fn named(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count())
        .filter_map(move |i| node.named_child(i as u32).filter(|n| !n.is_extra()))
}

fn operand(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("argument")
}

fn operator(node: Node<'_>) -> Option<&'static str> {
    node.child_by_field_name("operator").map(|n| n.kind())
}

fn root(name: &str) -> &str {
    name.split(['.', '[']).next().unwrap_or(name)
}

fn in_storage(name: &str, storage: &str) -> bool {
    name == storage
        || name
            .strip_prefix(storage)
            .is_some_and(|suffix| suffix.starts_with(['.', '[']))
}

fn array_storage(place: &str) -> Option<&str> {
    place.split_once('[').map(|(array, _)| array)
}

pub(super) fn declarator(mut node: Node<'_>) -> Option<(Node<'_>, &'static str)> {
    let mut shape = "";
    for _ in 0..MAX_DEPTH {
        match node.fkind() {
            "identifier" | "field_identifier" => return Some((node, shape)),
            "init_declarator" | "attributed_declarator" => {
                node = node.child_by_field_name("declarator")?;
            }
            "pointer_declarator" | "array_declarator" | "function_declarator" => {
                shape = node.fkind();
                node = node.child_by_field_name("declarator")?;
            }
            "parenthesized_declarator" => node = named(node).next()?,
            "reference_declarator" => {
                shape = node.fkind();
                node = named(node).next()?;
            }
            _ => return None,
        }
    }
    None
}

fn pointer_layers(mut node: Node<'_>) -> usize {
    let mut layers = 0;
    for _ in 0..MAX_DEPTH {
        if node.fkind() == "pointer_declarator" {
            layers += 1;
        }
        let inner = match node.fkind() {
            "init_declarator"
            | "pointer_declarator"
            | "array_declarator"
            | "attributed_declarator" => node.child_by_field_name("declarator"),
            "parenthesized_declarator" | "reference_declarator" => named(node).next(),
            _ => return layers,
        };
        let Some(inner) = inner else { break };
        node = inner;
    }
    layers
}

struct Binding {
    scope: Range<usize>,
    cpp_native_address: bool,
    cpp_pointer_slot: bool,
    cpp_deduced: bool,
    exact_layout: bool,
    struct_tag: Option<String>,
}

#[derive(Default)]
struct Locals {
    names: BTreeMap<String, Option<Binding>>,
    arrays: BTreeSet<String>,
    references: BTreeSet<String>,
    shadowed_tags: BTreeSet<String>,
    fields: BTreeMap<String, Places>,
    cpp: bool,
}

fn lexical_scope(decl: Node<'_>, function: Node<'_>, start: usize) -> Range<usize> {
    let mut current = Some(decl);
    while let Some(node) = current {
        if node == function
            || matches!(
                node.fkind(),
                "compound_statement"
                    | "for_statement"
                    | "for_range_loop"
                    | "if_statement"
                    | "switch_statement"
                    | "while_statement"
                    | "catch_clause"
            )
        {
            return start..node.end_byte();
        }
        current = node.parent();
    }
    start..function.end_byte()
}

impl Locals {
    fn collect(function: Node<'_>, code: &[u8], cpp: bool) -> Self {
        let mut locals = Self {
            cpp,
            ..Self::default()
        };
        let outer_block = function.child_by_field_name("body");
        let mut reference_captures = Vec::new();
        let mut stack = vec![function];
        while let Some(node) = stack.pop() {
            if node != function && node.fkind() == "lambda_expression" {
                if let Some(captures) = node.child_by_field_name("captures")
                    && text_of(captures, code).is_some_and(|text| text.contains('&'))
                {
                    // A captured lvalue can be written by a later call.
                    collect_idents(node, code, &mut reference_captures);
                }
                continue;
            }
            if node != function
                && matches!(
                    node.fkind(),
                    "function_definition" | "field_declaration_list"
                )
            {
                continue;
            }
            if matches!(node.fkind(), "struct_specifier" | "union_specifier")
                && (node.child_by_field_name("body").is_some()
                    || node
                        .parent()
                        .is_some_and(|parent| parent.fkind() == "compound_statement"))
                && let Some(tag) = node
                    .child_by_field_name("name")
                    .and_then(|tag| text_of(tag, code))
            {
                locals.shadowed_tags.insert(tag);
            }
            if matches!(
                node.fkind(),
                "declaration"
                    | "parameter_declaration"
                    | "optional_parameter_declaration"
                    | "for_range_loop"
            ) {
                let local = !named(node).any(|c| c.fkind() == "storage_class_specifier");
                let mut cursor = node.walk();
                let outer_array = outer_block.is_some()
                    && node.parent() == outer_block
                    && node
                        .children_by_field_name("declarator", &mut cursor)
                        .count()
                        == 1;
                for decl in node.children_by_field_name("declarator", &mut cursor) {
                    let Some((ident, shape)) = declarator(decl) else {
                        continue;
                    };
                    let Some(name) = text_of(ident, code) else {
                        continue;
                    };
                    let ty = node.child_by_field_name("type");
                    if shape == "reference_declarator" {
                        locals.references.insert(name.clone());
                    }
                    let native_pointer = shape == "pointer_declarator";
                    let native_array =
                        shape == "array_declarator" && (!cpp || builtin_array_element(node, decl));
                    let local = local
                        && !matches!(shape, "function_declarator" | "reference_declarator")
                        && ty.is_none_or(|ty| ty.fkind() != "union_specifier");
                    if local && outer_array && node.fkind() == "declaration" && native_array {
                        locals.arrays.insert(name.clone());
                    }
                    let binding = local.then(|| Binding {
                        scope: lexical_scope(node, function, ident.start_byte()),
                        cpp_native_address: native_pointer
                            || native_array
                            || ty.is_some_and(builtin_type),
                        cpp_pointer_slot: native_pointer || native_array,
                        cpp_deduced: ty.is_some_and(|ty| ty.utf8_text(code) == Ok("auto")),
                        struct_tag: ty
                            .filter(|ty| shape.is_empty() && ty.fkind() == "struct_specifier")
                            .and_then(|ty| ty.child_by_field_name("name"))
                            .and_then(|tag| text_of(tag, code)),
                        exact_layout: ty.is_some_and(|ty| {
                            let written = ty.utf8_text(code).unwrap_or_default();
                            (builtin_type(ty) && (written != "void" || pointer_layers(decl) >= 2))
                                || matches!(ty.fkind(), "struct_specifier" | "enum_specifier")
                                || (cpp && written == "auto")
                        }),
                    });
                    locals
                        .names
                        .entry(name)
                        .and_modify(|found| *found = None)
                        .or_insert(binding);
                }
            }
            stack.extend(named(node));
        }
        for name in reference_captures {
            locals.names.remove(&name);
        }
        locals
    }

    fn collect_struct_fields(&mut self, function: Node<'_>, code: &[u8]) {
        let tags: BTreeSet<_> = self
            .names
            .values()
            .filter_map(Option::as_ref)
            .filter_map(|binding| binding.struct_tag.as_deref())
            .collect();
        if tags.is_empty() {
            return;
        }
        // Prove fields only for visible file-scope C structs with an
        // explicit member list. Bound the backwards scan.
        let mut previous = function.prev_named_sibling();
        let mut known = BTreeMap::new();
        for _ in 0..128 {
            let Some(node) = previous else { break };
            previous = node.prev_named_sibling();
            let specifier = if matches!(node.fkind(), "struct_specifier" | "union_specifier") {
                Some(node)
            } else if matches!(node.fkind(), "declaration" | "type_definition") {
                node.child_by_field_name("type")
            } else {
                None
            };
            if let Some(specifier) = specifier
                && matches!(specifier.fkind(), "struct_specifier" | "union_specifier")
                && let Some(body) = specifier.child_by_field_name("body")
                && let Some(tag) = specifier
                    .child_by_field_name("name")
                    .and_then(|tag| text_of(tag, code))
                && tags.contains(tag.as_str())
                && !self.shadowed_tags.contains(&tag)
            {
                let members = (specifier.fkind() == "struct_specifier")
                    .then(|| declared_fields(body, code))
                    .flatten();
                known
                    .entry(tag)
                    .and_modify(|old| *old = None)
                    .or_insert(members);
            }
        }
        // A left-uninspected definition could compete with a candidate.
        if previous.is_none() {
            self.fields = known
                .into_iter()
                .filter_map(|(tag, fields)| fields.map(|fields| (tag, fields)))
                .collect();
        }
    }

    fn exact_fields(&self, owner: &str) -> Option<&Places> {
        if owner.contains(['.', '[']) {
            return None;
        }
        self.fields.get(self.binding(owner)?.struct_tag.as_ref()?)
    }

    fn binding(&self, name: &str) -> Option<&Binding> {
        self.names.get(root(name))?.as_ref()
    }

    fn live(&self, name: &str, point: usize) -> bool {
        self.binding(name)
            .is_some_and(|binding| binding.scope.contains(&point))
    }

    fn native_address(&self, place: &str) -> bool {
        !self.cpp
            || (!place.contains('.')
                && self
                    .binding(place)
                    .is_some_and(|binding| binding.cpp_native_address))
    }

    fn stores_native_pointer(&self, place: &str, point: usize, addresses: &Addresses) -> bool {
        !self.cpp
            || (!place.contains('.')
                && self.binding(place).is_some_and(|binding| {
                    binding.cpp_pointer_slot
                        || (binding.cpp_deduced
                            && (binding.scope.start == point || addresses.contains_key(place)))
                }))
    }

    fn certified_layout(&self, place: &str) -> bool {
        !place.contains('.')
            && self
                .binding(place)
                .is_some_and(|binding| binding.exact_layout)
    }

    fn may_own_cpp_effects(&self, place: &str) -> bool {
        self.cpp
            && (place.contains('.')
                || self
                    .binding(place)
                    .is_some_and(|binding| !binding.cpp_native_address))
    }
}

pub(super) fn automatic_array_names(
    function: Node<'_>,
    code: &[u8],
    cpp: bool,
) -> std::collections::HashSet<String> {
    let locals = Locals::collect(function, code, cpp);
    locals
        .arrays
        .iter()
        .filter(|name| locals.binding(name).is_some())
        .cloned()
        .collect()
}

fn declared_fields(body: Node<'_>, code: &[u8]) -> Option<Places> {
    let mut members = Places::new();
    for field in named(body) {
        if field.fkind() != "field_declaration"
            || named(field).any(|node| node.fkind() == "bitfield_clause")
        {
            return None;
        }
        let mut cursor = field.walk();
        let mut declarations = field
            .children_by_field_name("declarator", &mut cursor)
            .peekable();
        declarations.peek()?;
        for declaration in declarations {
            let (name, _) = declarator(declaration)?;
            if !members.insert(text_of(name, code)?) || members.len() > MAX_FACTS {
                return None;
            }
        }
    }
    Some(members)
}

fn builtin_type(ty: Node<'_>) -> bool {
    matches!(ty.fkind(), "primitive_type" | "sized_type_specifier")
}

fn builtin_array_element(declaration: Node<'_>, declarator: Node<'_>) -> bool {
    let declarator = if declarator.fkind() == "init_declarator" {
        declarator
            .child_by_field_name("declarator")
            .unwrap_or(declarator)
    } else {
        declarator
    };
    declarator.fkind() == "pointer_declarator"
        || declaration
            .child_by_field_name("type")
            .is_some_and(builtin_type)
}

struct Resolver<'a> {
    code: &'a [u8],
    locals: &'a Locals,
    addresses: &'a Addresses,
    possible: &'a PossibleAddresses,
}

impl Resolver<'_> {
    fn storage(&self, node: Node<'_>, depth: usize) -> Option<String> {
        if depth == MAX_DEPTH {
            return None;
        }
        let node = unwrap_parens(node);
        let depth = depth + 1;
        match node.fkind() {
            "identifier" => {
                text_of(node, self.code).filter(|name| self.locals.live(name, node.start_byte()))
            }
            "pointer_expression" if operator(node) == Some("*") => {
                self.address(operand(node)?, depth)
            }
            "field_expression" => {
                let base = if operator(node) == Some("->") {
                    self.address(operand(node)?, depth)?
                } else {
                    self.storage(operand(node)?, depth)?
                };
                let field = text_of(node.child_by_field_name("field")?, self.code)?;
                self.locals
                    .exact_fields(&base)?
                    .contains(&field)
                    .then(|| format!("{base}.{field}"))
            }
            "subscript_expression" => {
                let index = subscript_index(node)?;
                let offset = integer_offset(index, self.code)?;
                offset_address(self.address(operand(node)?, depth)?, offset)
            }
            _ => None,
        }
    }

    fn possible_storage(&self, node: Node<'_>, depth: usize) -> Places {
        if depth == MAX_DEPTH {
            return Places::new();
        }
        if let Some(exact) = self.storage(node, depth) {
            return Places::from([exact]);
        }
        let node = unwrap_parens(node);
        let Some(base) = operand(node) else {
            return Places::new();
        };
        let depth = depth + 1;
        match node.fkind() {
            "pointer_expression" if operator(node) == Some("*") => {
                self.possible_address(base, depth)
            }
            "subscript_expression" => {
                let offset =
                    subscript_index(node).and_then(|index| integer_offset(index, self.code));
                self.possible_address(base, depth)
                    .into_iter()
                    .map(|place| effect_offset(place, offset))
                    .collect()
            }
            "field_expression" => {
                let owners = if operator(node) == Some("->") {
                    self.possible_address(base, depth)
                } else {
                    self.possible_storage(base, depth)
                };
                let Some(field) = node
                    .child_by_field_name("field")
                    .and_then(|n| text_of(n, self.code))
                else {
                    return Places::new();
                };
                owners
                    .into_iter()
                    .map(|owner| format!("{owner}.{field}"))
                    .collect()
            }
            _ => Places::new(),
        }
    }

    fn possible_address(&self, node: Node<'_>, depth: usize) -> Places {
        if depth == MAX_DEPTH {
            return Places::new();
        }
        if let Some(exact) = self.address(node, depth) {
            return Places::from([exact]);
        }
        let node = unwrap_parens(node);
        let depth = depth + 1;
        match node.fkind() {
            "pointer_expression" if operator(node) == Some("&") => {
                operand(node).map_or_else(Places::new, |place| self.possible_storage(place, depth))
            }
            "update_expression" => {
                operand(node).map_or_else(Places::new, |value| self.possible_address(value, depth))
            }
            "assignment_expression" => node
                .child_by_field_name("right")
                .map_or_else(Places::new, |value| self.possible_address(value, depth)),
            "cast_expression" => node
                .child_by_field_name("value")
                .map_or_else(Places::new, |value| self.possible_address(value, depth)),
            "conditional_expression" => ["consequence", "alternative"]
                .into_iter()
                .filter_map(|field| node.child_by_field_name(field))
                .flat_map(|value| self.possible_address(value, depth))
                .collect(),
            "comma_expression" => node
                .child_by_field_name("right")
                .map_or_else(Places::new, |value| self.possible_address(value, depth)),
            "binary_expression" if matches!(operator(node), Some("+" | "-")) => {
                let mut places = Places::new();
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    let minus = operator(node) == Some("-");
                    let offset = integer_offset(right, self.code).and_then(|offset| {
                        if minus {
                            offset.checked_neg()
                        } else {
                            Some(offset)
                        }
                    });
                    places.extend(
                        self.possible_address(left, depth)
                            .into_iter()
                            .map(|place| effect_offset(place, offset)),
                    );
                    if !minus {
                        let offset = integer_offset(left, self.code);
                        places.extend(
                            self.possible_address(right, depth)
                                .into_iter()
                                .map(|place| effect_offset(place, offset)),
                        );
                    }
                }
                places
            }
            _ => self
                .possible_storage(node, depth)
                .into_iter()
                .flat_map(|place| {
                    self.possible
                        .iter()
                        .filter(move |(name, _)| in_storage(name, &place))
                        .flat_map(|(_, targets)| targets.iter().cloned())
                })
                .filter(|place| self.locals.live(place, node.start_byte()))
                .collect(),
        }
    }

    fn alias_access(&self, node: Node<'_>, depth: usize) -> bool {
        if depth == MAX_DEPTH {
            return false;
        }
        let node = unwrap_parens(node);
        match node.fkind() {
            "pointer_expression" => operator(node) == Some("*"),
            "field_expression" => {
                operator(node) == Some("->")
                    || operand(node).is_some_and(|base| self.alias_access(base, depth + 1))
            }
            "subscript_expression" => operand(node).is_some_and(|base| {
                let base = unwrap_parens(base);
                base.fkind() != "identifier"
                    || !text_of(base, self.code)
                        .is_some_and(|name| self.locals.arrays.contains(&name))
            }),
            _ => false,
        }
    }

    fn coarse_subscript(&self, node: Node<'_>) -> Option<AliasPlace> {
        let node = unwrap_parens(node);
        if node.fkind() != "subscript_expression" || !self.alias_access(node, 0) {
            return None;
        }
        let place = self.address(operand(node)?, 0)?;
        let array = array_storage(&place)?;
        self.locals
            .arrays
            .contains(array)
            .then(|| AliasPlace::Array {
                receiver: array.to_owned(),
                index: None,
            })
    }

    fn address(&self, node: Node<'_>, depth: usize) -> Option<String> {
        if depth == MAX_DEPTH {
            return None;
        }
        let node = unwrap_parens(node);
        let depth = depth + 1;
        match node.fkind() {
            "pointer_expression" if operator(node) == Some("&") => self
                .storage(operand(node)?, depth)
                .filter(|place| self.locals.native_address(place)),
            "cast_expression" => {
                // Representation-changing casts can change element offsets.
                // A cast that changes pointee type is outside the local model.
                None
            }
            "binary_expression" if matches!(operator(node), Some("+" | "-")) => {
                let left = node.child_by_field_name("left")?;
                let right = node.child_by_field_name("right")?;
                let address = self.address(left, depth);
                if let Some(address) = address {
                    let offset = integer_offset(right, self.code)?;
                    let offset = if operator(node) == Some("-") {
                        offset.checked_neg()?
                    } else {
                        offset
                    };
                    offset_address(address, offset)
                } else if operator(node) == Some("+") {
                    offset_address(
                        self.address(right, depth)?,
                        integer_offset(left, self.code)?,
                    )
                } else {
                    None
                }
            }
            _ => {
                let name = self.storage(node, depth)?;
                if self.locals.arrays.contains(&name) {
                    Some(format!("{name}[0]"))
                } else {
                    self.addresses
                        .get(&name)
                        .filter(|place| self.locals.live(place, node.start_byte()))
                        .cloned()
                }
            }
        }
    }
}

fn subscript_index(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("index").or_else(|| {
        let indices = node.child_by_field_name("indices")?;
        let mut children = named(indices);
        let first = children.next()?;
        children.next().is_none().then_some(first)
    })
}

fn effect_offset(place: String, offset: Option<i64>) -> String {
    if let Some(exact) = offset.and_then(|offset| offset_address(place.clone(), offset)) {
        return exact;
    }
    array_storage(&place).unwrap_or(&place).to_owned()
}

fn integer_offset(node: Node<'_>, code: &[u8]) -> Option<i64> {
    let node = unwrap_parens(node);
    if node.fkind() == "unary_expression"
        && operator(node) == Some("-")
        && operand(node)?.fkind() == "number_literal"
    {
        return integer_offset(operand(node)?, code)?.checked_neg();
    }
    if node.fkind() != "number_literal" {
        return None;
    }
    if let Some(index) = super::c_array_elements::c_index_literal(node, code) {
        return i64::try_from(index).ok();
    }
    let signed = text_of(node, code)?;
    signed
        .starts_with('-')
        .then(|| signed.parse().ok())
        .flatten()
}

fn offset_address(address: String, offset: i64) -> Option<String> {
    if offset == 0 {
        return Some(address);
    }
    let (base, index) = address.strip_suffix(']')?.rsplit_once('[')?;
    let index = index.parse::<i64>().ok()?.checked_add(offset)?;
    (index >= 0).then(|| format!("{base}[{index}]"))
}

fn may_write_through(node: Node<'_>, depth: usize) -> bool {
    if depth == MAX_DEPTH {
        return true;
    }
    let node = unwrap_parens(node);
    match node.fkind() {
        "pointer_expression" if operator(node) == Some("*") => true,
        "subscript_expression" => true,
        "field_expression" => {
            operator(node) == Some("->")
                || operand(node).is_some_and(|base| may_write_through(base, depth + 1))
        }
        _ => false,
    }
}

struct Assignment<'a> {
    target: Node<'a>,
    value: Option<Node<'a>>,
    op: &'static str,
    reference_binding: bool,
}

fn assignment<'a>(mut node: Node<'a>, define: Option<&str>, code: &[u8]) -> Option<Assignment<'a>> {
    if node.fkind() == "expression_statement" {
        node = named(node).next()?;
    }
    node = unwrap_parens(node);
    if node.fkind() == "declaration" {
        let mut cursor = node.walk();
        node = node
            .children_by_field_name("declarator", &mut cursor)
            .find(|&decl| {
                declarator(decl)
                    .map(|(name, _)| name)
                    .and_then(|n| text_of(n, code))
                    .as_deref()
                    == define
            })?;
    }
    match node.fkind() {
        "init_declarator" => Some(Assignment {
            target: declarator(node)?.0,
            value: node.child_by_field_name("value"),
            op: "=",
            reference_binding: declarator(node)?.1 == "reference_declarator",
        }),
        "assignment_expression" => Some(Assignment {
            target: node.child_by_field_name("left")?,
            value: node.child_by_field_name("right"),
            op: operator(node)?,
            reference_binding: false,
        }),
        "update_expression" => Some(Assignment {
            target: operand(node)?,
            value: None,
            op: operator(node)?,
            reference_binding: false,
        }),
        _ => None,
    }
}

fn exact_node(node: Node<'_>, (start, end): (usize, usize)) -> Option<Node<'_>> {
    let candidate = node.named_descendant_for_byte_range(start, end)?;
    (candidate.byte_range() == (start..end)).then_some(candidate)
}

fn call_node<'a>(node: Node<'a>, info: &NodeInfo) -> Option<Node<'a>> {
    if let Some(span) = info.call.callee_span {
        let mut candidate = node.named_descendant_for_byte_range(span.0, span.1);
        for _ in 0..MAX_DEPTH {
            let n = candidate?;
            if n.fkind() == "call_expression" {
                return Some(n);
            }
            if n == node {
                break;
            }
            candidate = n.parent();
        }
    }
    let node = if node.fkind() == "expression_statement" {
        named(node).next()?
    } else {
        node
    };
    (node.fkind() == "call_expression").then_some(node)
}

fn passed_addresses(node: Node<'_>, resolver: &Resolver<'_>, depth: usize, places: &mut Places) {
    if depth == MAX_DEPTH || is_c_unevaluated_operand(node, resolver.code) {
        return;
    }
    let node = unwrap_parens(node);
    places.extend(resolver.possible_address(node, 0));
    for value in resolver.possible_storage(node, 0) {
        // A by-value record does not expose its local fields for rebinding,
        // but copied pointers still let the callee reach their pointees.
        places.extend(
            resolver
                .possible
                .iter()
                .filter(|(name, _)| in_storage(name, &value))
                .flat_map(|(_, targets)| targets.iter().cloned()),
        );
    }
    match node.fkind() {
        "cast_expression" => {
            if let Some(value) = node.child_by_field_name("value") {
                passed_addresses(value, resolver, depth + 1, places);
            }
        }
        "conditional_expression"
        | "binary_expression"
        | "comma_expression"
        | "initializer_list"
        | "argument_list"
        | "compound_literal_expression"
        | "new_expression" => {
            for child in named(node) {
                passed_addresses(child, resolver, depth + 1, places);
            }
        }
        "lambda_expression" => {
            if let Some(captures) = node.child_by_field_name("captures") {
                // Use all live pointer targets for a capture default. The
                // lambda body can call code that reads any captured copy.
                let first = named(captures).next();
                if first.is_some_and(|capture| capture.fkind() == "lambda_default_capture") {
                    places.extend(
                        resolver
                            .possible
                            .iter()
                            .filter(|(name, _)| resolver.locals.live(name, node.start_byte()))
                            .flat_map(|(_, targets)| targets.iter().cloned()),
                    );
                }
                for capture in named(captures) {
                    let value = capture.child_by_field_name("right").unwrap_or(capture);
                    passed_addresses(value, resolver, depth + 1, places);
                }
            }
        }
        _ => {}
    }
}

fn pass_addresses(node: Node<'_>, resolver: &Resolver<'_>, state: &mut State) {
    let mut places = Places::new();
    passed_addresses(node, resolver, 0, &mut places);
    state.escape(places);
}

fn invalidate_escaped(state: &mut State) {
    state
        .addresses
        .retain(|name, _| !state.escaped.iter().any(|place| in_storage(name, place)));
}

fn invalidate_call(call: Node<'_>, resolver: &Resolver<'_>, state: &mut State) {
    if call.fkind() == "new_expression" {
        let mut places = Places::new();
        passed_addresses(call, resolver, 0, &mut places);
        state.defer(places);
        invalidate_escaped(state);
        return;
    }
    if let Some(args) = call.child_by_field_name("arguments") {
        for arg in named(args) {
            pass_addresses(arg, resolver, state);
            if resolver.locals.cpp {
                // An unresolved call may take a native lvalue by mutable reference.
                state.escape(resolver.possible_storage(arg, 0));
            }
        }
    }
    if resolver.locals.cpp
        && let Some(member) = call.child_by_field_name("function").map(unwrap_parens)
        && member.fkind() == "field_expression"
        && let Some(receiver) = operand(member)
    {
        if operator(member) == Some("->") {
            pass_addresses(receiver, resolver, state);
        } else {
            state.escape(resolver.possible_storage(receiver, 0));
        }
    }
    invalidate_escaped(state);
}

enum WriteScope {
    Storage(String),
    Unknown,
}

impl WriteScope {
    fn invalidate(self, state: &mut State) {
        match self {
            Self::Storage(place) => state.invalidate_write(&place),
            // A cast or an unknown pointer can reach storage beyond the
            // currently modeled points-to set.
            Self::Unknown => state.addresses.clear(),
        }
    }
}

fn write_scope(target: Node<'_>, resolver: &Resolver<'_>) -> Option<WriteScope> {
    let target = unwrap_parens(target);
    if let Some(place) = resolver.storage(target, 0) {
        return Some(WriteScope::Storage(place));
    }
    if target.fkind() == "subscript_expression"
        && let Some(base) = operand(target).and_then(|base| resolver.address(base, 0))
        && let Some(array) = array_storage(&base)
    {
        return Some(WriteScope::Storage(array.to_owned()));
    }
    if may_write_through(target, 0)
        || (target.fkind() == "identifier"
            && text_of(target, resolver.code)
                .is_some_and(|name| resolver.locals.references.contains(&name)))
    {
        return Some(WriteScope::Unknown);
    }
    None
}

fn transfer(info: &NodeInfo, node: Node<'_>, locals: &Locals, input: &State, code: &[u8]) -> State {
    let resolver = Resolver {
        code,
        locals,
        addresses: &input.addresses,
        possible: &input.possible,
    };
    let mut result = input.clone();
    let assign = assignment(node, info.taint.defines.as_deref(), code);
    // Evaluate nested effects before establishing the new pointer fact.
    invalidate_nested_writes(
        node,
        assign.as_ref().map(|assign| assign.target),
        &resolver,
        &mut result,
    );
    if let Some(assign) = &assign {
        let resolver = Resolver {
            addresses: &result.addresses,
            possible: &result.possible,
            ..resolver
        };
        if assign.reference_binding {
            let places = assign
                .value
                .map_or_else(Places::new, |value| resolver.possible_storage(value, 0));
            if places.is_empty() {
                result.addresses.clear();
            } else {
                result.escape(places);
                invalidate_escaped(&mut result);
            }
        } else if let Some(target) = resolver.storage(assign.target, 0) {
            let shift = match (assign.op, assign.value) {
                ("+=", Some(value)) => integer_offset(value, code),
                ("-=", Some(value)) => integer_offset(value, code).and_then(i64::checked_neg),
                ("++", _) => Some(1),
                ("--", _) => Some(-1),
                _ => None,
            };
            let (address, possible) = match (assign.op, assign.value) {
                ("=", Some(value)) => (
                    resolver.address(value, 0),
                    resolver.possible_address(value, 0),
                ),
                ("+=" | "-=" | "++" | "--", _) => (
                    shift.and_then(|offset| {
                        offset_address(resolver.address(assign.target, 0)?, offset)
                    }),
                    resolver
                        .possible_address(assign.target, 0)
                        .into_iter()
                        .map(|place| effect_offset(place, shift))
                        .collect(),
                ),
                _ => (None, Places::new()),
            };
            let native = locals.stores_native_pointer(
                &target,
                assign.target.start_byte(),
                &result.addresses,
            );
            let certified = native && locals.certified_layout(&target);
            let defer = assign.value.is_some_and(|value| {
                locals.cpp && unwrap_parens(value).fkind() == "lambda_expression"
            }) || (locals.may_own_cpp_effects(&target)
                && (!native || address.is_none()));
            let mut escaped = Places::new();
            if let Some(value) = assign.value {
                let may_copy_fields = resolver.possible_storage(value, 0).iter().any(|source| {
                    resolver
                        .possible
                        .keys()
                        .any(|name| name != source && in_storage(name, source))
                });
                if defer
                    || !native
                    || result
                        .escaped
                        .iter()
                        .any(|place| in_storage(&target, place))
                    || (assign.op == "=" && (possible.is_empty() || may_copy_fields))
                {
                    passed_addresses(value, &resolver, 0, &mut escaped);
                }
            }
            if defer {
                result.defer(escaped);
            } else {
                result.escape(escaped);
            }
            result.set_address(target, address.filter(|_| certified), possible);
        } else {
            let scope = write_scope(assign.target, &resolver);
            let destinations = resolver.possible_storage(assign.target, 0);
            let mut escaped = Places::new();
            let mut written = Places::new();
            if let Some(value) = assign.value {
                passed_addresses(value, &resolver, 0, &mut escaped);
                written = resolver.possible_address(value, 0);
            }
            if let Some(scope) = scope {
                scope.invalidate(&mut result);
            }
            for destination in destinations {
                result.remember_possible(destination, written.clone());
            }
            result.escape(escaped);
        }
    } else if let Some(name) = &info.taint.defines {
        // Injected or wrapped definitions without a syntax-level assignment
        // do not establish a local address.
        result.invalidate_write(name);
    }
    if locals.cpp {
        // A reachable slot can be rebound by an implicit C++ call.
        // Its pointees can still have valid independent address aliases.
        invalidate_escaped(&mut result);
    }
    if result.addresses.len() > MAX_FACTS {
        result.addresses.clear();
    }
    result
}

enum NestedEffect<'tree> {
    Call(Node<'tree>),
    Write {
        target: Node<'tree>,
        value: Option<Node<'tree>>,
    },
}

fn nested_effects<'tree>(
    node: Node<'tree>,
    primary_target: Option<Node<'tree>>,
    code: &[u8],
) -> impl Iterator<Item = NestedEffect<'tree>> {
    let mut pending = vec![node];
    std::iter::from_fn(move || {
        while let Some(node) = pending.pop() {
            if node.fkind() == "lambda_expression" {
                // Init-capture expressions run when the lambda is created.
                if let Some(captures) = node.child_by_field_name("captures") {
                    pending.extend(
                        named(captures).filter_map(|capture| capture.child_by_field_name("right")),
                    );
                }
                continue;
            }
            if (node.fkind() == "compound_statement"
                && node
                    .parent()
                    .is_none_or(|parent| parent.fkind() != "parenthesized_expression"))
                || is_c_unevaluated_operand(node, code)
            {
                continue;
            }
            if matches!(
                node.fkind(),
                "if_statement"
                    | "switch_statement"
                    | "while_statement"
                    | "do_statement"
                    | "for_statement"
                    | "for_range_loop"
            ) {
                pending.extend(node.child_by_field_name("condition"));
                continue;
            }
            pending.extend(named(node));
            let (target, value) = match node.fkind() {
                "call_expression" | "new_expression" => return Some(NestedEffect::Call(node)),
                "assignment_expression" => (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ),
                "update_expression" => (operand(node), None),
                _ => continue,
            };
            if let Some(target) = target.filter(|target| Some(*target) != primary_target) {
                return Some(NestedEffect::Write { target, value });
            }
        }
        None
    })
}

fn invalidate_nested_writes(
    node: Node<'_>,
    primary_target: Option<Node<'_>>,
    resolver: &Resolver<'_>,
    state: &mut State,
) {
    let mut effects = 0;
    let mut may_write_indirectly = false;
    for effect in nested_effects(node, primary_target, resolver.code) {
        effects += 1;
        match effect {
            NestedEffect::Call(call) => {
                invalidate_call(call, resolver, state);
                may_write_indirectly = true;
            }
            NestedEffect::Write { target, value } => {
                if let Some(value) = value {
                    pass_addresses(value, resolver, state);
                }
                if let Some(scope) = write_scope(target, resolver) {
                    scope.invalidate(state);
                }
                may_write_indirectly |= may_write_through(target, 0);
            }
        }
    }
    // Every nested effect is resolved with the incoming facts. If one can
    // change the destination of another, those per-effect kills cannot
    // establish a surviving must-alias.
    if effects > 1 && may_write_indirectly {
        state.addresses.clear();
    }
}

fn direct_result_call<'tree>(
    node: Node<'tree>,
    assign: Option<&Assignment<'tree>>,
) -> Option<Node<'tree>> {
    let expression = match assign {
        Some(assign) => assign.value?,
        None if matches!(node.fkind(), "expression_statement" | "return_statement") => {
            named(node).next()?
        }
        None => node,
    };
    let expression = unwrap_parens(expression);
    (expression.fkind() == "call_expression").then_some(expression)
}

fn reads_are_stable(node: Node<'_>, assign: Option<&Assignment<'_>>, code: &[u8]) -> bool {
    // The outer call happens after its arguments have been evaluated.
    // Nested calls and writes can change a pointer or the value it names
    // between two operands represented by the same CFG node.
    let result_call = direct_result_call(node, assign);
    !nested_effects(node, assign.map(|assign| assign.target), code).any(|effect| match effect {
        NestedEffect::Call(call) => Some(call) != result_call,
        NestedEffect::Write { .. } => true,
    })
}

#[derive(Default)]
struct Reads {
    replaced: BTreeMap<String, BTreeSet<String>>,
    kept: BTreeSet<String>,
    accesses: Vec<(Range<usize>, AliasPlace)>,
}

impl Reads {
    fn collect(&mut self, node: Node<'_>, resolver: &Resolver<'_>, depth: usize) {
        if depth == MAX_DEPTH || is_c_unevaluated_operand(node, resolver.code) {
            return;
        }
        let node = unwrap_parens(node);
        if matches!(node.fkind(), "lambda_expression" | "compound_statement") {
            return;
        }
        if resolver.alias_access(node, 0)
            && let Some(place) = resolver.storage(node, 0)
        {
            let mut ids = Vec::new();
            let mut paths = Vec::new();
            collect_idents_with_paths(node, resolver.code, &mut ids, &mut paths);
            for name in ids.into_iter().chain(paths) {
                self.replaced.entry(name).or_default().insert(place.clone());
            }
            self.accesses
                .push((node.byte_range(), AliasPlace::from_storage(&place)));
            return;
        }
        if let Some(place) = resolver.coarse_subscript(node) {
            self.accesses.push((node.byte_range(), place));
            // A coarse location is an array-model hint; keep the original
            // operands until the heap read is lowered.
        }
        if matches!(node.fkind(), "identifier" | "field_identifier")
            && let Some(name) = text_of(node, resolver.code)
        {
            self.kept.insert(name);
        }
        // Taking a field's address evaluates the pointer but does not load the field.
        if node.fkind() == "pointer_expression" && operator(node) == Some("&") {
            let mut ids = Vec::new();
            let mut paths = Vec::new();
            collect_idents_with_paths(node, resolver.code, &mut ids, &mut paths);
            self.kept.extend(ids);
            self.kept.extend(paths);
            return;
        }
        for child in named(node) {
            self.collect(child, resolver, depth + 1);
        }
    }

    fn apply(&self, uses: &mut Vec<String>) {
        let resolved: BTreeSet<_> = uses
            .iter()
            .filter_map(|name| self.replaced.get(name))
            .flatten()
            .collect();
        if resolved.is_empty() {
            return;
        }
        uses.retain(|name| !self.replaced.contains_key(name) || self.kept.contains(name));
        for place in resolved {
            if !uses.contains(place) {
                uses.push(place.clone());
            }
        }
    }
}

fn store_target(
    assign: &Assignment<'_>,
    resolver: &Resolver<'_>,
    state: &State,
) -> Option<(AliasPlace, Option<String>)> {
    if nested_effects(assign.target, None, resolver.code)
        .next()
        .is_some()
    {
        return None;
    }
    let exact = resolver.storage(assign.target, 0);
    let place = exact
        .as_deref()
        .map(AliasPlace::from_storage)
        .or_else(|| resolver.coarse_subscript(assign.target))?;
    if let Some(value) = assign.value {
        // The right-hand side may rebind the pointer before the store.
        // Require the same destination on both sides of its evaluation.
        let mut afterward = state.clone();
        invalidate_nested_writes(value, None, resolver, &mut afterward);
        let afterward = Resolver {
            addresses: &afterward.addresses,
            ..*resolver
        };
        let destination = afterward.storage(assign.target, 0);
        let after = destination
            .as_deref()
            .map(AliasPlace::from_storage)
            .or_else(|| afterward.coarse_subscript(assign.target));
        if after.as_ref() != Some(&place) {
            return None;
        }
    }
    Some((place, exact))
}

fn rewrite(info: &mut NodeInfo, node: Node<'_>, resolver: &Resolver<'_>, state: &State) {
    if matches!(info.kind, StmtKind::Entry | StmtKind::Exit) {
        return;
    }
    let mut reads = Reads::default();
    let mut accesses = AliasAccesses::default();
    let index_set = info.call.callee.as_deref() == Some("__index_set__");
    let assign = assignment(node, info.taint.defines.as_deref(), resolver.code);
    let stable_reads = reads_are_stable(node, assign.as_ref(), resolver.code);
    if let Some(assign) = assign {
        if (!info.rmw_assign || stable_reads)
            && resolver.alias_access(assign.target, 0)
            && let Some((place, exact)) = store_target(&assign, resolver, state)
        {
            if info.rmw_assign
                && let Some(target) = &exact
            {
                let mut target_reads = Reads::default();
                target_reads.collect(assign.target, resolver, 0);
                target_reads.apply(&mut info.taint.uses);
                if let Some(pos) = info.taint.uses.iter().position(|name| name == target) {
                    info.taint.uses.swap(0, pos);
                }
            }
            accesses.store = Some((unwrap_parens(assign.target).byte_range(), place));
            if !index_set && exact.is_some() {
                info.taint.defines = exact;
            }
        }
        if stable_reads && let Some(value) = assign.value {
            reads.collect(value, resolver, 0);
        }
    } else if stable_reads {
        reads.collect(node, resolver, 0);
    }
    if index_set {
        if let Some(value_uses) = info.call.arg_uses.get_mut(1) {
            reads.apply(value_uses);
        }
    } else {
        reads.apply(&mut info.taint.uses);
    }
    if stable_reads
        && let Some(call) = call_node(node, info)
        && let Some(args) = call.child_by_field_name("arguments")
    {
        for (arg, uses) in named(args).zip(&mut info.call.arg_uses) {
            let mut arg_reads = Reads::default();
            arg_reads.collect(arg, resolver, 0);
            arg_reads.apply(uses);
        }
    }
    if let Some(uses) = &mut info.call.sink_reaching_uses {
        reads.apply(uses);
    }
    reads.apply(&mut info.call.whole_command_names);
    if let Some(cond) = &mut info.cond_call {
        for uses in &mut cond.arg_uses {
            reads.apply(uses);
        }
    }
    if info.kind == StmtKind::Return {
        reads.apply(&mut info.returned_idents);
    }
    accesses.loads = reads.accesses;
    if accesses.store.is_some() || !accesses.loads.is_empty() {
        info.c_data_pointer_accesses = Some(Box::new(accesses));
    }
}

fn mark_whole_record_writes(
    graph: &mut Cfg,
    nodes: &[Option<Node<'_>>],
    locals: &Locals,
    code: &[u8],
) {
    if locals.fields.is_empty() {
        return;
    }
    let mut used_fields: BTreeMap<String, Places> = BTreeMap::new();
    for info in graph.node_weights() {
        for name in info
            .taint
            .uses
            .iter()
            .chain(info.taint.defines.iter())
            .chain(info.call.arg_uses.iter().flatten())
        {
            if let Some((owner, field)) = name.split_once('.')
                && locals
                    .exact_fields(owner)
                    .is_some_and(|fields| fields.contains(field))
            {
                used_fields
                    .entry(owner.to_owned())
                    .or_default()
                    .insert(name.clone());
            }
        }
    }
    for index in graph.node_indices().collect::<Vec<_>>() {
        let info = &mut graph[index];
        if let Some(name) = info.taint.defines.as_deref()
            && let Some(fields) = used_fields.get(name)
            && let Some(node) = nodes[index.index()]
            && let Some(assign) = assignment(node, Some(name), code)
            && assign.op == "="
            && assign.value.is_some()
            && info.taint.extra_defines.is_empty()
        {
            info.taint.extra_defines.extend(fields.iter().cloned());
            info.c_record_field_definitions = true;
        }
    }
}

pub(super) fn resolve(
    graph: &mut Cfg,
    entry: NodeIndex,
    function: Node<'_>,
    lang: &str,
    code: &[u8],
) {
    let body = function.child_by_field_name("body").unwrap_or(function);
    let Some(text) = code.get(body.byte_range()) else {
        return;
    };
    if (!text.contains(&b'&') && !text.contains(&b'['))
        || (!text.contains(&b'*') && !text.windows(2).any(|pair| pair == b"->"))
        || !crate::pointer::is_enabled()
        || !super::c_function_pointers::has_structured_local_flow(function, lang, code)
    {
        return;
    }
    let mut locals = Locals::collect(function, code, lang == "cpp");
    if lang == "c" && (text.contains(&b'.') || text.windows(2).any(|pair| pair == b"->")) {
        locals.collect_struct_fields(function, code);
    }
    let nodes: Vec<_> = graph
        .node_weights()
        .map(|info| exact_node(body, info.ast.span))
        .collect();
    let mut inputs: Vec<Option<State>> = vec![None; graph.node_count()];
    let mut pending = VecDeque::from([entry]);
    let mut queued = vec![false; graph.node_count()];
    inputs[entry.index()] = Some(State::default());
    let mut budget = graph.node_count().saturating_mul(16);
    while let Some(index) = pending.pop_front() {
        queued[index.index()] = false;
        let Some(input) = &inputs[index.index()] else {
            continue;
        };
        let output = nodes[index.index()].map_or_else(
            || input.clone(),
            |node| transfer(&graph[index], node, &locals, input, code),
        );
        if budget == 0 || !output.within_limits() {
            return;
        }
        budget -= 1;
        for next in graph.neighbors(index) {
            let changed = match &mut inputs[next.index()] {
                Some(existing) => existing.merge(&output),
                slot @ None => {
                    *slot = Some(output.clone());
                    true
                }
            };
            if changed
                && inputs[next.index()]
                    .as_ref()
                    .is_some_and(|state| !state.within_limits())
            {
                return;
            }
            if changed && !queued[next.index()] {
                pending.push_back(next);
                queued[next.index()] = true;
            }
        }
    }
    for i in graph.node_indices().collect::<Vec<_>>() {
        if let (Some(node), Some(state)) = (nodes[i.index()], &inputs[i.index()]) {
            rewrite(
                &mut graph[i],
                node,
                &Resolver {
                    code,
                    locals: &locals,
                    addresses: &state.addresses,
                    possible: &state.possible,
                },
                state,
            );
        }
    }
    mark_whole_record_writes(graph, &nodes, &locals, code);
}
