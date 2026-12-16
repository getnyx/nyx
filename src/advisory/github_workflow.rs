//! Static security review of GitHub Actions workflows.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::Marker;

use super::{Confidence, Diag, diagnostic};

pub(super) const WRITE_ALL: &str = "github.actions.write_all";
pub(super) const MUTABLE_REFERENCE: &str = "github.actions.mutable_reference";
pub(super) const UNTRUSTED_SCRIPT: &str = "github.actions.untrusted_script";
pub(super) const UNTRUSTED_CHECKOUT: &str = "github.actions.untrusted_checkout";

pub(crate) fn is_workflow(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| matches!(ext.to_str(), Some("yml" | "yaml")))
        && path.parent().is_some_and(is_workflow_directory)
}

pub(crate) fn is_workflow_directory(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == "workflows")
        && path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == ".github")
}

pub(crate) fn is_lockfile(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == "actions.lock")
        && path.parent().is_some_and(is_workflow_directory)
}

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    let Some(root) = std::str::from_utf8(bytes).ok().and_then(document) else {
        return Vec::new();
    };
    let (Some(events), Some(jobs)) = (root.get("on"), root.get("jobs").and_then(Node::fields))
    else {
        return Vec::new();
    };
    let privileged = ["pull_request_target", "workflow_run"]
        .iter()
        .any(|event| triggers(events, event));
    let mut findings = Vec::new();
    check_permissions(path, &root, "workflow", &mut findings);
    for (name, job) in jobs {
        let site = format!("job/{name}");
        check_permissions(path, job, &site, &mut findings);
        check_reference(path, job, &site, true, &mut findings);

        for (index, step) in job
            .get("steps")
            .into_iter()
            .flat_map(Node::items)
            .enumerate()
        {
            let step_id = step.get("id").and_then(Node::text);
            let site = match step_id {
                Some(id) => format!("{site}/step/id/{id}"),
                None => format!("{site}/step/position/{index}"),
            };
            check_reference(path, step, &site, false, &mut findings);
            if let Some(run) = step.get("run")
                && run
                    .text()
                    .is_some_and(|script| has_context(script, untrusted_text))
            {
                let mut hit = finding(
                    path,
                    run,
                    UNTRUSTED_SCRIPT,
                    &site,
                    "This shell step interpolates data controlled by the workflow event.",
                );
                hit.labels.push(("Review".into(),
                    "Pass the expression through a step environment variable and reference the quoted variable inside the script.".into()));
                findings.push(hit);
            }
            if privileged
                && step
                    .get("uses")
                    .and_then(Node::text)
                    .is_some_and(is_checkout)
                && let Some(options) = step.get("with")
            {
                // Checkout defaults to a trusted ref for these events. Flag an
                // explicit PR ref/SHA or upstream-run head selected by the job.
                let checkout = options
                    .get("ref")
                    .filter(|value| {
                        value.text().is_some_and(|text| {
                            has_context(text, untrusted_ref) || text.starts_with("refs/pull/")
                        })
                    })
                    .or_else(|| {
                        options.get("repository").filter(|value| {
                            value
                                .text()
                                .is_some_and(|text| has_context(text, untrusted_repository))
                        })
                    });
                if let Some(value) = checkout {
                    let mut hit = finding(
                        path,
                        value,
                        UNTRUSTED_CHECKOUT,
                        &site,
                        "This privileged workflow can check out code from an untrusted repository or revision.",
                    );
                    hit.labels.push(("Review".into(),
                        "Check out the trusted base revision. Run work on untrusted PR code in a separate workflow with read-only permissions and no secrets.".into()));
                    findings.push(hit);
                }
            }
        }
    }
    findings
}

fn triggers(on: &Node, event: &str) -> bool {
    on.text() == Some(event)
        || on.get(event).is_some()
        || on.items().iter().any(|item| item.text() == Some(event))
}

fn check_permissions(path: &Path, body: &Node, site: &str, findings: &mut Vec<Diag>) {
    if let Some(permissions) = body.get("permissions")
        && permissions.text() == Some("write-all")
    {
        let mut hit = finding(
            path,
            permissions,
            WRITE_ALL,
            site,
            "GitHub grants write access to every supported token scope here.",
        );
        hit.labels.push(("Review".into(),
            "List only the permissions the workflow or job needs. Grant write access only to scopes used for a write operation.".into()));
        findings.push(hit);
    }
}

fn check_reference(path: &Path, body: &Node, site: &str, reusable: bool, findings: &mut Vec<Diag>) {
    let Some(uses) = body.get("uses") else { return };
    let Some(reference) = uses.text() else { return };
    if !reusable && let Some(image) = reference.strip_prefix("docker://") {
        if !image.is_empty()
            && !image.contains(char::is_whitespace)
            && !image.rsplit_once("@sha256:").is_some_and(|(name, digest)| {
                !name.is_empty()
                    && digest.len() == 64
                    && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        {
            let mut hit = finding(
                path,
                uses,
                MUTABLE_REFERENCE,
                site,
                "This Docker image action uses a mutable image reference.",
            );
            hit.labels.push((
                "Review".into(),
                "Pin the action image to a verified SHA-256 digest.".into(),
            ));
            findings.push(hit);
        }
        return;
    }
    let Some((source, revision)) = reference.split_once('@') else {
        return;
    };
    if !remote_action(source)
        || revision.is_empty()
        || revision.contains(char::is_whitespace)
        || commit_sha(revision)
    {
        return;
    }
    let message = if reusable {
        "This reusable workflow uses a mutable reference."
    } else {
        "This external action uses a mutable reference."
    };
    let mut hit = finding(path, uses, MUTABLE_REFERENCE, site, message);
    if !reusable {
        hit.labels
            .push(("Action reference".into(), reference.into()));
    }
    let review = if reusable {
        "Pin the reusable workflow to a verified full commit SHA."
    } else {
        "Pin the action to a verified full commit SHA or cover this reference with a workflow dependency lockfile."
    };
    hit.labels.push(("Review".into(), review.into()));
    findings.push(hit);
}

fn remote_action(source: &str) -> bool {
    let mut parts = source.split('/');
    source.contains('/')
        && parts.all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        })
}

fn commit_sha(revision: &str) -> bool {
    revision.len() == 40 && revision.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_checkout(reference: &str) -> bool {
    reference
        .split_once('@')
        .is_some_and(|(action, _)| action.eq_ignore_ascii_case("actions/checkout"))
}

fn finding(path: &Path, value: &Node, id: &str, site: &str, message: &str) -> Diag {
    let mut hit = diagnostic(
        path,
        value.at.line(),
        value.at.col() + 1,
        id,
        Confidence::High,
        message,
    );
    hit.finding_id = site.to_owned();
    hit
}

pub(super) fn apply_dependency_locks(findings: &mut Vec<Diag>, files: &[PathBuf]) {
    if !findings.iter().any(|hit| hit.id == MUTABLE_REFERENCE) {
        return;
    }
    let locks: HashMap<_, _> = files
        .iter()
        .filter(|path| is_lockfile(path))
        .filter_map(|path| Some((path.parent()?, LockedWorkflows::load(path)?)))
        .collect();
    findings.retain(|hit| {
        if hit.id != MUTABLE_REFERENCE {
            return true;
        }
        let workflow = Path::new(&hit.path);
        let covered = workflow
            .parent()
            .and_then(|parent| locks.get(parent))
            .is_some_and(|lock| lock.covers(workflow, hit));
        !covered
    });
}

struct LockedWorkflows {
    actions: HashSet<String>,
    workflows: BTreeMap<String, HashSet<String>>,
}

impl LockedWorkflows {
    fn load(path: &Path) -> Option<Self> {
        const LIMIT: u64 = 4 * 1024 * 1024;
        let mut bytes = Vec::new();
        File::open(path)
            .ok()?
            .take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 > LIMIT {
            return None;
        }
        let root = document(std::str::from_utf8(&bytes).ok()?)?;
        if root.get("version")?.text()? != "v0.0.3" {
            return None;
        }
        let actions = root
            .get("dependencies")?
            .fields()?
            .iter()
            .filter_map(|(reference, record)| {
                let revision = reference.split_once('@')?.1;
                let sha = record.get("commit")?.text()?.strip_prefix("sha1-")?;
                (commit_sha(sha)
                    && record.get("ref")?.text()? == revision
                    && record.get("owner_id")?.text()?.parse::<u64>().ok()? > 0
                    && record.get("repo_id")?.text()?.parse::<u64>().ok()? > 0)
                    .then(|| reference.clone())
            })
            .collect();
        let workflows = root
            .get("workflows")?
            .fields()?
            .iter()
            .map(|(path, list)| {
                let actions = list
                    .items()
                    .iter()
                    .filter_map(Node::text)
                    .map(str::to_owned)
                    .collect();
                (path.clone(), actions)
            })
            .collect();
        Some(Self { actions, workflows })
    }

    fn covers(&self, workflow: &Path, hit: &Diag) -> bool {
        let Some(name) = workflow.file_name().and_then(|name| name.to_str()) else {
            return false;
        };
        let Some((_, reference)) = hit
            .labels
            .iter()
            .find(|(label, _)| label == "Action reference")
        else {
            return false;
        };
        self.actions.contains(reference)
            && self
                .workflows
                .get(&format!(".github/workflows/{name}"))
                .is_some_and(|actions| actions.contains(reference))
    }
}

fn untrusted_text(path: &[String]) -> bool {
    let parts: Vec<_> = path.iter().map(String::as_str).collect();
    matches!(
        parts.as_slice(),
        ["head_ref", ..]
            | ["event", "pull_request", "title" | "body", ..]
            | ["event", "pull_request", "head", "ref" | "label", ..]
            | ["event", "issue" | "discussion", "title" | "body", ..]
            | ["event", "comment" | "review" | "review_comment", "body", ..]
            | ["event", "head_commit", "message", ..]
            | [
                "event",
                "head_commit",
                "author" | "committer",
                "name" | "email",
                ..
            ]
            | ["event", "commits", "*", "message", ..]
            | ["event", "workflow_run", "head_branch" | "display_title", ..]
            | ["event", "workflow_run", "head_commit", "message", ..]
            | [
                "event",
                "workflow_run",
                "head_commit",
                "author" | "committer",
                "name" | "email",
                ..
            ]
    )
}

fn untrusted_ref(path: &[String]) -> bool {
    let parts: Vec<_> = path.iter().map(String::as_str).collect();
    matches!(
        parts.as_slice(),
        ["head_ref", ..]
            | ["event", "pull_request", "head", ..]
            | ["event", "workflow_run", "head_branch" | "head_sha", ..]
    )
}

fn untrusted_repository(path: &[String]) -> bool {
    let parts: Vec<_> = path.iter().map(String::as_str).collect();
    matches!(
        parts.as_slice(),
        ["event", "pull_request", "head", "repo", ..]
            | ["event", "workflow_run", "head_repository", ..]
    )
}

fn has_context(mut text: &str, matches: fn(&[String]) -> bool) -> bool {
    while let Some((_, expression)) = text.split_once("${{") {
        let mut end = expression;
        // Skip expression string literals when looking for the closing braces.
        while !end.is_empty() && !end.starts_with("}}") {
            if end.starts_with('\'') {
                end = quoted(end).map_or("", |(_, rest)| rest);
            } else {
                end = &end[end.chars().next().unwrap().len_utf8()..];
            }
        }
        let Some(tail) = end.strip_prefix("}}") else {
            return false;
        };
        let mut value = expression[..expression.len() - end.len()].trim();
        while let Some(inner) = value
            .strip_prefix('(')
            .and_then(|part| part.strip_suffix(')'))
        {
            value = inner.trim();
        }
        if let Some((root, rest)) = identifier(value)
            && root.eq_ignore_ascii_case("github")
        {
            let mut rest = rest;
            let mut keys = Vec::new();
            while let Some((key, next)) = context_property(rest) {
                keys.push(key.to_ascii_lowercase());
                rest = next;
            }
            // Comparison and predicate results are not the original text.
            if rest.trim().is_empty() && matches(&keys) {
                return true;
            }
        }
        text = tail;
    }
    false
}

fn context_property(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    if let Some(tail) = text.strip_prefix('.') {
        let tail = tail.trim_start();
        return tail
            .strip_prefix('*')
            .map(|rest| ("*", rest))
            .or_else(|| identifier(tail));
    }
    let bracket = text.strip_prefix('[')?.trim_start();
    if let Some((key, rest)) = quoted(bracket) {
        return Some((key, rest.trim_start().strip_prefix(']')?));
    }
    // Array indices like commits[0] designate the same data type as a filter.
    let length = bracket.bytes().take_while(u8::is_ascii_digit).count();
    (length > 0).then_some(("*", bracket[length..].trim_start().strip_prefix(']')?))
}

fn identifier(text: &str) -> Option<(&str, &str)> {
    let length = text
        .bytes()
        .take_while(|c| c.is_ascii_alphanumeric() || b"_-".contains(c))
        .count();
    (length > 0).then(|| text.split_at(length))
}

fn quoted(text: &str) -> Option<(&str, &str)> {
    let content = text.strip_prefix('\'')?;
    let mut remaining = content;
    while let Some(index) = remaining.find('\'') {
        let after = &remaining[index + 1..];
        if let Some(more) = after.strip_prefix('\'') {
            remaining = more;
        } else {
            return Some((&content[..content.len() - after.len() - 1], after));
        }
    }
    None
}

struct Node {
    at: Marker,
    data: Rc<Value>,
}

enum Value {
    Scalar(String),
    Map(BTreeMap<String, Node>),
    Sequence(Vec<Node>),
}

impl Node {
    fn text(&self) -> Option<&str> {
        if let Value::Scalar(value) = self.data.as_ref() {
            Some(value)
        } else {
            None
        }
    }

    fn fields(&self) -> Option<&BTreeMap<String, Node>> {
        if let Value::Map(fields) = self.data.as_ref() {
            Some(fields)
        } else {
            None
        }
    }

    fn get(&self, key: &str) -> Option<&Self> {
        self.fields()?.get(key)
    }

    fn items(&self) -> &[Self] {
        if let Value::Sequence(items) = self.data.as_ref() {
            items
        } else {
            &[]
        }
    }
}

fn document(source: &str) -> Option<Node> {
    let mut parser = Parser::new_from_str(source);
    if parser.next_token().ok()?.0 != Event::StreamStart
        || parser.next_token().ok()?.0 != Event::DocumentStart
    {
        return None;
    }
    let root = read_node(&mut parser, &mut HashMap::new(), 0)?;
    (parser.next_token().ok()?.0 == Event::DocumentEnd
        && parser.next_token().ok()?.0 == Event::StreamEnd)
        .then_some(root)
}

fn read_node(
    parser: &mut Parser<impl Iterator<Item = char>>,
    anchors: &mut HashMap<usize, Rc<Value>>,
    depth: usize,
) -> Option<Node> {
    if depth > 64 {
        return None;
    }
    let (event, at) = parser.next_token().ok()?;
    let (value, anchor) = match event {
        Event::Alias(anchor) => {
            return Some(Node {
                at,
                data: Rc::clone(anchors.get(&anchor)?),
            });
        }
        Event::Scalar(text, _, anchor, None) => (Value::Scalar(text), anchor),
        Event::MappingStart(anchor, None) => {
            let mut map = BTreeMap::new();
            while parser.peek().ok()?.0 != Event::MappingEnd {
                let key = read_node(parser, anchors, depth + 1)?.text()?.to_owned();
                let child = read_node(parser, anchors, depth + 1)?;
                if map.insert(key, child).is_some() {
                    return None;
                }
            }
            parser.next_token().ok()?;
            (Value::Map(map), anchor)
        }
        Event::SequenceStart(anchor, None) => {
            let mut items = Vec::new();
            while parser.peek().ok()?.0 != Event::SequenceEnd {
                items.push(read_node(parser, anchors, depth + 1)?);
            }
            parser.next_token().ok()?;
            (Value::Sequence(items), anchor)
        }
        _ => return None,
    };
    let data = Rc::new(value);
    if anchor != 0 {
        anchors.insert(anchor, Rc::clone(&data));
    }
    Some(Node { at, data })
}
