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
        let job_site = format!("job/{name}");
        check_permissions(path, job, &job_site, &mut findings);
        check_reference(
            path,
            job,
            |reference| dependency_site(&job_site, reference),
            true,
            &mut findings,
        );

        let mut occurrences = HashMap::new();
        for (index, step) in job
            .get("steps")
            .into_iter()
            .flat_map(Node::items)
            .enumerate()
        {
            let step_id = step.get("id").and_then(Node::text);
            let site = match step_id {
                Some(id) => format!("{job_site}/step/id/{id}"),
                None => format!("{job_site}/step/position/{index}"),
            };
            check_reference(
                path,
                step,
                |reference| {
                    if step_id.is_some() {
                        return dependency_site(&site, reference);
                    }
                    // Unnamed steps are distinguished by their YAML values.
                    // Only otherwise identical steps need a sequence number.
                    let digest = step.data.digest;
                    let occurrence = occurrences.entry(digest).or_insert(0);
                    let site = format!("{job_site}/step/action/{digest}/{occurrence}");
                    *occurrence += 1;
                    site
                },
                false,
                &mut findings,
            );
            if let Some(run) = step.get("run")
                && run
                    .text()
                    .is_some_and(|script| has_context(script, untrusted_text))
            {
                let mut hit = finding(
                    path,
                    step.location_of(run),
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
                        step.location_of(options.location_of(value)),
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
            body.location_of(permissions),
            WRITE_ALL,
            site,
            "GitHub grants write access to every supported token scope here.",
        );
        hit.labels.push(("Review".into(),
            "List only the permissions the workflow or job needs. Grant write access only to scopes used for a write operation.".into()));
        findings.push(hit);
    }
}

fn dependency_site(site: &str, reference: &str) -> String {
    format!("{site}/uses/{}", blake3::hash(reference.as_bytes()))
}

fn check_reference(
    path: &Path,
    body: &Node,
    site: impl FnOnce(&str) -> String,
    reusable: bool,
    findings: &mut Vec<Diag>,
) {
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
                body.location_of(uses),
                MUTABLE_REFERENCE,
                &site(reference),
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
    let mut hit = finding(
        path,
        body.location_of(uses),
        MUTABLE_REFERENCE,
        &site(reference),
        message,
    );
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
            | ["event", "pull_request", "head" | "merge_commit_sha", ..]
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
        let mut parser = ExpressionParser {
            remaining: &expression[..expression.len() - end.len()],
            matches,
        };
        if parser.read(0, 0).is_some_and(|value| value.untrusted)
            && parser.remaining.trim().is_empty()
        {
            return true;
        }
        text = tail;
    }
    false
}

struct ExpressionValue<'a> {
    untrusted: bool,
    may_be_truthy: bool,
    may_be_falsy: bool,
    context: Option<Vec<String>>,
    literal: Option<&'a str>,
}

impl ExpressionValue<'_> {
    fn unknown(untrusted: bool) -> Self {
        Self {
            untrusted,
            may_be_truthy: true,
            may_be_falsy: true,
            context: None,
            literal: None,
        }
    }

    fn constant(truthy: bool) -> Self {
        Self {
            may_be_truthy: truthy,
            may_be_falsy: !truthy,
            ..Self::unknown(false)
        }
    }
}

struct ExpressionParser<'a> {
    remaining: &'a str,
    matches: fn(&[String]) -> bool,
}

impl<'a> ExpressionParser<'a> {
    fn read(&mut self, precedence: u8, depth: usize) -> Option<ExpressionValue<'a>> {
        if depth > 64 {
            return None;
        }
        let mut left = self.term(depth)?;
        while let Some((op, priority)) = [
            ("||", 1),
            ("&&", 2),
            ("==", 3),
            ("!=", 3),
            ("<=", 4),
            (">=", 4),
            ("<", 4),
            (">", 4),
        ]
        .into_iter()
        .find(|(op, priority)| {
            *priority >= precedence && self.remaining.trim_start().starts_with(op)
        }) {
            self.eat(op);
            let right = self.read(priority + 1, depth + 1)?;
            // GitHub Actions returns an operand from logical operators. A
            // falsy left operand of && cannot carry the original text.
            left = match op {
                "||" => ExpressionValue {
                    may_be_truthy: left.may_be_truthy || right.may_be_truthy,
                    may_be_falsy: left.may_be_falsy && right.may_be_falsy,
                    ..ExpressionValue::unknown(
                        left.untrusted || (left.may_be_falsy && right.untrusted),
                    )
                },
                "&&" => ExpressionValue {
                    may_be_truthy: left.may_be_truthy && right.may_be_truthy,
                    may_be_falsy: left.may_be_falsy || right.may_be_falsy,
                    ..ExpressionValue::unknown(left.may_be_truthy && right.untrusted)
                },
                _ => ExpressionValue::unknown(false),
            };
        }
        Some(left)
    }

    fn term(&mut self, depth: usize) -> Option<ExpressionValue<'a>> {
        if depth > 64 {
            return None;
        }
        if self.eat("!") {
            let operand = self.term(depth + 1)?;
            return Some(ExpressionValue {
                may_be_truthy: operand.may_be_falsy,
                may_be_falsy: operand.may_be_truthy,
                ..ExpressionValue::unknown(false)
            });
        }

        let mut value = if self.eat("(") {
            let value = self.read(0, depth + 1)?;
            self.eat(")").then_some(value)?
        } else if let Some((literal, rest)) = quoted(self.remaining.trim_start()) {
            self.remaining = rest;
            ExpressionValue {
                literal: Some(literal),
                ..ExpressionValue::constant(!literal.is_empty())
            }
        } else if let Some((number, rest)) = number(self.remaining.trim_start()) {
            self.remaining = rest;
            ExpressionValue::constant(number != 0.0)
        } else {
            let (name, rest) = identifier(self.remaining.trim_start())?;
            self.remaining = rest;
            if self.eat("(") {
                self.function(name, depth)?
            } else {
                match name.to_ascii_lowercase().as_str() {
                    "false" | "null" => ExpressionValue::constant(false),
                    "true" => ExpressionValue::constant(true),
                    "github" => ExpressionValue {
                        context: Some(Vec::new()),
                        ..ExpressionValue::unknown(false)
                    },
                    _ => ExpressionValue::unknown(false),
                }
            }
        };

        loop {
            let key = if self.eat(".") {
                if self.eat("*") {
                    "*"
                } else {
                    let (key, rest) = identifier(self.remaining.trim_start())?;
                    self.remaining = rest;
                    key
                }
            } else if self.eat("[") {
                let index = self.read(0, depth + 1)?;
                self.eat("]").then_some(index.literal.unwrap_or("*"))?
            } else {
                break;
            };
            if let Some(keys) = &mut value.context {
                keys.push(key.to_ascii_lowercase());
                value.untrusted = (self.matches)(keys);
            }
            value.literal = None;
        }
        Some(value)
    }

    fn function(&mut self, name: &str, depth: usize) -> Option<ExpressionValue<'a>> {
        let mut args = Vec::new();
        if !self.eat(")") {
            loop {
                args.push(self.read(0, depth + 1)?);
                if self.eat(")") {
                    break;
                }
                self.eat(",").then_some(())?;
            }
        }
        let untrusted = match name.to_ascii_lowercase().as_str() {
            "format" => args.split_first().is_some_and(|(template, values)| {
                template.untrusted
                    || values.iter().enumerate().any(|(index, value)| {
                        value.untrusted
                            && template
                                .literal
                                .is_none_or(|literal| format_uses(literal, index))
                    })
            }),
            "join" | "tojson" | "fromjson" => args.iter().any(|arg| arg.untrusted),
            "case" => args
                .iter()
                .enumerate()
                .any(|(index, arg)| (index % 2 == 1 || index + 1 == args.len()) && arg.untrusted),
            // Boolean predicates and hashes do not return their arguments.
            _ => false,
        };
        Some(ExpressionValue::unknown(untrusted))
    }

    fn eat(&mut self, token: &str) -> bool {
        if let Some(rest) = self.remaining.trim_start().strip_prefix(token) {
            self.remaining = rest;
            true
        } else {
            false
        }
    }
}

fn format_uses(mut template: &str, index: usize) -> bool {
    while let Some((_, rest)) = template.split_once('{') {
        if let Some(rest) = rest.strip_prefix('{') {
            template = rest;
            continue;
        }
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if rest[..digits].parse() == Ok(index) && rest[digits..].starts_with(['}', ':']) {
            return true;
        }
        template = rest;
    }
    false
}

fn number(text: &str) -> Option<(f64, &str)> {
    if !matches!(text.as_bytes().first(), Some(b'0'..=b'9' | b'-')) {
        return None;
    }
    let length = text
        .bytes()
        .take_while(|c| c.is_ascii_alphanumeric() || b".+-".contains(c))
        .count();
    let (number, rest) = text.split_at(length);
    let value = if let Some(hex) = number.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()? as f64
    } else if let Some(octal) = number.strip_prefix("0o") {
        u64::from_str_radix(octal, 8).ok()? as f64
    } else {
        number.parse().ok()?
    };
    Some((value, rest))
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
    alias: bool,
    data: Rc<NodeData>,
}

struct NodeData {
    value: Value,
    digest: blake3::Hash,
}

enum Value {
    Scalar(String),
    Map(BTreeMap<String, Node>),
    Sequence(Vec<Node>),
}

impl Node {
    fn location_of<'a>(&'a self, child: &'a Self) -> &'a Self {
        if self.alias { self } else { child }
    }

    fn text(&self) -> Option<&str> {
        if let Value::Scalar(value) = &self.data.value {
            Some(value)
        } else {
            None
        }
    }

    fn fields(&self) -> Option<&BTreeMap<String, Node>> {
        if let Value::Map(fields) = &self.data.value {
            Some(fields)
        } else {
            None
        }
    }

    fn get(&self, key: &str) -> Option<&Self> {
        self.fields()?.get(key)
    }

    fn items(&self) -> &[Self] {
        if let Value::Sequence(items) = &self.data.value {
            items
        } else {
            &[]
        }
    }
}

impl Value {
    fn digest(&self) -> blake3::Hash {
        let mut hash = blake3::Hasher::new();
        match self {
            Self::Scalar(text) => {
                hash.update(b"scalar\0");
                hash.update(text.as_bytes());
            }
            Self::Map(fields) => {
                hash.update(b"map\0");
                for (key, child) in fields {
                    hash.update(&(key.len() as u64).to_le_bytes());
                    hash.update(key.as_bytes());
                    hash.update(child.data.digest.as_bytes());
                }
            }
            Self::Sequence(items) => {
                hash.update(b"sequence\0");
                for child in items {
                    hash.update(child.data.digest.as_bytes());
                }
            }
        }
        hash.finalize()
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
    anchors: &mut HashMap<usize, Rc<NodeData>>,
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
                alias: true,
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
    let data = Rc::new(NodeData {
        digest: value.digest(),
        value,
    });
    if anchor != 0 {
        anchors.insert(anchor, Rc::clone(&data));
    }
    Some(Node {
        at,
        alias: false,
        data,
    })
}
