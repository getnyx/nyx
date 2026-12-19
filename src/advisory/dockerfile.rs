//! Dockerfile review using only instructions and stage relationships in the file.

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

use crate::{commands::scan::Diag, evidence::Confidence};

use super::diagnostic;

pub(super) const ROOT_USER: &str = "docker.runtime.root_user";
pub(super) const SECRET_VARIABLE: &str = "docker.build.secret_variable";
const SHELL_FORM: &str = "docker.runtime.shell_form";
const DEPENDENCY_CACHE: &str = "docker.build.dependency_cache";

fn is_runtime_rule(id: &str) -> bool {
    matches!(id, ROOT_USER | SHELL_FORM)
}

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|source| review(path, source, Selection::Default))
        .unwrap_or_default()
}

/// Standalone Dockerfile comments outside instructions and heredoc bodies.
pub(crate) fn comment_lines(source: &str) -> Vec<(usize, &str)> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let Some(mut parser) = Parser::new(source) else {
        return Vec::new();
    };
    let lines: Vec<_> = source.lines().collect();
    let mut after_instruction = 0;
    let mut comments = Vec::new();
    while let Ok(next) = parser.next() {
        let end = next.as_ref().map_or(lines.len(), |i| i.location.line - 1);
        for (offset, text) in lines[after_instruction..end].iter().enumerate() {
            if let Some(comment) = text.trim_start().strip_prefix('#') {
                comments.push((after_instruction + offset + 1, comment));
            }
        }
        let Some(_) = next else { break };
        after_instruction = parser.lines.peek().map_or(lines.len(), |(line, _)| *line);
    }
    comments
}

pub(super) fn apply_compose_builds(
    findings: &mut Vec<Diag>,
    paths: &[PathBuf],
    cfg: &crate::utils::Config,
) {
    let builds = super::compose::resolve_builds(paths);
    if builds.wasi_only.is_empty() && builds.targets.is_empty() {
        return;
    }
    // Remove default-stage recommendations for proven WASI-only deployments
    // before adding any separately selected stages.
    findings.retain(|hit| {
        !is_runtime_rule(&hit.id)
            || !fs::canonicalize(&hit.path).is_ok_and(|file| builds.wasi_only.contains(&file))
    });
    if builds.targets.is_empty() {
        return;
    }
    let mut reviewed = HashSet::new();
    for path in paths {
        let Some((real, targets)) = path.canonicalize().ok().and_then(|real| {
            let targets = builds.targets.get(&real)?;
            Some((real, targets))
        }) else {
            continue;
        };
        let custom_name = !path
            .file_name()
            .and_then(|file| file.to_str())
            .is_some_and(super::is_dockerfile);
        if !custom_name && targets.iter().all(String::is_empty) {
            continue;
        }
        if !reviewed.insert(real.clone()) {
            continue;
        }
        let Ok(source) = fs::read_to_string(path) else {
            continue;
        };
        let selection = Selection::Compose {
            targets,
            custom_name,
        };
        if let Some(mut hits) = review(path, &source, selection) {
            if builds.wasi_only.contains(&real) {
                hits.retain(|hit| !is_runtime_rule(&hit.id));
            }
            findings.extend(super::enabled_findings(hits, cfg));
        }
    }
}

#[derive(Clone, Copy)]
struct Location {
    line: usize,
    col: usize,
}

impl Location {
    fn finding(self, path: &Path, id: &str, confidence: Confidence, message: &str) -> Diag {
        diagnostic(path, self.line, self.col, id, confidence, message)
    }
}

#[derive(Clone, Copy, Default)]
enum User {
    #[default]
    Unknown,
    NonRootId,
    Root(Location),
    ScratchDefault(Location),
}

impl User {
    fn parse(args: &str, location: Location, env: &HashMap<String, String>) -> Option<Self> {
        let mut words = args.split_ascii_whitespace();
        let value = words.next()?;
        if words.next().is_some() || value.starts_with("--") {
            return None;
        }
        let Some(value) = expand_env(value, env).or_else(|| {
            let (user, group) = unquote(value, '"').unwrap_or(value).split_once(':')?;
            Some(format!(
                "{}:{}",
                expand_env(user, env)?,
                expand_env(group, env)?
            ))
        }) else {
            return Some(Self::Unknown);
        };
        let value = value.as_str();
        let (user, group) = value.split_once(':').unwrap_or((value, ""));
        if user.is_empty()
            || value.contains(char::is_whitespace)
            || value.contains(['$', '\'', '"', '\\', '`'])
            || group.contains(':')
        {
            return Some(Self::Unknown);
        }
        Some(match user.parse::<u32>() {
            Ok(0) => Self::Root(location),
            Ok(_) => Self::NonRootId,
            Err(_) if user == "root" => Self::Root(location),
            Err(_) => Self::Unknown,
        })
    }
}

fn unquote(value: &str, quote: char) -> Option<&str> {
    value.strip_prefix(quote)?.strip_suffix(quote)
}

fn expand_env(value: &str, env: &HashMap<String, String>) -> Option<String> {
    let literal = unquote(value, '\'');
    let value = literal.or_else(|| unquote(value, '"')).unwrap_or(value);
    if value.contains(['\'', '"', '\\', '`']) {
        return None;
    }
    if literal.is_none() && value.contains('$') {
        let key = value.strip_prefix('$')?;
        let key = key
            .strip_prefix('{')
            .and_then(|key| key.strip_suffix('}'))
            .unwrap_or(key);
        if !key.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_')
            || !key
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == b'_')
        {
            return None;
        }
        return env.get(key).cloned();
    }
    Some(value.to_owned())
}

#[derive(Clone, Copy, Default)]
enum Startup {
    #[default]
    Unknown,
    Absent,
    Exec,
    Shell {
        location: Location,
        review: bool,
    },
}

impl Startup {
    fn parse(instruction: &Instruction, custom_shell: bool) -> Self {
        let args = match split_head(&instruction.args) {
            ("--", args) => args,
            (flag, _) if flag.starts_with("--") => return Self::Unknown,
            _ => &instruction.args,
        };
        if args.starts_with('#') {
            return Self::Unknown;
        }
        if args.starts_with('[') {
            return match serde_json::from_str::<Vec<String>>(args) {
                Ok(args) if args.is_empty() => Self::Absent,
                Ok(_) => Self::Exec,
                // Avoid assuming the intent of a command that resembles an invalid exec form.
                Err(_) => Self::Unknown,
            };
        }
        Self::Shell {
            location: instruction.location,
            review: !custom_shell && args.split_ascii_whitespace().next() != Some("exec"),
        }
    }

    fn configured(self) -> bool {
        matches!(self, Self::Exec | Self::Shell { .. })
    }
}

#[derive(Clone, Copy, Default)]
struct Facts {
    user: User,
    entrypoint: Startup,
    cmd: Startup,
    custom_shell: bool,
    windows: bool,
    full_context_copy: Option<Location>,
}

struct Stage {
    start: Location,
    alias: Option<String>,
    facts: Facts,
    env: HashMap<String, String>,
    onbuild: Vec<Instruction>,
    local_cmd: bool,
}

impl Stage {
    fn parse(
        instruction: &Instruction,
        bases: &HashMap<String, Stage>,
        labs: bool,
    ) -> Option<Self> {
        let mut args = instruction.args.as_str();
        let mut platform = None;
        let mut reset = HashSet::new();
        while args.starts_with("--") {
            let (flag, rest) = split_head(args);
            match flag.split_once('=')? {
                ("--platform", value) if platform.is_none() => {
                    platform = Some(value.trim_matches(['\'', '"']));
                }
                ("--reset", value) if labs => {
                    for field in value.trim_matches(['\'', '"']).split(',') {
                        if !matches!(
                            field,
                            "all"
                                | "cmd"
                                | "entrypoint"
                                | "env"
                                | "expose"
                                | "healthcheck"
                                | "label"
                                | "onbuild"
                                | "shell"
                                | "stopsignal"
                                | "user"
                                | "volume"
                                | "workdir"
                        ) {
                            return None;
                        }
                        reset.insert(field);
                    }
                }
                _ => return None,
            }
            args = rest;
        }
        let (image, rest) = split_head(args);
        let alias = if rest.is_empty() {
            None
        } else {
            let (keyword, alias) = split_head(rest);
            let alias = alias.to_ascii_lowercase();
            if !keyword.eq_ignore_ascii_case("as")
                || !alias.starts_with(|ch: char| ch.is_ascii_lowercase())
                || !alias.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_.".contains(&byte)
                })
                || alias == "scratch"
                || bases.contains_key(&alias)
            {
                return None;
            }
            Some(alias)
        };
        if image.is_empty() || image.starts_with("--") || image.contains(['#', '[', ']']) {
            return None;
        }
        let start = instruction.location;
        let base = bases.get(&image.to_ascii_lowercase());
        let mut facts = if let Some(base) = base {
            base.facts
        } else if image == "scratch" {
            Facts {
                user: User::ScratchDefault(start),
                entrypoint: Startup::Absent,
                cmd: Startup::Absent,
                ..Facts::default()
            }
        } else {
            Facts::default()
        };
        facts.windows |= platform
            .and_then(|platform| platform.split_once('/'))
            .is_some_and(|(os, _)| os.eq_ignore_ascii_case("windows"))
            || image.starts_with("mcr.microsoft.com/windows/");
        let resets = |field| reset.contains(field) || reset.contains("all");
        if resets("cmd") {
            facts.cmd = Startup::Absent;
        }
        if resets("entrypoint") {
            facts.entrypoint = Startup::Absent;
        }
        if resets("shell") {
            facts.custom_shell = false;
        }
        if resets("user") {
            facts.user = User::Root(start);
        }
        let mut stage = Self {
            start,
            alias,
            facts,
            env: base
                .filter(|_| !resets("env"))
                .map_or_else(HashMap::new, |base| base.env.clone()),
            onbuild: Vec::new(),
            local_cmd: false,
        };
        if let Some(base) = base.filter(|_| !resets("onbuild")) {
            // Triggers run in the child stage before its own instructions.
            for trigger in &base.onbuild {
                stage.apply_configuration(trigger)?;
            }
        }
        Some(stage)
    }

    fn apply_configuration(&mut self, i: &Instruction) -> Option<()> {
        let facts = &mut self.facts;
        let args = i.args.as_str();
        match i.name.as_str() {
            "USER" => facts.user = User::parse(args, i.location, &self.env)?,
            "ENV" => self.apply_env(args),
            "ARG" => {
                if let Ok(words) = raw_words(args) {
                    for word in words {
                        let key = word.split_once('=').map_or(word, |(key, _)| key);
                        self.env.remove(key.trim_matches(['\'', '"']));
                    }
                } else {
                    self.env.clear();
                }
            }
            "SHELL" => {
                let shell = serde_json::from_str::<Vec<String>>(args).ok()?;
                if shell.is_empty() {
                    return None;
                }
                facts.custom_shell = true;
            }
            "CMD" => {
                facts.cmd = Startup::parse(i, facts.custom_shell);
                self.local_cmd = true;
            }
            "ENTRYPOINT" => {
                facts.entrypoint = Startup::parse(i, facts.custom_shell);
                if !self.local_cmd {
                    facts.cmd = Startup::Absent;
                }
            }
            "COPY" => {
                if !i.heredoc && copies_context(args) {
                    facts.full_context_copy = Some(i.location);
                }
            }
            _ => return None,
        }
        Some(())
    }

    fn apply_env(&mut self, args: &str) {
        let (first, rest) = split_head(args);
        if first == "--unset" {
            for key in rest.split_ascii_whitespace() {
                self.env.remove(key.trim_matches(['\'', '"']));
            }
            return;
        }
        let pairs = if !first.contains('=') {
            Some(vec![(first, rest)])
        } else {
            raw_words(args)
                .ok()
                .and_then(|words| words.into_iter().map(|word| word.split_once('=')).collect())
        };
        let Some(pairs) = pairs else {
            self.env.clear();
            return;
        };
        // Assignments in the same instruction all expand against the previous environment.
        let values: Vec<_> = pairs
            .into_iter()
            .map(|(key, value)| (expand_env(key, &self.env), expand_env(value, &self.env)))
            .collect();
        for (key, value) in values {
            match (key, value) {
                (Some(key), Some(value)) => {
                    self.env.insert(key, value);
                }
                (Some(key), None) => {
                    self.env.remove(&key);
                }
                (None, _) => self.env.clear(),
            }
        }
    }

    fn apply(
        &mut self,
        path: &Path,
        i: &Instruction,
        findings: &mut Vec<Diag>,
        review_build: bool,
    ) -> Option<()> {
        let facts = &self.facts;
        let args = i.args.as_str();
        match i.name.as_str() {
            "ONBUILD" => {
                let (name, args) = split_head(args);
                let name = name.to_ascii_uppercase();
                if matches!(
                    name.as_str(),
                    "USER" | "CMD" | "ENTRYPOINT" | "SHELL" | "COPY" | "ARG" | "ENV"
                ) {
                    self.onbuild.push(Instruction {
                        name,
                        args: args.to_owned(),
                        location: i.location,
                        heredoc: i.heredoc,
                    });
                }
            }
            "RUN" if review_build && !i.heredoc && !facts.windows => {
                if let Some(copy) = facts.full_context_copy
                    && installs_npm_dependencies(args, facts.custom_shell)
                {
                    let mut finding = i.location.finding(
                        path,
                        DEPENDENCY_CACHE,
                        Confidence::High,
                        "This npm dependency install follows a full-context copy. Changes to files included by that copy can invalidate the install layer.",
                    );
                    finding
                        .labels
                        .push(("Context copy".into(), format!("Line {}", copy.line)));
                    finding.labels.push(("Review".into(), "Copy the manifests, lockfile, and other install inputs before the dependency install. Copy the remaining sources afterward.".into()));
                    findings.push(finding);
                }
            }
            "ADD" | "EXPOSE" | "HEALTHCHECK" | "LABEL" | "MAINTAINER" | "RUN" | "STOPSIGNAL"
            | "VOLUME" | "WORKDIR" => {}
            _ => self.apply_configuration(i)?,
        }
        Some(())
    }

    fn review_runtime(&self, path: &Path, review_shell: bool, findings: &mut Vec<Diag>) {
        let Facts {
            user,
            entrypoint,
            cmd,
            windows,
            ..
        } = self.facts;
        if windows {
            return;
        }
        let root = match user {
            User::Root(location) => Some((
                location,
                "This stage's image is configured to run as root by default.",
            )),
            User::ScratchDefault(location) if entrypoint.configured() || cmd.configured() => {
                Some((
                    location,
                    "This stage's scratch-based image defaults to the root user.",
                ))
            }
            _ => None,
        };
        if let Some((location, message)) = root {
            let mut finding = location.finding(path, ROOT_USER, Confidence::High, message);
            self.identify_stage(&mut finding);
            finding.labels.push(("Review".into(), "Set USER for this build stage to the non-root account or UID the application can run as.".into()));
            findings.push(finding);
        }

        if !review_shell {
            return;
        }
        let (startup, instruction, message) = match entrypoint {
            Startup::Shell { .. } => (
                entrypoint,
                "ENTRYPOINT",
                "This image uses a shell-form ENTRYPOINT. A shell wrapper can prevent stop signals from reaching the application.",
            ),
            Startup::Absent => (
                cmd,
                "CMD",
                "This image uses a shell-form CMD. A shell wrapper can prevent stop signals from reaching the application.",
            ),
            Startup::Unknown => (
                cmd,
                "CMD",
                "This image uses a shell-form CMD. If CMD starts the application, a shell wrapper can prevent stop signals from reaching it.",
            ),
            Startup::Exec => return,
        };
        if let Startup::Shell {
            location,
            review: true,
        } = startup
        {
            let mut finding = location.finding(path, SHELL_FORM, Confidence::Medium, message);
            self.identify_stage(&mut finding);
            finding.labels.push(("Review".into(), format!("Use exec-form {instruction} when the application should handle stop signals directly.")));
            findings.push(finding);
        }
    }

    fn identify_stage(&self, finding: &mut Diag) {
        let stage = self.alias.as_deref().unwrap_or("default");
        finding.finding_id = self.alias.as_ref().map_or_else(
            || "stage/default".into(),
            |name| format!("stage/named/{name}"),
        );
        finding.labels.push((
            "Build stage".into(),
            format!("{stage} (FROM at line {})", self.start.line),
        ));
    }
}

#[derive(Clone, Copy)]
enum Selection<'a> {
    Default,
    Compose {
        targets: &'a HashSet<String>,
        custom_name: bool,
    },
}

fn review(path: &Path, source: &str, selection: Selection<'_>) -> Option<Vec<Diag>> {
    let mut parser = Parser::new(source)?;
    let mut stages = HashMap::new();
    let mut current: Option<Stage> = None;
    let mut findings = Vec::new();
    let include_build_checks = matches!(
        selection,
        Selection::Default
            | Selection::Compose {
                custom_name: true,
                ..
            }
    );
    let mut stage_number = 0;
    let mut secret_declarations = HashMap::new();
    while let Some(instruction) = parser.next().ok()? {
        if include_build_checks {
            review_secret_variables(
                path,
                &instruction,
                stage_number,
                &mut secret_declarations,
                &mut findings,
            );
        }
        if instruction.name == "FROM" {
            if let Some(stage) = current.take()
                && let Some(alias) = &stage.alias
            {
                stages.insert(alias.clone(), stage);
            }
            current = Some(Stage::parse(&instruction, &stages, parser.labs)?);
            stage_number += 1;
        } else if let Some(stage) = &mut current {
            stage.apply(path, &instruction, &mut findings, include_build_checks)?;
        } else if instruction.name != "ARG" {
            return None;
        }
    }
    let final_stage = current?;
    match selection {
        Selection::Default => final_stage.review_runtime(path, parser.review_shell, &mut findings),
        Selection::Compose {
            targets,
            custom_name,
        } => {
            if custom_name
                && (targets.contains("")
                    || final_stage
                        .alias
                        .as_ref()
                        .is_some_and(|alias| targets.contains(alias)))
            {
                final_stage.review_runtime(path, parser.review_shell, &mut findings);
            }
            for target in targets {
                if let Some(stage) = stages.get(target) {
                    stage.review_runtime(path, parser.review_shell, &mut findings);
                }
            }
        }
    }
    findings.sort_by(|a, b| {
        (a.line, a.col, &a.id, &a.finding_id).cmp(&(b.line, b.col, &b.id, &b.finding_id))
    });
    Some(findings)
}

fn review_secret_variables(
    path: &Path,
    instruction: &Instruction,
    stage: usize,
    declarations: &mut HashMap<String, usize>,
    findings: &mut Vec<Diag>,
) {
    let (name, args) = if instruction.name == "ONBUILD" {
        let (name, args) = split_head(&instruction.args);
        (name, args)
    } else {
        (instruction.name.as_str(), instruction.args.as_str())
    };
    let name = if name.eq_ignore_ascii_case("ARG") {
        "ARG"
    } else if name.eq_ignore_ascii_case("ENV") {
        "ENV"
    } else {
        return;
    };
    if name == "ENV" && split_head(args).0 == "--unset" {
        return;
    }
    let Ok(mut words) = raw_words(args) else {
        return;
    };
    if name == "ENV" && words.first().is_some_and(|first| !first.contains('=')) {
        // The legacy ENV instruction assigns the whole remainder to one key.
        words.truncate(1);
    }
    let mut keys: Vec<_> = words
        .into_iter()
        .filter_map(|word| {
            let key = word
                .split_once('=')
                .map_or(word, |(name, _)| name)
                .trim_matches(['\'', '"']);
            secret_variable(key).then_some(key)
        })
        .collect();
    if keys.is_empty() {
        return;
    }
    keys.sort_unstable();
    keys.dedup();
    let mut hit = instruction.location.finding(
        path,
        SECRET_VARIABLE,
        Confidence::High,
        "This instruction declares a secret-bearing variable. Its value can be retained in image or build metadata.",
    );
    let id = format!("stage/{stage}/{name}/{}", keys.join(","));
    let count = declarations.entry(id.clone()).or_default();
    *count += 1;
    hit.finding_id = if *count == 1 {
        id
    } else {
        format!("{id}/{count}")
    };
    hit.labels.push(("Variables".into(), keys.join(", ")));
    hit.labels.push(("Review".into(),
        "Pass build-time credentials through BuildKit secret mounts and supply runtime credentials through the deployment secret store.".into()));
    findings.push(hit);
}

fn secret_variable(key: &str) -> bool {
    if key.is_empty() || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
        return false;
    }
    let key = key.to_ascii_uppercase();
    const SUFFIXES: &[&str] = &[
        "ACCESS_KEY_ID",
        "API_KEY",
        "AUTH_KEY",
        "CREDENTIALS",
        "PASSWORD",
        "PASSWD",
        "PRIVATE_KEY",
        "SECRET",
        "SECRET_ACCESS_KEY",
        "SECRET_KEY",
        "TOKEN",
    ];
    SUFFIXES.iter().any(|suffix| {
        key == *suffix
            || key
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('_'))
    })
}

fn copies_context(mut args: &str) -> bool {
    while args.starts_with("--") {
        let (flag, rest) = split_head(args);
        let supported = match flag.split_once('=') {
            None => flag == "--link",
            Some(("--link", "true" | "false")) => true,
            Some(("--chown" | "--chmod", value)) => {
                !value.is_empty() && !value.contains(['\'', '"'])
            }
            _ => false,
        };
        if !supported {
            return false;
        }
        args = rest;
    }
    if args.starts_with('[') {
        return serde_json::from_str::<Vec<String>>(args).is_ok_and(|paths| {
            matches!(paths.as_slice(), [source, dest] if matches!(source.as_str(), "." | "./") && !dest.is_empty() && !dest.contains('$'))
        });
    }
    let (source, dest) = split_head(args);
    matches!(source, "." | "./")
        && !dest.is_empty()
        && dest.split_ascii_whitespace().count() == 1
        && !dest.contains(['$', '#', '\'', '"'])
}

fn installs_npm_dependencies(mut args: &str, custom_shell: bool) -> bool {
    while args.starts_with("--") {
        let (flag, rest) = split_head(args);
        if !flag.strip_prefix("--mount=").is_some_and(|fields| {
            fields.split(',').any(|field| field == "type=cache")
                && !fields.contains(['$', '\'', '"'])
        }) {
            return false;
        }
        args = rest;
    }
    if args.starts_with('[') {
        return serde_json::from_str::<Vec<String>>(args)
            .is_ok_and(|words| npm_install(words.iter().map(String::as_str)));
    }
    if custom_shell {
        return false;
    }
    let install = match args.split_once("&&") {
        Some((install, rest))
            if is_instruction_line(rest) && !rest.trim_start().starts_with(['&', '|', ';']) =>
        {
            install
        }
        Some(_) => return false,
        None => args,
    };
    npm_install(install.split_ascii_whitespace())
}

fn npm_install<'a>(mut words: impl Iterator<Item = &'a str>) -> bool {
    words.next() == Some("npm")
        && matches!(words.next(), Some("ci" | "install"))
        && words.all(|word| {
            matches!(
                word,
                "--omit=dev"
                    | "--include=dev"
                    | "--production"
                    | "--prefer-offline"
                    | "--ignore-scripts"
                    | "--no-audit"
                    | "--no-fund"
            )
        })
}

struct Instruction {
    name: String,
    args: String,
    location: Location,
    heredoc: bool,
}

struct Parser<'a> {
    lines: std::iter::Peekable<std::iter::Enumerate<std::str::Lines<'a>>>,
    escape: char,
    review_shell: bool,
    labs: bool,
}

impl<'a> Parser<'a> {
    fn new(source: &'a str) -> Option<Self> {
        let source = source.strip_prefix('\u{feff}').unwrap_or(source);
        let mut parser = Self {
            lines: source.lines().enumerate().peekable(),
            escape: '\\',
            review_shell: true,
            labs: false,
        };
        let mut directives = Vec::new();
        while let Some((_, line)) = parser.lines.peek()
            && let Some((name, value)) = line
                .trim_start()
                .strip_prefix('#')
                .and_then(|line| line.split_once('='))
        {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if !matches!(name.as_str(), "escape" | "syntax" | "check") {
                break;
            }
            if directives.contains(&name) {
                return None;
            }
            match name.as_str() {
                "escape" => {
                    parser.escape = match value {
                        "\\" => '\\',
                        "`" => '`',
                        _ => return None,
                    }
                }
                "syntax" => {
                    let frontend = split_head(value).0;
                    let image = frontend.split([':', '@']).next()?;
                    let repository = image
                        .strip_prefix("docker.io/")
                        .or_else(|| image.strip_prefix("registry-1.docker.io/"))
                        .unwrap_or(image);
                    if !matches!(
                        repository,
                        "docker/dockerfile" | "docker/dockerfile-upstream"
                    ) {
                        return None;
                    }
                    parser.labs = frontend
                        .split('@')
                        .next()
                        .is_some_and(|reference| reference.ends_with("-labs"));
                }
                "check" => {
                    parser.review_shell = !value
                        .split(';')
                        .filter_map(|item| item.trim().strip_prefix("skip="))
                        .flat_map(|names| names.split(','))
                        .any(|rule| matches!(rule.trim(), "all" | "JSONArgsRecommended"));
                }
                _ => unreachable!(),
            }
            directives.push(name);
            parser.lines.next();
        }
        Some(parser)
    }

    fn next(&mut self) -> Result<Option<Instruction>, ()> {
        let Some((index, line)) = self.lines.find(|(_, line)| is_instruction_line(line)) else {
            return Ok(None);
        };
        let start = line.trim_start();
        let location = Location {
            line: index + 1,
            col: line.len() - start.len() + 1,
        };
        let mut full_line = String::new();
        let mut fragment = start;
        loop {
            let trimmed = fragment.trim_end_matches([' ', '\t']);
            match trimmed.strip_suffix(self.escape) {
                Some(prefix) if !prefix.ends_with(self.escape) => full_line.push_str(prefix),
                _ => {
                    full_line.push_str(fragment);
                    break;
                }
            }
            (_, fragment) = self
                .lines
                .find(|(_, line)| is_instruction_line(line))
                .ok_or(())?;
        }

        let (name, args) = split_head(full_line.trim());
        if args.is_empty() {
            return Err(());
        }
        let name = name.to_ascii_uppercase();
        let (heredoc_name, header) = if name == "ONBUILD" {
            split_head(args)
        } else {
            (name.as_str(), args)
        };
        let heredoc = self.consume_heredocs(heredoc_name, header)?;
        Ok(Some(Instruction {
            name,
            args: args.to_owned(),
            location,
            heredoc,
        }))
    }

    fn consume_heredocs(&mut self, name: &str, header: &str) -> Result<bool, ()> {
        if !["ADD", "COPY", "RUN"]
            .iter()
            .any(|instruction| name.eq_ignore_ascii_case(instruction))
            || !header.contains("<<")
        {
            return Ok(false);
        }
        // A JSON argument can contain literal `<<` without declaring a heredoc.
        let mut args = header;
        while args.starts_with("--") {
            args = split_head(args).1;
        }
        if serde_json::from_str::<Vec<String>>(args).is_ok() {
            return Ok(false);
        }
        let mut consumed = false;
        for word in raw_words(header)? {
            let Some((fd, delimiter)) = word.split_once("<<") else {
                continue;
            };
            if !fd.bytes().all(|byte| byte.is_ascii_digit()) || delimiter.contains('<') {
                continue;
            }
            let (strip_tabs, delimiter) = match delimiter.strip_prefix('-') {
                Some(rest) => (true, rest),
                None => (false, delimiter),
            };
            let delimiter = heredoc_delimiter(delimiter)?;
            if !self.lines.by_ref().any(|(_, line)| {
                let line = if strip_tabs {
                    line.trim_start_matches('\t')
                } else {
                    line
                };
                line == delimiter
            }) {
                return Err(());
            }
            consumed = true;
        }
        Ok(consumed)
    }
}

fn is_instruction_line(line: &str) -> bool {
    let start = line.trim_start();
    !start.is_empty() && !start.starts_with('#')
}

fn split_head(line: &str) -> (&str, &str) {
    line.split_once(char::is_whitespace)
        .map_or((line, ""), |(head, rest)| (head, rest.trim_start()))
}

// BuildKit detects heredocs in shell words and uses backslashes for this lexing,
// independently of the Dockerfile's line continuation character.
fn raw_words(line: &str) -> Result<Vec<&str>, ()> {
    let mut words = Vec::new();
    let mut iter = line.char_indices();
    let mut start = 0;
    let mut quote = None;
    while let Some((index, ch)) = iter.next() {
        match (quote, ch) {
            (Some(open), close) if open == close => quote = None,
            (None, '\'' | '"') => quote = Some(ch),
            (None | Some('"'), '\\') => {
                iter.next().ok_or(())?;
            }
            (None, ch) if ch.is_whitespace() => {
                if start < index {
                    words.push(&line[start..index]);
                }
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }
    if quote.is_some() {
        return Err(());
    }
    if start < line.len() {
        words.push(&line[start..]);
    }
    Ok(words)
}

fn heredoc_delimiter(raw: &str) -> Result<String, ()> {
    let mut delimiter = String::new();
    let mut chars = raw.chars().peekable();
    let mut quote = None;
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (Some(open), close) if open == close => quote = None,
            (None, '\'' | '"') => quote = Some(ch),
            (None | Some('"'), '$') => return Err(()),
            (None, '\\') => delimiter.push(chars.next().ok_or(())?),
            (Some('"'), '\\')
                if chars
                    .peek()
                    .is_some_and(|ch| matches!(ch, '\\' | '"' | '$')) =>
            {
                delimiter.push(chars.next().ok_or(())?);
            }
            _ => delimiter.push(ch),
        }
    }
    if quote.is_some() || delimiter.is_empty() {
        return Err(());
    }
    Ok(delimiter)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn findings(source: &str) -> Vec<Diag> {
        scan(Path::new("Dockerfile"), source.as_bytes())
    }

    fn locations(findings: &[Diag]) -> Vec<(&str, usize, usize)> {
        findings
            .iter()
            .map(|finding| (finding.id.as_str(), finding.line, finding.col))
            .collect()
    }

    #[test]
    fn final_stage_inherits_user_and_entrypoint_from_local_base() {
        let review = findings(
            "FROM alpine AS BUILD\n   user 0:1000\nENTRYPOINT /app\nFROM build AS final\n",
        );
        assert_eq!(locations(&review), [(ROOT_USER, 2, 4), (SHELL_FORM, 3, 1)]);
        assert_eq!(review[0].confidence, Some(Confidence::High));
        assert_eq!(review[1].confidence, Some(Confidence::Medium));
        for finding in review {
            assert!(
                finding
                    .labels
                    .iter()
                    .any(|(name, value)| name == "Build stage"
                        && value.ends_with("(FROM at line 4)"))
            );
        }
    }

    #[test]
    fn independently_based_final_stage_does_not_inherit_runtime_metadata() {
        let review = findings(
            "FROM alpine AS build\nUSER root\nENTRYPOINT /builder\nFROM image:tag\nCOPY --from=build /app /app\nENTRYPOINT [\"/app\"]\n",
        );
        assert!(review.is_empty());
    }

    #[test]
    fn final_user_overrides_an_inherited_user() {
        for value in ["1001:1001", "app", "${RUN_AS}"] {
            let source = format!(
                "FROM alpine AS build\nUSER root\nFROM build\nUSER {value}\nENTRYPOINT [\"/app\"]\n"
            );
            assert!(findings(&source).is_empty(), "{value}");
        }
        let review = findings(
            "FROM alpine AS build\nUSER app\nFROM build\nUSER \"root:1000\"\nENTRYPOINT [\"/app\"]\n",
        );
        assert_eq!(locations(&review), [(ROOT_USER, 4, 1)]);
    }

    #[test]
    fn scratch_default_is_reported_for_a_runtime_image() {
        let review = findings("FROM scratch\nCOPY service /service\nENTRYPOINT [\"/service\"]\n");
        assert_eq!(locations(&review), [(ROOT_USER, 1, 1)]);
        assert!(findings("FROM scratch\nCOPY files /export\n").is_empty());
    }

    #[test]
    fn unknown_external_metadata_and_windows_do_not_supply_root_evidence() {
        assert!(findings("ARG BASE=alpine\nFROM ${BASE}\nENTRYPOINT [\"/app\"]\n").is_empty());
        assert!(findings("FROM --platform=windows/amd64 mcr.microsoft.com/windows/nanoserver AS base\nUSER root\nFROM base\nCMD app.exe\n").is_empty());
    }

    #[test]
    fn onbuild_is_deferred_until_the_stage_is_used_as_a_base() {
        let base = "FROM alpine AS base\nUSER root\nENTRYPOINT /app\nONBUILD USER 1000\nONBUILD ENTRYPOINT [\"/replacement\"]\nONBUILD SHELL [\"bash\",\"-c\"]\n";
        assert_eq!(
            locations(&findings(base)),
            [(ROOT_USER, 2, 1), (SHELL_FORM, 3, 1)]
        );
        assert!(findings(&format!("{base}FROM base\nCMD /replacement\n")).is_empty());
        let base =
            "FROM scratch AS base\nUSER 65534\nONBUILD USER 0:65534\nONBUILD ENTRYPOINT /app\n";
        assert!(findings(base).is_empty());
        assert_eq!(
            locations(&findings(&format!("{base}FROM base\n"))),
            [(ROOT_USER, 3, 1), (SHELL_FORM, 4, 1)]
        );
        assert!(
            findings(&format!(
                "{base}FROM base AS child\nUSER 65534\nENTRYPOINT [\"/app\"]\nFROM child\n"
            ))
            .is_empty()
        );
    }

    #[test]
    fn onbuild_cmd_preserves_the_entrypoint_and_counts_as_a_child_cmd() {
        let base = "FROM scratch AS base\nUSER 65534\nENTRYPOINT [\"/app\"]\nONBUILD CMD fallback\nFROM base\n";
        assert!(findings(&format!("{base}CMD replacement\n")).is_empty());
        assert_eq!(
            locations(&findings(&format!("{base}ENTRYPOINT []\n"))),
            [(SHELL_FORM, 4, 1)]
        );
    }

    #[test]
    fn onbuild_shell_only_applies_to_subsequent_startup_commands() {
        let base = "FROM scratch AS base\nUSER 65534\n";
        let shell = "ONBUILD SHELL [\"/bin/bash\", \"-c\"]\n";
        let entrypoint = "ONBUILD ENTRYPOINT /app\n";
        assert_eq!(
            locations(&findings(&format!("{base}{entrypoint}{shell}FROM base\n"))),
            [(SHELL_FORM, 3, 1)]
        );
        assert!(findings(&format!("{base}{shell}{entrypoint}FROM base\n")).is_empty());
    }

    #[test]
    fn onbuild_context_copy_supplies_evidence_in_the_child_stage() {
        let base = "FROM node AS base\nONBUILD COPY . /appsrc\n";
        assert!(findings(&format!("{base}RUN npm ci\n")).is_empty());
        assert!(findings(&format!("{base}FROM node\nWORKDIR /appsrc\nRUN npm ci\n")).is_empty());
        let review = findings(&format!("{base}FROM base\nWORKDIR /appsrc\nRUN npm ci\n"));
        assert_eq!(locations(&review), [(DEPENDENCY_CACHE, 5, 1)]);
        assert_eq!(
            review[0].labels[0],
            ("Context copy".into(), "Line 2".into())
        );
    }

    #[test]
    fn startup_respects_overrides_and_entrypoint_arguments() {
        let source = "FROM alpine AS base\nCMD /original\nFROM base\nENTRYPOINT []\n";
        assert!(findings(source).is_empty());
        let source = "FROM alpine\nCMD /original\nENTRYPOINT []\n";
        assert_eq!(locations(&findings(source)), [(SHELL_FORM, 2, 1)]);
        let source = "FROM alpine\nCMD /original\nENTRYPOINT [\"/wrapper\"]\n";
        assert!(findings(source).is_empty());
        let source = "FROM alpine\nENTRYPOINT /original\nENTRYPOINT [\"/app\"]\n";
        assert!(findings(source).is_empty());
        let source = "FROM alpine\nENTRYPOINT -- [\"/app\"]\n";
        assert!(findings(source).is_empty());
        let source = "FROM alpine\nENTRYPOINT -- /app\n";
        assert_eq!(locations(&findings(source)), [(SHELL_FORM, 2, 1)]);
        let source = "FROM alpine\nCMD /app\n";
        assert_eq!(locations(&findings(source)), [(SHELL_FORM, 2, 1)]);
        assert!(
            findings(source)[0]
                .message
                .as_deref()
                .unwrap()
                .contains("If CMD starts")
        );
    }

    #[test]
    fn deliberately_selected_shell_exec_and_malformed_exec_are_quiet() {
        for source in [
            "FROM alpine\nENTRYPOINT exec /app\n",
            "FROM alpine\nSHELL [\"sh\", \"-c\"]\nENTRYPOINT /app\n",
            "FROM alpine AS base\nSHELL [\"sh\", \"-c\"]\nFROM base\nCMD /app\n",
            "FROM alpine\nENTRYPOINT ['/app']\n",
            "FROM alpine\nENTRYPOINT # shell comment\n",
            "FROM alpine AS base\nONBUILD CMD --dummy /app\nFROM base\n",
        ] {
            assert!(findings(source).is_empty(), "{source}");
        }
        assert_eq!(
            locations(&findings("FROM alpine\nCMD /app\nSHELL [\"sh\", \"-c\"]\n")),
            [(SHELL_FORM, 2, 1)]
        );
    }

    #[test]
    fn parser_directives_and_continuations_preserve_location() {
        let source = concat!(
            "\u{feff}# syntax=docker/dockerfile:1\r\n",
            "# EsCaPe=`\r\n",
            "# check=skip=JSONArgsRecommended;error=true\r\n",
            "FROM alpine\r\n",
            "  user `  \r\n",
            "# not an instruction\r\n",
            "\r\n",
            "  0:1000\r\n",
            "CMD /app\r\n",
        );
        assert_eq!(locations(&findings(source)), [(ROOT_USER, 5, 3)]);
        let source = "# ordinary comment\n# check=skip=all\n# escape=`\nFROM alpine\nUSER \\\n  0\nENTRYPOINT /app\n";
        assert_eq!(
            locations(&findings(source)),
            [(ROOT_USER, 5, 1), (SHELL_FORM, 7, 1)]
        );
    }

    #[test]
    fn recognizes_the_official_upstream_frontend() {
        for frontend in [
            "docker/dockerfile-upstream:master",
            "docker.io/docker/dockerfile-upstream:master",
            "registry-1.docker.io/docker/dockerfile-upstream:master",
        ] {
            let source = format!("# syntax={frontend}\nFROM scratch\nENTRYPOINT [\"/app\"]\n");
            assert_eq!(locations(&findings(&source)), [(ROOT_USER, 2, 1)]);
        }
    }

    #[test]
    fn full_context_copy_evidence_is_local_and_stage_aware() {
        let source = concat!(
            "FROM node AS base\n",
            "COPY package*.json /app/\n",
            "RUN npm ci\n",
            "COPY --chown=node:node [\"./\", \"/app/\"]\n",
            "FROM base AS child\n",
            "RUN --mount=type=cache,target=/root/.npm npm ci --omit=dev\n",
            "FROM node AS final\n",
            "COPY --from=child . .\n",
            "RUN npm ci\n",
        );
        let review = findings(source);
        assert_eq!(locations(&review), [(DEPENDENCY_CACHE, 6, 1)]);
        assert_eq!(
            review[0].labels[0],
            ("Context copy".into(), "Line 4".into())
        );
    }

    #[test]
    fn cache_review_requires_a_manifest_install_at_the_start_of_the_command() {
        let source = concat!(
            "FROM node\n",
            "COPY . /app\n",
            "RUN printf 'npm ci'\n",
            "RUN npm install --global something\n",
            "RUN npm install other-package\n",
            "RUN npm ci && npm run build\n",
            "RUN --mount=type=bind,source=.,target=/app npm ci\n",
            "RUN [\"npm\", \"ci\", \"--no-audit\"]\n",
            "RUN npm \\\n",
            "  install\n",
            "RUN printf 'npm ci && npm run build'\n",
            "RUN npm ci && # no following command\n",
            "RUN printf start && npm ci\n",
        );
        assert_eq!(
            locations(&findings(source)),
            [
                (DEPENDENCY_CACHE, 6, 1),
                (DEPENDENCY_CACHE, 8, 1),
                (DEPENDENCY_CACHE, 9, 1)
            ]
        );
    }

    #[test]
    fn linked_full_context_copies_invalidate_dependent_install_layers() {
        for flag in ["--link", "--link=true", "--link=false"] {
            let source = format!("FROM node\nCOPY {flag} . .\nRUN npm ci&&npm run build\n");
            assert_eq!(locations(&findings(&source)), [(DEPENDENCY_CACHE, 3, 1)]);
        }
        let source = "FROM node\nCOPY --link --from=builder . .\nRUN npm ci\n";
        assert!(findings(source).is_empty());
    }

    #[test]
    fn skips_heredoc_bodies_and_handles_multiple_quoted_delimiters() {
        let source = concat!(
            "FROM node\n",
            "RUN [\"printf\", \"literal <<TEXT\"]\n",
            "RUN cat 3<<'HERE A' <<-\"HERE-B\"\n",
            "FROM scratch\n",
            "USER root\n",
            "HERE A\n",
            "COPY . .\n",
            "\tHERE-B\n",
            "ONBUILD COPY <<'CONTENTS' /file\n",
            "USER root\n",
            "CONTENTS\n",
            "RUN npm ci\n",
            "ENTRYPOINT [\"/app\"]\n",
        );
        assert!(findings(source).is_empty());
        let source = format!("{source}COPY . .\nRUN npm ci\n");
        assert_eq!(locations(&findings(&source)), [(DEPENDENCY_CACHE, 15, 1)]);
    }

    #[test]
    fn incomplete_or_unfamiliar_input_does_not_produce_partial_findings() {
        for source in [
            "FROM alpine\nUSER root\nRUN <<EOF\nFROM scratch\n",
            "FROM alpine\nUSER root\nENTRYPOINT /app \\",
            "# syntax=registry.example/custom:1\nFROM scratch\nUSER root\n",
            "# escape=^\nFROM scratch\nUSER root\n",
            "FROM alpine AS a\nFROM scratch AS a\nUSER root\n",
            "FROM alpine\nUSER root\nFROM\n",
        ] {
            assert!(findings(source).is_empty(), "{source}");
        }
        assert!(scan(Path::new("Dockerfile"), &[0xff]).is_empty());
    }
}
