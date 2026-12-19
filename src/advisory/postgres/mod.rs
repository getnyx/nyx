mod constraints;
mod impact;
mod migration;
mod query;
mod schema;
mod sql;
mod transaction_checks;

use std::cmp::Ordering;
use std::collections::BTreeSet;

use sqlparser::ast::{
    ContextModifier, DiscardObject, Expr, Ident, ObjectName, OnCommit, Reset, Set, Statement, Value,
};
use sqlparser::keywords::ALL_KEYWORDS;

use schema::Schema;
use sql::Operation;

pub(super) const DUPLICATE_INDEX: &str = "postgres.duplicate-index";
pub(super) const COMPOSITE_INDEX: &str = "postgres.composite-index";
pub(super) const MIGRATION_LOCK: &str = "postgres.migration-lock";
pub(super) const MIGRATION_REWRITE: &str = "postgres.migration-table-rewrite";
pub(super) const MIGRATION_DROPPED_COLUMN: &str = "postgres.migration-dropped-column";
pub(super) const MIGRATION_TRANSACTION_STATEMENT: &str = "postgres.migration-transaction-statement";
const TEMP_SCHEMA: &str = "pg_temp";

#[derive(Debug)]
pub(super) struct Finding {
    pub rule_id: &'static str,
    pub path: String,
    pub line: usize,
    pub message: String,
    pub suggestion: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Location<'a> {
    path: &'a str,
    line: usize,
}

impl Location<'_> {
    fn finding(
        self,
        rule_id: &'static str,
        message: String,
        suggestion: Option<String>,
    ) -> Finding {
        Finding {
            rule_id,
            path: self.path.to_owned(),
            line: self.line,
            message,
            suggestion,
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Name {
    schema: String,
    object: String,
}

impl Name {
    fn is_temporary(&self) -> bool {
        self.schema == TEMP_SCHEMA
    }

    fn display(&self) -> String {
        format!("{}.{}", identifier(&self.schema), identifier(&self.object))
    }

    fn sibling(&self, object: &str) -> Self {
        Self {
            schema: self.schema.clone(),
            object: object.to_owned(),
        }
    }
}

#[cfg(test)]
pub(super) fn analyze(files: &[(&str, &str)]) -> Vec<Finding> {
    analyze_with_queries(files, &[])
}

pub(super) struct QuerySite<'a> {
    pub path: &'a str,
    pub line: usize,
    pub sql: &'a str,
}

pub(super) fn analyze_with_queries(
    files: &[(&str, &str)],
    sites: &[QuerySite<'_>],
) -> Vec<Finding> {
    let mut files: Vec<_> = files
        .iter()
        .copied()
        .filter_map(|(path, source)| {
            let kind = FileKind::of(path)?;
            Some((path, source, kind))
        })
        .collect();
    files.sort_by(|(left, _, left_kind), (right, _, right_kind)| {
        left_kind.cmp(right_kind).then_with(|| match left_kind {
            FileKind::Baseline => left.cmp(right),
            FileKind::Migration => version_order(left, right),
        })
    });

    let mut findings = Vec::new();
    let mut schema = Schema::default();
    let mut queries = Vec::new();
    let mut references = Vec::new();
    for (path, source, kind) in files {
        let mut state = FileState {
            schema,
            search_path: SearchPath::default(),
            created: BTreeSet::new(),
        };
        let mut transaction: Option<Transaction<'_>> = None;
        for statement in sql::statements(source) {
            let location = Location {
                path,
                line: statement.line,
            };
            if matches!(statement.operation, Operation::Reconnect) {
                // The old session ends and its open transaction is rolled back.
                if let Some(active) = transaction.take() {
                    state = active.before;
                }
                state.schema.end_session();
                state.search_path = SearchPath::default();
                continue;
            }
            if let Operation::Statement(ref parsed) = statement.operation
                && transaction_control(parsed, &mut state, &mut transaction)
            {
                continue;
            }
            let routine = match &statement.operation {
                Operation::Statement(parsed) => match parsed.as_ref() {
                    Statement::CreateFunction(function) => object_parts(&function.name),
                    Statement::CreateProcedure { name, .. } => object_parts(name),
                    _ => None,
                }
                .and_then(|mut parts| parts.pop()),
                _ => routine(&statement.text).map(str::to_owned),
            };
            let utc = state.schema.utc;
            // Defining a routine runs nothing.
            let defines = routine.is_some();
            if defines || utc.session || utc.local == Some(true) {
                // A setting name can be quoted.
                let text = match &statement.operation {
                    Operation::Statement(parsed) => sql::flat(&parsed.to_string()),
                    _ => statement.text.clone(),
                }
                .replace('"', "");
                let body = routine.is_some() || text.starts_with("do ");
                let opaque = body || matches!(statement.operation, Operation::Unparsed);
                // A call runs the body of its routine. These statements only name it.
                let names_only = [
                    "grant ",
                    "revoke ",
                    "comment ",
                    "drop ",
                    "alter function ",
                    "alter procedure ",
                    "alter routine ",
                    "create trigger ",
                    "create or replace trigger ",
                    "create constraint trigger ",
                    "create event trigger ",
                ]
                .iter()
                .any(|prefix| text.starts_with(prefix));
                let changes = changes_zone(&text, opaque, body)
                    || !names_only
                        && text
                            .split(|c: char| !is_word(c))
                            .any(|word| state.schema.zone_changers.contains(word));
                match routine {
                    Some(name) if changes => {
                        state.schema.zone_changers.insert(name.to_ascii_lowercase());
                    }
                    None if changes => state.schema.utc = Utc::default(),
                    _ => {}
                }
            }
            if !defines && matches!(statement.operation, Operation::Unparsed) {
                state.schema.forget_altered_types(&statement.text);
            }
            if let Some(active) = &mut transaction {
                if let Some(command) =
                    transaction_checks::forbidden_statement(&statement).or_else(|| {
                        state.schema.reindex_transaction_command(
                            &statement.operation,
                            state.search_path.current(),
                        )
                    })
                {
                    if kind == FileKind::Migration {
                        findings.push(transaction_checks::finding(command, location));
                    }
                    active.failed = true;
                }
                if !active.failed
                    && kind == FileKind::Migration
                    && state
                        .schema
                        .known_migration_error(&statement.operation, state.search_path.current())
                {
                    active.failed = true;
                }
                if active.failed {
                    continue;
                }
            }
            if let Operation::Statement(ref parsed) = statement.operation {
                if kind == FileKind::Baseline
                    && let Some(reference) = impact::Reference::of(parsed)
                    && !state
                        .schema
                        .resolves_to_temporary(&reference.table, state.search_path.current())
                {
                    references.push((location, state.search_path.current().to_vec(), reference));
                }
                match parsed.as_ref() {
                    Statement::CreateTable(table)
                        if transaction.is_none() && table.on_commit == Some(OnCommit::Drop) =>
                    {
                        // The table is dropped at the end of this implicit transaction.
                        continue;
                    }
                    Statement::Set(Set::SingleAssignment {
                        scope,
                        variable,
                        values,
                        ..
                    }) if is_setting(variable, "search_path") => {
                        if *scope != Some(ContextModifier::Local) {
                            state.search_path.session = parse_search_path(values);
                            state.search_path.local = None;
                        } else if transaction.is_some() {
                            state.search_path.local = Some(parse_search_path(values));
                        }
                        continue;
                    }
                    Statement::Set(Set::SingleAssignment {
                        scope,
                        variable,
                        values,
                        ..
                    }) if is_setting(variable, "timezone") => {
                        let local = *scope == Some(ContextModifier::Local);
                        let utc = is_utc(values);
                        state.schema.utc.set(utc, local, transaction.is_some());
                        continue;
                    }
                    Statement::Set(Set::SetTimeZone { local, value }) => {
                        let utc = is_utc(std::slice::from_ref(value));
                        state.schema.utc.set(utc, *local, transaction.is_some());
                        continue;
                    }
                    Statement::Discard {
                        object_type: DiscardObject::ALL,
                    } => state.schema.utc = Utc::default(),
                    Statement::Reset(reset) => {
                        let resets = |name| match &reset.reset {
                            Reset::ALL => true,
                            Reset::ConfigurationParameter(variable) => is_setting(variable, name),
                        };
                        if resets("search_path") {
                            state.search_path = SearchPath::default();
                        }
                        if resets("timezone") {
                            state.schema.utc = Utc::default();
                        }
                        continue;
                    }
                    Statement::Query(query) => {
                        if let Some(shape) = query::QueryShape::of(query)
                            && !state
                                .schema
                                .resolves_to_temporary(&shape.table, state.search_path.current())
                        {
                            queries.push((location, state.search_path.current().to_vec(), shape));
                        }
                    }
                    _ => {}
                }
            }
            state.schema.apply(
                statement,
                state.search_path.current(),
                location,
                kind,
                &mut state.created,
                &mut findings,
            );
        }
        // Each file starts with a new session. Only committed schema changes carry forward.
        schema = match transaction {
            Some(active) => active.before.schema,
            None => state.schema,
        };
        schema.end_session();
    }
    let mut sites: Vec<_> = sites.iter().collect();
    sites.sort_by_key(|site| (site.path, site.line));
    for site in sites {
        for statement in sql::statements(site.sql) {
            let Operation::Statement(parsed) = statement.operation else {
                continue;
            };
            let location = Location {
                path: site.path,
                line: site.line.saturating_add(statement.line.saturating_sub(1)),
            };
            if let Some(reference) = impact::Reference::of(&parsed) {
                if let Some(path) = schema.application_search_path(&reference.table) {
                    references.push((location, path, reference));
                }
            }
            if let Statement::Query(query) = parsed.as_ref() {
                if let Some(shape) = query::QueryShape::of(query) {
                    if let Some(path) = schema.application_search_path(&shape.table) {
                        queries.push((location, path, shape));
                    }
                }
            }
        }
    }
    schema.duplicate_findings(&mut findings);
    query::find_candidates(queries, &schema, &mut findings);
    impact::find_affected_queries(references, &schema, &mut findings);
    findings.sort_by(|a, b| {
        (&a.path, a.line, a.rule_id, &a.message).cmp(&(&b.path, b.line, b.rule_id, &b.message))
    });
    findings
}

#[derive(Clone)]
struct FileState<'a> {
    schema: Schema<'a>,
    search_path: SearchPath,
    created: BTreeSet<Name>,
}

#[derive(Clone)]
struct SearchPath {
    session: Vec<String>,
    local: Option<Vec<String>>,
}

impl Default for SearchPath {
    fn default() -> Self {
        Self {
            session: default_search_path(),
            local: None,
        }
    }
}

impl SearchPath {
    fn current(&self) -> &[String] {
        self.local.as_deref().unwrap_or(&self.session)
    }
}

struct Transaction<'a> {
    before: FileState<'a>,
    savepoints: Vec<(String, FileState<'a>)>,
    failed: bool,
}

impl<'a> Transaction<'a> {
    fn new(state: &FileState<'a>) -> Self {
        Self {
            before: state.clone(),
            savepoints: Vec::new(),
            failed: false,
        }
    }

    fn savepoint_index(&self, name: &Ident) -> Option<usize> {
        let name = normalize(name);
        self.savepoints
            .iter()
            .rposition(|(savepoint, _)| savepoint == &name)
    }
}

fn transaction_control<'a>(
    statement: &Statement,
    state: &mut FileState<'a>,
    transaction: &mut Option<Transaction<'a>>,
) -> bool {
    match statement {
        Statement::StartTransaction { .. } => {
            transaction.get_or_insert_with(|| Transaction::new(state));
        }
        Statement::Commit { chain, .. }
        | Statement::Rollback {
            chain,
            savepoint: None,
        } => {
            if let Some(active) = transaction.take() {
                if active.failed || matches!(statement, Statement::Rollback { .. }) {
                    *state = active.before;
                } else {
                    state.schema.commit(&mut state.created);
                }
                state.search_path.local = None;
                state.schema.utc.local = None;
                if *chain {
                    *transaction = Some(Transaction::new(state));
                }
            }
        }
        Statement::Savepoint { name } => {
            if let Some(active) = transaction
                && !active.failed
            {
                active.savepoints.push((normalize(name), state.clone()));
            }
        }
        Statement::Rollback {
            savepoint: Some(name),
            ..
        } => {
            if let Some(active) = transaction {
                if let Some(index) = active.savepoint_index(name) {
                    *state = active.savepoints[index].1.clone();
                    active.savepoints.truncate(index + 1);
                    active.failed = false;
                } else {
                    active.failed = true;
                }
            }
        }
        Statement::ReleaseSavepoint { name } => {
            if let Some(active) = transaction
                && !active.failed
            {
                if let Some(index) = active.savepoint_index(name) {
                    active.savepoints.truncate(index);
                } else {
                    active.failed = true;
                }
            }
        }
        _ => return false,
    }
    true
}

fn default_search_path() -> Vec<String> {
    vec!["public".to_owned()]
}

/// The function or procedure that unparsed text defines.
fn routine(text: &str) -> Option<&str> {
    let rest = text.strip_prefix("create ")?;
    let rest = rest.strip_prefix("or replace ").unwrap_or(rest);
    let rest = rest
        .strip_prefix("function ")
        .or_else(|| rest.strip_prefix("procedure "))?;
    let name = rest.split(" (").next()?.rsplit(['.', ' ']).next()?;
    Some(name.trim_matches('"'))
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Whether running this text may change the session time zone or end the
/// transaction. The text is lowercase with single spaces. The parser read
/// none of `opaque` text, and a `body` belongs to a routine or a DO block.
fn changes_zone(text: &str, opaque: bool, body: bool) -> bool {
    // set_config changes the zone from inside any statement, unless its
    // first argument is a string that names another setting.
    let other_setting = |call: &str| {
        let argument = call.trim_start().strip_prefix('(').map(str::trim_start);
        argument
            .and_then(|argument| argument.strip_prefix('\''))
            .and_then(|name| name.split_once('\''))
            .is_some_and(|(name, rest)| name != "timezone" && rest.trim_start().starts_with(','))
    };
    if text.contains("pg_settings")
        || text
            .split("set_config")
            .skip(1)
            .any(|call| !other_setting(call))
    {
        return true;
    }
    opaque
        && [
            "set timezone",
            "set local timezone",
            "set session timezone",
            "set time zone",
            "session time zone",
            "local time zone",
            "reset all",
            "prepare transaction",
        ]
        .iter()
        .any(|phrase| text.contains(phrase))
        || body && runs_built_sql(text)
}

/// Whether a body runs SQL it builds that may set the time zone. A template
/// that starts another command, as in `EXECUTE format('CREATE TRIGGER ...')`,
/// cannot.
fn runs_built_sql(body: &str) -> bool {
    const OTHER_COMMANDS: [&str; 17] = [
        "alter ",
        "analyze ",
        "comment ",
        "create ",
        "delete ",
        "drop ",
        "grant ",
        "insert ",
        "lock ",
        "refresh ",
        "reindex ",
        "revoke ",
        "select ",
        "truncate ",
        "update ",
        "vacuum ",
        "with ",
    ];
    body.match_indices("execute").any(|(at, word)| {
        let rest = &body[at + word.len()..];
        // `executed_at` is a name.
        if body[..at].ends_with(is_word) || rest.starts_with(is_word) {
            return false;
        }
        let rest = rest.trim_start();
        let template = rest
            .strip_prefix("format")
            .map(str::trim_start)
            .and_then(|rest| rest.strip_prefix('('))
            .unwrap_or(rest)
            .trim_start();
        // The template is a quoted or dollar-quoted string.
        let sql = template.strip_prefix('\'').or_else(|| {
            let (_, sql) = template.strip_prefix('$')?.split_once('$')?;
            Some(sql)
        });
        match sql {
            Some(sql) => {
                // A template can hold a second command.
                let first = sql.split(['\'', '$']).next().unwrap_or(sql);
                first
                    .split_once(';')
                    .is_some_and(|(_, more)| !more.trim().is_empty())
                    || !OTHER_COMMANDS
                        .iter()
                        .any(|command| sql.trim_start().starts_with(command))
            }
            // GRANT EXECUTE ON, and a trigger definition names its function this way.
            None => !["on ", "function ", "procedure "]
                .iter()
                .any(|next| rest.starts_with(next)),
        }
    })
}

fn is_setting(variable: &ObjectName, name: &str) -> bool {
    let [part] = variable.0.as_slice() else {
        return false;
    };
    part.as_ident()
        .is_some_and(|ident| ident.value.eq_ignore_ascii_case(name))
}

/// Whether the session time zone is known to be UTC.
#[derive(Clone, Copy, Default)]
struct Utc {
    session: bool,
    local: Option<bool>,
}

impl Utc {
    fn current(self) -> bool {
        self.local.unwrap_or(self.session)
    }

    fn set(&mut self, utc: bool, local: bool, in_transaction: bool) {
        if !local {
            *self = Self {
                session: utc,
                local: None,
            };
        } else if in_transaction {
            self.local = Some(utc);
        } else if !utc {
            // PostgreSQL ignores SET LOCAL outside a transaction, but a
            // migration runner may have opened one around the file.
            self.session = false;
        }
    }
}

fn is_utc(values: &[Expr]) -> bool {
    let name = match values {
        [Expr::Identifier(name)] => name.value.to_ascii_lowercase(),
        [Expr::Value(value)] => match &value.value {
            Value::SingleQuotedString(name) => name.to_ascii_lowercase(),
            _ => String::new(),
        },
        _ => String::new(),
    };
    // PostgreSQL skips the rewrite for any zone with a fixed zero offset.
    matches!(
        name.strip_prefix("etc/").unwrap_or(&name),
        "utc" | "uct" | "gmt" | "zulu" | "universal"
    )
}

fn parse_search_path(values: &[Expr]) -> Vec<String> {
    if matches!(values, [Expr::Identifier(name)] if name.quote_style.is_none() && name.value.eq_ignore_ascii_case("default"))
    {
        return default_search_path();
    }
    values
        .iter()
        .filter_map(|expr| match expr {
            Expr::Identifier(name) => Some(normalize(name)),
            Expr::Value(value) => match &value.value {
                Value::SingleQuotedString(schema) => Some(schema.clone()),
                _ => None,
            },
            _ => None,
        })
        .filter(|schema| schema != "$user")
        .collect()
}

fn object_parts(name: &ObjectName) -> Option<Vec<String>> {
    name.0
        .iter()
        .map(|part| part.as_ident().map(normalize))
        .collect()
}

fn normalize(name: &Ident) -> String {
    let value = constraints::truncate(&name.value, constraints::IDENTIFIER_BYTES);
    if name.quote_style.is_some() {
        value.to_owned()
    } else {
        value.to_ascii_lowercase()
    }
}

fn identifier(name: &str) -> String {
    if name == "public"
        || name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            && ALL_KEYWORDS
                .binary_search(&name.to_ascii_uppercase().as_str())
                .is_err()
    {
        name.to_owned()
    } else {
        Ident::with_quote('"', name).to_string()
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum FileKind {
    Baseline,
    Migration,
}

impl FileKind {
    pub(super) fn of(path: &str) -> Option<Self> {
        let lower = path.to_ascii_lowercase();
        let basename = lower.rsplit(['/', '\\']).next()?;
        let stem = basename.strip_suffix(".sql").unwrap_or(basename);
        let segments: Vec<_> = lower.split(['/', '\\']).collect();
        if [".down", "_down", "_rollback", ".rollback"]
            .iter()
            .any(|suffix| stem.ends_with(suffix))
            || matches!(stem, "down" | "rollback" | "undo")
            || segments
                .iter()
                .any(|part| matches!(*part, "down" | "rollback" | "rollbacks"))
            || stem.starts_with('u')
                && stem[1..].starts_with(|c: char| c.is_ascii_digit())
                && stem.contains("__")
        {
            return None;
        }
        if !basename.ends_with(".sql") {
            return Some(Self::Baseline);
        }
        let migration_dir = segments
            .iter()
            .any(|part| matches!(*part, "migrations" | "migration"));
        if !matches!(stem, "schema" | "structure") && (migration_dir || !version(stem).is_empty()) {
            return Some(Self::Migration);
        }
        Some(Self::Baseline)
    }
}

fn version_order(left: &str, right: &str) -> Ordering {
    let filename = |path: &str| path.rsplit(['/', '\\']).next().unwrap_or(path).to_owned();
    let left_base = filename(left);
    let right_base = filename(right);
    version(&left_base)
        .cmp(&version(&right_base))
        .then_with(|| left_base.cmp(&right_base))
        .then_with(|| left.cmp(right))
}

fn version(filename: &str) -> Vec<u64> {
    filename
        .trim_start_matches(['v', 'V'])
        .split(['.', '_', '-'])
        .map_while(|piece| piece.parse().ok())
        .collect()
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod transaction_tests;
