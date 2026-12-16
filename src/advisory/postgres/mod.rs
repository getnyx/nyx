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
    ContextModifier, Expr, Ident, ObjectName, OnCommit, Reset, Set, Statement, Value,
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
        let mut transaction = None;
        for statement in sql::statements(source) {
            let location = Location {
                path,
                line: statement.line,
            };
            if let Operation::Statement(ref parsed) = statement.operation
                && transaction_control(parsed, &mut state, &mut transaction)
            {
                continue;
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
                    }) if is_search_path(variable) => {
                        if *scope != Some(ContextModifier::Local) {
                            state.search_path.session = parse_search_path(values);
                            state.search_path.local = None;
                        } else if transaction.is_some() {
                            state.search_path.local = Some(parse_search_path(values));
                        }
                        continue;
                    }
                    Statement::Reset(reset) => {
                        let resets_search_path = match &reset.reset {
                            Reset::ALL => true,
                            Reset::ConfigurationParameter(variable) => is_search_path(variable),
                        };
                        if resets_search_path {
                            state.search_path = SearchPath::default();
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

fn is_search_path(variable: &ObjectName) -> bool {
    let [part] = variable.0.as_slice() else {
        return false;
    };
    part.as_ident()
        .is_some_and(|ident| ident.value.eq_ignore_ascii_case("search_path"))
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
