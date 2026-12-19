use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{Included, Unbounded};
use std::sync::LazyLock;

use regex::Regex;

use sqlparser::ast::{
    AlterColumnOperation, AlterIndexOperation, AlterTableOperation, CascadeOption, ColumnDef,
    CreateIndex, Expr, FunctionArg, FunctionArgExpr, FunctionArguments, GroupByExpr, IndexColumn,
    IndexType, Insert, LimitClause, ObjectName, ObjectType, OnCommit, OrderByOptions, Query,
    RenameTableNameKind, ReplicaIdentity, SelectItem, SelectItemQualifiedWildcardKind, SetExpr,
    Statement, TableObject, TriggerEvent, TriggerPeriod, Truncate, Value,
};

use super::constraints::{
    Constraint, IDENTIFIER_BYTES, column_constraints, generated_name, table_constraints, truncate,
};
use super::migration::Stored;
use super::sql::{AlterTableActions, IndexAttachment, Located, Operation, ReindexTarget};
use super::{
    DUPLICATE_INDEX, FileKind, Finding, Location, Name, TEMP_SCHEMA, migration, normalize,
    object_parts,
};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Key {
    pub column: String,
    pub descending: bool,
    pub nulls_first: bool,
}

impl Key {
    pub fn new(column: String, options: OrderByOptions) -> Self {
        let descending = options.asc == Some(false);
        Self {
            column,
            descending,
            nulls_first: options.nulls_first.unwrap_or(descending),
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Definition {
    keys: Vec<Key>,
    include: Vec<String>,
    immediate_unique: bool,
    nulls_distinct: bool,
}

pub(super) fn keys(columns: &[IndexColumn]) -> Option<Vec<Key>> {
    columns
        .iter()
        .map(|column| match &column.column.expr {
            Expr::Identifier(name)
                if column.operator_class.is_none() && column.column.with_fill.is_none() =>
            {
                Some(Key::new(normalize(name), column.column.options))
            }
            _ => None,
        })
        .collect()
}

#[derive(Clone)]
struct Index<'a> {
    table: Name,
    definition: Option<Definition>,
    opaque_columns: Option<BTreeSet<String>>,
    duplicate_candidate: bool,
    location: Location<'a>,
    owner: Option<String>,
    protected: bool,
    order: usize,
    /// Only a schema file has declared the index.
    shown: bool,
    /// The schema file index that this unnamed one may be, by name and
    /// order. While that index stands, this one is not a duplicate.
    maybe: Option<(Name, usize)>,
}

#[derive(Clone, Default)]
pub(super) struct Table {
    columns: BTreeMap<String, Option<Stored>>,
    unbound_indexes: Vec<Option<Definition>>,
    other_constraints: BTreeSet<String>,
    columns_may_be_incomplete: bool,
    drop_on_commit: bool,
    partitioned: bool,
    may_have_rows: bool,
    has_inheritors: bool,
    has_after_truncate_trigger: bool,
    /// Declared by a schema file, which may describe a later state than the
    /// migrations do, and not yet created by a migration.
    snapshot: bool,
    /// The columns that only a schema file has declared.
    shown: BTreeSet<String>,
}

impl Table {
    /// Whether only a schema file has declared the column.
    pub fn shows(&self, column: &str) -> bool {
        self.shown.contains(column)
    }

    pub fn has_column(&self, name: &str) -> bool {
        self.columns.contains_key(name)
    }

    pub fn stored(&self, name: &str) -> Option<Stored> {
        self.columns.get(name).copied().flatten()
    }

    fn add_column(&mut self, column: &ColumnDef) {
        self.columns
            .entry(normalize(&column.name))
            .or_insert_with(|| Stored::for_type(&column.data_type));
    }

    /// Settle the types a migration declares for columns that are already
    /// known. The statement can only run before they exist, so a type that
    /// comes from a schema file, or is not known, is a later state and the
    /// declared type replaces it. With IF NOT EXISTS the statement may also do
    /// nothing, and a type an earlier migration set is as likely as this one.
    /// Then the wider of two text types stands for both, and any other type
    /// that differs is unknown.
    fn redeclare(&mut self, columns: &[ColumnDef], if_not_exists: bool) {
        for column in columns {
            let name = normalize(&column.name);
            let stored = Stored::for_type(&column.data_type);
            // From here on a migration has declared the column, and with
            // IF NOT EXISTS its type is one of the two.
            let shown = self.shown.remove(&name) && !if_not_exists;
            if let Some(known) = self.columns.get_mut(&name)
                && *known != stored
            {
                let later = shown || !if_not_exists && known.is_none();
                *known = match (*known, stored) {
                    _ if later => stored,
                    (Some(Stored::Text(one)), Some(Stored::Text(other))) => {
                        Some(Stored::Text(one.max(other)))
                    }
                    _ => None,
                };
            }
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct Schema<'a> {
    pub tables: BTreeMap<Name, Table>,
    indexes: BTreeMap<Name, Index<'a>>,
    other_relations: BTreeSet<Name>,
    domain_constraints: BTreeMap<Name, BTreeSet<String>>,
    uncertain_namespaces: BTreeSet<String>,
    uncertain_index_namespaces: BTreeSet<String>,
    uncertain: BTreeSet<Name>,
    dropped: BTreeMap<Name, BTreeMap<String, Location<'a>>>,
    /// The first file whose CREATE TABLE IF NOT EXISTS met a table that only
    /// a schema file had declared.
    guarded: BTreeMap<Name, &'a str>,
    index_order: usize,
    pub utc: super::Utc,
    /// Functions and procedures whose body may change the session time zone.
    pub zone_changers: BTreeSet<String>,
}

impl<'a> Schema<'a> {
    pub fn end_session(&mut self) {
        let first = temporary_namespace_start();
        remove_temporary_entries(&mut self.tables, &first);
        remove_temporary_entries(&mut self.indexes, &first);
        remove_temporary_entries(&mut self.domain_constraints, &first);
        remove_temporary_entries(&mut self.dropped, &first);
        for set in [&mut self.other_relations, &mut self.uncertain] {
            let names: Vec<_> = set
                .range((Included(&first), Unbounded))
                .take_while(|name| name.is_temporary())
                .cloned()
                .collect();
            for name in names {
                set.remove(&name);
            }
        }
        self.uncertain_namespaces.remove(TEMP_SCHEMA);
        self.uncertain_index_namespaces.remove(TEMP_SCHEMA);
        self.utc = super::Utc::default();
    }

    /// Forget the column types of tables that text this parser cannot read
    /// may have changed. That is every table when the text builds its SQL or
    /// names no known table.
    pub fn forget_altered_types(&mut self, text: &str) {
        static RETYPE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\balter (?:column )?\S+ (?:set data )?type\b").unwrap());
        // None of these has a column type that is tracked here.
        let untyped = [
            "alter foreign table ",
            "alter index ",
            "alter materialized view ",
            "alter sequence ",
            "alter view ",
        ];
        if untyped.iter().any(|prefix| text.starts_with(prefix)) || !RETYPE.is_match(text) {
            return;
        }
        let words: BTreeSet<_> = text.split(|c: char| !super::is_word(c)).collect();
        let named = |name: &Name| words.contains(name.object.to_ascii_lowercase().as_str());
        let all = words.contains("execute") || !self.tables.keys().any(named);
        for (name, table) in &mut self.tables {
            // A name that is not one word cannot be looked up in the text.
            if all || named(name) || !name.object.chars().all(super::is_word) {
                table.columns.values_mut().for_each(|stored| *stored = None);
            }
        }
    }

    pub fn commit(&mut self, created: &mut BTreeSet<Name>) {
        let drops: Vec<_> = self
            .tables
            .range(temporary_namespace_start()..)
            .take_while(|(name, _)| name.is_temporary())
            .filter(|(_, table)| table.drop_on_commit)
            .map(|(name, _)| name.clone())
            .collect();
        for name in drops {
            self.drop_table(&name, created);
        }
    }

    pub fn reindex_transaction_command(
        &self,
        operation: &Operation,
        path: &[String],
    ) -> Option<&'static str> {
        let Operation::Reindex(target) = operation else {
            return None;
        };
        let (_, table) = self.resolve_reindex(target, path)?;
        self.tables
            .get(&table?)?
            .partitioned
            .then_some(match target {
                ReindexTarget::Index(_) => "REINDEX INDEX on a partitioned index",
                ReindexTarget::Table(_) => "REINDEX TABLE on a partitioned table",
            })
    }

    /// Whether the statement fails because what it creates already exists.
    /// What a schema file declared does not count. The statement can only
    /// succeed where the object is missing, so the file shows a later state
    /// and this statement is what created the object.
    pub fn known_migration_error(&self, operation: &Operation, path: &[String]) -> bool {
        let Operation::Statement(statement) = operation else {
            return false;
        };
        match statement.as_ref() {
            Statement::CreateTable(table) if !table.if_not_exists => {
                create_relation_name(&table.name, path, table.temporary).is_some_and(|name| {
                    !self.uncertain.contains(&name)
                        && self.tables.get(&name).is_some_and(|table| !table.snapshot)
                })
            }
            Statement::CreateIndex(index) if !index.if_not_exists => self
                .resolve_table(&index.table_name, path)
                .filter(|table| !self.uncertain.contains(table))
                .is_some_and(|table| {
                    index_name(index, &table).is_some_and(|name| {
                        self.relation_exists(&name) && !self.shows_index(&name, &table)
                    })
                }),
            Statement::AlterTable(alter) => {
                let [
                    AlterTableOperation::AddColumn {
                        column_def,
                        if_not_exists: false,
                        ..
                    },
                ] = alter.operations.as_slice()
                else {
                    return false;
                };
                self.resolve_table(&alter.name, path)
                    .filter(|table| !self.uncertain.contains(table))
                    .and_then(|table| self.tables.get(&table))
                    .is_some_and(|table| {
                        let column = normalize(&column_def.name);
                        table.has_column(&column) && !table.shows(&column)
                    })
            }
            _ => false,
        }
    }

    pub fn apply(
        &mut self,
        located: Located,
        path: &[String],
        location: Location<'a>,
        kind: FileKind,
        created: &mut BTreeSet<Name>,
        findings: &mut Vec<Finding>,
    ) {
        match located.operation {
            Operation::Statement(stmt) => match *stmt {
                Statement::CreateTable(table) => {
                    let Some(name) = create_relation_name(&table.name, path, table.temporary)
                    else {
                        return;
                    };
                    let mut definition = Table {
                        columns_may_be_incomplete: table.partition_of.is_some()
                            || table.inherits.is_some()
                            || table.like.is_some()
                            || table.query.is_some(),
                        drop_on_commit: name.is_temporary()
                            && table.on_commit == Some(OnCommit::Drop),
                        partitioned: table.partition_by.is_some(),
                        may_have_rows: !located.without_data
                            && table
                                .query
                                .as_deref()
                                .is_some_and(|query| !query_returns_no_rows(query)),
                        snapshot: kind == FileKind::Baseline,
                        ..Table::default()
                    };
                    for column in &table.columns {
                        definition.add_column(column);
                    }
                    if definition.snapshot {
                        definition.shown = definition.columns.keys().cloned().collect();
                    }
                    if let Some(existing) = self.tables.get_mut(&name) {
                        if kind == FileKind::Baseline {
                            if existing.columns.keys().ne(definition.columns.keys())
                                && !table.if_not_exists
                            {
                                self.uncertain.insert(name);
                            }
                        } else {
                            // Only a table from a schema file can be created here
                            // without an error.
                            let unsure = table.if_not_exists || !existing.snapshot;
                            if existing.snapshot && table.if_not_exists {
                                self.guarded.entry(name.clone()).or_insert(location.path);
                            }
                            existing.redeclare(&table.columns, unsure);
                            if !unsure {
                                // This statement made the table and its rows.
                                // Columns it does not declare keep the types the
                                // schema file shows.
                                for column in &table.columns {
                                    existing.add_column(column);
                                }
                                existing.snapshot = false;
                                existing.may_have_rows = definition.may_have_rows;
                                created.insert(name);
                            }
                        }
                    } else if !self.relation_exists(&name) {
                        self.tables.insert(name.clone(), definition);
                        if let Some(parents) = &table.inherits {
                            for parent in parents {
                                self.record_inheritance(parent, path);
                            }
                        }
                        if table.partition_of.is_some()
                            || table.inherits.is_some()
                            || table.like.is_some()
                        {
                            self.uncertain_namespaces.insert(name.schema.clone());
                        }
                        for constraint in table_constraints(&table) {
                            self.add_constraint(&name, constraint, location);
                        }
                        self.dropped.remove(&name);
                        created.insert(name);
                    }
                }
                Statement::CreateView(view) => {
                    if let Some(name) = create_relation_name(&view.name, path, view.temporary) {
                        self.other_relations.insert(name);
                    }
                }
                Statement::CreateSequence {
                    name, temporary, ..
                } => {
                    if let Some(name) = create_relation_name(&name, path, temporary) {
                        self.other_relations.insert(name);
                    }
                }
                Statement::CreateDomain(domain) => {
                    if let Some(name) = bind(&domain.name, path, |_| false) {
                        let constraints = domain
                            .constraints
                            .iter()
                            .filter_map(|constraint| {
                                Constraint::from_table(constraint).other_name()
                            })
                            .collect();
                        self.domain_constraints.insert(name, constraints);
                    }
                }
                Statement::DropDomain(domain) => {
                    if let Some(name) = bind(&domain.name, path, |name| {
                        self.domain_constraints.contains_key(name)
                    }) {
                        self.domain_constraints.remove(&name);
                    }
                }
                Statement::Insert(insert) if kind == FileKind::Migration => {
                    self.record_insert(&insert, path, created);
                }
                Statement::Query(query) if kind == FileKind::Migration => {
                    if let SetExpr::Insert(Statement::Insert(insert)) = query.body.as_ref() {
                        self.record_insert(insert, path, created);
                    }
                }
                Statement::CreateTrigger(trigger)
                    if trigger.period == Some(TriggerPeriod::After)
                        && trigger.events.contains(&TriggerEvent::Truncate) =>
                {
                    if let Some(table) = self.resolve_table(&trigger.table_name, path)
                        && let Some(table) = self.tables.get_mut(&table)
                    {
                        table.has_after_truncate_trigger = true;
                    }
                }
                Statement::Truncate(truncate) if kind == FileKind::Migration => {
                    self.record_truncate(&truncate, path, created);
                }
                Statement::CreateIndex(index) => {
                    let Some(table) = self.resolve_table(&index.table_name, path) else {
                        return;
                    };
                    // Without IF NOT EXISTS the statement built an index
                    // that a schema file shows.
                    let existing = index_name(&index, &table).is_some_and(|name| {
                        self.relation_exists(&name)
                            && (index.if_not_exists || !self.shows_index(&name, &table))
                    });
                    if kind == FileKind::Migration
                        && !table.is_temporary()
                        && !created.contains(&table)
                        && !existing
                    {
                        let partitioned = self
                            .tables
                            .get(&table)
                            .is_some_and(|table| table.partitioned);
                        migration::create_index(&index, &table, partitioned, location, findings);
                    }
                    self.create_index(&index, table, location, kind);
                }
                Statement::Drop {
                    object_type,
                    names,
                    cascade,
                    ..
                } => {
                    for name in &names {
                        match object_type {
                            ObjectType::Index => {
                                if let Some(name) = self.resolve_index(name, path) {
                                    let index = self.indexes.get(&name);
                                    if kind == FileKind::Migration
                                        && !name.is_temporary()
                                        && !located.concurrently
                                        && !index.is_some_and(|index| {
                                            index.owner.is_some() || created.contains(&index.table)
                                        })
                                    {
                                        let partitioned = index
                                            .and_then(|index| self.tables.get(&index.table))
                                            .is_some_and(|table| table.partitioned);
                                        migration::drop_index(
                                            &name,
                                            !partitioned && !cascade && names.len() == 1,
                                            location,
                                            findings,
                                        );
                                    }
                                    if !index.is_some_and(|index| index.owner.is_some()) {
                                        self.indexes.remove(&name);
                                    }
                                }
                            }
                            ObjectType::Table | ObjectType::MaterializedView => {
                                if let Some(name) = self.resolve_table(name, path) {
                                    self.drop_table(&name, created);
                                }
                            }
                            ObjectType::View | ObjectType::Sequence => {
                                if let Some(name) = bind_relation(name, path, |name| {
                                    self.other_relations.contains(name)
                                }) {
                                    self.other_relations.remove(&name);
                                }
                            }
                            ObjectType::Type => {
                                if let Some(name) = bind(name, path, |name| {
                                    self.domain_constraints.contains_key(name)
                                }) {
                                    self.domain_constraints.remove(&name);
                                }
                            }
                            ObjectType::Schema => {
                                if let Some(parts) = object_parts(name) {
                                    if let [schema] = parts.as_slice() {
                                        self.tables.retain(|name, _| &name.schema != schema);
                                        self.indexes.retain(|name, _| &name.schema != schema);
                                        self.other_relations.retain(|name| &name.schema != schema);
                                        self.domain_constraints
                                            .retain(|name, _| &name.schema != schema);
                                        self.uncertain_namespaces.remove(schema);
                                        self.uncertain_index_namespaces.remove(schema);
                                        self.uncertain.retain(|name| &name.schema != schema);
                                        self.dropped.retain(|name, _| &name.schema != schema);
                                        created.retain(|name| &name.schema != schema);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Statement::AlterTable(alter) => {
                    if let Some(table) = self.resolve_table(&alter.name, path) {
                        self.apply_alter_actions(
                            &table,
                            AlterTableActions {
                                operations: alter.operations,
                                ..AlterTableActions::default()
                            },
                            location,
                            kind,
                            created,
                            findings,
                        );
                    }
                }
                Statement::AlterIndex {
                    name,
                    operation: AlterIndexOperation::RenameIndex { index_name },
                } => {
                    if let (Some(name), Some(parts)) =
                        (self.resolve_index(&name, path), object_parts(&index_name))
                    {
                        if let [new] = parts.as_slice() {
                            if let Some(mut index) = self.indexes.remove(&name) {
                                if index.owner.is_some() {
                                    index.owner = Some(new.clone());
                                }
                                index.shown &= kind == FileKind::Baseline;
                                // A generated name in use means the schema
                                // file index was there first.
                                // shortcut: only RENAME and plain REINDEX INDEX
                                // count, and not when rolled back; widen if a
                                // duplicate named another way goes unreported.
                                index.maybe = None;
                                self.indexes.insert(name.sibling(new), index);
                            } else {
                                self.mark_unbound_indexes_uncertain(&name);
                            }
                        }
                    }
                }
                _ => {}
            },
            Operation::AlterTable { table, actions } => {
                if let Some(table) = self.resolve_table(&table, path) {
                    self.apply_alter_actions(&table, actions, location, kind, created, findings);
                }
            }
            Operation::MoveTable { table, schema } => {
                if let Some(table) = self.resolve_table(&table, path) {
                    let destination = Name {
                        schema: normalize(&schema),
                        object: table.object.clone(),
                    };
                    self.move_table(&table, destination, created);
                }
            }
            Operation::RenameRelation { name, destination } => {
                if let Some(name) = self.resolve_table(&name, path) {
                    self.move_table(&name, name.sibling(&normalize(&destination)), created);
                }
            }
            Operation::OpaqueConstraintIndex { table, constraint } => {
                if let Some(table) = self.resolve_table(&table, path) {
                    self.register_constraint_index(&table, normalize(&constraint), None, location);
                }
            }
            Operation::UnknownTable { table, .. } => self.mark_table_uncertain(&table, path),
            Operation::InheritTable { table, parent } => {
                self.mark_table_uncertain(&table, path);
                self.record_inheritance(&parent, path);
            }
            Operation::UnknownIndex(index) => {
                if let Some(name) = self.resolve_index(&index, path) {
                    if let Some(index) = self.indexes.get(&name) {
                        self.uncertain.insert(index.table.clone());
                    }
                }
            }
            Operation::UnknownRelationNames(name) => {
                if let Some(name) = bind_relation(&name, path, |name| {
                    self.relation_exists(name) || self.domain_constraints.contains_key(name)
                }) {
                    self.uncertain_namespaces.insert(name.schema);
                }
            }
            Operation::Reindex(target) if kind == FileKind::Migration => {
                if let Some((name, table)) = self.resolve_reindex(&target, path) {
                    // As with a rename, a generated name in use is no guess.
                    if let Some(index) = self.indexes.get_mut(&name) {
                        index.maybe = None;
                    }
                    if !name.is_temporary() && !table.is_some_and(|table| created.contains(&table))
                    {
                        migration::reindex(&target, &name, location, findings);
                    }
                }
            }
            Operation::Reindex(_)
            | Operation::TransactionForbidden(_)
            | Operation::Unparsed
            | Operation::Reconnect => {}
        }
    }

    fn apply_alter_actions(
        &mut self,
        table: &Name,
        mut actions: AlterTableActions,
        location: Location<'a>,
        kind: FileKind,
        created: &mut BTreeSet<Name>,
        findings: &mut Vec<Finding>,
    ) {
        let drops = |operation: &AlterTableOperation| {
            matches!(
                operation,
                AlterTableOperation::DropConstraint { .. } | AlterTableOperation::DropColumn { .. }
            )
        };
        // PostgreSQL frees names during its drop pass and attaches existing indexes
        // before creating new indexes.
        actions
            .operations
            .sort_by_key(|operation| !drops(operation));
        let drop_count = actions.operations.partition_point(drops);
        let mut operations = actions.operations.into_iter();
        self.apply_alter_operations(
            table,
            operations.by_ref().take(drop_count),
            location,
            kind,
            created,
            findings,
        );
        for attachment in actions.index_attachments {
            self.attach_index(table, attachment);
        }
        self.apply_alter_operations(table, operations, location, kind, created, findings);
    }

    fn apply_alter_operations(
        &mut self,
        table: &Name,
        operations: impl IntoIterator<Item = AlterTableOperation>,
        location: Location<'a>,
        kind: FileKind,
        created: &mut BTreeSet<Name>,
        findings: &mut Vec<Finding>,
    ) {
        for mut operation in operations {
            let mut redeclared = false;
            if let AlterTableOperation::AddColumn {
                column_def,
                if_not_exists,
                ..
            } = &operation
                && let Some(definition) = self.tables.get_mut(table)
                && definition.has_column(&normalize(&column_def.name))
            {
                let shown = definition.shows(&normalize(&column_def.name));
                definition.redeclare(std::slice::from_ref(column_def), *if_not_exists);
                // Without IF NOT EXISTS the statement added a column that only
                // a schema file had shown. It keeps its advice and changes
                // nothing else.
                if *if_not_exists || !shown {
                    continue;
                }
                // A guarded CREATE TABLE earlier in this file may have made
                // the table, and then the column is new on an empty table.
                if self.guarded.get(table) == Some(&location.path) {
                    continue;
                }
                redeclared = true;
            }
            if let AlterTableOperation::DropColumn {
                column_names,
                if_exists: true,
                ..
            } = &mut operation
                && !self.uncertain.contains(table)
                && let Some(definition) = self
                    .tables
                    .get(table)
                    .filter(|definition| !definition.columns_may_be_incomplete)
            {
                column_names.retain(|column| definition.has_column(&normalize(column)));
                if column_names.is_empty() {
                    continue;
                }
            }
            if kind == FileKind::Migration && !table.is_temporary() {
                let new_table = created.contains(table);
                let definition = self
                    .tables
                    .get(table)
                    .filter(|_| !self.uncertain.contains(table));
                let populated_here =
                    new_table && definition.is_some_and(|table| table.may_have_rows);
                if !new_table
                    || populated_here
                        && matches!(
                            &operation,
                            AlterTableOperation::AddColumn {
                                if_not_exists: false,
                                ..
                            }
                        )
                {
                    migration::alter_table(
                        &operation,
                        table,
                        definition,
                        populated_here,
                        self.utc.current(),
                        location,
                        findings,
                    );
                }
                if !new_table
                    && let AlterTableOperation::DropColumn { column_names, .. } = &operation
                {
                    let removals = self.dropped.entry(table.clone()).or_default();
                    for column in column_names {
                        removals.entry(normalize(column)).or_insert(location);
                    }
                }
            }
            if !redeclared {
                self.alter_table(table, operation, created, location);
            }
        }
    }

    fn attach_index(&mut self, table: &Name, attachment: IndexAttachment) {
        let IndexAttachment {
            constraint,
            index,
            deferrable,
        } = attachment;
        let index_name = table.sibling(&normalize(&index));
        let owner = constraint
            .as_ref()
            .map_or_else(|| index_name.object.clone(), normalize);
        let destination = table.sibling(&owner);
        if self
            .indexes
            .get(&index_name)
            .is_some_and(|index| &index.table == table)
            && (destination == index_name || !self.relation_exists(&destination))
            && let Some(mut index) = self.indexes.remove(&index_name)
        {
            index.owner = Some(owner);
            if let Some(definition) = &mut index.definition {
                definition.immediate_unique &= !deferrable;
            }
            self.indexes.insert(destination, index);
        } else {
            self.uncertain.insert(table.clone());
        }
    }

    fn record_insert(&mut self, insert: &Insert, path: &[String], created: &BTreeSet<Name>) {
        if let TableObject::TableName(target) = &insert.table
            && let Some(target) = self.resolve_table(target, path)
            && created.contains(&target)
            && let Some(table) = self.tables.get_mut(&target)
            && !table.may_have_rows
            && !insert.source.as_deref().is_some_and(query_returns_no_rows)
        {
            table.may_have_rows = true;
        }
    }

    fn record_truncate(&mut self, truncate: &Truncate, path: &[String], created: &BTreeSet<Name>) {
        if truncate.cascade == Some(CascadeOption::Cascade) || truncate.partitions.is_some() {
            return;
        }
        let mut names = Vec::with_capacity(truncate.table_names.len());
        let mut may_repopulate = false;
        for target in &truncate.table_names {
            let Some(name) = self.resolve_table(&target.name, path) else {
                return;
            };
            let Some(table) = self.tables.get(&name) else {
                return;
            };
            if !created.contains(&name)
                || self.uncertain.contains(&name)
                || target.has_asterisk
                || table.partitioned
                || table.has_inheritors
            {
                return;
            }
            may_repopulate |= table.has_after_truncate_trigger;
            names.push(name);
        }

        // AFTER TRUNCATE triggers run after every target is emptied and may write to any of them.
        for name in names {
            if let Some(table) = self.tables.get_mut(&name) {
                table.may_have_rows = may_repopulate;
            }
        }
    }

    fn mark_table_uncertain(&mut self, name: &ObjectName, path: &[String]) {
        if let Some(name) = self.resolve_table(name, path) {
            self.uncertain_namespaces.insert(name.schema.clone());
            self.uncertain.insert(name);
        }
    }

    fn record_inheritance(&mut self, parent: &ObjectName, path: &[String]) {
        if let Some(parent) = self.resolve_table(parent, path)
            && let Some(parent) = self.tables.get_mut(&parent)
        {
            parent.has_inheritors = true;
        }
    }

    fn resolve_reindex(
        &self,
        target: &ReindexTarget,
        path: &[String],
    ) -> Option<(Name, Option<Name>)> {
        match target {
            ReindexTarget::Table(table) => {
                let table = self.resolve_table(table, path)?;
                Some((table.clone(), Some(table)))
            }
            ReindexTarget::Index(index) => {
                let name = self.resolve_index(index, path)?;
                let table = self.indexes.get(&name).map(|index| index.table.clone());
                Some((name, table))
            }
        }
    }

    pub fn resolve_table(&self, name: &ObjectName, path: &[String]) -> Option<Name> {
        bind_relation(name, path, |candidate| {
            self.tables.contains_key(candidate)
                || self.other_relations.contains(candidate)
                || self.dropped.contains_key(candidate)
                || self.indexes.values().any(|index| &index.table == candidate)
        })
    }

    pub fn resolves_to_temporary(&self, name: &ObjectName, path: &[String]) -> bool {
        self.resolve_table(name, path)
            .is_some_and(|name| name.is_temporary() && self.relation_exists(&name))
    }

    pub fn application_search_path(&self, name: &ObjectName) -> Option<Vec<String>> {
        match object_parts(name)?.as_slice() {
            [_, _] => Some(Vec::new()),
            [object] => {
                let mut relations = self
                    .tables
                    .keys()
                    .chain(self.other_relations.iter())
                    .chain(self.dropped.keys())
                    .chain(self.indexes.values().map(|index| &index.table))
                    .chain(&self.uncertain)
                    .filter(|candidate| &candidate.object == object);
                let schema = &relations.next()?.schema;
                (!relations.any(|candidate| &candidate.schema != schema))
                    .then(|| vec![schema.clone()])
            }
            _ => None,
        }
    }

    fn resolve_index(&self, name: &ObjectName, path: &[String]) -> Option<Name> {
        bind_relation(name, path, |candidate| self.indexes.contains_key(candidate))
    }

    fn relation_exists(&self, name: &Name) -> bool {
        self.tables.contains_key(name)
            || self.indexes.contains_key(name)
            || self.other_relations.contains(name)
    }

    /// Whether only a schema file has declared this index on the table.
    fn shows_index(&self, name: &Name, table: &Name) -> bool {
        self.indexes
            .get(name)
            .is_some_and(|index| index.shown && index.table == *table)
    }

    fn constraint_exists(&self, name: &Name) -> bool {
        self.tables.iter().any(|(table, definition)| {
            table.schema == name.schema && definition.other_constraints.contains(&name.object)
        }) || self.domain_constraints.iter().any(|(domain, constraints)| {
            domain.schema == name.schema && constraints.contains(&name.object)
        })
    }

    fn add_constraint(&mut self, table: &Name, constraint: Constraint, location: Location<'a>) {
        let Some(table_definition) = self.tables.get_mut(table) else {
            self.uncertain_namespaces.insert(table.schema.clone());
            return;
        };
        let Constraint::Index(constraint) = constraint else {
            if let Some(name) = constraint.other_name() {
                table_definition.other_constraints.insert(name);
            }
            return;
        };
        let definition = constraint.keys.map(|keys| Definition {
            keys,
            include: Vec::new(),
            immediate_unique: !constraint.deferrable,
            nulls_distinct: constraint.nulls_distinct,
        });
        let name = constraint.name.or_else(|| {
            let columns = constraint.columns.as_deref()?;
            let label = if constraint.primary { "pkey" } else { "key" };
            let columns = (!constraint.primary).then_some(columns);
            self.generated_index_name(table, columns, label, true)
                .map(|name| name.object)
        });
        match name {
            Some(owner) => {
                self.register_constraint_index(table, owner, definition, location);
            }
            _ => {
                let table = self.tables.entry(table.clone()).or_default();
                table.unbound_indexes.push(definition);
            }
        }
    }

    fn generated_index_name(
        &self,
        table: &Name,
        columns: Option<&str>,
        label: &str,
        constraint: bool,
    ) -> Option<Name> {
        if self.uncertain_namespaces.contains(&table.schema)
            || !constraint && self.uncertain_index_namespaces.contains(&table.schema)
        {
            return None;
        }
        generated_names(table, columns, label).find(|name| {
            !self.relation_exists(name) && (!constraint || !self.constraint_exists(name))
        })
    }

    fn register_constraint_index(
        &mut self,
        table: &Name,
        owner: String,
        definition: Option<Definition>,
        location: Location<'a>,
    ) {
        self.indexes
            .entry(table.sibling(&owner))
            .or_insert_with(|| Index {
                table: table.clone(),
                definition,
                opaque_columns: None,
                duplicate_candidate: false,
                location,
                owner: Some(owner),
                protected: false,
                order: 0,
                shown: false,
                maybe: None,
            });
    }

    fn mark_unbound_indexes_uncertain(&mut self, name: &Name) {
        for (table, definition) in &self.tables {
            if table.schema == name.schema && !definition.unbound_indexes.is_empty() {
                self.uncertain.insert(table.clone());
            }
        }
    }

    fn create_index(
        &mut self,
        index: &CreateIndex,
        table: Name,
        location: Location<'a>,
        kind: FileKind,
    ) {
        let columns = index_column_names(index).filter(|_| index.name.is_none());
        let name = if index.name.is_some() {
            index_name(index, &table)
        } else {
            columns
                .as_deref()
                .and_then(|columns| self.generated_index_name(&table, Some(columns), "idx", false))
        };
        let Some(name) = name else {
            if index.name.is_none() {
                self.uncertain_index_namespaces.insert(table.schema.clone());
            }
            self.uncertain.insert(table);
            return;
        };
        if self.relation_exists(&name) {
            // Without IF NOT EXISTS a migration built the index a schema file
            // shows. A second statement for it fails.
            if kind == FileKind::Migration
                && !index.if_not_exists
                && let Some(built) = self.indexes.get_mut(&name)
                && built.table == table
            {
                built.shown = false;
            }
            return;
        }
        let is_btree =
            matches!(index.using, None | Some(IndexType::BTree)) && index.index_options.is_empty();
        let definition = (is_btree && index.predicate.is_none())
            .then(|| keys(&index.columns))
            .flatten()
            .map(|keys| Definition {
                keys,
                include: index.include.iter().map(normalize).collect(),
                immediate_unique: index.unique,
                nulls_distinct: index.nulls_distinct.unwrap_or(true),
            });
        // An unnamed statement always finds a free name, so an equal index a
        // schema file shows under a name PostgreSQL tried first may be the one
        // this statement built. Where a migration also created the table, the
        // schema file is a later state and it is. Elsewhere the copy is kept.
        // Storage options are not compared, so neither index may have any.
        let plain = index.with.is_empty() && index.alter_options.is_empty();
        let built = (kind == FileKind::Migration && definition.is_some() && plain)
            .then_some(columns.as_deref())
            .flatten()
            .and_then(|columns| {
                generated_names(&table, Some(columns), "idx")
                    .take_while(|tried| *tried != name)
                    .find(|tried| {
                        self.shows_index(tried, &table)
                            && self.indexes[tried].duplicate_candidate
                            && self.indexes[tried].definition == definition
                    })
            });
        let mut maybe = None;
        if let Some(name) = built
            && let Some(built) = self.indexes.get_mut(&name)
        {
            built.shown = false;
            if self.tables.get(&table).is_some_and(|table| !table.snapshot) {
                return;
            }
            maybe = Some((name, built.order));
        }
        let opaque_columns = if definition.is_none() {
            self.tables
                .get(&table)
                .and_then(|table| index_dependencies(index, table))
        } else {
            None
        };
        self.index_order += 1;
        self.indexes.insert(
            name,
            Index {
                table,
                definition,
                opaque_columns,
                duplicate_candidate: plain,
                location,
                owner: None,
                protected: false,
                order: self.index_order,
                shown: kind == FileKind::Baseline,
                maybe,
            },
        );
    }

    fn alter_table(
        &mut self,
        table: &Name,
        op: AlterTableOperation,
        created: &mut BTreeSet<Name>,
        location: Location<'a>,
    ) {
        match op {
            AlterTableOperation::AddColumn { column_def, .. } => {
                if let Some(removals) = self.dropped.get_mut(table) {
                    removals.remove(&normalize(&column_def.name));
                }
                if let Some(definition) = self.tables.get_mut(table) {
                    definition.add_column(&column_def);
                    if FileKind::of(location.path) == Some(FileKind::Baseline) {
                        definition.shown.insert(normalize(&column_def.name));
                    }
                }
                for constraint in column_constraints(&column_def) {
                    self.add_constraint(table, constraint, location);
                }
            }
            AlterTableOperation::AlterColumn {
                column_name,
                op: AlterColumnOperation::SetDataType { data_type, .. },
            } => {
                let column = normalize(&column_name);
                if let Some(definition) = self.tables.get_mut(table)
                    && let Some(limit) = definition.columns.get_mut(&column)
                {
                    *limit = Stored::for_type(&data_type);
                    // A migration has now set the type.
                    if FileKind::of(location.path) == Some(FileKind::Migration) {
                        definition.shown.remove(&column);
                    }
                }
            }
            AlterTableOperation::AddConstraint { constraint, .. } => {
                self.add_constraint(table, Constraint::from_table(&constraint), location);
            }
            AlterTableOperation::DropConstraint { name, .. } => {
                let name = normalize(&name);
                if !self.remove_constraint_index(table, &name)
                    && let Some(definition) = self.tables.get_mut(table)
                    && !definition.other_constraints.remove(&name)
                    && !definition.unbound_indexes.is_empty()
                {
                    self.uncertain.insert(table.clone());
                }
            }
            AlterTableOperation::RenameConstraint { old_name, new_name } => {
                let old = normalize(&old_name);
                let new = normalize(&new_name);
                let old_index = table.sibling(&old);
                if self.indexes.get(&old_index).is_some_and(|index| {
                    &index.table == table && index.owner.as_deref() == Some(&old)
                }) {
                    if let Some(mut index) = self.indexes.remove(&old_index) {
                        index.owner = Some(new.clone());
                        self.indexes.insert(table.sibling(&new), index);
                    }
                } else if let Some(definition) = self.tables.get_mut(table) {
                    if definition.other_constraints.remove(&old) {
                        definition.other_constraints.insert(new);
                    } else if !definition.unbound_indexes.is_empty() {
                        self.uncertain.insert(table.clone());
                    }
                }
            }
            AlterTableOperation::ReplicaIdentity { identity } => {
                for (name, index) in &mut self.indexes {
                    if &index.table == table {
                        index.protected = matches!(&identity, ReplicaIdentity::Index(ident) if normalize(ident) == name.object);
                    }
                }
            }
            AlterTableOperation::RenameTable {
                table_name: RenameTableNameKind::As(name) | RenameTableNameKind::To(name),
            } => {
                if let Some(parts) = object_parts(&name) {
                    if let [object] = parts.as_slice() {
                        self.move_table(table, table.sibling(object), created);
                    }
                }
            }
            AlterTableOperation::RenameColumn {
                old_column_name,
                new_column_name,
            } => {
                let old = normalize(&old_column_name);
                let new = normalize(&new_column_name);
                if let Some(removals) = self.dropped.get_mut(table) {
                    removals.remove(&new);
                }
                if let Some(definition) = self.tables.get_mut(table) {
                    let limit = definition.columns.remove(&old).flatten();
                    definition.columns.insert(new.clone(), limit);
                    // The new name takes the old column's type, and with it
                    // whether only a schema file declared that type.
                    if definition.shown.remove(&old) {
                        definition.shown.insert(new.clone());
                    } else {
                        definition.shown.remove(&new);
                    }
                    for index in definition.unbound_indexes.iter_mut().flatten() {
                        rename_key(&mut index.keys, &old, &new);
                    }
                }
                for index in self
                    .indexes
                    .values_mut()
                    .filter(|index| &index.table == table)
                {
                    if let Some(definition) = &mut index.definition {
                        rename_key(&mut definition.keys, &old, &new);
                        for column in &mut definition.include {
                            if *column == old {
                                column.clone_from(&new);
                            }
                        }
                    }
                    if let Some(columns) = &mut index.opaque_columns
                        && columns.remove(&old)
                    {
                        columns.insert(new.clone());
                    }
                }
            }
            AlterTableOperation::DropColumn { column_names, .. } => {
                let removed: BTreeSet<_> = column_names.iter().map(normalize).collect();
                let has_removed_key =
                    |keys: &[Key]| keys.iter().any(|key| removed.contains(&key.column));
                if let Some(definition) = self.tables.get_mut(table) {
                    definition
                        .columns
                        .retain(|column, _| !removed.contains(column));
                    definition.shown.retain(|column| !removed.contains(column));
                    definition.unbound_indexes.retain(|index| {
                        index
                            .as_ref()
                            .is_none_or(|index| !has_removed_key(&index.keys))
                    });
                    if !definition.other_constraints.is_empty() {
                        self.uncertain_namespaces.insert(table.schema.clone());
                    }
                }
                if self.indexes.values().any(|index| {
                    &index.table == table && index.owner.is_some() && index.definition.is_none()
                }) {
                    self.uncertain_namespaces.insert(table.schema.clone());
                }
                self.indexes.retain(|_, index| {
                    &index.table != table
                        || index.definition.as_ref().is_some_and(|definition| {
                            !has_removed_key(&definition.keys)
                                && definition
                                    .include
                                    .iter()
                                    .all(|column| !removed.contains(column))
                        })
                        || index
                            .opaque_columns
                            .as_ref()
                            .is_some_and(|columns| columns.is_disjoint(&removed))
                });
            }
            _ => {}
        }
    }

    fn remove_constraint_index(&mut self, table: &Name, owner: &str) -> bool {
        let name = table.sibling(owner);
        if self
            .indexes
            .get(&name)
            .is_some_and(|index| &index.table == table && index.owner.as_deref() == Some(owner))
        {
            self.indexes.remove(&name);
            true
        } else {
            false
        }
    }

    fn drop_table(&mut self, name: &Name, created: &mut BTreeSet<Name>) {
        self.tables.remove(name);
        self.other_relations.remove(name);
        self.indexes.retain(|_, index| &index.table != name);
        self.uncertain.remove(name);
        self.dropped.remove(name);
        created.remove(name);
    }

    fn move_table(&mut self, old: &Name, new: Name, created: &mut BTreeSet<Name>) {
        if old.is_temporary() != new.is_temporary() {
            return;
        }
        if let Some(table) = self.tables.remove(old) {
            self.tables.insert(new.clone(), table);
        }
        if self.other_relations.remove(old) {
            self.other_relations.insert(new.clone());
        }
        if self.uncertain.remove(old) {
            self.uncertain.insert(new.clone());
        }
        if let Some(removals) = self.dropped.remove(old) {
            self.dropped.insert(new.clone(), removals);
        }
        if created.remove(old) {
            created.insert(new.clone());
        }
        let indexes: Vec<_> = self
            .indexes
            .iter()
            .filter(|(_, index)| &index.table == old)
            .map(|(name, _)| name.clone())
            .collect();
        for name in indexes {
            if let Some(mut index) = self.indexes.remove(&name) {
                index.table = new.clone();
                index.shown = false;
                self.indexes.insert(
                    Name {
                        schema: new.schema.clone(),
                        object: name.object,
                    },
                    index,
                );
            }
        }
    }

    pub fn duplicate_findings(&self, findings: &mut Vec<Finding>) {
        let mut ordered: Vec<_> = self.indexes.iter().collect();
        ordered.sort_by_key(|(_, index)| index.order);
        let mut first = BTreeMap::new();
        for (name, index) in ordered {
            let Some(definition) = &index.definition else {
                continue;
            };
            if !index.duplicate_candidate
                || self.uncertain.contains(&index.table)
                || index.owner.is_some()
                || index.protected
                || index.maybe.as_ref().is_some_and(|(name, order)| {
                    // Another index may have taken the name since.
                    self.indexes
                        .get(name)
                        .is_some_and(|shown| shown.order == *order)
                })
            {
                continue;
            }
            match first.entry((&index.table, definition)) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(name);
                }
                std::collections::btree_map::Entry::Occupied(entry) => {
                    findings.push(index.location.finding(DUPLICATE_INDEX, format!(
                        "Indexes {} and {} have the same B-tree definition on {}.", name.display(), entry.get().display(), index.table.display()
                    ), Some("Confirm dependency and workload requirements before removing one index.".to_owned())));
                }
            }
        }
    }

    pub fn query_indexes<'s>(
        &'s self,
        table: &'s Name,
    ) -> Option<impl Iterator<Item = (&'s [Key], bool)> + 's> {
        let definition = self.tables.get(table)?;
        if self.uncertain.contains(table) || table.is_temporary() {
            return None;
        }
        Some(
            definition
                .unbound_indexes
                .iter()
                .flatten()
                .map(|index| (index.keys.as_slice(), index.immediate_unique))
                .chain(
                    self.indexes
                        .values()
                        .filter(move |index| &index.table == table)
                        .filter_map(|index| {
                            let definition = index.definition.as_ref()?;
                            Some((definition.keys.as_slice(), definition.immediate_unique))
                        }),
                ),
        )
    }

    pub fn dropped_column(&self, table: &Name, column: &str) -> Option<Location<'a>> {
        if table.is_temporary()
            || self.uncertain.contains(table)
            || self
                .tables
                .get(table)
                .is_some_and(|definition| definition.has_column(column))
        {
            return None;
        }
        self.dropped.get(table)?.get(column).copied()
    }
}

/// The names PostgreSQL tries in turn for an index or constraint it names.
fn generated_names<'s>(
    table: &'s Name,
    columns: Option<&'s str>,
    label: &'s str,
) -> impl Iterator<Item = Name> + 's {
    (0..).map(move |suffix| {
        let label = if suffix == 0 {
            label.to_owned()
        } else {
            format!("{label}{suffix}")
        };
        table.sibling(&generated_name(&table.object, columns, &label))
    })
}

fn index_name(index: &CreateIndex, table: &Name) -> Option<Name> {
    let names = object_parts(index.name.as_ref()?)?;
    Some(table.sibling(names.last()?))
}

fn index_dependencies(index: &CreateIndex, table: &Table) -> Option<BTreeSet<String>> {
    let mut columns = index.include.iter().map(normalize).collect();
    for expr in index
        .columns
        .iter()
        .map(|key| &key.column.expr)
        .chain(index.predicate.iter())
    {
        record_index_dependencies(expr, table, &mut columns)?;
    }
    Some(columns)
}

fn record_index_dependencies(
    expr: &Expr,
    table: &Table,
    columns: &mut BTreeSet<String>,
) -> Option<()> {
    match expr {
        Expr::Identifier(name) => {
            let column = normalize(name);
            if !table.has_column(&column) {
                return None;
            }
            columns.insert(column);
        }
        Expr::Value(_) => {}
        Expr::Cast {
            expr, format: None, ..
        }
        | Expr::Collate { expr, .. }
        | Expr::IsNull(expr)
        | Expr::IsNotNull(expr)
        | Expr::Nested(expr)
        | Expr::UnaryOp { expr, .. } => record_index_dependencies(expr, table, columns)?,
        Expr::BinaryOp { left, right, .. }
        | Expr::IsDistinctFrom(left, right)
        | Expr::IsNotDistinctFrom(left, right) => {
            record_index_dependencies(left, table, columns)?;
            record_index_dependencies(right, table, columns)?;
        }
        Expr::Function(function) => {
            let FunctionArguments::List(args) = &function.args else {
                return None;
            };
            if !matches!(function.parameters, FunctionArguments::None)
                || function.filter.is_some()
                || function.over.is_some()
                || !function.within_group.is_empty()
                || !args.clauses.is_empty()
            {
                return None;
            }
            for arg in &args.args {
                let (FunctionArg::Unnamed(FunctionArgExpr::Expr(expr))
                | FunctionArg::Named {
                    arg: FunctionArgExpr::Expr(expr),
                    ..
                }) = arg
                else {
                    return None;
                };
                record_index_dependencies(expr, table, columns)?;
            }
        }
        // Unsupported expressions may refer to a dropped column or a whole row.
        _ => return None,
    }
    Some(())
}

fn index_column_names(index: &CreateIndex) -> Option<String> {
    let count = index.columns.len() + index.include.len();
    if index.columns.is_empty() || count > 32 {
        return None;
    }
    let mut columns = Vec::with_capacity(count);
    for column in &index.columns {
        let Expr::Identifier(name) = &column.column.expr else {
            return None;
        };
        columns.push(normalize(name));
    }
    columns.extend(index.include.iter().map(normalize));

    // PostgreSQL disambiguates repeated index attribute names before joining them.
    let mut used = BTreeSet::new();
    for column in &mut columns {
        if used.insert(column.clone()) {
            continue;
        }
        for suffix in 1.. {
            let suffix = suffix.to_string();
            let short = truncate(column, IDENTIFIER_BYTES - suffix.len());
            let candidate = format!("{short}{suffix}");
            if used.insert(candidate.clone()) {
                *column = candidate;
                break;
            }
        }
    }
    Some(columns.join("_"))
}

fn rename_key(keys: &mut [Key], old: &str, new: &str) {
    for key in keys {
        if key.column == old {
            key.column = new.to_owned();
        }
    }
}

fn query_returns_no_rows(query: &Query) -> bool {
    fn is_zero(expr: &Expr) -> bool {
        matches!(literal(expr), Some(Value::Number(value, _)) if value == "0")
    }

    if matches!(&query.limit_clause, Some(LimitClause::LimitOffset { limit: Some(limit), .. }) if is_zero(limit))
        || query
            .fetch
            .as_ref()
            .and_then(|fetch| fetch.quantity.as_ref())
            .is_some_and(is_zero)
    {
        return true;
    }
    match query.body.as_ref() {
        SetExpr::Query(query) => query_returns_no_rows(query),
        SetExpr::Select(select) => {
            // Aggregation may return a row even when WHERE removes every input row.
            matches!(
                select.selection.as_ref().and_then(literal),
                Some(Value::Boolean(false) | Value::Null)
            ) && select.distinct.is_none()
                && select.having.is_none()
                && select.named_window.is_empty()
                && query.order_by.is_none()
                && matches!(&select.group_by, GroupByExpr::Expressions(keys, modifiers) if keys.is_empty() && modifiers.is_empty())
                && select.projection.iter().all(|item| match item {
                    SelectItem::UnnamedExpr(expr) | SelectItem::ExprWithAlias { expr, .. } => {
                        matches!(
                            expr,
                            Expr::Identifier(_) | Expr::CompoundIdentifier(_) | Expr::Value(_)
                        )
                    }
                    SelectItem::QualifiedWildcard(
                        SelectItemQualifiedWildcardKind::ObjectName(_),
                        _,
                    )
                    | SelectItem::Wildcard(_) => true,
                    _ => false,
                })
        }
        _ => false,
    }
}

fn literal(expr: &Expr) -> Option<&Value> {
    match expr {
        Expr::Value(value) => Some(&value.value),
        Expr::Nested(expr) => literal(expr),
        _ => None,
    }
}

fn temporary_namespace_start() -> Name {
    Name {
        schema: TEMP_SCHEMA.to_owned(),
        object: String::new(),
    }
}

fn remove_temporary_entries<T>(map: &mut BTreeMap<Name, T>, first: &Name) {
    let names: Vec<_> = map
        .range((Included(first), Unbounded))
        .take_while(|(name, _)| name.is_temporary())
        .map(|(name, _)| name.clone())
        .collect();
    for name in names {
        map.remove(&name);
    }
}

fn bind(name: &ObjectName, path: &[String], exists: impl Fn(&Name) -> bool) -> Option<Name> {
    match object_parts(name)?.as_slice() {
        [schema, object] => Some(Name {
            schema: schema.clone(),
            object: object.clone(),
        }),
        [object] => path
            .iter()
            .map(|schema| Name {
                schema: schema.clone(),
                object: object.clone(),
            })
            .find(exists)
            .or_else(|| {
                path.first().map(|schema| Name {
                    schema: schema.clone(),
                    object: object.clone(),
                })
            }),
        _ => None,
    }
}

fn create_relation_name(name: &ObjectName, path: &[String], temporary: bool) -> Option<Name> {
    if temporary {
        match object_parts(name)?.as_slice() {
            [object] => Some(Name {
                schema: TEMP_SCHEMA.to_owned(),
                object: object.clone(),
            }),
            [schema, object] if schema == TEMP_SCHEMA => Some(Name {
                schema: schema.clone(),
                object: object.clone(),
            }),
            _ => None,
        }
    } else {
        bind(name, path, |_| false)
    }
}

fn bind_relation(
    name: &ObjectName,
    path: &[String],
    exists: impl Fn(&Name) -> bool,
) -> Option<Name> {
    if !path.iter().any(|schema| schema == TEMP_SCHEMA)
        && let [object] = object_parts(name)?.as_slice()
    {
        let temporary = Name {
            schema: TEMP_SCHEMA.to_owned(),
            object: object.clone(),
        };
        if exists(&temporary) {
            return Some(temporary);
        }
    }
    bind(name, path, exists)
}
