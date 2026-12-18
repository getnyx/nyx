use sqlparser::ast::{
    ColumnDef, ColumnOption, ConstraintCharacteristics, CreateTable, DeferrableInitial, Expr,
    Ident, IndexColumn, IndexType, NullsDistinctOption, OrderByOptions, PrimaryKeyConstraint,
    TableConstraint, UniqueConstraint,
};
use sqlparser::tokenizer::Location;

use super::normalize;
use super::schema::{Key, keys};

pub(super) const IDENTIFIER_BYTES: usize = 63;

pub(super) enum Constraint {
    Index(ConstraintIndex),
    Check(Option<String>),
    ForeignKey(Option<String>),
    Other,
}

pub(super) struct ConstraintIndex {
    pub name: Option<String>,
    pub primary: bool,
    pub columns: Option<String>,
    pub keys: Option<Vec<Key>>,
    pub nulls_distinct: bool,
    pub deferrable: bool,
    deferred: bool,
}

impl ConstraintIndex {
    fn primary(constraint: &PrimaryKeyConstraint) -> Self {
        let mut index = Self::from_columns(&constraint.columns, constraint.name.as_ref());
        index.primary = true;
        index.set_options(
            &constraint.index_type,
            constraint.index_options.is_empty(),
            constraint.characteristics.as_ref(),
        );
        index
    }

    fn unique(constraint: &UniqueConstraint) -> Self {
        let mut index = Self::from_columns(&constraint.columns, constraint.name.as_ref());
        index.nulls_distinct = constraint.nulls_distinct != NullsDistinctOption::NotDistinct;
        index.set_options(
            &constraint.index_type,
            constraint.index_options.is_empty(),
            constraint.characteristics.as_ref(),
        );
        index
    }

    fn from_columns(columns: &[IndexColumn], name: Option<&Ident>) -> Self {
        let column_names = columns
            .iter()
            .map(|column| match &column.column.expr {
                Expr::Identifier(name) => Some(normalize(name)),
                _ => None,
            })
            .collect::<Option<Vec<_>>>();
        Self {
            name: name.map(normalize),
            primary: false,
            columns: column_names.map(|names| names.join("_")),
            keys: keys(columns),
            nulls_distinct: true,
            deferrable: false,
            deferred: false,
        }
    }

    fn set_options(
        &mut self,
        index_type: &Option<IndexType>,
        plain_indexes: bool,
        characteristics: Option<&ConstraintCharacteristics>,
    ) {
        if !matches!(index_type, None | Some(IndexType::BTree)) || !plain_indexes {
            self.keys = None;
        }
        if let Some(characteristics) = characteristics {
            self.deferrable = is_deferrable(characteristics);
            self.deferred = characteristics.initially == Some(DeferrableInitial::Deferred);
        }
    }

    fn on_column(mut self, column: &ColumnDef, name: Option<&Ident>) -> Self {
        let column = normalize(&column.name);
        self.name = name.map(normalize).or(self.name);
        self.columns = Some(column.clone());
        self.keys = Some(vec![Key::new(column, OrderByOptions::default())]);
        self
    }

    fn same_index(&self, other: &Self) -> bool {
        self.keys.is_some()
            && self.keys == other.keys
            && self.nulls_distinct == other.nulls_distinct
            && self.deferrable == other.deferrable
            && self.deferred == other.deferred
    }
}

pub(super) fn is_deferrable(characteristics: &ConstraintCharacteristics) -> bool {
    characteristics
        .deferrable
        .unwrap_or(characteristics.initially == Some(DeferrableInitial::Deferred))
}

impl Constraint {
    pub fn from_table(constraint: &TableConstraint) -> Self {
        match constraint {
            TableConstraint::PrimaryKey(key) => Self::Index(ConstraintIndex::primary(key)),
            TableConstraint::Unique(key) => Self::Index(ConstraintIndex::unique(key)),
            TableConstraint::Check(check) => Self::Check(check.name.as_ref().map(normalize)),
            TableConstraint::ForeignKey(key) => Self::ForeignKey(key.name.as_ref().map(normalize)),
            _ => Self::Other,
        }
    }

    pub fn from_column(column: &ColumnDef) -> impl Iterator<Item = Self> + '_ {
        column.options.iter().filter_map(|option| {
            let name = option.name.as_ref();
            match &option.option {
                ColumnOption::PrimaryKey(key) => Some(Self::Index(
                    ConstraintIndex::primary(key).on_column(column, name),
                )),
                ColumnOption::Unique(key) => Some(Self::Index(
                    ConstraintIndex::unique(key).on_column(column, name),
                )),
                ColumnOption::Check(check) => {
                    Some(Self::Check(name.or(check.name.as_ref()).map(normalize)))
                }
                ColumnOption::ForeignKey(key) => {
                    Some(Self::ForeignKey(name.or(key.name.as_ref()).map(normalize)))
                }
                _ => None,
            }
        })
    }

    pub fn other_name(self) -> Option<String> {
        match self {
            Self::Check(name) | Self::ForeignKey(name) => name,
            _ => None,
        }
    }

    fn creation_order(&self) -> u8 {
        match self {
            Self::Check(_) => 0,
            Self::Index(index) if index.primary => 1,
            Self::Index(_) => 2,
            _ => 3,
        }
    }
}

pub(super) fn table_constraints(table: &CreateTable) -> Vec<Constraint> {
    use sqlparser::ast::Spanned;

    ordered_constraints(
        table
            .columns
            .iter()
            .flat_map(|column| {
                Constraint::from_column(column)
                    .map(move |constraint| (column.name.span.start, constraint))
            })
            .chain(
                table.constraints.iter().map(|constraint| {
                    (constraint.span().start, Constraint::from_table(constraint))
                }),
            ),
    )
}

pub(super) fn column_constraints(column: &ColumnDef) -> Vec<Constraint> {
    ordered_constraints(
        Constraint::from_column(column).map(|constraint| (column.name.span.start, constraint)),
    )
}

fn ordered_constraints(
    constraints: impl Iterator<Item = (Location, Constraint)>,
) -> Vec<Constraint> {
    let mut constraints = constraints.collect::<Vec<_>>();
    constraints.sort_by_key(|(location, constraint)| (constraint.creation_order(), *location));

    // PostgreSQL merges equivalent index constraints within CREATE TABLE and
    // inline column definitions, preferring the primary key and retaining a name.
    let mut ordered = Vec::new();
    for (_, constraint) in constraints {
        if let Constraint::Index(index) = &constraint
            && let Some(prior) = ordered.iter_mut().find_map(|prior| match prior {
                Constraint::Index(prior) if prior.same_index(index) => Some(prior),
                _ => None,
            })
        {
            if prior.name.is_none() {
                prior.name.clone_from(&index.name);
            }
        } else {
            ordered.push(constraint);
        }
    }
    ordered
}

pub(super) fn truncate(value: &str, mut bytes: usize) -> &str {
    bytes = bytes.min(value.len());
    while !value.is_char_boundary(bytes) {
        bytes -= 1;
    }
    &value[..bytes]
}

// PostgreSQL's makeObjectName shortens the longest component first (the
// column component wins ties), then clips both at encoding boundaries.
pub(super) fn generated_name(table: &str, columns: Option<&str>, label: &str) -> String {
    let column_bytes = columns.map_or(0, str::len);
    let available = IDENTIFIER_BYTES - label.len() - 1 - usize::from(columns.is_some());
    let mut table_bytes = table.len();
    let mut column_capacity = column_bytes;
    while table_bytes + column_capacity > available {
        if table_bytes > column_capacity {
            table_bytes -= 1;
        } else {
            column_capacity -= 1;
        }
    }

    let table = truncate(table, table_bytes);
    match columns {
        Some(columns) => format!("{table}_{}_{label}", truncate(columns, column_capacity)),
        None => format!("{table}_{label}"),
    }
}
