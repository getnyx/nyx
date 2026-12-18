use sqlparser::ast::{
    AlterColumnOperation, AlterTableOperation, CastKind, CharacterLength, ColumnOption,
    CreateIndex, DataType, Expr, GeneratedExpressionMode, Ident, TableConstraint, TimezoneInfo,
};

use super::schema::Table;
use super::sql::ReindexTarget;
use super::{
    Finding, Location, MIGRATION_LOCK, MIGRATION_REWRITE, Name, identifier, normalize, object_parts,
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum TextLimit {
    Length(u64),
    Unlimited,
}

impl TextLimit {
    pub(super) fn for_type(data_type: &DataType) -> Option<Self> {
        match data_type {
            DataType::Text => Some(Self::Unlimited),
            DataType::Varchar(length)
            | DataType::CharVarying(length)
            | DataType::CharacterVarying(length) => match length {
                None => Some(Self::Unlimited),
                Some(CharacterLength::IntegerLength { length, unit: None }) => {
                    Some(Self::Length(*length))
                }
                _ => None,
            },
            _ => None,
        }
    }
}

/// The column a USING expression passes on unchanged, and whether a cast is
/// in the way. PostgreSQL looks through parentheses and casts between
/// timestamp and timestamptz.
fn passed_column(expr: &Expr) -> Option<(&Ident, bool)> {
    match expr {
        Expr::Identifier(name) => Some((name, false)),
        Expr::Nested(inner) => passed_column(inner),
        Expr::Cast {
            kind: CastKind::Cast | CastKind::DoubleColon,
            expr,
            data_type: DataType::Timestamp(None, _),
            ..
        } => passed_column(expr).map(|(name, _)| (name, true)),
        _ => None,
    }
}

/// A column type whose stored values PostgreSQL can keep through some type changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Stored {
    Text(TextLimit),
    /// `timestamp`, or `timestamptz` when zoned.
    Timestamp {
        zoned: bool,
        precision: Option<u64>,
    },
}

impl Stored {
    pub(super) fn for_type(data_type: &DataType) -> Option<Self> {
        match data_type {
            DataType::Timestamp(precision, zone) => Some(Self::Timestamp {
                zoned: matches!(zone, TimezoneInfo::WithTimeZone | TimezoneInfo::Tz),
                // PostgreSQL keeps at most 6 digits.
                precision: precision.map(|digits| digits.min(6)),
            }),
            _ => TextLimit::for_type(data_type).map(Self::Text),
        }
    }
}

pub(super) fn create_index(
    index: &CreateIndex,
    table: &Name,
    partitioned: bool,
    location: Location<'_>,
    findings: &mut Vec<Finding>,
) {
    if index.concurrently {
        return;
    }
    let index_name = index
        .name
        .as_ref()
        .and_then(object_parts)
        .and_then(|parts| parts.last().map(|name| identifier(name)));
    let index = index_name
        .as_ref()
        .map_or_else(|| "an index".to_owned(), |name| format!("index {name}"));
    let suggestion = if partitioned {
        "Evaluate building the partition indexes concurrently and attaching them to the parent index."
    } else {
        "Evaluate CREATE INDEX CONCURRENTLY outside the migration transaction."
    };
    findings.push(location.finding(
        MIGRATION_LOCK,
        format!(
            "Creating {index} on {} without CONCURRENTLY blocks writes during the build.",
            table.display()
        ),
        Some(suggestion.to_owned()),
    ));
}

pub(super) fn drop_index(
    name: &Name,
    can_use_concurrently: bool,
    location: Location<'_>,
    findings: &mut Vec<Finding>,
) {
    let suggestion = can_use_concurrently
        .then(|| "Evaluate DROP INDEX CONCURRENTLY outside the migration transaction.".to_owned());
    findings.push(location.finding(
        MIGRATION_LOCK,
        format!(
            "Dropping index {} without CONCURRENTLY takes an ACCESS EXCLUSIVE lock on its table.",
            name.display()
        ),
        suggestion,
    ));
}

pub(super) fn reindex(
    target: &ReindexTarget,
    name: &Name,
    location: Location<'_>,
    findings: &mut Vec<Finding>,
) {
    let subject = match target {
        ReindexTarget::Index(_) => format!("index {}", name.display()),
        ReindexTarget::Table(_) => format!("indexes on {}", name.display()),
    };
    findings.push(
        location.finding(
            MIGRATION_LOCK,
            format!("Rebuilding {subject} without CONCURRENTLY blocks writes during the rebuild."),
            Some(
                "Evaluate REINDEX CONCURRENTLY outside the migration transaction where supported."
                    .to_owned(),
            ),
        ),
    );
}

pub(super) fn alter_table(
    operation: &AlterTableOperation,
    table: &Name,
    definition: Option<&Table>,
    populated_here: bool,
    utc: bool,
    location: Location<'_>,
    findings: &mut Vec<Finding>,
) {
    let table = table.display();
    let (rule_id, message, suggestion) = match operation {
        AlterTableOperation::AlterColumn {
            column_name,
            op:
                AlterColumnOperation::SetDataType {
                    data_type, using, ..
                },
        } => {
            let column = normalize(column_name);
            let previous = definition.and_then(|definition| definition.stored(&column));
            let new = Stored::for_type(data_type);
            let keeps_rows = match (previous, new) {
                // PostgreSQL can reuse stored text when the new type accepts the old length limit.
                (Some(Stored::Text(old)), Some(Stored::Text(new))) => {
                    // A schema file that already shows the new length limit may
                    // show what this statement left, so the old one is not known.
                    let later = old == new
                        && new != TextLimit::Unlimited
                        && definition.is_some_and(|definition| definition.shows(&column));
                    using.is_none() && !later && old <= new
                }
                (
                    Some(Stored::Timestamp {
                        zoned: was_zoned,
                        precision: old,
                    }),
                    Some(Stored::Timestamp { zoned, precision }),
                ) => {
                    let cast = match using {
                        None => Some(false),
                        Some(expr) => passed_column(expr)
                            .filter(|(name, _)| normalize(name) == column)
                            .map(|(_, cast)| cast),
                    };
                    cast.is_some_and(|cast| {
                        // A schema file that already shows the new type was written
                        // after this migration ran, so the old type is not known.
                        // shortcut: a schema file written after two changes to one column can still pass, compare file ages if such history shows up.
                        let later = zoned == was_zoned
                            && precision == old
                            && definition.is_some_and(|definition| definition.shows(&column));
                        // A cast hides the old type and precision from PostgreSQL.
                        let same = zoned == was_zoned && !cast;
                        // PostgreSQL rounds every row unless the new precision
                        // is the full 6 digits or no lower than the old one.
                        let rounds = precision.is_some_and(|new| {
                            new < 6 && !(same && old.is_some_and(|old| old <= new))
                        });
                        // In a UTC session timestamp and timestamptz share one stored form.
                        !later && (same || utc) && !rounds
                    })
                }
                _ => false,
            };
            let column = identifier(&column);
            if keeps_rows {
                // Text and precision changes keep their indexes. A time zone change rebuilds them.
                let indexes = if matches!((previous, new),
                    (Some(Stored::Timestamp { zoned: old, .. }), Some(Stored::Timestamp { zoned, .. })) if old != zoned)
                {
                    " PostgreSQL 12 and later skip the table rewrite in a UTC session but still rebuild indexes on the column."
                } else {
                    ""
                };
                (
                    MIGRATION_LOCK,
                    format!(
                        "Changing {table}.{column} to {data_type} takes an ACCESS EXCLUSIVE lock.{indexes}"
                    ),
                    "Evaluate a lock timeout or schedule the change during a low-traffic period.",
                )
            } else {
                (
                    MIGRATION_REWRITE,
                    format!(
                        "Changing {table}.{column} to {data_type} can rewrite the table while holding an ACCESS EXCLUSIVE lock."
                    ),
                    "Check whether the conversion requires a rewrite on the target PostgreSQL version. For a rewrite, evaluate a staged backfill.",
                )
            }
        }
        AlterTableOperation::AlterColumn {
            column_name,
            op: AlterColumnOperation::SetNotNull,
        } => {
            let column = identifier(&normalize(column_name));
            (
                MIGRATION_LOCK,
                format!(
                    "Setting {table}.{column} to NOT NULL can scan the table under an ACCESS EXCLUSIVE lock."
                ),
                "Evaluate adding and validating a CHECK constraint that proves the column is non-null before setting NOT NULL.",
            )
        }
        AlterTableOperation::AddConstraint {
            constraint,
            not_valid: false,
        } => match constraint {
            TableConstraint::ForeignKey(_) | TableConstraint::Check(_) => (
                MIGRATION_LOCK,
                format!(
                    "Adding a validated constraint on {table} can scan existing rows and hold locks that block writes."
                ),
                "Evaluate adding the constraint with NOT VALID and validating it in a separate migration.",
            ),
            TableConstraint::PrimaryKey(_) | TableConstraint::Unique(_) => (
                MIGRATION_LOCK,
                format!(
                    "Adding this constraint builds a unique index on {table} while holding an ACCESS EXCLUSIVE lock."
                ),
                "Where supported, evaluate building a unique index concurrently and attaching it with USING INDEX.",
            ),
            _ => return,
        },
        AlterTableOperation::AddColumn { column_def, .. } => {
            let column = identifier(&normalize(&column_def.name));
            if serial_type(&column_def.data_type)
                || column_def
                    .options
                    .iter()
                    .any(|option| match &option.option {
                        ColumnOption::Default(expr) => volatile_default(expr),
                        ColumnOption::Generated {
                            sequence_options: Some(_),
                            generation_expr: None,
                            ..
                        }
                        | ColumnOption::Generated {
                            generation_expr_mode: Some(GeneratedExpressionMode::Stored),
                            ..
                        } => true,
                        _ => false,
                    })
            {
                (
                    MIGRATION_REWRITE,
                    format!(
                        "Adding {table}.{column} requires PostgreSQL to compute a value for existing rows and rewrite the table."
                    ),
                    if populated_here {
                        "Evaluate defining the column before populating the table."
                    } else {
                        "Evaluate a staged backfill or schedule the rewrite for a maintenance window."
                    },
                )
            } else if column_def.options.iter().any(|option| {
                matches!(
                    option.option,
                    ColumnOption::PrimaryKey(_) | ColumnOption::Unique(_)
                )
            }) {
                (
                    MIGRATION_LOCK,
                    format!(
                        "Adding {table}.{column} with a uniqueness constraint builds an index under an ACCESS EXCLUSIVE lock."
                    ),
                    "Evaluate adding the column first and building its unique index concurrently.",
                )
            } else {
                return;
            }
        }
        _ => return,
    };
    if !populated_here || rule_id == MIGRATION_REWRITE {
        findings.push(location.finding(rule_id, message, Some(suggestion.to_owned())));
    }
}

fn serial_type(data_type: &DataType) -> bool {
    let DataType::Custom(name, _) = data_type else {
        return false;
    };
    object_parts(name).is_some_and(|parts| {
        matches!(parts.as_slice(), [name] if matches!(name.as_str(),
            "smallserial" | "serial" | "bigserial" | "serial2" | "serial4" | "serial8"))
    })
}

fn volatile_default(expr: &Expr) -> bool {
    match expr {
        Expr::Function(function) => {
            let Some(parts) = object_parts(&function.name) else {
                return false;
            };
            let function = match parts.as_slice() {
                [name] => name,
                [schema, name] if schema == "pg_catalog" => name,
                _ => return false,
            };
            matches!(
                function.as_str(),
                "clock_timestamp" | "gen_random_uuid" | "nextval" | "random" | "uuidv4" | "uuidv7"
            )
        }
        Expr::BinaryOp { left, right, .. } => volatile_default(left) || volatile_default(right),
        Expr::Cast { expr, .. } | Expr::Nested(expr) | Expr::UnaryOp { expr, .. } => {
            volatile_default(expr)
        }
        _ => false,
    }
}
