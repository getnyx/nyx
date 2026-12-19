use std::collections::BTreeSet;

use sqlparser::ast::{
    AssignmentTarget, Expr, FromTable, FunctionArg, FunctionArgExpr, FunctionArguments,
    GroupByExpr, ObjectName, OrderByKind, SelectItem, SetExpr, Statement, TableObject,
};

use super::query::{column, subject};
use super::schema::Schema;
use super::{Finding, Location, MIGRATION_DROPPED_COLUMN, identifier, normalize, object_parts};

pub(super) struct Reference {
    pub table: ObjectName,
    qualifier: String,
    columns: BTreeSet<String>,
}

impl Reference {
    pub fn of(statement: &Statement) -> Option<Self> {
        let mut reference = match statement {
            Statement::Query(query) if query.with.is_none() => {
                let SetExpr::Select(select) = query.body.as_ref() else {
                    return None;
                };
                let [from] = select.from.as_slice() else {
                    return None;
                };
                let (table, qualifier) = subject(from)?;
                let mut reference = Self::new(table, qualifier);
                reference.projection(&select.projection);
                reference.expressions(select.selection.iter().chain(select.having.iter()));
                if let GroupByExpr::Expressions(keys, _) = &select.group_by {
                    reference.expressions(
                        keys.iter()
                            .filter(|key| !output_alias(key, &select.projection)),
                    );
                }
                if let Some(order) = &query.order_by {
                    if let OrderByKind::Expressions(keys) = &order.kind {
                        reference.expressions(
                            keys.iter()
                                .map(|key| &key.expr)
                                .filter(|key| !output_alias(key, &select.projection)),
                        );
                    }
                }
                reference
            }
            Statement::Update(update) => {
                let (table, qualifier) = subject(&update.table)?;
                let mut reference = Self::new(table, qualifier);
                for assignment in &update.assignments {
                    let targets = match &assignment.target {
                        AssignmentTarget::ColumnName(name) => std::slice::from_ref(name),
                        AssignmentTarget::Tuple(names) => names.as_slice(),
                    };
                    reference.columns.extend(targets.iter().filter_map(|name| {
                        match object_parts(name)?.as_slice() {
                            [column] => Some(column.clone()),
                            _ => None,
                        }
                    }));
                    if update.from.is_none() {
                        reference.expression(&assignment.value);
                    }
                }
                if update.from.is_none() {
                    reference.expressions(update.selection.iter());
                    reference.projection(update.returning.as_deref().unwrap_or_default());
                }
                reference
            }
            Statement::Insert(insert) => {
                let TableObject::TableName(table) = &insert.table else {
                    return None;
                };
                let qualifier = insert.table_alias.as_ref().map_or_else(
                    || object_parts(table)?.pop(),
                    |alias| Some(normalize(alias)),
                )?;
                let mut reference = Self::new(table, qualifier);
                reference
                    .columns
                    .extend(insert.columns.iter().map(normalize));
                reference.projection(insert.returning.as_deref().unwrap_or_default());
                reference
            }
            Statement::Delete(delete) if delete.using.is_none() => {
                let from = match &delete.from {
                    FromTable::WithFromKeyword(from) | FromTable::WithoutKeyword(from) => from,
                };
                let [from] = from.as_slice() else { return None };
                let (table, qualifier) = subject(from)?;
                let mut reference = Self::new(table, qualifier);
                reference.expressions(delete.selection.iter());
                reference.projection(delete.returning.as_deref().unwrap_or_default());
                reference
            }
            _ => return None,
        };
        // Quoted PostgreSQL identifiers may be empty in SQL parser ASTs, but cannot bind a column.
        reference.columns.retain(|column| !column.is_empty());
        (!reference.columns.is_empty()).then_some(reference)
    }

    fn new(table: &ObjectName, qualifier: String) -> Self {
        Self {
            table: table.clone(),
            qualifier,
            columns: BTreeSet::new(),
        }
    }

    fn projection(&mut self, projection: &[SelectItem]) {
        self.expressions(projection.iter().filter_map(|item| match item {
            SelectItem::UnnamedExpr(expr) | SelectItem::ExprWithAlias { expr, .. } => Some(expr),
            _ => None,
        }));
    }

    fn expressions<'a>(&mut self, expressions: impl IntoIterator<Item = &'a Expr>) {
        for expression in expressions {
            self.expression(expression);
        }
    }

    fn expression(&mut self, expression: &Expr) {
        let column = column(expression, &self.qualifier).or_else(|| {
            let Expr::CompoundIdentifier(parts) = expression else {
                return None;
            };
            let [schema, table, column] = parts.as_slice() else {
                return None;
            };
            let reference = object_parts(&self.table)?;
            (reference == [normalize(schema), normalize(table)]
                && self.qualifier == normalize(table))
            .then(|| normalize(column))
        });
        if let Some(column) = column {
            self.columns.insert(column);
            return;
        }
        match expression {
            Expr::BinaryOp { left, right, .. }
            | Expr::IsDistinctFrom(left, right)
            | Expr::IsNotDistinctFrom(left, right)
            | Expr::Like {
                expr: left,
                pattern: right,
                ..
            }
            | Expr::ILike {
                expr: left,
                pattern: right,
                ..
            } => self.expressions([left.as_ref(), right.as_ref()]),
            Expr::Cast { expr, .. }
            | Expr::Collate { expr, .. }
            | Expr::InSubquery { expr, .. }
            | Expr::IsFalse(expr)
            | Expr::IsNotFalse(expr)
            | Expr::IsTrue(expr)
            | Expr::IsNotTrue(expr)
            | Expr::IsNull(expr)
            | Expr::IsNotNull(expr)
            | Expr::IsUnknown(expr)
            | Expr::IsNotUnknown(expr)
            | Expr::UnaryOp { expr, .. }
            | Expr::Nested(expr) => self.expression(expr),
            Expr::Between {
                expr, low, high, ..
            } => self.expressions([expr.as_ref(), low.as_ref(), high.as_ref()]),
            Expr::InList { expr, list, .. } => {
                self.expression(expr);
                self.expressions(list);
            }
            Expr::Tuple(expressions) => self.expressions(expressions),
            Expr::Function(function) => {
                if let FunctionArguments::List(args) = &function.args {
                    self.expressions(args.args.iter().filter_map(|argument| match argument {
                        FunctionArg::Unnamed(FunctionArgExpr::Expr(expr)) => Some(expr),
                        _ => None,
                    }));
                }
            }
            _ => {}
        }
    }
}

fn output_alias(expr: &Expr, projection: &[SelectItem]) -> bool {
    let Expr::Identifier(name) = expr else {
        return false;
    };
    let name = normalize(name);
    projection.iter().any(
        |item| matches!(item, SelectItem::ExprWithAlias { alias, .. } if normalize(alias) == name),
    )
}

pub(super) fn find_affected_queries(
    references: Vec<(Location<'_>, Vec<String>, Reference)>,
    schema: &Schema<'_>,
    findings: &mut Vec<Finding>,
) {
    let mut reported = BTreeSet::new();
    for (location, path, reference) in references {
        let Some(table) = schema.resolve_table(&reference.table, &path) else {
            continue;
        };
        for column in reference.columns {
            let Some(removal) = schema.dropped_column(&table, &column) else {
                continue;
            };
            if reported.insert((table.clone(), column.clone())) {
                findings.push(removal.finding(
                    MIGRATION_DROPPED_COLUMN,
                    format!(
                        "The migration drops {}.{} but the query at {}:{} still references it.",
                        table.display(),
                        identifier(&column),
                        location.path,
                        location.line,
                    ),
                    Some("Deploy the query change before dropping the column.".to_owned()),
                ));
            }
        }
    }
}
