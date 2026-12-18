use std::collections::{BTreeMap, BTreeSet};

use sqlparser::ast::{
    BinaryOperator, Expr, GroupByExpr, ObjectName, OrderByKind, OrderByOptions, Query, SelectItem,
    SetExpr, TableFactor, TableWithJoins, UnaryOperator, Value,
};

use super::schema::{Key, Schema};
use super::{COMPOSITE_INDEX, Finding, Location, Name, identifier, normalize, object_parts};

pub(super) struct QueryShape {
    pub table: ObjectName,
    equal: BTreeSet<String>,
    ordered: Vec<Key>,
    range: Option<String>,
}

impl QueryShape {
    pub fn of(query: &Query) -> Option<Self> {
        if query.with.is_some() {
            return None;
        }
        let SetExpr::Select(select) = query.body.as_ref() else {
            return None;
        };
        if select.distinct.is_some()
            || select.into.is_some()
            || select.having.is_some()
            || !matches!(&select.group_by, GroupByExpr::Expressions(keys, modifiers) if keys.is_empty() && modifiers.is_empty())
        {
            return None;
        }
        let [from] = select.from.as_slice() else {
            return None;
        };
        let (name, qualifier) = subject(from)?;
        let mut result = Self {
            table: name.clone(),
            equal: BTreeSet::new(),
            ordered: Vec::new(),
            range: None,
        };
        result.predicate(select.selection.as_ref()?, &qualifier)?;
        if result.equal.is_empty() {
            return None;
        }
        if let Some(order) = &query.order_by {
            let OrderByKind::Expressions(order) = &order.kind else {
                return None;
            };
            let aliases: BTreeMap<_, _> = select
                .projection
                .iter()
                .filter_map(|item| match item {
                    SelectItem::ExprWithAlias { expr, alias } => Some((normalize(alias), expr)),
                    _ => None,
                })
                .collect();
            for key in order {
                let expr = match &key.expr {
                    Expr::Identifier(name) => {
                        aliases.get(&normalize(name)).copied().unwrap_or(&key.expr)
                    }
                    _ => &key.expr,
                };
                let column = column(expr, &qualifier)?;
                if !result.equal.contains(&column)
                    && !result.ordered.iter().any(|key| key.column == column)
                {
                    result.ordered.push(Key::new(column, key.options));
                }
            }
        }
        if let Some(range) = &result.range {
            if result.equal.contains(range) {
                result.range = None;
            } else if result
                .ordered
                .first()
                .is_some_and(|key| key.column != *range)
            {
                return None;
            } else if result.ordered.is_empty() {
                result
                    .ordered
                    .push(Key::new(range.clone(), OrderByOptions::default()));
            }
        }
        (2..=32)
            .contains(&(result.equal.len() + result.ordered.len()))
            .then_some(result)
    }

    fn predicate(&mut self, expr: &Expr, qualifier: &str) -> Option<()> {
        match expr {
            Expr::Nested(expr) => self.predicate(expr, qualifier),
            Expr::BinaryOp {
                left,
                op: BinaryOperator::And,
                right,
            } => {
                self.predicate(left, qualifier)?;
                self.predicate(right, qualifier)
            }
            Expr::BinaryOp { left, op, right } => {
                let name = if value(right) {
                    column(left, qualifier)?
                } else if value(left) {
                    column(right, qualifier)?
                } else {
                    return None;
                };
                match op {
                    BinaryOperator::Eq => {
                        self.equal.insert(name);
                    }
                    BinaryOperator::Gt
                    | BinaryOperator::GtEq
                    | BinaryOperator::Lt
                    | BinaryOperator::LtEq => self.range(name)?,
                    _ => return None,
                }
                Some(())
            }
            Expr::Between {
                expr,
                negated: false,
                low,
                high,
            } if value(low) && value(high) => self.range(column(expr, qualifier)?),
            _ => None,
        }
    }

    fn range(&mut self, name: String) -> Option<()> {
        if self.range.as_ref().is_some_and(|range| *range != name) {
            return None;
        }
        self.range = Some(name);
        Some(())
    }

    fn covered_by(&self, keys: &[Key]) -> bool {
        let Some(leading) = keys.get(..self.equal.len()) else {
            return false;
        };
        if leading
            .iter()
            .map(|key| &key.column)
            .collect::<BTreeSet<_>>()
            != self.equal.iter().collect()
        {
            return false;
        }
        let Some(remaining) = keys.get(self.equal.len()..self.equal.len() + self.ordered.len())
        else {
            return false;
        };
        remaining == self.ordered
            || remaining
                .iter()
                .zip(&self.ordered)
                .all(|(actual, requested)| {
                    actual.column == requested.column
                        && actual.descending != requested.descending
                        && actual.nulls_first != requested.nulls_first
                })
    }

    fn keys(&self) -> Vec<Key> {
        self.equal
            .iter()
            .map(|name| Key::new(name.clone(), OrderByOptions::default()))
            .chain(self.ordered.iter().cloned())
            .collect()
    }
}

pub(super) fn subject(from: &TableWithJoins) -> Option<(&ObjectName, String)> {
    let TableFactor::Table {
        name,
        alias,
        args: None,
        sample: None,
        ..
    } = &from.relation
    else {
        return None;
    };
    if !from.joins.is_empty()
        || alias
            .as_ref()
            .is_some_and(|alias| !alias.columns.is_empty())
    {
        return None;
    }
    let qualifier = alias.as_ref().map_or_else(
        || object_parts(name)?.pop(),
        |alias| Some(normalize(&alias.name)),
    )?;
    Some((name, qualifier))
}

pub(super) fn column(expr: &Expr, qualifier: &str) -> Option<String> {
    match expr {
        Expr::Identifier(name) => Some(normalize(name)),
        Expr::CompoundIdentifier(parts) => match parts.as_slice() {
            [table, name] if normalize(table) == qualifier => Some(normalize(name)),
            _ => None,
        },
        Expr::Nested(expr) => column(expr, qualifier),
        _ => None,
    }
}

fn value(expr: &Expr) -> bool {
    match expr {
        Expr::Value(atom) => matches!(
            atom.value,
            Value::Number(..)
                | Value::SingleQuotedString(_)
                | Value::Boolean(_)
                | Value::Placeholder(_)
        ),
        Expr::Cast { expr, .. }
        | Expr::Nested(expr)
        | Expr::UnaryOp {
            op: UnaryOperator::Minus | UnaryOperator::Plus,
            expr,
        } => value(expr),
        Expr::TypedString(_) => true,
        _ => false,
    }
}

pub(super) fn find_candidates(
    queries: Vec<(Location<'_>, Vec<String>, QueryShape)>,
    schema: &Schema<'_>,
    findings: &mut Vec<Finding>,
) {
    let mut seen = BTreeSet::<(Name, Vec<Key>)>::new();
    for (location, path, query) in queries {
        let Some(table) = schema.resolve_table(&query.table, &path) else {
            continue;
        };
        let Some(definition) = schema.tables.get(&table) else {
            continue;
        };
        let Some(mut existing) = schema.query_indexes(&table) else {
            continue;
        };
        let keys = query.keys();
        if keys.iter().any(|key| !definition.has_column(&key.column))
            || existing.any(|(keys, immediate_unique)| {
                query.covered_by(keys)
                    || immediate_unique && keys.iter().all(|key| query.equal.contains(&key.column))
            })
            || !seen.insert((table.clone(), keys.clone()))
        {
            continue;
        }
        let columns = keys.iter().map(display_key).collect::<Vec<_>>().join(", ");
        findings.push(location.finding(
            COMPOSITE_INDEX,
            format!("The query on {} has no matching full B-tree index in the analyzed schema for ({columns}).", table.display()),
            Some(format!("Check the query plan with EXPLAIN and evaluate CREATE INDEX ON {} ({columns});", table.display())),
        ));
    }
}

fn display_key(key: &Key) -> String {
    let mut result = identifier(&key.column);
    if key.descending {
        result.push_str(" DESC");
    }
    if key.nulls_first != key.descending {
        result.push_str(if key.nulls_first {
            " NULLS FIRST"
        } else {
            " NULLS LAST"
        });
    }
    result
}
