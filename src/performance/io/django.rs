//! Keep query evaluation, model resolution and QuerySet cache semantics in
//! the database analyzer. Only predicates establish a per-item dependency.
use super::*;
use crate::advisory::query_loops::ReadSites;

pub(super) fn classify<'t>(c: &Site<'_, 't>) -> Option<Read<'t>> {
    let sites = c
        .imports
        .django_reads
        .get_or_init(|| ReadSites::collect(c.function, c.bytes));
    let chain = sites.chain(c.function, c.node)?;
    let inputs = predicates(&chain, c.bytes)?;
    Some(Read {
        kind: Kind::Django,
        inputs,
    })
}

fn predicates<'t>(chain: &[Node<'t>], bytes: &[u8]) -> Option<Vec<Node<'t>>> {
    let mut inputs = Vec::new();
    for &step in chain {
        if step.kind() == "subscript" {
            continue;
        }
        let query = call(step, bytes)?;
        if !matches!(
            query.leaf,
            "filter" | "exclude" | "get" | "aget" | "contains" | "acontains"
        ) {
            continue;
        }
        for arg in children(query.args) {
            let value = match arg.kind() {
                "keyword_argument" => {
                    let key = text(arg.child_by_field_name("name")?, bytes);
                    if key.ends_with("__in") {
                        return None;
                    }
                    arg.child_by_field_name("value")?
                }
                "list_splat" | "dictionary_splat" => return None,
                _ => arg,
            };
            if inputs.len() >= 32 {
                return None;
            }
            inputs.push(value);
        }
    }
    (!inputs.is_empty()).then_some(inputs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reads(source: &str) -> Vec<(usize, Vec<&str>)> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error());
        let bytes = source.as_bytes();
        let sites = ReadSites::collect(root, bytes);
        let mut pending = vec![root];
        let mut result = Vec::new();
        while let Some(site) = pending.pop() {
            pending.extend(children(site));
            if let Some(chain) = sites.chain(root, site)
                && let Some(keys) = predicates(&chain, bytes)
            {
                result.push((
                    site.start_position().row + 1,
                    keys.into_iter().map(|n| text(n, bytes)).collect(),
                ));
            }
        }
        result.sort();
        result
    }

    #[test]
    fn associates_predicates_with_execution_and_skips_cached_reads() {
        let source = r#"from .models import Account as User
async def fetch(pk, db):
    User.objects.using(db).get(pk=pk)
    rows = User.objects.filter(user_id=pk)
    alias = rows
    alias.exists()
    rows.count()
    rows.values("name").first()
    list(alias)
    rows.exists()
    rows.count()
    await User.objects.aget(pk=pk)
    User.objects.aget(pk=pk)
    User.objects.filter(pk=pk)[0]
    User.objects.filter(pk=pk)[:2]
    list(User.objects.filter(pk=pk).iterator())
"#;
        let expected: Vec<_> = [3, 6, 7, 8, 9, 12, 14, 16]
            .into_iter()
            .map(|line| (line, vec!["pk"]))
            .collect();
        assert_eq!(reads(source), expected);
    }

    #[test]
    fn excludes_lazy_batched_shadowed_and_mutating_queries() {
        let source = r#"from shop.models import User
def fetch(ids, db):
    User.objects.filter(pk=ids)
    User.objects.filter(pk=ids).iterator()
    list(User.objects.filter(pk__in=ids))
    User.objects.in_bulk(ids)
    User.objects.filter(pk=ids).delete()
    User.objects.get_or_create(pk=ids)
    User.objects.using(db).first()
    db.objects.get(pk=ids)
def shadowed(User, key):
    return User.objects.get(pk=key)
"#;
        assert!(reads(source).is_empty());
    }
}
