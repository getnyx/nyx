//! A single parameterized SELECT. Token boundaries matter for quoted
//! identifiers, string literals and comments that resemble bind markers.

use sqlparser::{
    dialect::{MySqlDialect, PostgreSqlDialect, SQLiteDialect},
    keywords::Keyword,
    tokenizer::{Token, Tokenizer},
};
use std::collections::HashSet;

pub(super) fn point_read(sql: &str) -> bool {
    parameters(sql).is_some()
}

pub(in crate::performance) enum Parameters {
    Positional(usize),
    Named(HashSet<String>),
}

// Only model a plain table lookup. Even a SELECT can acquire locks or
// call a function with side effects. Avoid guessing at grouped expressions,
// function calls, subqueries or bind markers outside the predicate.
pub(in crate::performance) fn pg_lookup(sql: &str) -> Option<usize> {
    if sql.len() > 64 * 1024 {
        return None;
    }
    let tokens = Tokenizer::new(&PostgreSqlDialect {}, sql).tokenize().ok()?;
    lookup(tokens, '$')
}

/// Psycopg formats placeholders before PostgreSQL parses the statement.
/// Number each occurrence separately, including repeated names. A marker
/// hidden in a comment or literal then leaves a gap or a missing final bind.
pub(super) fn psycopg_lookup(sql: &str) -> Option<Parameters> {
    if sql.len() > 64 * 1024 || !sql.contains('%') || sql.contains(['$', '?']) {
        return None;
    }
    let mut remaining = sql;
    let mut query = String::with_capacity(sql.len());
    let mut names = HashSet::new();
    let mut count = 0;
    while let Some((prefix, part)) = remaining.split_once('%') {
        query.push_str(prefix);
        if let Some(rest) = part.strip_prefix('%') {
            query.push('%');
            remaining = rest;
            continue;
        }
        if count == 32 {
            return None;
        }
        let rest = if let Some(named) = part.strip_prefix('(') {
            let (key, rest) = named.split_once(")s")?;
            if count > 0 && names.is_empty()
                || key.is_empty()
                || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return None;
            }
            names.insert(key.to_owned());
            rest
        } else {
            if !names.is_empty() {
                return None;
            }
            part.strip_prefix('s')?
        };
        count += 1;
        query.push('$');
        query.push_str(&count.to_string());
        remaining = rest;
    }
    query.push_str(remaining);
    if count == 0 || pg_lookup(&query)? != count {
        return None;
    }
    Some(if names.is_empty() {
        Parameters::Positional(count)
    } else {
        Parameters::Named(names)
    })
}

/// mysql2 uses unnumbered question marks. Skip user variables and MySQL's
/// executable comments, which can change the statement seen by the server.
pub(in crate::performance) fn mysql_lookup(sql: &str) -> Option<usize> {
    if sql.len() > 64 * 1024
        || !sql.contains('?')
        || sql.contains(['$', '@'])
        || sql.contains("/*!")
        || sql.contains("/*M!")
    {
        return None;
    }
    let tokens = Tokenizer::new(&MySqlDialect {}, sql).tokenize().ok()?;
    let mut equality = false;
    for token in &tokens {
        match token {
            Token::Whitespace(_) => continue,
            Token::Placeholder(p) if p != "?" || !equality => return None,
            Token::Word(w) if w.keyword == Keyword::SQL_CALC_FOUND_ROWS => return None,
            _ => equality = *token == Token::Eq,
        }
    }
    lookup(tokens, '?')
}

/// Different database/sql drivers use different positional markers. Require
/// one convention per query and a complete, gap-free set of positions.
pub(in crate::performance) fn go_lookup(sql: &str) -> Option<usize> {
    if sql.len() > 64 * 1024 {
        return None;
    }
    if !sql.contains('?') {
        return pg_lookup(sql);
    }
    let tokens = Tokenizer::new(&SQLiteDialect {}, sql).tokenize().ok()?;
    // An apparent marker in a string or comment does not select a driver.
    let marker = tokens
        .iter()
        .find_map(|token| match token {
            Token::Placeholder(p) => p.chars().next(),
            _ => None,
        })
        .filter(|marker| matches!(marker, '?' | '$'))?;
    lookup(tokens, marker)
}

/// JDBC setters number unnumbered question marks from one, in SQL order.
pub(in crate::performance) fn jdbc_lookup(sql: &str) -> Option<usize> {
    if sql.len() > 64 * 1024 || !sql.contains('?') {
        return None;
    }
    let tokens = Tokenizer::new(&SQLiteDialect {}, sql).tokenize().ok()?;
    if tokens
        .iter()
        .any(|t| matches!(t, Token::Placeholder(p) if p != "?"))
    {
        return None;
    }
    lookup(tokens, '?')
}

/// PDO accepts either question marks or :names. Require a single binding
/// for each equality predicate, with no numbered or repeated markers.
pub(in crate::performance) fn pdo_lookup(sql: &str) -> Option<Parameters> {
    if sql.len() > 64 * 1024 || !sql.contains(['?', ':']) {
        return None;
    }
    let tokens = Tokenizer::new(&SQLiteDialect {}, sql).tokenize().ok()?;
    let mut names = 0;
    let mut equality = false;
    for (i, token) in tokens.iter().enumerate() {
        match token {
            Token::Whitespace(_) => continue,
            Token::Placeholder(p) if !equality || p != "?" => return None,
            Token::AtSign => return None,
            Token::Colon => {
                let Token::Word(w) = tokens.get(i + 1)? else {
                    return None;
                };
                if !equality
                    || w.quote_style.is_some()
                    || !w
                        .value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return None;
                }
                names += 1;
            }
            _ => {}
        }
        equality = *token == Token::Eq;
    }
    let parameters = lookup_parameters(tokens, '?')?;
    if matches!(&parameters, Parameters::Named(keys) if keys.len() != names) {
        return None;
    }
    Some(parameters)
}

fn lookup(tokens: Vec<Token>, marker: char) -> Option<usize> {
    match lookup_parameters(tokens, marker)? {
        // Every positional bind was inside WHERE. Fixed trailing clauses
        // such as ORDER BY id LIMIT 1 preserve the lookup.
        Parameters::Positional(n) => Some(n),
        _ => None,
    }
}

fn lookup_parameters(tokens: Vec<Token>, marker: char) -> Option<Parameters> {
    let mut from = false;
    let mut predicate = false;
    for token in &tokens {
        match token {
            Token::Word(w) if w.keyword == Keyword::FROM => from = true,
            Token::Word(w) if w.keyword == Keyword::WHERE && from => predicate = true,
            Token::Word(w)
                if matches!(
                    w.keyword,
                    Keyword::GROUP
                        | Keyword::HAVING
                        | Keyword::ORDER
                        | Keyword::LIMIT
                        | Keyword::OFFSET
                        | Keyword::FETCH
                ) =>
            {
                predicate = false;
            }
            Token::Word(w) if w.keyword == Keyword::FOR => return None,
            Token::Colon if !predicate => return None,
            Token::Placeholder(p) if !predicate || !p.starts_with(marker) => return None,
            Token::LParen => return None,
            _ => {}
        }
    }
    parse_parameters(tokens)
}

pub(super) fn parameters(sql: &str) -> Option<Parameters> {
    if sql.len() > 64 * 1024 {
        return None;
    }
    // SQLite tokenizes both ?N and $N as placeholders. The PostgreSQL
    // dialect treats ? as a JSON operator and would drop SQLite binds.
    let tokens = Tokenizer::new(&SQLiteDialect {}, sql).tokenize().ok()?;
    parse_parameters(tokens)
}

fn parse_parameters(tokens: Vec<Token>) -> Option<Parameters> {
    let mut tokens = tokens
        .into_iter()
        .filter(|t| !matches!(t, Token::Whitespace(_)));
    if !matches!(tokens.next()?, Token::Word(word) if word.keyword == Keyword::SELECT) {
        return None;
    }
    let mut positions = 0u32;
    let mut count = 0usize;
    let mut names = HashSet::new();
    while let Some(token) = tokens.next() {
        match token {
            Token::SemiColon => {
                if tokens.next().is_some() {
                    return None;
                }
                break;
            }
            Token::Word(w)
                if matches!(
                    w.keyword,
                    Keyword::IN
                        | Keyword::ANY
                        | Keyword::UNNEST
                        | Keyword::VALUES
                        | Keyword::UNION
                        | Keyword::INTO
                        | Keyword::UPDATE
                        | Keyword::INSERT
                        | Keyword::DELETE
                ) =>
            {
                return None;
            }
            Token::Placeholder(p) => {
                let arg = p.get(1..)?;
                if p.starts_with('$') && arg.starts_with(|ch: char| ch.is_alphabetic() || ch == '_')
                {
                    names.insert(arg.to_owned());
                } else {
                    let n = if p == "?" {
                        count + 1
                    } else {
                        arg.parse::<usize>().ok()?
                    };
                    if !(1..=32).contains(&n) {
                        return None;
                    }
                    positions |= 1 << (n - 1);
                    count = count.max(n);
                }
            }
            Token::Colon | Token::AtSign => {
                let Token::Word(word) = tokens.next()? else {
                    return None;
                };
                names.insert(word.value);
            }
            _ => {}
        }
        if count + names.len() > 32 {
            return None;
        }
    }
    match (count, names.is_empty()) {
        (0, false) => Some(Parameters::Named(names)),
        // Never attribute an unused gap in numbered binds to the read.
        (1.., true) if positions.count_ones() as usize == count => {
            Some(Parameters::Positional(count))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psycopg_lookups_consume_one_convention_in_where_only() {
        assert!(matches!(
            psycopg_lookup("SELECT x FROM t WHERE a=%s AND b=%s LIMIT 1"),
            Some(Parameters::Positional(2))
        ));
        assert!(matches!(
            psycopg_lookup("SELECT x FROM t WHERE a=%s AND label LIKE 'A%%'"),
            Some(Parameters::Positional(1))
        ));
        assert!(matches!(
            psycopg_lookup("SELECT x FROM t WHERE a=%(key)s OR b=%(key)s"),
            Some(Parameters::Named(keys)) if keys.len() == 1 && keys.contains("key")
        ));
        for sql in [
            "SELECT x FROM t WHERE a=%s AND b=%(key)s",
            "SELECT x FROM t WHERE a=%(key)s AND b=%s",
            "SELECT x FROM t WHERE a=%s AND b=$1",
            "SELECT '%s' FROM t WHERE a=%s",
            "SELECT x FROM t WHERE a=%s -- %s",
            "SELECT x FROM t WHERE a=1 LIMIT %s",
            "SELECT x FROM t WHERE a=ANY(%s)",
            "SELECT x FROM t WHERE a=%s FOR SHARE",
            "SELECT x FROM t WHERE a=%s; DELETE FROM t",
            "UPDATE t SET x=1 WHERE a=%s",
        ] {
            assert!(psycopg_lookup(sql).is_none(), "{sql}");
        }
    }

    #[test]
    fn mysql_lookup_counts_only_plain_predicate_binds() {
        assert_eq!(
            mysql_lookup("SELECT '?' FROM t WHERE a=? AND b=? LIMIT 1"),
            Some(2)
        );
        for sql in [
            "SELECT x FROM t WHERE a=?1",
            "SELECT x FROM t WHERE a=??",
            "SELECT x FROM t WHERE a=? AND b=$1",
            "SELECT x FROM t WHERE a=? AND b=:key",
            "SELECT x FROM t WHERE a=1 LIMIT ?",
            "SELECT x FROM t WHERE a=? LOCK IN SHARE MODE",
            "SELECT x FROM t WHERE a=? /*! FOR UPDATE */",
            "SELECT SQL_CALC_FOUND_ROWS x FROM t WHERE a=? LIMIT 1",
            "SELECT @x:=name FROM t WHERE a=?",
            "SELECT x FROM t WHERE a=1 /* ? */",
        ] {
            assert_eq!(mysql_lookup(sql), None, "{sql}");
        }
    }

    #[test]
    fn pdo_matches_one_convention_of_equality_binds() {
        assert!(matches!(
            pdo_lookup("SELECT '?' FROM t WHERE a=? AND b=?"),
            Some(Parameters::Positional(2))
        ));
        assert!(matches!(
            pdo_lookup("SELECT ':a' FROM t WHERE a=:key AND b = :owner LIMIT 1"),
            Some(Parameters::Named(keys)) if keys.len() == 2 && keys.contains("key") && keys.contains("owner")
        ));
        for sql in [
            "SELECT x FROM t WHERE a=:key OR b=:key",
            "SELECT x FROM t WHERE a=:key AND b=?",
            "SELECT x FROM t WHERE a=@key",
            "SELECT x FROM t WHERE a=$1",
            "SELECT x FROM t WHERE a=?1",
            "SELECT x FROM t WHERE a>:key",
            "SELECT x FROM t WHERE a=: key",
            "SELECT x FROM t WHERE a=:key ORDER BY x=:rank",
            "SELECT x FROM t WHERE a=:key FOR UPDATE",
            "SELECT x FROM t WHERE a=1 LIMIT :size",
            "SELECT x=:key FROM t WHERE active=1",
            "SELECT x FROM t WHERE a=1 /* :key */",
        ] {
            assert!(pdo_lookup(sql).is_none(), "{sql}");
        }
    }

    #[test]
    fn jdbc_binds_are_unnumbered_and_ignore_quoted_markers() {
        assert_eq!(jdbc_lookup("SELECT '?' FROM t WHERE a=? AND b=?"), Some(2));
        assert_eq!(jdbc_lookup("SELECT x FROM t WHERE a=?1"), None);
        assert_eq!(jdbc_lookup("SELECT x FROM t WHERE a=? AND b=$2"), None);
        assert_eq!(jdbc_lookup("SELECT x FROM t WHERE a=? LIMIT ?"), None);
    }

    #[test]
    fn go_lookups_require_matching_positional_predicates() {
        assert_eq!(go_lookup("SELECT x FROM t WHERE id=$1"), Some(1));
        assert_eq!(go_lookup("SELECT '?' FROM t WHERE id=$1"), Some(1));
        assert_eq!(go_lookup("SELECT '?' FROM t WHERE a=? AND b=?"), Some(2));
        assert_eq!(go_lookup("SELECT x FROM t WHERE a=?1 OR b=?1"), Some(1));
        assert_eq!(go_lookup("SELECT x FROM t WHERE a=? AND b=$2"), None);
        assert_eq!(go_lookup("SELECT x FROM t WHERE a=?2"), None);
        assert_eq!(go_lookup("SELECT ? FROM t WHERE a=1"), None);
        assert_eq!(go_lookup("SELECT x FROM t WHERE a=? FOR SHARE"), None);
    }

    #[test]
    fn only_where_parameters_are_lookup_keys() {
        for marker in ["?", "$1"] {
            let lookup = format!("SELECT id FROM users WHERE id={marker} ORDER BY id LIMIT 1");
            assert_eq!(go_lookup(&lookup), Some(1));
            for clause in [
                format!("GROUP BY {marker}"),
                format!("HAVING id > {marker}"),
                format!("ORDER BY {marker}"),
                format!("LIMIT {marker}"),
                format!("OFFSET {marker}"),
                format!("FETCH FIRST {marker} ROWS ONLY"),
            ] {
                let sql = format!("SELECT id FROM users WHERE active=1 {clause}");
                assert_eq!(go_lookup(&sql), None, "{sql}");
            }
        }
        assert_eq!(
            go_lookup("SELECT id FROM users WHERE active=$1 LIMIT $2"),
            None
        );
    }

    #[test]
    fn recognizes_real_binds_and_excludes_batches() {
        for literal in [
            "SELECT * FROM items WHERE item_id = $1",
            "SELECT * FROM items WHERE item_id = $2 AND owner = $1",
            "select name from items where key = ?1 or parent = ?1;",
            "/* script */ SELECT * FROM items WHERE code = :code",
            "SELECT '?' FROM items WHERE code = ? -- IN",
        ] {
            assert!(point_read(literal));
        }
        for literal in [
            "SELECT '?' FROM items -- $1",
            "UPDATE items SET name = ?",
            "SELECT * FROM items WHERE item_id IN (?, ?)",
            "SELECT * FROM items WHERE item_id = ANY($1)",
            "SELECT * FROM items WHERE item_id = ?; DELETE FROM items",
            "SELECT * FROM items WHERE item_id = ? FOR UPDATE",
            "SELECT * FROM items WHERE item_id = ?2",
        ] {
            assert!(!point_read(literal));
        }
    }
}
