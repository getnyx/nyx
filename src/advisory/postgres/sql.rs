use sqlparser::ast::{
    AlterIndexOperation, AlterTableOperation, BeginTransactionKind, CopyTarget, Ident, ObjectName,
    Statement, TransactionAccessMode, TransactionIsolationLevel, TransactionMode,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::keywords::Keyword;
use sqlparser::parser::{Parser, ParserError};
use sqlparser::tokenizer::{Token, TokenWithSpan, Tokenizer, Whitespace};

use super::constraints::is_deferrable;

pub(super) enum Operation {
    Statement(Box<Statement>),
    AlterTable {
        table: ObjectName,
        actions: AlterTableActions,
    },
    MoveTable {
        table: ObjectName,
        schema: Ident,
    },
    RenameRelation {
        name: ObjectName,
        destination: Ident,
    },
    OpaqueConstraintIndex {
        table: ObjectName,
        constraint: Ident,
    },
    UnknownTable {
        table: ObjectName,
        concurrent_index: bool,
    },
    InheritTable {
        table: ObjectName,
        parent: ObjectName,
    },
    UnknownIndex(ObjectName),
    UnknownRelationNames(ObjectName),
    Reindex(ReindexTarget),
    TransactionForbidden(&'static str),
    /// A statement this parser does not understand. It may change session state.
    Unparsed,
    /// psql `\connect`. The statements after it run in a new session.
    Reconnect,
}

#[derive(Default)]
pub(super) struct AlterTableActions {
    pub operations: Vec<AlterTableOperation>,
    pub index_attachments: Vec<IndexAttachment>,
    /// An action was read and dropped because it changes nothing tracked here.
    pub untracked: bool,
}

pub(super) struct IndexAttachment {
    pub constraint: Option<Ident>,
    pub index: Ident,
    pub deferrable: bool,
}

pub(super) enum ReindexTarget {
    Index(ObjectName),
    Table(ObjectName),
}

pub(super) struct Located {
    pub line: usize,
    pub concurrently: bool,
    pub without_data: bool,
    /// Lowercase text with single spaces. Empty for a parsed statement.
    pub text: String,
    pub operation: Operation,
}

pub(super) fn statements(mut source: &str) -> Vec<Located> {
    let mut result = Vec::new();
    let mut lines_before = 0;
    loop {
        let (statements, end) = scan_until_copy(source, lines_before);
        result.extend(statements);
        let SectionEnd::Copy { header_line } = end else {
            break;
        };
        let mut next_section = 0;
        let Some((marker_line, _)) =
            source
                .split_inclusive('\n')
                .enumerate()
                .find(|(index, line)| {
                    next_section += line.len();
                    *index >= header_line && is_copy_terminator(line)
                })
        else {
            break;
        };
        source = &source[next_section..];
        lines_before += marker_line + 1;
    }
    result
}

fn scan_until_copy(source: &str, lines_before: usize) -> (Vec<Located>, SectionEnd) {
    let mut probe_at = 0;
    let mut offset = 0;
    for line in source.split_inclusive('\n') {
        if offset >= probe_at && is_copy_terminator(line) {
            let scan = scan_section(&source[..offset], lines_before);
            if !matches!(scan.1, SectionEnd::Eof) {
                return scan;
            }
            // Marker-looking lines can repeat inside a SQL string or comment.
            // Bound the total amount of prefix reparsing in this section.
            probe_at = offset.saturating_mul(2).max(offset + line.len());
        }
        offset += line.len();
    }
    scan_section(source, lines_before)
}

fn is_copy_terminator(line: &str) -> bool {
    line.trim_end_matches(['\r', '\n']) == "\\."
}

enum SectionEnd {
    Copy { header_line: usize },
    Down,
    Eof,
}

fn scan_section(source: &str, lines_before: usize) -> (Vec<Located>, SectionEnd) {
    let dialect = PostgreSqlDialect {};
    let mut result = Vec::new();
    let mut statement = Vec::new();
    let mut tokens = Vec::new();
    let complete = Tokenizer::new(&dialect, source)
        .tokenize_with_location_into_buf(&mut tokens)
        .is_ok();
    let mut meta_line = None;
    let mut tokens = tokens.into_iter().peekable();
    while let Some(token) = tokens.next() {
        let line = token.span.start.line;
        if meta_line == Some(line) {
            continue;
        }
        match &token.token {
            Token::Whitespace(Whitespace::SingleLineComment { comment, .. })
                if statement.is_empty() && is_down_marker(comment) =>
            {
                return (result, SectionEnd::Down);
            }
            Token::Whitespace(_) => {}
            Token::Backslash if statement.is_empty() => {
                meta_line = Some(line);
                if matches!(tokens.peek(), Some(next) if matches!(&next.token,
                    Token::Word(word) if matches!(word.value.as_str(), "c" | "connect")))
                {
                    result.push(Located {
                        line: line as usize + lines_before,
                        concurrently: false,
                        without_data: false,
                        text: String::new(),
                        operation: Operation::Reconnect,
                    });
                }
            }
            Token::SemiColon => {
                if statement.starts_with_keywords(&[Keyword::COPY]) {
                    // sqlparser expects the delimiter on COPY FROM STDIN.
                    // Never pass COPY's raw payload to the SQL parser.
                    statement.push(token);
                }
                if let Some(mut parsed) = parse(&dialect, std::mem::take(&mut statement)) {
                    if matches!(&parsed.operation, Operation::Statement(statement)
                    if matches!(statement.as_ref(), Statement::Copy {
                        target: CopyTarget::Stdin,
                        to: false,
                        ..
                    })) {
                        return (
                            result,
                            SectionEnd::Copy {
                                header_line: line as usize,
                            },
                        );
                    }
                    parsed.line += lines_before;
                    result.push(parsed);
                }
            }
            _ => statement.push(token),
        }
    }
    if complete && let Some(mut parsed) = parse(&dialect, statement) {
        parsed.line += lines_before;
        result.push(parsed);
    }
    (result, SectionEnd::Eof)
}

fn is_down_marker(comment: &str) -> bool {
    let comment = comment.trim().to_ascii_lowercase();
    ["+goose down", "+migrate down", "+tern down", "migrate:down"]
        .iter()
        .any(|marker| {
            comment == *marker
                || comment
                    .strip_prefix(marker)
                    .is_some_and(|tail| tail.starts_with(char::is_whitespace))
        })
        || comment == "---- create above / drop below ----"
        || comment == "-- create above / drop below --"
}

fn parse(dialect: &PostgreSqlDialect, mut tokens: Vec<TokenWithSpan>) -> Option<Located> {
    let line = usize::try_from(tokens.first()?.span.start.line).ok()?;
    // sqlparser supports ordinary DROP INDEX but leaves out PostgreSQL's CONCURRENTLY modifier.
    let concurrently =
        tokens.starts_with_keywords(&[Keyword::DROP, Keyword::INDEX, Keyword::CONCURRENTLY]);
    if concurrently {
        tokens.remove(2);
    }
    let mut parser = Parser::new(dialect)
        .with_recursion_limit(64)
        .with_tokens_with_locations(tokens.clone());
    let mut without_data = false;
    let operation = (|| {
        Some(match parser.parse_statement() {
            // sqlparser also accepts Redshift-specific VACUUM modifiers.
            Ok(Statement::Vacuum(vacuum))
                if vacuum.sort_only
                    || vacuum.delete_only
                    || vacuum.reindex
                    || vacuum.recluster
                    || vacuum.threshold.is_some()
                    || vacuum.boost =>
            {
                parse_postgres_extension(dialect, tokens.clone())?
            }
            Ok(statement) if at_end(&parser) => Operation::Statement(Box::new(statement)),
            // sqlparser leaves PostgreSQL's CREATE TABLE AS population clause unconsumed.
            Ok(Statement::CreateTable(table))
                if table.query.is_some() && parser.parse_keyword(Keyword::WITH) =>
            {
                without_data = parser.parse_keyword(Keyword::NO);
                if !parser.parse_keyword(Keyword::DATA) || !at_end(&parser) {
                    return None;
                }
                Operation::Statement(Box::new(Statement::CreateTable(table)))
            }
            _ => parse_postgres_extension(dialect, tokens.clone())?,
        })
    })()
    .unwrap_or(Operation::Unparsed);
    let text = if matches!(operation, Operation::Statement(_)) {
        String::new()
    } else {
        let text: Vec<_> = tokens.iter().map(|token| token.token.to_string()).collect();
        flat(&text.join(" "))
    };
    Some(Located {
        line,
        concurrently,
        without_data,
        text,
        operation,
    })
}

/// Lowercase text with single spaces.
pub(super) fn flat(text: &str) -> String {
    let text = text.to_ascii_lowercase();
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_postgres_extension(
    dialect: &PostgreSqlDialect,
    tokens: Vec<TokenWithSpan>,
) -> Option<Operation> {
    let mut parser = Parser::new(dialect)
        .with_recursion_limit(64)
        .with_tokens_with_locations(tokens);
    if parser.parse_keyword(Keyword::ABORT) {
        let chain = parser.parse_commit_rollback_chain().ok()?;
        return at_end(&parser).then(|| {
            Operation::Statement(Box::new(Statement::Rollback {
                chain,
                savepoint: None,
            }))
        });
    }
    if parser
        .peek_one_of_keywords(&[Keyword::BEGIN, Keyword::START])
        .is_some()
    {
        return parse_deferrable_transaction(&mut parser)
            .map(|statement| Operation::Statement(Box::new(statement)));
    }
    if parser.parse_keyword(Keyword::VACUUM) {
        parse_vacuum(&mut parser)?;
        return at_end(&parser).then_some(Operation::TransactionForbidden("VACUUM"));
    }
    if parser.parse_keyword(Keyword::REINDEX) {
        return parse_reindex(&mut parser);
    }
    if parser.parse_keywords(&[Keyword::ALTER, Keyword::TABLE]) {
        let _ = parser.parse_keywords(&[Keyword::IF, Keyword::EXISTS]);
        let _ = parser.parse_keyword(Keyword::ONLY);
        let table = parser.parse_object_name(false).ok()?;
        if parser.parse_keywords(&[Keyword::SET, Keyword::SCHEMA]) {
            let schema = parser.parse_identifier().ok()?;
            if parser.peek_token().token == Token::EOF {
                return Some(Operation::MoveTable { table, schema });
            }
        }
        if parser.parse_keyword(Keyword::INHERIT) {
            let parent = parser.parse_object_name(false).ok()?;
            if at_end(&parser) {
                return Some(Operation::InheritTable { table, parent });
            }
        }
        if let Ok(actions) = parser.try_parse(parse_alter_actions)
            && (actions.untracked || !actions.index_attachments.is_empty())
        {
            return Some(Operation::AlterTable { table, actions });
        }
        if parser.parse_keyword(Keyword::ADD) {
            let constraint = if parser.parse_keyword(Keyword::CONSTRAINT) {
                Some(parser.parse_identifier().ok()?)
            } else {
                None
            };
            if parser.parse_keyword(Keyword::EXCLUDE) {
                if let Some(constraint) = constraint {
                    return Some(Operation::OpaqueConstraintIndex { table, constraint });
                }
                return Some(Operation::UnknownTable {
                    table,
                    concurrent_index: false,
                });
            }
        }
        return Some(Operation::UnknownTable {
            table,
            concurrent_index: false,
        });
    }
    if parser.parse_keywords(&[Keyword::ALTER, Keyword::INDEX]) {
        let _ = parser.parse_keywords(&[Keyword::IF, Keyword::EXISTS]);
        let name = parser.parse_object_name(false).ok()?;
        if parser.parse_keywords(&[Keyword::RENAME, Keyword::TO]) {
            let index_name = parser.parse_identifier().ok()?.into();
            if at_end(&parser) {
                return Some(Operation::Statement(Box::new(Statement::AlterIndex {
                    name,
                    operation: AlterIndexOperation::RenameIndex { index_name },
                })));
            }
        }
        return Some(Operation::UnknownIndex(name));
    }
    if parser.parse_keywords(&[Keyword::ALTER, Keyword::VIEW])
        || parser.parse_keywords(&[Keyword::ALTER, Keyword::MATERIALIZED, Keyword::VIEW])
        || parser.parse_keywords(&[Keyword::ALTER, Keyword::SEQUENCE])
    {
        let _ = parser.parse_keywords(&[Keyword::IF, Keyword::EXISTS]);
        let name = parser.parse_object_name(false).ok()?;
        if parser.parse_keywords(&[Keyword::RENAME, Keyword::TO]) {
            let destination = parser.parse_identifier().ok()?;
            if at_end(&parser) {
                return Some(Operation::RenameRelation { name, destination });
            }
        }
        if parser.parse_keywords(&[Keyword::SET, Keyword::SCHEMA]) {
            let schema = parser.parse_identifier().ok()?;
            if at_end(&parser) {
                return Some(Operation::MoveTable {
                    table: name,
                    schema,
                });
            }
        }
        // pg_dump writes these for views and sequences. They change no name.
        if parser.parse_keywords(&[Keyword::OWNER, Keyword::TO])
            || parser.parse_keywords(&[Keyword::OWNED, Keyword::BY])
        {
            return None;
        }
        return Some(Operation::UnknownRelationNames(name));
    }
    if parser.parse_keywords(&[Keyword::ALTER, Keyword::DOMAIN]) {
        return Some(Operation::UnknownRelationNames(
            parser.parse_object_name(false).ok()?,
        ));
    }
    if parser.parse_keyword(Keyword::CREATE) {
        if parser.parse_keyword(Keyword::TABLE)
            || parser.parse_keywords(&[Keyword::FOREIGN, Keyword::TABLE])
            || parser.parse_keywords(&[Keyword::UNLOGGED, Keyword::TABLE])
        {
            let _ = parser.parse_keywords(&[Keyword::IF, Keyword::NOT, Keyword::EXISTS]);
            return Some(Operation::UnknownRelationNames(
                parser.parse_object_name(false).ok()?,
            ));
        }
        let _ = parser.parse_keyword(Keyword::UNIQUE);
        if parser.parse_keyword(Keyword::INDEX) {
            let concurrently = parser.parse_keyword(Keyword::CONCURRENTLY);
            let _ = parser.parse_keywords(&[Keyword::IF, Keyword::NOT, Keyword::EXISTS]);
            if !parser.parse_keyword(Keyword::ON) {
                parser.parse_object_name(false).ok()?;
                if !parser.parse_keyword(Keyword::ON) {
                    return None;
                }
            }
            let _ = parser.parse_keyword(Keyword::ONLY);
            let table = parser.parse_object_name(false).ok()?;
            return Some(Operation::UnknownTable {
                table,
                concurrent_index: concurrently && has_index_columns(&mut parser),
            });
        }
    }
    None
}

fn parse_alter_actions(parser: &mut Parser<'_>) -> Result<AlterTableActions, ParserError> {
    let mut actions = AlterTableActions::default();
    loop {
        if let Some(attachment) = parser.maybe_parse(parse_index_attachment)? {
            actions.index_attachments.push(attachment);
        } else if parser.maybe_parse(parse_untracked_action)?.is_some() {
            actions.untracked = true;
        } else {
            actions
                .operations
                .push(parser.parse_alter_table_operation()?);
        }
        if !parser.consume_token(&Token::Comma) {
            break;
        }
    }
    parser.expect_token(&Token::EOF)?;
    Ok(actions)
}

/// Read past an action that changes no column type, index, constraint or
/// row: a column's statistics, storage, options or identity, or the table's
/// clustering and options. pg_dump writes these and sqlparser reads few.
fn parse_untracked_action(parser: &mut Parser<'_>) -> Result<(), ParserError> {
    let options = |parser: &mut Parser<'_>| {
        parser
            .parse_one_of_keywords(&[Keyword::SET, Keyword::RESET])
            .is_some()
            && parser.peek_token_ref().token == Token::LParen
    };
    let untracked = if parser.parse_keyword(Keyword::ALTER) {
        let _ = parser.parse_keyword(Keyword::COLUMN);
        parser.parse_identifier()?;
        parser.parse_keywords(&[Keyword::SET, Keyword::STATISTICS])
            || parser.parse_keywords(&[Keyword::SET, Keyword::STORAGE])
            || parser.parse_keywords(&[Keyword::SET, Keyword::COMPRESSION])
            || parser.parse_keywords(&[Keyword::ADD, Keyword::GENERATED])
            || parser.parse_keywords(&[Keyword::SET, Keyword::GENERATED])
            || parser.parse_keywords(&[Keyword::DROP, Keyword::IDENTITY])
            || parser.parse_keyword(Keyword::RESTART)
            || options(parser)
    } else {
        parser.parse_keywords(&[Keyword::CLUSTER, Keyword::ON])
            || parser.parse_keywords(&[Keyword::SET, Keyword::WITHOUT, Keyword::CLUSTER])
            || options(parser)
    };
    if !untracked {
        return parser.expected("an untracked action", parser.peek_token());
    }
    // The action ends at the next comma outside parentheses.
    let mut depth = 0_usize;
    loop {
        match parser.peek_token_ref().token {
            Token::EOF => return Ok(()),
            Token::Comma if depth == 0 => return Ok(()),
            Token::LParen => depth += 1,
            Token::RParen => depth = depth.saturating_sub(1),
            _ => {}
        }
        parser.next_token();
    }
}

fn parse_index_attachment(parser: &mut Parser<'_>) -> Result<IndexAttachment, ParserError> {
    parser.expect_keyword_is(Keyword::ADD)?;
    let constraint = if parser.parse_keyword(Keyword::CONSTRAINT) {
        Some(parser.parse_identifier()?)
    } else {
        None
    };
    if !parser.parse_keyword(Keyword::UNIQUE) {
        parser.expect_keywords(&[Keyword::PRIMARY, Keyword::KEY])?;
    }
    parser.expect_keywords(&[Keyword::USING, Keyword::INDEX])?;
    let index = parser.parse_identifier()?;
    let characteristics = parser.parse_constraint_characteristics()?;
    Ok(IndexAttachment {
        constraint,
        index,
        deferrable: characteristics.as_ref().is_some_and(is_deferrable),
    })
}

fn at_end(parser: &Parser<'_>) -> bool {
    parser.peek_token_ref().token == Token::EOF
}

fn parse_deferrable_transaction(parser: &mut Parser<'_>) -> Option<Statement> {
    let begin = parser.parse_keyword(Keyword::BEGIN);
    let transaction = if begin {
        parser
            .parse_one_of_keywords(&[Keyword::WORK, Keyword::TRANSACTION])
            .map(|keyword| match keyword {
                Keyword::WORK => BeginTransactionKind::Work,
                _ => BeginTransactionKind::Transaction,
            })
    } else {
        parser
            .expect_keywords(&[Keyword::START, Keyword::TRANSACTION])
            .ok()?;
        Some(BeginTransactionKind::Transaction)
    };
    // PostgreSQL accepts [NOT] DEFERRABLE, which has no counterpart in sqlparser's AST.
    let mut modes = Vec::new();
    loop {
        let deferrable = parser.parse_keywords(&[Keyword::NOT, Keyword::DEFERRABLE])
            || parser.parse_keyword(Keyword::DEFERRABLE);
        if !deferrable {
            modes.push(parse_transaction_mode(parser)?);
        }
        if at_end(parser) {
            break;
        }
        let _ = parser.consume_token(&Token::Comma);
    }
    Some(Statement::StartTransaction {
        begin,
        transaction,
        modes,
        modifier: None,
        statements: Vec::new(),
        exception: None,
        has_end_keyword: false,
    })
}

fn parse_transaction_mode(parser: &mut Parser<'_>) -> Option<TransactionMode> {
    if parser.parse_keywords(&[Keyword::READ, Keyword::ONLY]) {
        return Some(TransactionMode::AccessMode(TransactionAccessMode::ReadOnly));
    }
    if parser.parse_keywords(&[Keyword::READ, Keyword::WRITE]) {
        return Some(TransactionMode::AccessMode(
            TransactionAccessMode::ReadWrite,
        ));
    }
    parser
        .expect_keywords(&[Keyword::ISOLATION, Keyword::LEVEL])
        .ok()?;
    let isolation = if parser.parse_keyword(Keyword::SERIALIZABLE) {
        TransactionIsolationLevel::Serializable
    } else if parser.parse_keywords(&[Keyword::REPEATABLE, Keyword::READ]) {
        TransactionIsolationLevel::RepeatableRead
    } else if parser.parse_keywords(&[Keyword::READ, Keyword::COMMITTED]) {
        TransactionIsolationLevel::ReadCommitted
    } else {
        parser
            .expect_keywords(&[Keyword::READ, Keyword::UNCOMMITTED])
            .ok()?;
        TransactionIsolationLevel::ReadUncommitted
    };
    Some(TransactionMode::IsolationLevel(isolation))
}

fn has_index_columns(parser: &mut Parser<'_>) -> bool {
    if parser.parse_keyword(Keyword::USING) && parser.parse_identifier().is_err() {
        return false;
    }
    if !parser.consume_token(&Token::LParen) || parser.peek_token_ref().token == Token::RParen {
        return false;
    }
    let mut depth = 1;
    while depth > 0 {
        match parser.next_token().token {
            Token::LParen => depth += 1,
            Token::RParen => depth -= 1,
            Token::EOF => return false,
            _ => {}
        }
    }
    at_end(parser)
        || parser
            .peek_one_of_keywords(&[
                Keyword::INCLUDE,
                Keyword::NULLS,
                Keyword::WITH,
                Keyword::TABLESPACE,
                Keyword::WHERE,
            ])
            .is_some()
}

fn parse_vacuum(parser: &mut Parser<'_>) -> Option<()> {
    if parser.consume_token(&Token::LParen) {
        loop {
            let option = parser.parse_identifier().ok()?;
            match option.value.to_ascii_lowercase().as_str() {
                "full"
                | "freeze"
                | "verbose"
                | "analyze"
                | "disable_page_skipping"
                | "skip_locked"
                | "process_main"
                | "process_toast"
                | "truncate"
                | "skip_database_stats"
                | "only_database_stats" => {
                    parse_option_bool(parser)?;
                }
                "index_cleanup" => {
                    parser.parse_one_of_keywords(&[Keyword::AUTO, Keyword::ON, Keyword::OFF])?;
                }
                "parallel" => {
                    if !matches!(parser.next_token().token, Token::Number(..)) {
                        return None;
                    }
                }
                "buffer_usage_limit" => {
                    if !matches!(
                        parser.next_token().token,
                        Token::Number(..) | Token::SingleQuotedString(_)
                    ) {
                        return None;
                    }
                }
                _ => return None,
            }
            if !parser.consume_token(&Token::Comma) {
                break;
            }
        }
        parser.expect_token(&Token::RParen).ok()?;
    } else {
        let _ = parser.parse_keyword(Keyword::FULL);
        let _ = parser.parse_keyword(Keyword::FREEZE);
        let _ = parser.parse_keyword(Keyword::VERBOSE);
        let _ = parser.parse_keyword(Keyword::ANALYZE);
    }
    if at_end(parser) {
        return Some(());
    }
    loop {
        let _ = parser.parse_keyword(Keyword::ONLY);
        parser.parse_object_name(false).ok()?;
        let _ = parser.consume_token(&Token::Mul);
        if parser.consume_token(&Token::LParen) {
            parser
                .parse_comma_separated(Parser::parse_identifier)
                .ok()?;
            parser.expect_token(&Token::RParen).ok()?;
        }
        if !parser.consume_token(&Token::Comma) {
            break;
        }
    }
    Some(())
}

fn parse_reindex(parser: &mut Parser<'_>) -> Option<Operation> {
    let mut concurrently = None;
    if parser.consume_token(&Token::LParen) {
        loop {
            match parser.parse_one_of_keywords(&[
                Keyword::CONCURRENTLY,
                Keyword::VERBOSE,
                Keyword::TABLESPACE,
            ])? {
                Keyword::CONCURRENTLY if concurrently.is_none() => {
                    concurrently = Some(parse_option_bool(parser)?);
                }
                Keyword::VERBOSE => {
                    parse_option_bool(parser)?;
                }
                Keyword::TABLESPACE => {
                    parser.parse_identifier().ok()?;
                }
                _ => return None,
            }
            if !parser.consume_token(&Token::Comma) {
                break;
            }
        }
        parser.expect_token(&Token::RParen).ok()?;
    }
    let target = parser.parse_one_of_keywords(&[
        Keyword::INDEX,
        Keyword::TABLE,
        Keyword::SCHEMA,
        Keyword::DATABASE,
        Keyword::SYSTEM,
    ])?;
    if parser.parse_keyword(Keyword::CONCURRENTLY) {
        concurrently = Some(true);
    }
    let name = if !matches!(target, Keyword::DATABASE | Keyword::SYSTEM) || !at_end(parser) {
        Some(parser.parse_object_name(false).ok()?)
    } else {
        None
    };
    if !at_end(parser) {
        return None;
    }
    Some(match target {
        Keyword::SCHEMA => Operation::TransactionForbidden("REINDEX SCHEMA"),
        Keyword::DATABASE => Operation::TransactionForbidden("REINDEX DATABASE"),
        Keyword::SYSTEM if concurrently != Some(true) => {
            Operation::TransactionForbidden("REINDEX SYSTEM")
        }
        Keyword::INDEX | Keyword::TABLE if concurrently == Some(true) => {
            Operation::TransactionForbidden("REINDEX CONCURRENTLY")
        }
        Keyword::INDEX => Operation::Reindex(ReindexTarget::Index(name?)),
        Keyword::TABLE => Operation::Reindex(ReindexTarget::Table(name?)),
        _ => return None,
    })
}

fn parse_option_bool(parser: &mut Parser<'_>) -> Option<bool> {
    let value = match &parser.peek_token_ref().token {
        Token::Comma | Token::RParen => return Some(true),
        Token::Word(word) => match word.keyword {
            Keyword::TRUE | Keyword::ON => true,
            Keyword::FALSE | Keyword::OFF => false,
            _ => return None,
        },
        Token::Number(value, _) if value == "1" => true,
        Token::Number(value, _) if value == "0" => false,
        _ => return None,
    };
    parser.next_token();
    Some(value)
}

trait StartsWithKeywords {
    fn starts_with_keywords(&self, keywords: &[Keyword]) -> bool;
}

impl StartsWithKeywords for [TokenWithSpan] {
    fn starts_with_keywords(&self, keywords: &[Keyword]) -> bool {
        self.len() >= keywords.len()
            && self.iter().zip(keywords).all(|(token, expected)| {
                matches!(&token.token, Token::Word(word) if word.keyword == *expected)
            })
    }
}
