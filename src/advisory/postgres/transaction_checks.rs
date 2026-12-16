use sqlparser::ast::{DiscardObject, ObjectType, Statement};

use super::sql::{Located, Operation};
use super::{Finding, Location, MIGRATION_TRANSACTION_STATEMENT};

pub(super) fn forbidden_statement(statement: &Located) -> Option<&'static str> {
    match &statement.operation {
        Operation::Statement(parsed) => match parsed.as_ref() {
            Statement::CreateIndex(index) if index.concurrently => {
                Some("CREATE INDEX CONCURRENTLY")
            }
            Statement::Drop {
                object_type: ObjectType::Index,
                ..
            } if statement.concurrently => Some("DROP INDEX CONCURRENTLY"),
            Statement::Vacuum(_) => Some("VACUUM"),
            Statement::CreateDatabase { .. } => Some("CREATE DATABASE"),
            Statement::Drop {
                object_type: ObjectType::Database,
                ..
            } => Some("DROP DATABASE"),
            Statement::Discard {
                object_type: DiscardObject::ALL,
            } => Some("DISCARD ALL"),
            _ => None,
        },
        Operation::UnknownTable {
            concurrent_index: true,
            ..
        } => Some("CREATE INDEX CONCURRENTLY"),
        Operation::TransactionForbidden(command) => Some(command),
        _ => None,
    }
}

pub(super) fn finding(command: &str, location: Location<'_>) -> Finding {
    location.finding(
        MIGRATION_TRANSACTION_STATEMENT,
        format!("{command} cannot run inside an explicit PostgreSQL transaction block."),
        Some("Move this statement to a separate non-transactional migration step.".to_owned()),
    )
}

#[cfg(test)]
mod tests {
    use super::super::sql::statements;
    use super::*;

    #[test]
    fn classifies_only_forbidden_top_level_statements() {
        let source = "\
            CREATE INDEX live ON posts (id);
            CREATE UNIQUE INDEX /* maintenance */ CONCURRENTLY live ON posts (id);
            DROP INDEX IF EXISTS live;
            DROP INDEX CONCURRENTLY IF EXISTS live;
            CREATE INDEX \"concurrently\" ON posts (id);
            CREATE INDEX CONCURRENTLY live ON posts (id) TABLESPACE fast;
            CREATE INDEX CONCURRENTLY ON ONLY posts (id);
            CREATE INDEX CONCURRENTLY broken ON posts;
            DROP INDEX \"concurrently\";
            SELECT 'DROP INDEX CONCURRENTLY live';
            SELECT $$ VACUUM; REINDEX TABLE CONCURRENTLY posts; $$;
            VACUUM posts;
            VACUUM (VERBOSE, ANALYZE) posts (id), other;
            VACUUM (unknown_option) posts;
            VACUUM SORT ONLY posts;
            ANALYZE posts;
            REINDEX TABLE posts;
            REINDEX (CONCURRENTLY OFF) TABLE posts;
            REINDEX TABLE \"concurrently\";
            REINDEX TABLE CONCURRENTLY;
            REINDEX TABLE CONCURRENTLY posts unexpected;
            REINDEX TABLE CONCURRENTLY posts;
            REINDEX (VERBOSE, CONCURRENTLY TRUE) INDEX public.live;
            REINDEX SCHEMA public;
            REINDEX DATABASE db;
            REINDEX SYSTEM db;
            CREATE DATABASE db;
            DROP DATABASE IF EXISTS db;
            DISCARD PLANS;
            DISCARD ALL;";
        let commands: Vec<_> = statements(source)
            .iter()
            .filter_map(forbidden_statement)
            .collect();
        assert_eq!(
            commands,
            [
                "CREATE INDEX CONCURRENTLY",
                "DROP INDEX CONCURRENTLY",
                "CREATE INDEX CONCURRENTLY",
                "CREATE INDEX CONCURRENTLY",
                "VACUUM",
                "VACUUM",
                "REINDEX CONCURRENTLY",
                "REINDEX CONCURRENTLY",
                "REINDEX SCHEMA",
                "REINDEX DATABASE",
                "REINDEX SYSTEM",
                "CREATE DATABASE",
                "DROP DATABASE",
                "DISCARD ALL",
            ]
        );
    }

    #[test]
    fn extended_transaction_openers_are_visible_to_the_advisor() {
        let findings = super::super::analyze(&[(
            "migrations/001_mixed_modes.sql",
            "START TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY, DEFERRABLE;\n\
             VACUUM posts;\n\
             ABORT WORK AND NO CHAIN;\n\
             VACUUM posts;\n\
             BEGIN NOT DEFERRABLE READ WRITE;\n\
             CREATE INDEX CONCURRENTLY live ON posts (id);\n\
             ABORT;",
        )]);
        let transaction_lines: Vec<_> = findings
            .iter()
            .filter(|finding| finding.rule_id == MIGRATION_TRANSACTION_STATEMENT)
            .map(|finding| finding.line)
            .collect();
        assert_eq!(transaction_lines, [2, 6]);
    }
}
