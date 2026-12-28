//! What reaches the log when a rendered statement runs. Requires PostgreSQL.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pgroles_core::sql::RenderedStatement;
use pgroles_inspect::execute_statement;
use sqlx::{Connection, PgConnection};
use tracing_subscriber::prelude::*;

const SECRET: &str = "SCRAM-SHA-256$4096:do-not-log-me";

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
    }
}

/// `sql` stands in for `ALTER ROLE ... PASSWORD`: what matters is that the
/// real text differs from the redacted text.
fn secret_statement(sql: &str) -> RenderedStatement {
    RenderedStatement {
        sql: sql.replace("<secret>", SECRET),
        redacted_sql: sql.replace("<secret>", "[REDACTED]"),
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL"]
async fn secrets_stay_out_of_the_log_when_a_statement_runs_is_slow_fails_or_is_cancelled() {
    let captured = Captured::default();
    let writer = captured.clone();
    let _guard = tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_writer(move || writer.clone()))
        .set_default();
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let mut connection = PgConnection::connect(&url).await.unwrap();

    // The control: sqlx does log the text of a statement run directly.
    let quick = secret_statement("SELECT '<secret>'");
    sqlx::query(sqlx::AssertSqlSafe(quick.sql.clone()))
        .execute(&mut connection)
        .await
        .unwrap();
    assert!(captured.take().contains(SECRET));

    execute_statement(&mut connection, &quick).await.unwrap();
    assert!(!captured.take().contains(SECRET));

    let slow = secret_statement("SELECT pg_sleep(1.1), '<secret>'");
    execute_statement(&mut connection, &slow).await.unwrap();
    let log = captured.take();
    assert!(!log.contains(SECRET), "{log}");
    assert!(log.contains("slow statement") && log.contains("[REDACTED]"));

    let failing = secret_statement("SELECT 1/0, '<secret>'");
    let error = execute_statement(&mut connection, &failing)
        .await
        .unwrap_err();
    assert!(!error.to_string().contains(SECRET));
    assert!(!captured.take().contains(SECRET));

    let statement = secret_statement("SELECT pg_sleep(30), '<secret>'");
    tokio::time::timeout(
        Duration::from_millis(200),
        execute_statement(&mut connection, &statement),
    )
    .await
    .expect_err("the statement outlasts the timeout");
    assert!(!captured.take().contains(SECRET));

    // A statement with nothing to hide keeps sqlx's own logging.
    let mut connection = PgConnection::connect(&url).await.unwrap();
    captured.take();
    let plain = RenderedStatement {
        sql: "SELECT 'nothing to hide'".into(),
        redacted_sql: "SELECT 'nothing to hide'".into(),
    };
    execute_statement(&mut connection, &plain).await.unwrap();
    assert!(captured.take().contains("nothing to hide"));
}
