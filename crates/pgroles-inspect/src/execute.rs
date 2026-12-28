//! Running rendered statements without writing their secrets to the log.
//!
//! sqlx logs the text of every statement it runs: at `DEBUG` normally, and at
//! `WARN` once a statement takes longer than a second. For
//! `ALTER ROLE ... PASSWORD` that text holds the role's password verifier, so
//! one lock wait would put it in the log at the default level.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use pgroles_core::sql::RenderedStatement;
use sqlx::PgConnection;
use tracing::Dispatch;
use tracing::dispatcher::with_default;

/// sqlx's own default threshold, so both kinds of statement are reported alike.
const SLOW_STATEMENT: Duration = Duration::from_secs(1);

/// Execute one rendered statement.
///
/// A statement whose redacted form differs from its real text carries a
/// secret. sqlx's logging is suppressed for it, and a slow one is reported
/// here with the redacted text instead. Every other statement is logged by
/// sqlx as usual.
pub async fn execute_statement(
    connection: &mut PgConnection,
    statement: &RenderedStatement,
) -> Result<(), sqlx::Error> {
    let execution =
        sqlx::query(sqlx::AssertSqlSafe(statement.sql.clone())).execute(&mut *connection);
    if statement.sql == statement.redacted_sql {
        execution.await?;
        return Ok(());
    }

    let started = Instant::now();
    let result = Unlogged::new(execution).await;
    let elapsed = started.elapsed();
    if elapsed >= SLOW_STATEMENT {
        tracing::warn!(
            sql = %statement.redacted_sql,
            elapsed_secs = elapsed.as_secs_f64(),
            "slow statement"
        );
    }
    result.map(|_| ())
}

/// Runs a future with no `tracing` subscriber.
///
/// `WithSubscriber` is not enough: it drops a cancelled future outside the
/// scope it sets, and sqlx logs the statement from a `Drop` implementation.
struct Unlogged<F> {
    inner: Option<Pin<Box<F>>>,
}

impl<F> Unlogged<F> {
    fn new(inner: F) -> Self {
        Self {
            inner: Some(Box::pin(inner)),
        }
    }
}

impl<F: Future> Future for Unlogged<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let inner = self
            .inner
            .as_mut()
            .expect("the inner future is only taken on drop");
        with_default(&Dispatch::none(), || inner.as_mut().poll(cx))
    }
}

impl<F> Drop for Unlogged<F> {
    fn drop(&mut self) {
        with_default(&Dispatch::none(), || drop(self.inner.take()));
    }
}
