//! PostgreSQL advisory locking for cross-replica reconciliation safety.
//!
//! Uses `pg_try_advisory_lock` / `pg_advisory_unlock` to prevent concurrent
//! inspect/diff/apply cycles against the same database, even when multiple
//! operator replicas are running.
//!
//! The lock key is computed **server-side**, on the very connection that will
//! take the lock:
//!
//! ```sql
//! SELECT hashtextextended('pgroles-reconcile:' || current_database(), 0)
//! ```
//!
//! Server-side keying is what makes the key canonical. A client-side key
//! derived from how the operator *names* a database (Secret coordinates,
//! hostnames, connection strings) would give the same physical database a
//! different key for every alias — two Secrets pointing at one database, a
//! CNAME versus the raw host, a pooler in front of the server — and each
//! alias would sail past the others' locks. `current_database()` is evaluated
//! by the server itself, so any two sessions connected to the same database
//! compute the same key regardless of the client-side path that got them
//! there, and they contend on the same lock.
//!
//! Session-level advisory locks are bound to the connection that acquired
//! them, so this module checks out a dedicated [`PoolConnection`] and holds it
//! for the lifetime of the lock. Key computation, acquire, and release all
//! execute on that same underlying database session.

use sqlx::pool::PoolConnection;
use sqlx::{Connection, PgConnection, PgPool, Postgres};
use tracing::Instrument;

/// A held advisory lock that must be explicitly released.
///
/// Holds a dedicated [`PoolConnection`] so that the lock acquire and release
/// always run on the same PostgreSQL session (advisory locks are
/// session-scoped).
pub struct AdvisoryLock {
    key: i64,
    /// `None` once [`AdvisoryLock::release`] has taken the connection, which
    /// is what tells [`Drop`] there is nothing left to make safe.
    conn: Option<PoolConnection<Postgres>>,
}

/// The outcome of [`try_acquire`]: either the lock, or contention together with
/// a best-effort description of whoever currently holds it.
pub enum LockAttempt {
    /// The lock was acquired; the caller must release it.
    Acquired(AdvisoryLock),
    /// Another session holds the lock. `holder` describes it when the
    /// operator's role can read the relevant catalogs, and is `None` otherwise
    /// (the describe is best-effort and never fails a reconcile).
    Contended { holder: Option<LockHolder> },
}

impl LockAttempt {
    /// The acquired lock, if any; `None` on contention. For callers that only
    /// need whether the lock was taken and do not surface the holder.
    pub fn acquired(self) -> Option<AdvisoryLock> {
        match self {
            LockAttempt::Acquired(lock) => Some(lock),
            LockAttempt::Contended { .. } => None,
        }
    }
}

/// A best-effort, operator-facing description of the session that holds the
/// reconcile advisory lock.
///
/// Only identifying, non-sensitive fields are kept, and all are visible to any
/// role (unlike the holder's activity timing, which is not used here — see
/// [`crate::lock_contention`]). `role` is a caller-chosen catalog value, so it
/// is passed through [`sanitize_identifier`] before use. `application_name` is
/// deliberately omitted: it is free text fully controlled by the holder and
/// adds nothing over `pid` and `role`.
pub struct LockHolder {
    pub pid: i32,
    pub role: Option<String>,
    /// Whether the holder connected as the operator's own login role — a
    /// sibling operator replica rather than a foreign session. A sibling's
    /// hold is trusted progress, not a stuck lock.
    pub is_self: bool,
}

/// Reduce caller-controlled catalog text (a role name) to a short, printable,
/// single-line form that is safe to place in a log field or a Kubernetes
/// Event. Role names and `application_name` can carry newlines and control
/// bytes, so control characters become `?` and the result is length-capped.
pub(crate) fn sanitize_identifier(raw: &str) -> String {
    const MAX_LEN: usize = 64;
    let mut out: String = raw
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(MAX_LEN)
        .collect();
    if raw.chars().count() > MAX_LEN {
        out.push('…');
    }
    out
}

/// Describe the session holding the reconcile advisory lock keyed by `key`, on
/// the given connection.
///
/// Best-effort: returns `None` on any query error or when no granted holder is
/// found, so it can never fail a reconcile. The `classid`/`objid` columns hold
/// the high and low 32 bits of the bigint key; masking the (arithmetic) shift
/// recovers them as unsigned values that match `pg_locks` regardless of the
/// key's sign. `pid`, the holder's `role` and whether it is the operator's own
/// login role are all visible to any role, so the description does not depend
/// on being able to read the holder's activity.
async fn describe_lock_holder(conn: &mut PgConnection, key: i64) -> Option<LockHolder> {
    let query = "SELECT l.pid, \
                        a.usename AS role, \
                        (a.usename = session_user) AS is_self \
                 FROM pg_locks l \
                 LEFT JOIN pg_stat_activity a ON a.pid = l.pid \
                 WHERE l.locktype = 'advisory' \
                   AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
                   AND l.classid::bigint = (($1 >> 32) & 4294967295) \
                   AND l.objid::bigint = ($1 & 4294967295) \
                   AND l.objsubid = 1 \
                   AND l.granted \
                 LIMIT 1";
    match sqlx::query_as::<_, (i32, Option<String>, Option<bool>)>(query)
        .bind(key)
        .fetch_optional(conn)
        .await
    {
        Ok(Some((pid, role, is_self))) => Some(LockHolder {
            pid,
            role: role.map(|r| sanitize_identifier(&r)),
            is_self: is_self.unwrap_or(false),
        }),
        Ok(None) => None,
        Err(err) => {
            tracing::debug!(key, %err, "could not describe advisory lock holder");
            None
        }
    }
}

impl AdvisoryLock {
    /// Release the advisory lock. Logs a warning on failure.
    ///
    /// The unlock runs on the same connection that acquired the lock, ensuring
    /// `pg_advisory_unlock` targets the correct session.
    pub async fn release(mut self) {
        let Some(mut conn) = self.conn.take() else {
            return;
        };
        match sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
            .bind(self.key)
            .fetch_one(&mut *conn)
            .await
        {
            Ok(true) => {
                tracing::debug!(key = self.key, "released advisory lock");
            }
            Ok(false) => {
                tracing::warn!(
                    key = self.key,
                    "advisory unlock returned false (lock was not held)"
                );
            }
            Err(err) => {
                tracing::warn!(key = self.key, %err, "failed to release advisory lock");
            }
        }
        // `conn` is returned to the pool here, with the lock released.
    }
}

/// Last-resort safety net for a lock that was never released.
///
/// `release()` is async, so it cannot be called from `Drop`; the only ways to
/// get here are a cancelled reconcile future (controller shutdown, a timeout
/// wrapped around the locked phase) or a future refactor that adds an early
/// return between acquire and release. Simply dropping the [`PoolConnection`]
/// would be the dangerous outcome: sqlx hands that connection *back to the
/// pool* with the session-level lock still held, so the next reconcile to
/// check it out would re-enter the lock as its own while every other session
/// stays blocked out until `max_lifetime` recycles it. Detaching the
/// connection instead takes it out of the pool for good, and closing the
/// socket is what makes PostgreSQL drop the session's advisory locks.
impl Drop for AdvisoryLock {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        tracing::warn!(
            key = self.key,
            "advisory lock dropped without release — closing its connection so PostgreSQL frees \
             the session lock instead of returning a locked session to the pool"
        );
        let detached = conn.detach();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(
                    async move {
                        if let Err(err) = detached.close().await {
                            tracing::warn!(%err, "failed to close a leaked advisory-lock connection");
                        }
                    }
                    .in_current_span(),
                );
            }
            // No runtime to close politely on (process shutdown): dropping the
            // detached connection closes the socket, which is enough for the
            // server to release the lock.
            Err(_) => drop(detached),
        }
    }
}

/// Attempt to acquire a session-level advisory lock on the connected database.
///
/// Checks out a dedicated connection from the pool, computes the canonical
/// lock key **on that connection** via
/// `hashtextextended('pgroles-reconcile:' || current_database(), 0)`
/// (`hashtextextended` exists since PostgreSQL 11; the project requires 16+;
/// negative keys are fine for `pg_try_advisory_lock`), and then executes
/// `pg_try_advisory_lock` on the same connection. If the lock is acquired, the
/// connection is kept inside the returned [`AdvisoryLock`] so that both
/// acquire and release run on the same session.
///
/// `database_identity` is logging context only — the key derives entirely from
/// the server's own `current_database()`, so differently-named identities that
/// reach the same database contend on the same key.
///
/// Returns `Ok(Some(AdvisoryLock))` if the lock was acquired, `Ok(None)` if it
/// is already held by another session, or `Err` on query failure.
#[tracing::instrument(name = "acquire_advisory_lock", skip_all)]
pub async fn try_acquire(
    pool: &PgPool,
    database_identity: &str,
) -> Result<LockAttempt, sqlx::Error> {
    let mut conn = pool.acquire().await?;

    let key: i64 = sqlx::query_scalar(
        "SELECT hashtextextended('pgroles-reconcile:' || current_database(), 0)",
    )
    .fetch_one(&mut *conn)
    .await?;

    let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(key)
        .fetch_one(&mut *conn)
        .await?;

    if acquired {
        tracing::debug!(key, database_identity, "acquired advisory lock");
        return Ok(LockAttempt::Acquired(AdvisoryLock {
            key,
            conn: Some(conn),
        }));
    }

    // Contended: describe the current holder on this same connection for
    // visibility. This is best-effort and must never fail the reconcile.
    let holder = describe_lock_holder(&mut conn, key).await;
    match &holder {
        Some(h) => tracing::debug!(
            key,
            database_identity,
            holder_pid = h.pid,
            holder_role = h.role.as_deref().unwrap_or("<unknown>"),
            holder_is_self = h.is_self,
            "advisory lock contention — another session holds the lock"
        ),
        None => tracing::debug!(
            key,
            database_identity,
            "advisory lock contention — another session holds the lock"
        ),
    }
    // `conn` is returned to the pool on drop — no lock was acquired.
    Ok(LockAttempt::Contended { holder })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_identifier_strips_control_characters() {
        // A plain role name is unchanged.
        assert_eq!(sanitize_identifier("app_reader"), "app_reader");
        // Newlines and control bytes — which a login can put in its own role
        // name or application_name — become `?`, keeping the field single-line.
        assert_eq!(
            sanitize_identifier("evil\u{1}app\nSECOND-LINE"),
            "evil?app?SECOND-LINE"
        );
    }

    #[test]
    fn sanitize_identifier_is_length_capped() {
        let long = "a".repeat(200);
        let out = sanitize_identifier(&long);
        // 64 kept characters plus the truncation marker.
        assert_eq!(out.chars().count(), 65);
        assert!(out.ends_with('…'));
    }
}
