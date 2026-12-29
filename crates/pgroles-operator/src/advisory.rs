//! PostgreSQL advisory locking for cross-replica reconciliation safety.
//!
//! PostgreSQL lets any login take any advisory lock, so holding one proves
//! nothing about who holds it. What a session cannot choose is the login it
//! authenticated as, which `pg_stat_activity` shows to every role. The lock is
//! therefore a two-step protocol in which only *peers* count:
//!
//! 1. **Announce.** Take an advisory lock on `(ANNOUNCE_CLASS, nonce)`, where
//!    the nonce is random, so no one can occupy it in advance.
//! 2. **Check.** Read `pg_locks` for other announcements and yield to any held
//!    by a peer. Announcements by anyone else are ignored.
//!
//! Announcing strictly before checking is what makes this exclusive: of two
//! sessions that both announce, the later one to announce must see the earlier.
//! Reversing the steps lets both see nothing and both proceed.
//!
//! A peer is a session with the same login, a session whose login can `SET ROLE`
//! to the role this session is using, or another connection of this process.
//!
//! Being a peer can be one-way: a superuser counts for an ordinary login, but not
//! the other way round. Making it symmetric would let a weaker login stall a
//! stronger operator. Two processes are sure to exclude each other only when they
//! use the same login or both `SET ROLE` to the same role.
//!
//! A session keeps the role it is using after its login loses the right to it, but
//! stops being a peer. The holder therefore checks its own standing with
//! [`AdvisoryLock::ensure_peer`] just before it commits, and rolls back if a
//! session that uses the role by right could have started without it. What is left
//! is the moment between that check and the commit.
//!
//! The canonical key `hashtextextended('pgroles-reconcile:' ||
//! current_database(), 0)` is the whole lock in releases up to 0.18. This session
//! takes it as well, so an older operator waits for this one, and honours a peer
//! holding it, so this one waits for an older operator. It goes ahead without the
//! key only while a non-peer holds it. If that holder lets go before this session
//! finishes, an older operator can start alongside it.
//!
//! `pg_locks.database` scopes both locks to the connected database, whatever
//! name or address the client reached it by.
//!
//! Session-level advisory locks belong to the connection that took them, so the
//! lock keeps a dedicated [`PoolConnection`] for its lifetime.

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use rand::RngExt;
use sqlx::pool::PoolConnection;
use sqlx::{Connection, PgConnection, PgPool, Postgres};
use tracing::Instrument;

use crate::reconciler::ReconcileError;

/// First key of the announcement locks: `pgro` in ASCII.
const ANNOUNCE_CLASS: i32 = 0x7067_726f;

/// How often to look again when a peer announced at the same moment, and how
/// long to wait between looks. The session with the lowest pid waits and the
/// others withdraw, so simultaneous attempts do not all fail.
const TIE_BREAK_CHECKS: u32 = 5;
const TIE_BREAK_WAIT: Duration = Duration::from_millis(20);

/// Announcements held by this process, as `(backend pid, nonce)`.
///
/// One operator can reach a database through Secrets with unrelated logins.
/// PostgreSQL cannot tell that those sessions belong together, so the process
/// recognises its own. The pid is part of the entry because nonces are readable
/// in `pg_locks`, and another login could copy one.
static OWN_ANNOUNCEMENTS: LazyLock<Mutex<HashSet<(i32, i32)>>> = LazyLock::new(Default::default);

/// A held advisory lock that must be explicitly released.
///
/// Holds a dedicated [`PoolConnection`] so that the lock acquire and release
/// always run on the same PostgreSQL session (advisory locks are
/// session-scoped).
pub struct AdvisoryLock {
    pid: i32,
    nonce: i32,
    idle_timeout: String,
    /// `None` once [`AdvisoryLock::release`] has taken the connection, which
    /// is what tells [`Drop`] there is nothing left to make safe.
    conn: Option<PoolConnection<Postgres>>,
}

/// The outcome of [`try_acquire`]: either the lock, or contention together with
/// a best-effort description of whoever currently holds it.
pub enum LockAttempt {
    /// The lock was acquired; the caller must release it.
    Acquired(AdvisoryLock),
    /// A peer holds the lock. `holder` is `None` when the peer let go just as
    /// this attempt gave up.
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

/// Every other session holding an announcement or the canonical key, and whether
/// it is a peer.
///
/// `classid`/`objid` hold the two halves of an advisory key as unsigned values,
/// so the bigint key is masked to match. The `CASE` skips the membership test
/// for a login that was dropped while connected.
///
/// A lock with no pid belongs to a prepared transaction. pgroles never prepares
/// one, so it is reported as a holder that is not a peer. A pid with no activity
/// row is left out instead: that session connected or left between the two reads
/// and may be a peer, so the caller has to look again.
///
/// Before PostgreSQL 16, which introduced the `SET` option, any member could
/// `SET ROLE`.
const HOLDERS_SQL: &str = "\
    WITH me AS ( \
        SELECT d.oid AS db, \
               hashtextextended('pgroles-reconcile:' || current_database(), 0) AS key, \
               (SELECT oid FROM pg_roles WHERE rolname = session_user) AS login, \
               (SELECT oid FROM pg_roles WHERE rolname = current_user) AS acting \
        FROM pg_database d WHERE d.datname = current_database() \
    ), holders AS ( \
        SELECT l.pid, a.usename::text AS role, a.usesysid, l.objsubid = 1 AS canonical, \
               coalesce(a.usesysid = me.login, false) \
                 OR EXISTS (SELECT FROM unnest($2::int4[], $3::int4[]) AS own(pid, nonce) \
                            WHERE own.pid = l.pid AND l.objsubid = 2 \
                              AND l.objid::bigint = (own.nonce::bigint & 4294967295)) AS is_self, \
               me.acting \
        FROM me \
        JOIN pg_locks l ON l.locktype = 'advisory' AND l.granted AND l.database = me.db \
         AND ((l.objsubid = 2 AND l.classid::bigint = $1::bigint) \
              OR (l.objsubid = 1 \
                  AND l.classid::bigint = ((me.key >> 32) & 4294967295) \
                  AND l.objid::bigint = (me.key & 4294967295))) \
        LEFT JOIN pg_stat_activity a ON a.pid = l.pid \
        WHERE l.pid IS NULL OR (a.pid IS NOT NULL AND l.pid <> pg_backend_pid()) \
    ) \
    SELECT pid, role, bool_or(is_self), \
           bool_or(is_self) OR CASE WHEN EXISTS (SELECT FROM pg_roles r WHERE r.oid = usesysid) \
                                    THEN pg_has_role(usesysid, acting, \
                                         CASE WHEN current_setting('server_version_num')::int \
                                                   >= 160000 THEN 'SET' ELSE 'MEMBER' END) \
                                    ELSE false END, \
           bool_or(canonical) \
    FROM holders GROUP BY pid, role, usesysid, acting ORDER BY pid";

/// The other sessions holding either lock, split by whether they count.
struct Holders {
    peers: Vec<LockHolder>,
    ignored: Vec<LockHolder>,
    /// Whether one of the ignored holders has the canonical key.
    canonical_ignored: bool,
    /// Whether a prepared transaction holds either lock.
    prepared_ignored: bool,
}

/// `pid`, `role`, `is_self`, `is_peer` and `canonical`, from [`HOLDERS_SQL`].
type HolderRow = (Option<i32>, Option<String>, bool, bool, bool);

async fn read_holders(conn: &mut PgConnection) -> Result<Holders, sqlx::Error> {
    let (own_pids, own_nonces): (Vec<i32>, Vec<i32>) = own_announcements().iter().copied().unzip();
    let rows: Vec<HolderRow> = sqlx::query_as(HOLDERS_SQL)
        .bind(ANNOUNCE_CLASS)
        .bind(own_pids)
        .bind(own_nonces)
        .fetch_all(conn)
        .await?;
    let (mut peers, mut ignored) = (Vec::new(), Vec::new());
    let mut canonical_ignored = false;
    let mut prepared_ignored = false;
    for (pid, role, is_self, is_peer, canonical) in rows {
        let Some(pid) = pid else {
            prepared_ignored = true;
            canonical_ignored |= canonical;
            continue;
        };
        let holder = LockHolder {
            pid,
            role: role.map(|r| sanitize_identifier(&r)),
            is_self,
        };
        if is_peer {
            peers.push(holder);
        } else {
            canonical_ignored |= canonical;
            ignored.push(holder);
        }
    }
    Ok(Holders {
        peers,
        ignored,
        canonical_ignored,
        prepared_ignored,
    })
}

fn own_announcements() -> std::sync::MutexGuard<'static, HashSet<(i32, i32)>> {
    OWN_ANNOUNCEMENTS
        .lock()
        .expect("announcement registry poisoned")
}

impl AdvisoryLock {
    /// Release both locks. Logs a warning on failure.
    ///
    /// The unlock runs on the connection that took them.
    pub async fn release(mut self) {
        let Some(conn) = self.conn.as_mut() else {
            return;
        };
        // Until this succeeds `self.conn` stays set, so a failure or a cancelled
        // release falls through to `Drop`, which closes the session instead of
        // returning it to the pool with locks held.
        // RESET would discard a session override made after connection startup.
        match sqlx::query(
            "SELECT pg_advisory_unlock_all(), set_config('idle_session_timeout', $1, false)",
        )
        .bind(&self.idle_timeout)
        .execute(&mut **conn)
        .await
        {
            Ok(_) => {
                self.conn = None;
                own_announcements().remove(&(self.pid, self.nonce));
                tracing::debug!(pid = self.pid, "released advisory lock");
            }
            Err(err) => {
                tracing::warn!(pid = self.pid, %err, "failed to release advisory lock");
            }
        }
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
        own_announcements().remove(&(self.pid, self.nonce));
        tracing::warn!(
            pid = self.pid,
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

/// Acquire for a reconcile, checking that other replicas will recognise us.
/// A pooled session can still be acting as a role its login has since lost.
/// Discard that session on error rather than starting work under a stale role.
/// The check before commit remains necessary for changes during the reconcile.
pub async fn try_acquire_checked(
    pool: &PgPool,
    database_identity: &str,
) -> Result<LockAttempt, ReconcileError> {
    let mut attempt = try_acquire(pool, database_identity).await?;
    if let LockAttempt::Acquired(lock) = &mut attempt {
        lock.ensure_peer().await?;
    }
    Ok(attempt)
}

/// Attempt to acquire the reconcile lock on the connected database, without
/// waiting for a peer to finish. Reconcile paths use [`try_acquire_checked`].
///
/// `database_identity` is logging context only: the server's own
/// `current_database()` decides what is locked.
#[tracing::instrument(name = "acquire_advisory_lock", skip_all)]
pub async fn try_acquire(
    pool: &PgPool,
    database_identity: &str,
) -> Result<LockAttempt, sqlx::Error> {
    let mut conn = pool.acquire().await?;

    // Looking first keeps a waiting session from announcing, and so from
    // disturbing the tie-break of sessions that already have. It is only an
    // optimisation; the check after announcing is the one that counts.
    let mut holders = read_holders(&mut conn).await?;
    if !holders.peers.is_empty() {
        return Ok(contended(holders, database_identity));
    }

    let (pid, idle_timeout) =
        sqlx::query_as("SELECT pg_backend_pid(), current_setting('idle_session_timeout')")
            .fetch_one(&mut *conn)
            .await?;

    // Built before anything is locked, so that an error or a cancelled reconcile
    // from here on closes the session rather than pooling it with locks held.
    let mut lock = AdvisoryLock {
        pid,
        nonce: 0,
        idle_timeout,
        conn: Some(conn),
    };
    // A database's owner can set this timeout, and the lock's connection is idle
    // for most of the reconcile. `release` puts it back.
    sqlx::query("SET idle_session_timeout = 0")
        .execute(lock.session())
        .await?;
    lock.announce().await?;

    let mut canonical = false;
    for check in 0..=TIE_BREAK_CHECKS {
        // Tried on every pass, because an older operator that held the key on
        // the last one may have let go. Proceeding without it is only safe while
        // someone who does not count keeps it from older operators too.
        canonical = canonical || lock.try_canonical().await?;
        holders = read_holders(lock.session()).await?;
        if holders.peers.is_empty() && (canonical || holders.canonical_ignored) {
            if let Some(holder) = holders.ignored.first() {
                tracing::warn!(
                    database_identity,
                    holders = holders.ignored.len(),
                    holder_pid = holder.pid,
                    holder_role = holder.role.as_deref().unwrap_or("<unknown>"),
                    "ignoring a reconcile lock held by a session that is not a pgroles peer"
                );
            }
            if holders.prepared_ignored {
                tracing::warn!(
                    database_identity,
                    "ignoring a reconcile lock held by a prepared transaction; pg_prepared_xacts \
                     lists its owner"
                );
            }
            tracing::debug!(pid, database_identity, "acquired advisory lock");
            return Ok(LockAttempt::Acquired(lock));
        }
        if check == TIE_BREAK_CHECKS || holders.peers.iter().any(|h| h.pid < pid) {
            break;
        }
        tokio::time::sleep(TIE_BREAK_WAIT).await;
    }
    lock.release().await;
    Ok(contended(holders, database_identity))
}

/// `holder` is `None` when the last peer let go just as this session gave up.
fn contended(mut holders: Holders, database_identity: &str) -> LockAttempt {
    let holder = holders.peers.pop();
    tracing::debug!(
        database_identity,
        holder_pid = holder.as_ref().map(|h| h.pid),
        holder_role = holder.as_ref().and_then(|h| h.role.as_deref()),
        holder_is_self = holder.as_ref().map(|h| h.is_self),
        "advisory lock contention — a peer session holds the lock"
    );
    LockAttempt::Contended { holder }
}

impl AdvisoryLock {
    /// Fail unless other operators still have to wait for this lock.
    ///
    /// Call it as the last step before committing. It runs on the lock's own
    /// connection, so it also fails if that connection, and the lock with it, has
    /// gone. Being outside the caller's transaction, it does not see a membership
    /// change that transaction is about to make, which may be the operator's own.
    pub async fn ensure_peer(&mut self) -> Result<(), ReconcileError> {
        let is_peer: bool = sqlx::query_scalar(
            "SELECT pg_has_role(session_user, current_user, \
                 CASE WHEN current_setting('server_version_num')::int >= 160000 \
                      THEN 'SET' ELSE 'MEMBER' END)",
        )
        .fetch_one(self.session())
        .await?;
        if is_peer {
            Ok(())
        } else {
            Err(ReconcileError::LockStandingLost)
        }
    }

    fn session(&mut self) -> &mut PgConnection {
        self.conn
            .as_mut()
            .expect("the connection is only taken when the lock ends")
    }

    /// Take an announcement lock.
    async fn announce(&mut self) -> Result<(), sqlx::Error> {
        loop {
            let nonce = rand::rng().random::<i32>();
            let taken: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1, $2)")
                .bind(ANNOUNCE_CLASS)
                .bind(nonce)
                .fetch_one(self.session())
                .await?;
            if taken {
                self.nonce = nonce;
                break;
            }
        }
        own_announcements().insert((self.pid, self.nonce));
        Ok(())
    }

    /// Take the canonical key if it is free.
    async fn try_canonical(&mut self) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT pg_try_advisory_lock(\
                 hashtextextended('pgroles-reconcile:' || current_database(), 0))",
        )
        .fetch_one(self.session())
        .await
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Take the reconcile lock as `login` acting as `role`, waiting for any other
    /// test that has it.
    pub(crate) async fn hold_reconcile_lock(url: &str, login: &str, role: &str) -> AdvisoryLock {
        use std::str::FromStr;
        let options = sqlx::postgres::PgConnectOptions::from_str(url)
            .unwrap()
            .username(login)
            .password("batch_password")
            .options([("role", role)]);
        let pool = sqlx::PgPool::connect_with(options).await.unwrap();
        for _ in 0..200 {
            if let Some(lock) = try_acquire(&pool, "test").await.unwrap().acquired() {
                return lock;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the reconcile lock never became free");
    }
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
