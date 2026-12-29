//! Integration tests for the per-database reconcile lock.
//!
//! Run with a live PostgreSQL:
//!
//! ```text
//! DATABASE_URL=postgres://postgres:testpassword@localhost:5432/pgroles_test \
//!     cargo test -p pgroles-operator --test advisory_integration -- --ignored
//! ```
//!
//! The advisory lock key is computed server-side from `current_database()`,
//! not from the client-side `DatabaseIdentity` string. Two pools connected to
//! the same database — simulating two different Kubernetes Secret coordinates
//! naming the same physical database — must therefore contend on the same
//! lock even though their identity strings differ.

use pgroles_operator::advisory;
use pgroles_operator::reconciler::ReconcileError;
use sqlx::PgPool;
use std::sync::LazyLock;
use tokio::sync::Mutex;

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for live DB tests")
}

/// Every test in this file takes the lock the tests are *about*, and the key is
/// canonical per database — so two of them running concurrently contend with
/// each other and whichever ran second would fail its very first acquire. The
/// harness runs a binary's tests in parallel by default, so they serialize here
/// rather than relying on the caller passing `--test-threads=1`.
static ONE_AT_A_TIME: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

#[tokio::test]
#[ignore]
async fn the_canonical_key_contends_within_and_not_across_databases() {
    let _serial = ONE_AT_A_TIME.lock().await;

    // Two separate pools to the same database, as if resolved through two
    // different Secrets.
    let pool_a = PgPool::connect(&database_url())
        .await
        .expect("failed to connect pool_a to live test database");
    let pool_b = PgPool::connect(&database_url())
        .await
        .expect("failed to connect pool_b to live test database");

    // Session A acquires the lock under one identity string.
    let lock_a = advisory::try_acquire(&pool_a, "ns/secret-a/KEY")
        .await
        .expect("advisory acquire on pool_a must not error")
        .acquired()
        .expect("first acquire must succeed — no one else holds the lock");

    // Session B, under a *different* identity string but connected to the
    // same database, must collide: the key is canonical because the server
    // computes it from current_database().
    let contended = advisory::try_acquire(&pool_b, "ns/secret-b/OTHER")
        .await
        .expect("advisory acquire on pool_b must not error");
    assert!(
        contended.acquired().is_none(),
        "second session must see contention despite a different identity string"
    );

    // Release the first lock; the second acquire must now succeed.
    lock_a.release().await;

    let lock_b = advisory::try_acquire(&pool_b, "ns/secret-b/OTHER")
        .await
        .expect("advisory acquire on pool_b must not error after release")
        .acquired()
        .expect("acquire must succeed once the first lock is released");

    // The negative direction: a key that ignored `current_database()` — a
    // constant, say — would pass the contention assertions above while
    // serializing every database in the cluster behind one lock. A different
    // database on the same server must hold its lock concurrently with ours.
    // The maintenance database always exists beside the test database.
    let other = database_url()
        .rsplit_once('/')
        .map(|(prefix, _)| format!("{prefix}/postgres"))
        .expect("DATABASE_URL must name a database");
    let pool_c = PgPool::connect(&other)
        .await
        .expect("failed to connect pool_c to the postgres database");
    let lock_c = advisory::try_acquire(&pool_c, "ns/secret-c/KEY")
        .await
        .expect("advisory acquire on pool_c must not error")
        .acquired()
        .expect("a different database must not contend on the same key");

    lock_b.release().await;
    lock_c.release().await;
}

/// Dropping a lock without releasing it must not strand the session lock.
///
/// `release()` is async, so `Drop` cannot call it; the ways to get here are a
/// cancelled reconcile — controller shutdown, or a timeout wrapped around the
/// locked phase — and a future refactor that adds an early return between
/// acquire and release. The dangerous outcome would be sqlx handing the
/// connection back to the pool with the lock still held: the next checkout
/// would re-enter the lock as its own while every other session stayed blocked
/// out until `max_lifetime` recycled it. `Drop` detaches and closes instead,
/// and closing the socket is what makes PostgreSQL free the session's locks.
///
/// The assertion is deliberately made from a *separate* pool. Checking that
/// the same pool can re-acquire would pass even in the broken case, because
/// re-entering one's own session lock succeeds.
#[tokio::test]
#[ignore]
async fn a_dropped_lock_frees_the_session_lock_for_other_sessions() {
    let _serial = ONE_AT_A_TIME.lock().await;

    let holder = PgPool::connect(&database_url())
        .await
        .expect("failed to connect the holding pool");
    let observer = PgPool::connect(&database_url())
        .await
        .expect("failed to connect the observing pool");

    let lock = advisory::try_acquire(&holder, "ns/dropped/KEY")
        .await
        .expect("advisory acquire must not error")
        .acquired()
        .expect("first acquire must succeed");

    // Precondition: while held, another session genuinely cannot take it —
    // otherwise the release assertion below would prove nothing.
    assert!(
        advisory::try_acquire(&observer, "ns/observer/KEY")
            .await
            .expect("advisory acquire must not error")
            .acquired()
            .is_none(),
        "another session must not acquire a held lock"
    );

    drop(lock);

    // The close is dispatched onto the runtime by `Drop`, so give the server a
    // moment to notice the socket going away before concluding it is stuck.
    let freed = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if let Some(acquired) = advisory::try_acquire(&observer, "ns/observer/KEY")
                .await
                .expect("advisory acquire must not error")
                .acquired()
            {
                return acquired;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("a dropped lock must free its session lock for other sessions");

    freed.release().await;
}

/// Contention carries a best-effort description of the holder, so the operator
/// can surface who is holding the reconcile lock.
#[tokio::test]
#[ignore]
async fn contention_describes_the_holder() {
    let _serial = ONE_AT_A_TIME.lock().await;

    let holder_pool = PgPool::connect(&database_url())
        .await
        .expect("failed to connect the holding pool");
    let observer_pool = PgPool::connect(&database_url())
        .await
        .expect("failed to connect the observing pool");

    let held = advisory::try_acquire(&holder_pool, "ns/holder/KEY")
        .await
        .expect("advisory acquire must not error")
        .acquired()
        .expect("first acquire must succeed");

    match advisory::try_acquire(&observer_pool, "ns/observer/KEY")
        .await
        .expect("advisory acquire must not error")
    {
        advisory::LockAttempt::Contended {
            holder: Some(holder),
        } => {
            assert!(holder.pid > 0, "the holder's pid should be identified");
            // Both pools connect as the same role, so the holder is recognised
            // as one of the operator's own sessions.
            assert!(
                holder.is_self,
                "a holder connected as our own role should be flagged as self"
            );
        }
        advisory::LockAttempt::Contended { holder: None } => {
            panic!("expected a holder description for the contended lock")
        }
        advisory::LockAttempt::Acquired(_) => panic!("observer must not acquire a held lock"),
    }

    held.release().await;
}

/// A peer that logged in as someone else, here a superuser, holds the lock but is
/// not flagged as the operator's own session, so the reconciler times it toward
/// a contention Event rather than treating it as a sibling replica's progress.
#[tokio::test]
#[ignore]
async fn a_peer_with_another_login_is_not_flagged_self() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let admin = PgPool::connect(&database_url()).await.expect("admin");
    run(&admin, ROLES_SQL).await;
    let mut session = admin.acquire().await.expect("superuser session");
    sqlx::query(CANONICAL_LOCK)
        .execute(&mut *session)
        .await
        .expect("superuser lock");

    let operator = pool_as("lk_exec").await;
    match advisory::try_acquire(&operator, "ns/operator/KEY")
        .await
        .expect("advisory acquire must not error")
    {
        advisory::LockAttempt::Contended {
            holder: Some(found),
        } => {
            assert_eq!(found.role.as_deref(), Some("postgres"));
            assert!(!found.is_self);
        }
        _ => panic!("a superuser holding the canonical key is a peer"),
    }
}

async fn pool_as(user: &str) -> PgPool {
    use sqlx::postgres::PgConnectOptions;
    use std::str::FromStr;
    let options = PgConnectOptions::from_str(&database_url())
        .expect("parse DATABASE_URL")
        .username(user)
        .password("pw");
    PgPool::connect_with(options)
        .await
        .expect("connect as role")
}

async fn run(pool: &PgPool, sql: &'static str) {
    sqlx::raw_sql(sql).execute(pool).await.expect(sql);
}

const CANONICAL_LOCK: &str = "SELECT pg_try_advisory_lock(\
    hashtextextended('pgroles-reconcile:' || current_database(), 0))";

const ROLES_SQL: &str = "
    DROP ROLE IF EXISTS lk_login; DROP ROLE IF EXISTS lk_other; DROP ROLE IF EXISTS lk_mallory;
    DROP ROLE IF EXISTS lk_exec;
    CREATE ROLE lk_exec LOGIN CREATEROLE PASSWORD 'pw';
    CREATE ROLE lk_login LOGIN PASSWORD 'pw'; GRANT lk_exec TO lk_login;
    CREATE ROLE lk_other LOGIN CREATEROLE PASSWORD 'pw';
    CREATE ROLE lk_mallory LOGIN PASSWORD 'pw'; GRANT lk_mallory TO lk_exec WITH ADMIN OPTION;";

/// A login that is not a peer cannot stop a reconcile, whichever locks it
/// holds, including after its role is dropped underneath it.
#[tokio::test]
#[ignore]
async fn a_foreign_login_cannot_block_the_lock() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let admin = PgPool::connect(&database_url()).await.expect("admin");
    run(&admin, ROLES_SQL).await;
    let operator = pool_as("lk_exec").await;

    for user in ["lk_mallory", "lk_other"] {
        let hostile = pool_as(user).await;
        let mut session = hostile.acquire().await.expect("hostile session");
        let held: bool = sqlx::query_scalar(CANONICAL_LOCK)
            .fetch_one(&mut *session)
            .await
            .expect("hostile lock");
        assert!(
            held,
            "precondition: the hostile login holds the canonical key"
        );
        sqlx::query("SELECT pg_advisory_lock(1885827695, g) FROM generate_series(1, 200) g")
            .execute(&mut *session)
            .await
            .expect("hostile announcements");

        let lock = advisory::try_acquire(&operator, "ns/operator/KEY")
            .await
            .expect("acquire")
            .acquired()
            .expect("a non-peer must be ignored");
        // The lock still excludes a real peer while the hostile login holds on.
        assert!(
            advisory::try_acquire(&operator, "ns/peer/KEY")
                .await
                .expect("acquire")
                .acquired()
                .is_none()
        );
        lock.release().await;

        if user == "lk_mallory" {
            run(&admin, "DROP ROLE lk_mallory").await;
            advisory::try_acquire(&operator, "ns/operator/KEY")
                .await
                .expect("a dropped login must not make the check fail")
                .acquired()
                .expect("a dropped login must be ignored")
                .release()
                .await;
        }
    }
}

/// Set in a copy of this test binary that acts as a second operator process.
///
/// One process recognises its own sessions without asking PostgreSQL, so only
/// separate processes show whether the peer check itself works.
const PROCESS_ENV: &str = "PGROLES_LOCK_TEST_PROCESS";

/// Start another operator process: this binary again, running only `test`, which
/// must hand over to `work` when it finds [`PROCESS_ENV`] set.
fn spawn_process(test: &str, work: &str) -> tokio::process::Child {
    tokio::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([test, "--exact", "--ignored", "--nocapture"])
        .env(PROCESS_ENV, work)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start another operator process")
}

/// The number a process printed after `label`. Fails if its test failed or never
/// ran.
async fn process_result(process: tokio::process::Child, label: &str) -> usize {
    let output = process.wait_with_output().await.expect("process output");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    stdout
        .lines()
        .find_map(|line| line.split_once(label)?.1.trim().parse().ok())
        .unwrap_or_else(|| panic!("no {label:?} in {stdout}\n{stderr}"))
}

/// One connection as `login`, acting as `role`.
async fn pool_acting_as(login: &str, role: &str) -> PgPool {
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::str::FromStr;
    let options = PgConnectOptions::from_str(&database_url())
        .expect("parse DATABASE_URL")
        .username(login)
        .password("pw")
        .options([("role", role)]);
    PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect as role")
}

/// Whether a separate process, logged in as `lk_exec`, gets the lock now.
async fn another_process_gets_the_lock(test: &str) -> bool {
    process_result(spawn_process(test, "once"), "acquired:").await == 1
}

async fn try_once_as_a_process() {
    let pool = pool_as("lk_exec").await;
    let lock = advisory::try_acquire(&pool, "other/process/KEY")
        .await
        .expect("acquire")
        .acquired();
    println!("\nacquired: {}", u8::from(lock.is_some()));
    if let Some(lock) = lock {
        lock.release().await;
    }
}

/// Separate operator processes with different logins and one effective role
/// exclude each other, and each makes progress, while a hostile login keeps the
/// canonical key from all of them.
#[tokio::test]
#[ignore]
async fn separate_processes_never_overlap_under_attack() {
    use std::time::{Duration, Instant};

    if let Ok(login) = std::env::var(PROCESS_ENV) {
        let pool = pool_acting_as(&login, "lk_exec").await;
        // A second lock, which PostgreSQL gives to one session at a time, shows
        // whether two processes are ever inside together.
        let witness = PgPool::connect(&database_url()).await.expect("witness");
        let mut witness = witness.acquire().await.expect("witness session");
        let (mut turns, stop) = (0, Instant::now() + Duration::from_secs(8));
        while Instant::now() < stop {
            if let Some(lock) = advisory::try_acquire(&pool, "ns/x/KEY")
                .await
                .expect("acquire")
                .acquired()
            {
                let alone: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(42, 42)")
                    .fetch_one(&mut *witness)
                    .await
                    .unwrap();
                assert!(alone, "two processes hold the lock");
                tokio::time::sleep(Duration::from_millis(3)).await;
                sqlx::query("SELECT pg_advisory_unlock(42, 42)")
                    .execute(&mut *witness)
                    .await
                    .unwrap();
                turns += 1;
                lock.release().await;
            }
            tokio::time::sleep(Duration::from_millis(rand::random_range(5..40))).await;
        }
        println!("\nturns: {turns}");
        return;
    }

    let _serial = ONE_AT_A_TIME.lock().await;
    let admin = PgPool::connect(&database_url()).await.expect("admin");
    run(&admin, ROLES_SQL).await;
    let hostile = pool_as("lk_mallory").await;
    let mut session = hostile.acquire().await.expect("hostile session");
    let held: bool = sqlx::query_scalar(CANONICAL_LOCK)
        .fetch_one(&mut *session)
        .await
        .expect("hostile lock");
    assert!(
        held,
        "precondition: the hostile login holds the canonical key"
    );

    let processes = ["lk_exec", "lk_login", "lk_exec", "lk_login"]
        .map(|login| spawn_process("separate_processes_never_overlap_under_attack", login));
    for process in processes {
        let turns = process_result(process, "turns:").await;
        assert!(turns > 5, "every process must make progress, got {turns}");
    }
}

/// A login that belongs to the acting role but may not `SET ROLE` to it is not a
/// peer. PostgreSQL 16 introduced the option.
#[tokio::test]
#[ignore]
async fn a_member_without_the_set_option_is_not_a_peer() {
    const TEST: &str = "a_member_without_the_set_option_is_not_a_peer";
    if std::env::var(PROCESS_ENV).is_ok() {
        return try_once_as_a_process().await;
    }
    let _serial = ONE_AT_A_TIME.lock().await;
    let admin = PgPool::connect(&database_url()).await.expect("admin");
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
        .fetch_one(&admin)
        .await
        .unwrap();
    if version < 160_000 {
        eprintln!("not run: this server has no SET option");
        return;
    }
    run(&admin, ROLES_SQL).await;
    let member = pool_as("lk_login").await;
    let lock = advisory::try_acquire(&member, "ns/member/KEY")
        .await
        .expect("acquire")
        .acquired()
        .expect("free");
    assert!(
        !another_process_gets_the_lock(TEST).await,
        "a member that can SET ROLE counts"
    );
    run(&admin, "GRANT lk_exec TO lk_login WITH SET FALSE").await;
    assert!(another_process_gets_the_lock(TEST).await);
    lock.release().await;
}

/// Rotating credentials can take the holder's login out of the acting role while
/// it works. Other processes stop waiting for it, so it has to notice.
#[tokio::test]
#[ignore]
async fn a_holder_that_loses_its_membership_is_told() {
    const TEST: &str = "a_holder_that_loses_its_membership_is_told";
    if std::env::var(PROCESS_ENV).is_ok() {
        return try_once_as_a_process().await;
    }
    let _serial = ONE_AT_A_TIME.lock().await;
    let admin = PgPool::connect(&database_url()).await.expect("admin");
    run(&admin, ROLES_SQL).await;
    let operator = pool_acting_as("lk_login", "lk_exec").await;
    let mut lock = advisory::try_acquire(&operator, "ns/operator/KEY")
        .await
        .expect("acquire")
        .acquired()
        .expect("free");
    assert!(!another_process_gets_the_lock(TEST).await);
    lock.ensure_peer().await.expect("still a member");

    run(&admin, "REVOKE lk_exec FROM lk_login").await;
    assert!(another_process_gets_the_lock(TEST).await);
    assert!(matches!(
        lock.ensure_peer().await,
        Err(ReconcileError::LockStandingLost)
    ));
    lock.release().await;
}

/// The pool keeps the effective role after a membership change. The next
/// reconcile must stop before inspection, even when no one else holds a lock.
#[tokio::test]
#[ignore]
async fn a_stale_pooled_role_cannot_start_a_reconcile() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let admin = PgPool::connect(&database_url()).await.expect("admin");
    run(&admin, ROLES_SQL).await;
    let pool = pool_acting_as("lk_login", "lk_exec").await;
    advisory::try_acquire_checked(&pool, "ns/operator/KEY")
        .await
        .expect("valid membership")
        .acquired()
        .expect("free")
        .release()
        .await;

    run(&admin, "REVOKE lk_exec FROM lk_login").await;
    assert!(matches!(
        advisory::try_acquire_checked(&pool, "ns/operator/KEY").await,
        Err(ReconcileError::LockStandingLost)
    ));
}

/// The lock turns off a session timeout on a connection the pool will reuse.
#[tokio::test]
#[ignore]
async fn release_restores_the_session_timeout() {
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::str::FromStr;
    let _serial = ONE_AT_A_TIME.lock().await;
    let options = PgConnectOptions::from_str(&database_url())
        .expect("parse DATABASE_URL")
        .options([("idle_session_timeout", "7min")]);
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect");
    // The active value can differ from the startup value restored by RESET.
    run(&pool, "SET idle_session_timeout = '3min'").await;
    let session = "SELECT pg_backend_pid(), current_setting('idle_session_timeout')";
    let before: (i32, String) = sqlx::query_as(session).fetch_one(&pool).await.unwrap();
    assert_eq!(before.1, "3min");
    advisory::try_acquire(&pool, "ns/operator/KEY")
        .await
        .expect("acquire")
        .acquired()
        .expect("free")
        .release()
        .await;
    let after: (i32, String) = sqlx::query_as(session).fetch_one(&pool).await.unwrap();
    assert_eq!(after, before);
}

/// An operator from before this protocol only knows the canonical key.
#[tokio::test]
#[ignore]
async fn older_operators_and_this_one_exclude_each_other() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let admin = PgPool::connect(&database_url()).await.expect("admin");
    run(&admin, ROLES_SQL).await;
    let (new, old) = (pool_as("lk_exec").await, pool_as("lk_exec").await);
    let mut old_session = old.acquire().await.expect("old session");

    let lock = advisory::try_acquire(&new, "new")
        .await
        .unwrap()
        .acquired()
        .expect("free");
    let old_got: bool = sqlx::query_scalar(CANONICAL_LOCK)
        .fetch_one(&mut *old_session)
        .await
        .unwrap();
    assert!(!old_got, "the old operator must wait for the new one");
    lock.release().await;
    let old_got: bool = sqlx::query_scalar(CANONICAL_LOCK)
        .fetch_one(&mut *old_session)
        .await
        .unwrap();
    assert!(old_got);
    assert!(
        advisory::try_acquire(&new, "new")
            .await
            .unwrap()
            .acquired()
            .is_none(),
        "the new operator must wait for the old one"
    );
}

/// Two unrelated logins used by one operator process still exclude each other.
#[tokio::test]
#[ignore]
async fn one_process_excludes_itself_across_unrelated_logins() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let admin = PgPool::connect(&database_url()).await.expect("admin");
    run(&admin, ROLES_SQL).await;
    let (a, b) = (pool_as("lk_exec").await, pool_as("lk_other").await);
    let lock = advisory::try_acquire(&a, "a")
        .await
        .unwrap()
        .acquired()
        .expect("free");
    assert!(
        advisory::try_acquire(&b, "b")
            .await
            .unwrap()
            .acquired()
            .is_none()
    );
    lock.release().await;
    advisory::try_acquire(&b, "b")
        .await
        .unwrap()
        .acquired()
        .expect("free again")
        .release()
        .await;
}

/// The same, while both kinds keep taking turns: an older operator can let go of
/// the canonical key at any point in the new one's acquire.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn older_operators_and_this_one_never_overlap_under_churn() {
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::str::FromStr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::time::{Duration, Instant};

    let _serial = ONE_AT_A_TIME.lock().await;
    let admin = PgPool::connect(&database_url()).await.expect("admin");
    run(&admin, ROLES_SQL).await;

    let inside = Arc::new(AtomicUsize::new(0));
    let overlaps = Arc::new(AtomicUsize::new(0));
    let turns = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
    let stop = Instant::now() + Duration::from_secs(12);
    let mut tasks = Vec::new();
    for i in 0..5 {
        let old = i == 0;
        let (inside, overlaps, turns) = (
            inside.clone(),
            overlaps.clone(),
            turns[usize::from(old)].clone(),
        );
        let options = PgConnectOptions::from_str(&database_url())
            .unwrap()
            .username("lk_exec")
            .password("pw");
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        tasks.push(tokio::spawn(async move {
            let work = async || {
                if inside.fetch_add(1, SeqCst) != 0 {
                    overlaps.fetch_add(1, SeqCst);
                }
                tokio::time::sleep(Duration::from_millis(rand::random_range(5..60))).await;
                inside.fetch_sub(1, SeqCst);
                turns.fetch_add(1, SeqCst);
            };
            while Instant::now() < stop {
                if old {
                    let mut session = pool.acquire().await.unwrap();
                    let got: bool = sqlx::query_scalar(CANONICAL_LOCK)
                        .fetch_one(&mut *session)
                        .await
                        .unwrap();
                    if got {
                        work().await;
                        sqlx::query("SELECT pg_advisory_unlock_all()")
                            .execute(&mut *session)
                            .await
                            .unwrap();
                    }
                } else if let Some(lock) = advisory::try_acquire(&pool, "new")
                    .await
                    .unwrap()
                    .acquired()
                {
                    work().await;
                    lock.release().await;
                }
                tokio::time::sleep(Duration::from_millis(rand::random_range(5..80))).await;
            }
        }));
    }
    for task in tasks {
        task.await.expect("worker");
    }
    let turns = turns.map(|t| t.load(SeqCst));
    assert!(
        turns.iter().all(|&t| t > 10),
        "both kinds must make progress: {turns:?}"
    );
    assert_eq!(overlaps.load(SeqCst), 0, "turns taken: {turns:?}");
}

/// A prepared transaction can hold the canonical key with no session behind it.
/// pgroles never prepares transactions, so it must not count as a peer or leave
/// the operator waiting. Needs `max_prepared_transactions` above PostgreSQL's
/// default of 0; CI turns it on.
#[tokio::test]
#[ignore]
async fn a_prepared_transaction_cannot_block_the_lock() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let admin = PgPool::connect(&database_url()).await.expect("admin");
    let limit: String = sqlx::query_scalar("SHOW max_prepared_transactions")
        .fetch_one(&admin)
        .await
        .unwrap();
    if limit == "0" {
        eprintln!("not run: max_prepared_transactions is 0");
        return;
    }
    let leftover: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_prepared_xacts WHERE gid = 'pgroles_lock_test')",
    )
    .fetch_one(&admin)
    .await
    .unwrap();
    if leftover {
        run(&admin, "ROLLBACK PREPARED 'pgroles_lock_test'").await;
    }
    run(&admin, ROLES_SQL).await;

    let hostile = pool_as("lk_mallory").await;
    let mut session = hostile.acquire().await.expect("hostile session");
    for statement in [
        "BEGIN",
        "SELECT pg_advisory_xact_lock(\
            hashtextextended('pgroles-reconcile:' || current_database(), 0))",
        "PREPARE TRANSACTION 'pgroles_lock_test'",
    ] {
        sqlx::raw_sql(statement)
            .execute(&mut *session)
            .await
            .expect(statement);
    }

    let operator = pool_as("lk_exec").await;
    let first = advisory::try_acquire(&operator, "ns/operator/KEY").await;
    let second = advisory::try_acquire(&operator, "ns/peer/KEY").await;
    run(&admin, "ROLLBACK PREPARED 'pgroles_lock_test'").await;

    let lock = first
        .expect("acquire")
        .acquired()
        .expect("a prepared transaction must be ignored");
    assert!(
        second.expect("acquire").acquired().is_none(),
        "a real peer must still be excluded"
    );
    lock.release().await;
}
