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

/// Peers exclude each other even when a hostile login keeps the canonical key
/// from both, through one login, through `SET ROLE`, and under heavy churn.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn peers_never_overlap_under_attack() {
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::str::FromStr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::time::{Duration, Instant};

    let _serial = ONE_AT_A_TIME.lock().await;
    let admin = PgPool::connect(&database_url()).await.expect("admin");
    run(&admin, ROLES_SQL).await;
    let hostile = pool_as("lk_mallory").await;
    let mut session = hostile.acquire().await.expect("hostile session");
    sqlx::query(CANONICAL_LOCK)
        .execute(&mut *session)
        .await
        .expect("hostile lock");

    let inside = Arc::new(AtomicUsize::new(0));
    let acquired = Arc::new(AtomicUsize::new(0));
    let stop = Instant::now() + Duration::from_secs(8);
    let mut tasks = Vec::new();
    for i in 0..6 {
        let (inside, acquired) = (inside.clone(), acquired.clone());
        let user = if i % 2 == 0 { "lk_exec" } else { "lk_login" };
        let options = PgConnectOptions::from_str(&database_url())
            .unwrap()
            .username(user)
            .password("pw")
            .options([("role", "lk_exec")]);
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        tasks.push(tokio::spawn(async move {
            while Instant::now() < stop {
                if let Some(lock) = advisory::try_acquire(&pool, "ns/x/KEY")
                    .await
                    .unwrap()
                    .acquired()
                {
                    assert_eq!(inside.fetch_add(1, SeqCst), 0, "two peers hold the lock");
                    tokio::time::sleep(Duration::from_millis(3)).await;
                    inside.fetch_sub(1, SeqCst);
                    acquired.fetch_add(1, SeqCst);
                    lock.release().await;
                }
                tokio::time::sleep(Duration::from_millis(rand::random_range(5..40))).await;
            }
        }));
    }
    for task in tasks {
        task.await.expect("worker");
    }
    println!("acquired {} times", acquired.load(SeqCst));
    assert!(
        acquired.load(SeqCst) > 20,
        "peers must keep making progress"
    );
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
