//! How the server treats this session's role management, read from what it
//! does rather than from `rolsuper`, settings or provider role names.
//!
//! PostgreSQL 16+ gives a non-superuser creator an ADMIN edge on each role it
//! creates, adds INHERIT/SET edges per `createrole_self_grant`, and records
//! the creator's grants under its own name. Managed services can differ: on
//! Google AlloyDB a session holding `alloydbsuperuser` gets no creation edges
//! at all, and its `GRANT` and plain `REVOKE` act as the bootstrap superuser,
//! which it can't name in `GRANTED BY`.
use sqlx::{Connection, Executor, PgConnection, PgPool, Row};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

/// The edges `CREATE ROLE` gives the creating session on the new role, and
/// whose name its membership grants are recorded under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExecutorCapabilities {
    /// `CREATE ROLE` gives the creator an ADMIN edge.
    pub creator_admin: bool,
    /// `CREATE ROLE` gives the creator an INHERIT edge.
    pub creator_inherit: bool,
    /// `CREATE ROLE` gives the creator a SET edge.
    pub creator_set: bool,
    /// This non-superuser session's membership statements are recorded as
    /// granted by the bootstrap superuser.
    pub acts_as_bootstrap: bool,
}

/// Probed capabilities, one entry per server address, database and executor,
/// with a digest of everything they depend on: the server instance and
/// version, the executor's attributes and the roles it belongs to, and
/// `createrole_self_grant`. A change to any of them probes again and replaces
/// the entry. On PostgreSQL 16+ each role the executor creates adds to its
/// memberships, so keying by the digest alone would keep a superseded entry
/// for every plan that creates a role. The digest is SHA-256 rather than MD5,
/// which a server in FIPS mode refuses.
static PROBED: LazyLock<Mutex<HashMap<String, (String, ExecutorCapabilities)>>> =
    LazyLock::new(Default::default);

/// This session's [`ExecutorCapabilities`].
///
/// A superuser and a pre-16 server follow PostgreSQL's documented behaviour,
/// as does a session that already has the bootstrap superuser's privileges.
/// Otherwise the first call for a given executor and server creates two roles
/// and a membership in a transaction that is always rolled back, and reads
/// how the catalog recorded them; later calls reuse that result. A session
/// that can't run the probe (read-only, or without `CREATEROLE`) can't apply
/// role changes either, and gets PostgreSQL's behaviour with a warning. Any
/// other probe error is returned.
pub(crate) async fn executor_capabilities(
    pool: &PgPool,
) -> Result<ExecutorCapabilities, sqlx::Error> {
    let (identity, fingerprint, superuser, server_version, bootstrap_usage, self_grant): (
        String,
        String,
        bool,
        i32,
        bool,
        String,
    ) = sqlx::query_as(
        "SELECT concat_ws('|', inet_server_addr(), inet_server_port(), \
                    current_database(), current_user), \
                encode(sha256(convert_to(concat_ws('|', inet_server_addr(), inet_server_port(), \
                    pg_postmaster_start_time(), current_setting('server_version_num'), \
                    current_user, r.rolsuper, r.rolcreaterole, \
                    current_setting('createrole_self_grant', true), \
                    (SELECT array_agg(g.oid ORDER BY g.oid) FROM pg_roles g \
                     WHERE g.oid <> r.oid AND pg_has_role(r.oid, g.oid, 'MEMBER'))), \
                    'UTF8')), 'hex'), \
                r.rolsuper, current_setting('server_version_num')::int, \
                pg_has_role(r.oid, 10, 'USAGE'), \
                coalesce(current_setting('createrole_self_grant', true), '') \
         FROM pg_roles r WHERE r.rolname = current_user",
    )
    .fetch_one(pool)
    .await?;
    let documented = || {
        let option = |name: &str| {
            server_version >= 160000
                && self_grant
                    .split(',')
                    .any(|option| option.trim().trim_matches('"').eq_ignore_ascii_case(name))
        };
        ExecutorCapabilities {
            creator_admin: server_version >= 160000,
            creator_inherit: option("inherit"),
            creator_set: option("set"),
            acts_as_bootstrap: false,
        }
    };
    if superuser || bootstrap_usage || server_version < 160000 {
        return Ok(documented());
    }
    if let Some((_, probed)) = PROBED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&identity)
        .filter(|(probed_for, _)| *probed_for == fingerprint)
    {
        return Ok(*probed);
    }
    match probe(pool).await {
        Ok(probed) => {
            PROBED
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(identity, (fingerprint, probed));
            Ok(probed)
        }
        Err(sqlx::Error::Database(error))
            if matches!(error.code().as_deref(), Some("25006" | "42501")) =>
        {
            tracing::warn!(
                %error,
                "cannot probe how CREATE ROLE and GRANT are attributed; \
                 planning with PostgreSQL 16+ behaviour"
            );
            Ok(documented())
        }
        Err(error) => Err(error),
    }
}

/// Run the probe in a savepoint when the connection is already inside a
/// caller's transaction, so the caller's state survives, and otherwise in a
/// transaction of its own. Either is always rolled back.
async fn probe(pool: &PgPool) -> Result<ExecutorCapabilities, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    // sqlx counts only the transactions it began, so ask the server. A
    // statement sent on its own starts the transaction it runs in unless one
    // is already open; trying `SAVEPOINT` instead would log an ERROR on every
    // probe outside a transaction. `raw_sql` uses the simple protocol, where
    // both timestamps are taken from the one message.
    let in_transaction: bool =
        sqlx::raw_sql("SELECT transaction_timestamp() <> statement_timestamp()")
            .fetch_one(&mut *conn)
            .await?
            .try_get(0)?;
    if in_transaction {
        conn.execute("SAVEPOINT pgroles_probe").await?;
        let probed = probe_statements(&mut conn).await;
        conn.execute("ROLLBACK TO SAVEPOINT pgroles_probe").await?;
        conn.execute("RELEASE SAVEPOINT pgroles_probe").await?;
        probed
    } else {
        let mut tx = conn.begin().await?;
        let probed = probe_statements(&mut tx).await;
        tx.rollback().await?;
        probed
    }
}

async fn probe_statements(conn: &mut PgConnection) -> Result<ExecutorCapabilities, sqlx::Error> {
    let prefix: String = sqlx::query_scalar(
        "SELECT 'pgroles_probe_' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 16)",
    )
    .fetch_one(&mut *conn)
    .await?;
    let (role, member) = (format!("{prefix}_r"), format!("{prefix}_m"));
    let (quoted_role, quoted_member) = (
        pgroles_core::sql::quote_ident(&role),
        pgroles_core::sql::quote_ident(&member),
    );
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE {quoted_role} NOLOGIN"
    )))
    .execute(&mut *conn)
    .await?;
    let (creator_admin, creator_inherit, creator_set): (bool, bool, bool) = sqlx::query_as(
        "SELECT coalesce(bool_or(m.admin_option), false), \
                coalesce(bool_or(m.inherit_option), false), \
                coalesce(bool_or(m.set_option), false) \
         FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid \
         WHERE r.rolname = $1 \
           AND m.member = (SELECT oid FROM pg_roles WHERE rolname = current_user)",
    )
    .bind(&role)
    .fetch_one(&mut *conn)
    .await?;
    for statement in [
        format!("CREATE ROLE {quoted_member} NOLOGIN"),
        format!("GRANT {quoted_role} TO {quoted_member}"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&mut *conn)
            .await?;
    }
    let acts_as_bootstrap: bool = sqlx::query_scalar(
        "SELECT m.grantor = 10 FROM pg_auth_members m \
         JOIN pg_roles r ON r.oid = m.roleid JOIN pg_roles g ON g.oid = m.member \
         WHERE r.rolname = $1 AND g.rolname = $2",
    )
    .bind(&role)
    .bind(&member)
    .fetch_one(&mut *conn)
    .await?;
    Ok(ExecutorCapabilities {
        creator_admin,
        creator_inherit,
        creator_set,
        acts_as_bootstrap,
    })
}
