//! Connecting to PostgreSQL.

use std::str::FromStr;

use anyhow::{Context, Result};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

/// Pin `search_path` to trusted schemas on every connection pgroles opens.
///
/// pgroles' introspection runs catalog queries with unqualified operators and
/// helpers (for example `proname || '('`). Without a pinned path those resolve
/// through the session search path, so a user who can create an object in a
/// schema on that path — `public` on the pre-PostgreSQL 15 default, or the
/// database owner anywhere — can plant a look-alike (an `||(name, name)`
/// operator, say) that then runs inside pgroles' privileged session. Pinning
/// the path to `pg_catalog` (with `pg_temp` after it, never before) makes those
/// names resolve only to the built-ins. User objects pgroles manages are named
/// schema-qualified, so the object a grant targets is unchanged. A routine
/// signature generated before the path was pinned can still carry an unqualified
/// `public` argument type (`area(rvshape, integer)`); the catalog now renders the
/// same type qualified, so the resolver matches the stored form on argument types
/// with any schema stripped (see `RoutineCatalog::read`), resolving only on a
/// unique match.
pub(crate) const PIN_SEARCH_PATH_SQL: &str = "SET search_path TO pg_catalog, pg_temp";

/// Where a password comes from when it is not in the connection string.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum DatabaseAuth {
    AzureWorkloadIdentity,
}

/// How to connect, with a fresh password if a token provider gives it.
pub async fn connect_options(url: &str, auth: Option<DatabaseAuth>) -> Result<PgConnectOptions> {
    Ok(match auth {
        None => PgConnectOptions::from_str(url).context("invalid PostgreSQL connection URL")?,
        Some(DatabaseAuth::AzureWorkloadIdentity) => {
            let options = pgroles_inspect::azure_auth::connection_options(url)?;
            let config = pgroles_inspect::azure_auth::WorkloadIdentityConfig::from_env()
                .context("invalid Azure Workload Identity configuration")?;
            let token = pgroles_inspect::azure_auth::AzureTokenSource::new(config)
                .fetch()
                .await
                .context("could not acquire Azure PostgreSQL access token")?;
            options.password(&token.value)
        }
    })
}

pub async fn connect(url: &str, auth: Option<DatabaseAuth>) -> Result<PgPool> {
    let options = connect_options(url, auth).await?;
    // The CLI is a one-shot tool, so prefer a single pooled connection. This
    // avoids hopping across different backends when a hostname resolves to
    // multiple PostgreSQL servers.
    PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                // Runs before any introspection query on the connection; see
                // PIN_SEARCH_PATH_SQL.
                sqlx::query(PIN_SEARCH_PATH_SQL).execute(conn).await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await
        .context("failed to connect to database")
}
