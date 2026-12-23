//! Connecting to PostgreSQL.

use std::str::FromStr;

use anyhow::{Context, Result};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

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
        .connect_with(options)
        .await
        .context("failed to connect to database")
}
