//! The databases that the page can show who has access to.

use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, Result};
use pgroles_core::access_map::AccessMap;
use pgroles_inspect::access_map::read_access_map;
use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection};

use crate::database::{DatabaseAuth, connect_options};

/// How long to wait for a database that does not answer at all.
const PATIENCE: Duration = Duration::from_secs(10);

pub struct Database {
    name: String,
    source: Source,
}

enum Source {
    Live {
        url: String,
        auth: Option<DatabaseAuth>,
    },
    MadeUp(Box<AccessMap>),
}

impl Database {
    /// Checks the connection string but does not connect. A database that is
    /// down should not keep the rest of the page from working.
    pub fn at(url: &str, auth: Option<DatabaseAuth>) -> Result<Self> {
        let options =
            PgConnectOptions::from_str(url).context("invalid --database-url connection string")?;
        let database = options.get_database().unwrap_or(options.get_username());
        Ok(Self {
            name: format!("{database} on {}", options.get_host()),
            source: Source::Live {
                url: url.to_string(),
                auth,
            },
        })
    }

    pub fn made_up(name: &str, map: AccessMap) -> Self {
        Self {
            name: name.to_string(),
            source: Source::MadeUp(Box::new(map)),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Reads the map over a connection of its own. The page asks rarely, and a
    /// password from a token provider may have run out since the last time.
    pub async fn read(&self) -> Result<AccessMap> {
        match &self.source {
            Source::MadeUp(map) => Ok(map.as_ref().clone()),
            Source::Live { url, auth } => {
                let options = connect_options(url, *auth).await?;
                let connecting = PgConnection::connect_with(&options);
                let mut connection = tokio::time::timeout(PATIENCE, connecting)
                    .await
                    .context("the database did not answer")?
                    .context("failed to connect to the database")?;
                // Pin search_path before any catalog query, so a planted
                // operator cannot run in this session; see
                // crate::database::PIN_SEARCH_PATH_SQL.
                sqlx::query(crate::database::PIN_SEARCH_PATH_SQL)
                    .execute(&mut connection)
                    .await
                    .context("failed to pin search_path")?;
                let map = read_access_map(&mut connection)
                    .await
                    .context("failed to read who has access")?;
                // The answer is complete, whether or not the server hears this.
                connection.close().await.ok();
                Ok(map)
            }
        }
    }
}
