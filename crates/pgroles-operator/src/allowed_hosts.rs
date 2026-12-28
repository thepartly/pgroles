//! Operator-wide allowlist of database hosts the operator may connect to.

use std::collections::BTreeSet;
use std::net::IpAddr;

use sqlx::ConnectOptions;
use sqlx::postgres::PgConnectOptions;

/// Hosts the operator is permitted to open database connections to.
///
/// A `PostgresPolicy` names the host the operator connects to, and the operator
/// sends that host a credential: a password from a Secret, or a token minted
/// from its own workload identity. The allowlist lets whoever runs the operator
/// decide which hosts can receive one, whichever policy asks.
///
/// Names are compared exactly, ignoring case, and IP addresses by value. There is no wildcard or
/// suffix matching, which is easy to widen by accident.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AllowedHosts {
    /// No allowlist is configured, so every host is permitted.
    #[default]
    Unrestricted,
    /// Only these hosts are permitted. Entries are normalised.
    Restricted(BTreeSet<String>),
}

impl AllowedHosts {
    /// Comma-separated list of permitted hosts.
    pub const ENV: &'static str = "PGROLES_ALLOWED_HOSTS";

    /// Resolve the allowlist from the process environment.
    ///
    /// Unset means unrestricted. A value that is set but names no host is an
    /// error: it usually comes from a template that rendered to nothing, and
    /// treating it as unset would silently remove the restriction.
    pub fn from_env() -> Result<Self, AllowedHostsConfigError> {
        match std::env::var(Self::ENV) {
            Ok(value) => Self::parse(&value),
            Err(std::env::VarError::NotPresent) => Ok(Self::Unrestricted),
            Err(std::env::VarError::NotUnicode(_)) => Err(AllowedHostsConfigError::NotUnicode {
                variable: Self::ENV,
            }),
        }
    }

    fn parse(value: &str) -> Result<Self, AllowedHostsConfigError> {
        let mut hosts = BTreeSet::new();
        for entry in value.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            let host = normalize(entry);
            // An entry that can never match, such as `db:5432` or `*.internal`,
            // would otherwise only show up as policies that cannot connect.
            let is_name = host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
            if !is_name && host.parse::<IpAddr>().is_err() {
                return Err(AllowedHostsConfigError::NotAHost {
                    variable: Self::ENV,
                    entry: entry.to_string(),
                });
            }
            hosts.insert(host);
        }
        if hosts.is_empty() {
            return Err(AllowedHostsConfigError::Empty {
                variable: Self::ENV,
            });
        }
        Ok(Self::Restricted(hosts))
    }

    /// Whether a connection made with `options` stays within the allowlist.
    ///
    /// This takes the driver's parsed options, not the URL or params they came
    /// from, so it judges the target the driver will use. A Unix socket or a
    /// `hostaddr` replaces the named host as the target, so neither can be
    /// vouched for by name and both are refused.
    #[must_use]
    pub fn permits(&self, options: &PgConnectOptions) -> bool {
        match self {
            Self::Unrestricted => true,
            Self::Restricted(hosts) => {
                options.get_socket().is_none()
                    && hosts.contains(&normalize(options.get_host()))
                    && !has_hostaddr(options)
            }
        }
    }
}

/// One spelling for each host: names in lowercase, and IP addresses in their
/// canonical form, without the brackets a URL puts around IPv6.
fn normalize(host: &str) -> String {
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    match host.parse::<IpAddr>() {
        Ok(address) => address.to_canonical().to_string(),
        Err(_) => host.to_ascii_lowercase(),
    }
}

/// Whether the parsed options carry a `hostaddr`. The driver has no accessor
/// for it, but includes it when it renders the options as a URL.
fn has_hostaddr(options: &PgConnectOptions) -> bool {
    options
        .clone()
        // Rendering interpolates these unescaped and panics if the result is
        // not a URL, and they can come from a Secret.
        .username("user")
        .host("localhost")
        .to_url_lossy()
        .query_pairs()
        .any(|(key, _)| key == "hostaddr")
}

/// Why a `PGROLES_ALLOWED_HOSTS` value was refused at startup.
#[derive(Debug, thiserror::Error)]
pub enum AllowedHostsConfigError {
    #[error("{variable} is set but names no host; unset it to allow every host")]
    Empty { variable: &'static str },
    #[error(
        "{variable} entry {entry:?} is not an ASCII host name or IP address; ports and wildcards are not supported"
    )]
    NotAHost {
        variable: &'static str,
        entry: String,
    },
    #[error("{variable} is not valid unicode")]
    NotUnicode { variable: &'static str },
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn permits(allowed: &str, url: &str) -> bool {
        AllowedHosts::parse(allowed)
            .expect("valid allowlist")
            .permits(&PgConnectOptions::from_str(url).expect("valid URL"))
    }

    #[test]
    fn a_value_that_names_no_host_is_refused() {
        for value in ["", "   ", " , ,"] {
            assert!(
                matches!(
                    AllowedHosts::parse(value),
                    Err(AllowedHostsConfigError::Empty { .. })
                ),
                "{value:?}"
            );
        }
    }

    #[test]
    fn an_entry_that_could_never_match_is_refused() {
        for value in [
            "db.internal:5432",
            "*.internal",
            "db.internal, postgres://other",
            "db one",
            "münchen.internal",
        ] {
            assert!(
                matches!(
                    AllowedHosts::parse(value),
                    Err(AllowedHostsConfigError::NotAHost { .. })
                ),
                "{value:?}"
            );
        }
    }

    #[test]
    fn listed_hosts_match_exactly_and_case_insensitively() {
        let allowed = "db.internal, Reader.DB.Internal,10.0.0.7,";
        for host in [
            "db.internal",
            "DB.INTERNAL",
            "reader.db.internal",
            "10.0.0.7",
        ] {
            assert!(
                permits(allowed, &format!("postgres://u@{host}/app")),
                "{host}"
            );
        }
        for host in [
            "other.internal",
            "db.internal.other.com",
            "notdb.internal",
            "db.internal.",
        ] {
            assert!(
                !permits(allowed, &format!("postgres://u@{host}/app")),
                "{host}"
            );
        }
    }

    #[test]
    fn ip_addresses_match_however_they_are_written() {
        assert!(permits("::ffff:10.0.0.7", "postgres://u@10.0.0.7/app"));
        assert!(permits("10.0.0.7", "postgres://u@[::ffff:10.0.0.7]/app"));
        for allowed in ["fd00::7", "[FD00::7]", "FD00::0007", "fd00:0:0:0:0:0:0:7"] {
            assert!(permits(allowed, "postgres://u@[fd00::7]:5432/app"));
            assert!(!permits(allowed, "postgres://u@[fd00::8]:5432/app"));
        }
    }

    #[test]
    fn the_target_is_judged_after_the_driver_has_parsed_the_url() {
        for url in [
            "postgres://u@db.internal/app?host=other.internal",
            "postgres://u@db.internal/app?%68ost=other.internal",
            "postgres://u@db.internal/app?hostaddr=10.0.0.5",
            "postgres://u@db.internal/app?%68ostaddr=10.0.0.5",
            "postgres://u@db.internal/app?host=/run/postgresql",
            "postgres://u@db.internal/app?host=/run/postgresql&host=db.internal",
            "postgres://u@%2Frun%2Fpostgresql/app",
            "postgres://u@other.internal,db.internal/app",
            "postgres://u@db.internal,other.internal/app",
        ] {
            assert!(!permits("db.internal", url), "{url}");
            assert!(
                AllowedHosts::Unrestricted.permits(&PgConnectOptions::from_str(url).unwrap()),
                "{url}"
            );
        }
        // The last `host` is the one used.
        assert!(permits(
            "db.internal",
            "postgres://u@other.internal/app?host=db.internal"
        ));
    }

    #[test]
    fn a_username_that_is_not_url_safe_is_handled() {
        for user in ["a%3A99999999%40b", "%2F%2F%5B", "a%3Fhostaddr%3D10.0.0.5"] {
            assert!(permits(
                "db.internal",
                &format!("postgres://{user}@db.internal/app")
            ));
        }
    }
}
