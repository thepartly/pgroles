//! Operator-wide allowlist of database hosts the operator may connect to.

use std::collections::BTreeSet;

/// Hosts the operator is permitted to open connections to.
///
/// A `PostgresPolicy` chooses the database host it reconciles, and in `params`
/// mode with workload-identity `auth` the operator mints a token — or resolves a
/// namespace Secret — and sends it to that host. Without a bound, a policy
/// author can point the operator at a host they control and harvest whatever
/// credential it would send: a confused deputy. When set, this allowlist caps
/// the hosts the operator will ever connect to, whichever namespace or policy
/// asks.
///
/// Opt-in: unset leaves the operator unrestricted, so an upgrade changes
/// nothing until an allowlist is configured. Matching is an exact,
/// case-insensitive comparison of the resolved host — deliberately no wildcard
/// or suffix matching, which are easy to widen by accident.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AllowedHosts {
    /// No allowlist configured — every host is permitted (the default).
    #[default]
    Unrestricted,
    /// Only these hosts, compared case-insensitively, are permitted.
    Restricted(BTreeSet<String>),
}

impl AllowedHosts {
    /// Comma-separated list of permitted hosts. Unset or empty leaves the
    /// operator unrestricted.
    pub const ENV: &'static str = "PGROLES_ALLOWED_HOSTS";

    /// Resolve the allowlist from the process environment.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_lookup(|variable| std::env::var(variable).ok())
    }

    /// [`Self::from_env`] over an arbitrary lookup, so parsing is testable
    /// without mutating process-global environment state.
    fn from_lookup(lookup: impl Fn(&'static str) -> Option<String>) -> Self {
        match lookup(Self::ENV) {
            None => Self::Unrestricted,
            Some(value) => {
                let hosts: BTreeSet<String> = value
                    .split(',')
                    .map(|host| host.trim().to_ascii_lowercase())
                    .filter(|host| !host.is_empty())
                    .collect();
                if hosts.is_empty() {
                    // An all-whitespace value is treated as unset rather than an
                    // allowlist that blocks every host, which is never a useful
                    // configuration and would silently stall every reconcile.
                    Self::Unrestricted
                } else {
                    Self::Restricted(hosts)
                }
            }
        }
    }

    /// Whether the operator may connect to `host`.
    #[must_use]
    pub fn is_allowed(&self, host: &str) -> bool {
        match self {
            Self::Unrestricted => true,
            Self::Restricted(hosts) => hosts.contains(&host.trim().to_ascii_lowercase()),
        }
    }

    /// Whether an allowlist is in force (as opposed to the unrestricted default).
    #[must_use]
    pub fn is_restricted(&self) -> bool {
        matches!(self, Self::Restricted(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_is_unrestricted_and_allows_any_host() {
        let hosts = AllowedHosts::from_lookup(|_| None);
        assert_eq!(hosts, AllowedHosts::Unrestricted);
        assert!(hosts.is_allowed("anything.example.com"));
        assert!(!hosts.is_restricted());
    }

    #[test]
    fn empty_or_whitespace_value_is_treated_as_unset() {
        assert_eq!(
            AllowedHosts::from_lookup(|_| Some("   ,  , ".to_string())),
            AllowedHosts::Unrestricted
        );
    }

    #[test]
    fn restricted_allows_only_listed_hosts_case_insensitively() {
        let hosts =
            AllowedHosts::from_lookup(|_| Some("db.internal, Reader.DB.Internal ".to_string()));
        assert!(hosts.is_restricted());
        assert!(hosts.is_allowed("db.internal"));
        assert!(hosts.is_allowed("DB.INTERNAL"));
        assert!(hosts.is_allowed(" reader.db.internal "));
        assert!(!hosts.is_allowed("evil.example.com"));
        // No suffix or substring matching.
        assert!(!hosts.is_allowed("db.internal.evil.com"));
        assert!(!hosts.is_allowed("notdb.internal"));
    }
}
