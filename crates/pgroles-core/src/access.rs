//! Effective access: which logins can use an object, and by what route.
//!
//! A manifest declares direct privileges. What a login can actually do also
//! depends on memberships, ownership, `PUBLIC`, predefined roles and the roles
//! it may switch to. This module holds the vocabulary for that answer and the
//! checks written against it; `pgroles-inspect` asks PostgreSQL for the facts.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::manifest::{ObjectType, Privilege};

#[derive(Debug, Error)]
pub enum AccessChecksError {
    #[error("invalid access checks: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("access checks file declares no checks")]
    Empty,
    #[error("access check {check}: {problem}")]
    Invalid { check: String, problem: String },
}

/// A file of assertions about effective access.
///
/// Kept apart from the policy manifest: a check describes an outcome to
/// verify, not state to converge, and it may cover objects no policy manages.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessChecks {
    pub checks: Vec<AccessCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessCheck {
    #[serde(default)]
    pub name: Option<String>,
    pub object: AccessTarget,
    pub privileges: BTreeSet<Privilege>,
    /// The only logins that may hold any of the privileges. An empty list
    /// means nobody may.
    #[serde(default)]
    pub only: Option<BTreeSet<String>>,
    /// Logins that must hold every one of the privileges.
    #[serde(default)]
    pub required: BTreeSet<String>,
    /// Logins that must hold none of the privileges.
    #[serde(default)]
    pub denied: BTreeSet<String>,
}

/// An object to ask about, or with `name: "*"` every object of the type in the
/// schema.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessTarget {
    #[serde(rename = "type")]
    pub object_type: ObjectType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl std::fmt::Display for AccessTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.object_type)?;
        match (&self.schema, &self.name) {
            (Some(schema), Some(name)) if name == "*" => write!(f, " \"{schema}\".*"),
            (Some(schema), Some(name)) if self.object_type == ObjectType::Function => {
                write!(f, " \"{schema}\".{name}")
            }
            (Some(schema), Some(name)) => write!(f, " \"{schema}\".\"{name}\""),
            (_, Some(name)) => write!(f, " \"{name}\""),
            _ => Ok(()),
        }
    }
}

impl AccessTarget {
    /// Reject a target that could not name an object.
    pub fn validate(&self) -> Result<(), String> {
        match self.object_type {
            ObjectType::Database if self.schema.is_some() => {
                Err("a database target takes no `schema`".to_string())
            }
            ObjectType::Database => Ok(()),
            ObjectType::Schema if self.schema.is_some() => {
                Err("a schema target is named by `name` alone".to_string())
            }
            ObjectType::Schema => match self.name.as_deref() {
                None => Err("a schema target needs `name`".to_string()),
                Some("*") => Err("a schema target takes no wildcard".to_string()),
                Some(_) => Ok(()),
            },
            ObjectType::ForeignServer | ObjectType::ForeignDataWrapper => {
                match (&self.schema, self.name.as_deref()) {
                    (Some(_), _) => Err(format!("a {} target takes no `schema`", self.object_type)),
                    (None, None) => Err(format!("a {} target needs `name`", self.object_type)),
                    (None, Some("*")) => {
                        Err(format!("a {} target takes no wildcard", self.object_type))
                    }
                    (None, Some(_)) => Ok(()),
                }
            }
            _ if self.schema.is_none() || self.name.is_none() => Err(format!(
                "a {} target needs `schema` and `name`",
                self.object_type
            )),
            _ => Ok(()),
        }
    }
}

/// Every privilege pgroles models for an object type.
pub fn privileges_of(object_type: ObjectType) -> &'static [Privilege] {
    use Privilege::*;
    match object_type {
        ObjectType::Table
        | ObjectType::View
        | ObjectType::MaterializedView
        | ObjectType::ForeignTable => &[
            Select, Insert, Update, Delete, Truncate, References, Trigger,
        ],
        ObjectType::Sequence => &[Select, Update, Usage],
        ObjectType::Function => &[Execute],
        ObjectType::Schema => &[Usage, Create],
        ObjectType::Database => &[Connect, Create, Temporary],
        ObjectType::Type | ObjectType::ForeignServer | ObjectType::ForeignDataWrapper => &[Usage],
    }
}

/// Parse and validate a checks file.
pub fn parse_access_checks(yaml: &str) -> Result<AccessChecks, AccessChecksError> {
    let file: AccessChecks = serde_yaml::from_str(yaml)?;
    if file.checks.is_empty() {
        return Err(AccessChecksError::Empty);
    }
    for check in &file.checks {
        let invalid = |problem: String| AccessChecksError::Invalid {
            check: check.label(),
            problem,
        };
        check.object.validate().map_err(invalid)?;
        if check.privileges.is_empty() {
            return Err(invalid("`privileges` is empty".to_string()));
        }
        let valid = privileges_of(check.object.object_type);
        if let Some(privilege) = check.privileges.iter().find(|p| !valid.contains(p)) {
            return Err(invalid(format!(
                "{privilege} does not apply to a {}",
                check.object.object_type
            )));
        }
        if check.only.is_none() && check.required.is_empty() && check.denied.is_empty() {
            return Err(invalid(
                "asserts nothing; set `only`, `required` or `denied`".to_string(),
            ));
        }
        // A role both required and ruled out can never pass.
        if let Some(role) = check.required.iter().find(|role| {
            check.denied.contains(*role)
                || check
                    .only
                    .as_ref()
                    .is_some_and(|only| !only.contains(*role))
        }) {
            return Err(invalid(format!(
                "\"{role}\" is `required` but not allowed by `only` or `denied`"
            )));
        }
    }
    Ok(file)
}

impl AccessCheck {
    pub fn label(&self) -> String {
        self.name.clone().unwrap_or_else(|| {
            let privileges: Vec<String> = self.privileges.iter().map(ToString::to_string).collect();
            format!("{} on {}", privileges.join(", "), self.object)
        })
    }
}

/// Every login that can use one object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObjectAccess {
    pub object: AccessTarget,
    /// Ordered by role, then privilege.
    pub access: Vec<EffectiveAccess>,
}

/// One privilege a login can exercise on an object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectiveAccess {
    pub role: String,
    pub privilege: Privilege,
    /// Held on some columns, not on the whole relation.
    pub columns_only: bool,
    #[serde(flatten)]
    pub route: AccessRoute,
}

/// How a login comes to hold a privilege. A login may have several routes; this
/// is one of them, so removing it can uncover another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccessRoute {
    /// Roles from the login to the one the privilege comes from.
    pub path: Vec<String>,
    /// The role the login must `SET ROLE` to first, when it does not simply
    /// inherit the privilege.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_role: Option<String>,
    pub source: AccessSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessSource {
    /// A grant to the last role on the path.
    Grant,
    Owner,
    Superuser,
    /// `pg_read_all_data`, `pg_write_all_data` or another predefined role.
    Predefined,
    /// A grant to `PUBLIC`, which every role holds.
    Public,
    /// PostgreSQL reports the privilege but no route was recognised.
    Unknown,
}

impl std::fmt::Display for AccessRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let last = self.path.last().map_or("", String::as_str);
        match self.source {
            AccessSource::Grant if self.path.len() <= 1 => write!(f, "granted directly")?,
            AccessSource::Grant => write!(f, "granted to \"{last}\"")?,
            AccessSource::Owner if self.path.len() <= 1 => write!(f, "owner")?,
            AccessSource::Owner => write!(f, "owner is \"{last}\"")?,
            AccessSource::Superuser if self.path.len() <= 1 => write!(f, "superuser")?,
            AccessSource::Superuser => write!(f, "\"{last}\" is a superuser")?,
            AccessSource::Predefined => write!(f, "through \"{last}\"")?,
            AccessSource::Public => write!(f, "granted to PUBLIC")?,
            AccessSource::Unknown => write!(f, "route not recognised")?,
        }
        if self.path.len() > 1 {
            write!(f, ", via {}", self.path.join(" > "))?;
        }
        if let Some(role) = &self.set_role {
            write!(f, ", after SET ROLE \"{role}\"")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccessCheckResult {
    pub check: String,
    pub passed: bool,
    pub violations: Vec<AccessViolation>,
    /// Superusers outside `only`. No privilege can be withheld from them, so
    /// they are listed instead of failing the check.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub superusers: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccessViolation {
    /// The login holds a privilege the check rules out.
    Unexpected {
        object: AccessTarget,
        access: EffectiveAccess,
    },
    /// The login lacks a privilege the check requires.
    Missing {
        object: AccessTarget,
        role: String,
        privilege: Privilege,
        /// It holds the privilege on some columns.
        columns_only: bool,
    },
}

impl std::fmt::Display for AccessViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unexpected { object, access } => write!(
                f,
                "\"{}\" has {} on {}{}: {}",
                access.role,
                access.privilege,
                object,
                if access.columns_only {
                    " (some columns)"
                } else {
                    ""
                },
                access.route
            ),
            Self::Missing {
                object,
                role,
                privilege,
                columns_only,
            } => write!(
                f,
                "\"{role}\" lacks {privilege} on {object}{}",
                if *columns_only {
                    " (it has some columns only)"
                } else {
                    ""
                }
            ),
        }
    }
}

impl AccessCheck {
    /// Judge the check against the access found on every object it covers.
    pub fn evaluate(&self, objects: &[ObjectAccess]) -> AccessCheckResult {
        let mut violations = Vec::new();
        let mut superusers = BTreeSet::new();
        for found in objects {
            for access in &found.access {
                if !self.privileges.contains(&access.privilege) {
                    continue;
                }
                let denied = self.denied.contains(&access.role);
                let outside = self
                    .only
                    .as_ref()
                    .is_some_and(|only| !only.contains(&access.role));
                if !denied && !outside {
                    continue;
                }
                let is_superuser =
                    access.route.source == AccessSource::Superuser && access.route.path.len() == 1;
                if is_superuser && !denied {
                    superusers.insert(access.role.clone());
                    continue;
                }
                violations.push(AccessViolation::Unexpected {
                    object: found.object.clone(),
                    access: access.clone(),
                });
            }
            for role in &self.required {
                for privilege in &self.privileges {
                    let held = found
                        .access
                        .iter()
                        .find(|access| access.role == *role && access.privilege == *privilege);
                    if held.is_none_or(|access| access.columns_only) {
                        violations.push(AccessViolation::Missing {
                            object: found.object.clone(),
                            role: role.clone(),
                            privilege: *privilege,
                            columns_only: held.is_some(),
                        });
                    }
                }
            }
        }
        AccessCheckResult {
            check: self.label(),
            passed: violations.is_empty(),
            violations,
            superusers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(yaml: &str) -> AccessCheck {
        let yaml = format!(
            "checks:\n  - object: {{type: table, schema: pay, name: cards}}\n    \
             privileges: [SELECT]\n    {yaml}"
        );
        parse_access_checks(&yaml).unwrap().checks.remove(0)
    }

    fn holds(role: &str, privilege: Privilege, source: AccessSource) -> EffectiveAccess {
        EffectiveAccess {
            role: role.to_string(),
            privilege,
            columns_only: false,
            route: AccessRoute {
                path: vec![role.to_string()],
                set_role: None,
                source,
            },
        }
    }

    fn cards(access: Vec<EffectiveAccess>) -> Vec<ObjectAccess> {
        vec![ObjectAccess {
            object: AccessTarget {
                object_type: ObjectType::Table,
                schema: Some("pay".to_string()),
                name: Some("cards".to_string()),
            },
            access,
        }]
    }

    #[test]
    fn only_fails_on_anyone_else_and_lists_superusers() {
        let check = check("only: [app]");
        let result = check.evaluate(&cards(vec![
            holds("app", Privilege::Select, AccessSource::Grant),
            holds("mallory", Privilege::Select, AccessSource::Public),
            holds("other", Privilege::Delete, AccessSource::Grant),
            holds("postgres", Privilege::Select, AccessSource::Superuser),
        ]));
        assert!(!result.passed);
        assert_eq!(result.violations.len(), 1);
        assert_eq!(
            result.violations[0].to_string(),
            "\"mallory\" has SELECT on table \"pay\".\"cards\": granted to PUBLIC"
        );
        assert_eq!(result.superusers, BTreeSet::from(["postgres".to_string()]));
    }

    #[test]
    fn reaching_a_superuser_role_is_a_violation() {
        let mut access = holds("eve", Privilege::Select, AccessSource::Superuser);
        access.route.path.push("postgres".to_string());
        access.route.set_role = Some("postgres".to_string());
        let result = check("only: []").evaluate(&cards(vec![access]));
        assert_eq!(
            result.violations[0].to_string(),
            "\"eve\" has SELECT on table \"pay\".\"cards\": \"postgres\" is a superuser, via \
             eve > postgres, after SET ROLE \"postgres\""
        );
    }

    #[test]
    fn required_needs_the_whole_relation() {
        let check = check("required: [app, batch]");
        let mut partial = holds("app", Privilege::Select, AccessSource::Grant);
        partial.columns_only = true;
        let result = check.evaluate(&cards(vec![partial]));
        let messages: Vec<String> = result.violations.iter().map(ToString::to_string).collect();
        assert_eq!(
            messages,
            [
                "\"app\" lacks SELECT on table \"pay\".\"cards\" (it has some columns only)",
                "\"batch\" lacks SELECT on table \"pay\".\"cards\"",
            ]
        );
    }

    #[test]
    fn denied_applies_to_a_superuser_and_to_single_columns() {
        let mut column = holds("app", Privilege::Select, AccessSource::Grant);
        column.columns_only = true;
        let result = check("denied: [root, app]").evaluate(&cards(vec![
            column,
            holds("root", Privilege::Select, AccessSource::Superuser),
            holds("anyone", Privilege::Select, AccessSource::Grant),
        ]));
        assert_eq!(result.violations.len(), 2);
    }

    #[test]
    fn malformed_checks_are_rejected() {
        for (body, expected) in [
            ("[]", "declares no checks"),
            (
                "[{object: {type: table, schema: s, name: t}, privileges: [SELECT]}]",
                "asserts nothing",
            ),
            (
                "[{object: {type: table, schema: s, name: t}, privileges: [], only: []}]",
                "`privileges` is empty",
            ),
            (
                "[{object: {type: table, schema: s, name: t}, privileges: [USAGE], only: []}]",
                "USAGE does not apply to a table",
            ),
            (
                "[{object: {type: table, name: t}, privileges: [SELECT], only: []}]",
                "needs `schema` and `name`",
            ),
            (
                "[{object: {type: schema, name: s}, privileges: [USAGE], only: [a], required: [b]}]",
                "\"b\" is `required`",
            ),
            (
                "[{object: {type: schema, name: s}, privileges: [USAGE], onyl: [a]}]",
                "unknown field",
            ),
        ] {
            let error = parse_access_checks(&format!("checks: {body}"))
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{body}: {error}");
        }
    }
}
