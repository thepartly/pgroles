//! Who can do what with the tables, functions and foreign servers of a
//! database, and why.
//!
//! An [`AccessMap`] is what the catalogs say: roles, memberships, owners and
//! grants. [`Access`] applies PostgreSQL's rules to it. This is the one place
//! in pgroles that does so for everyone and everything at once. A live test in
//! `pgroles-inspect` compares it with PostgreSQL's own answers.
//!
//! Objects of one kind and schema with the same owner and grants are one
//! [`ObjectGroup`], so the size of a map depends on how many ways access is
//! given rather than on how many objects there are.

mod evaluate;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::model::PUBLIC_ROLE;
use crate::visual::EdgeKind;

pub use evaluate::{
    Access, AccessView, Cell, Control, Grantable, HandsOut, Lens, LoginReport, LoginView, Needs,
    OtherCreators, Owned, PlaceReport, PlaceView, Reach, Reason, ReasonKind, Route, SchemaView,
    bits,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessMap {
    /// `None` when the source doesn't say, as in a review file.
    pub owner: Option<String>,
    /// The major version. PostgreSQL 16 changed who may hand out a role.
    pub server_version: i32,
    pub roles: Vec<MapRole>,
    pub memberships: Vec<MapMembership>,
    pub schemas: Vec<MapSchema>,
    /// Foreign servers and foreign-data wrappers, which are in no schema.
    pub servers: Vec<ObjectGroup>,
    /// Whether this comes from a review file, which names no tables or owners. A
    /// grant on one table then looks the same as a grant on all of them.
    pub vague: bool,
    /// What a file says it recorded. `None` when this was read from a database.
    pub recorded: Option<Recorded>,
}

/// Which access a file describes. Only `Current` is about what a database allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordedState {
    /// What a database would allow once a plan has run.
    AfterPlan,
    /// What a manifest declares, whatever the database has.
    Declared,
    Current,
    /// The file doesn't say.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Recorded {
    pub state: RecordedState,
    /// What the review calls its database.
    pub target: Option<String>,
    pub captured_at: Option<String>,
    /// The mode of the plan. Not every mode takes access away.
    pub mode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapRole {
    pub name: String,
    pub login: bool,
    pub superuser: bool,
    /// Whether it inherits by default. Before PostgreSQL 16 this decided it.
    pub inherit: bool,
    pub createrole: bool,
    /// Whether it may connect to this database.
    pub connect: bool,
}

/// A membership, with the options PostgreSQL applies to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MapMembership {
    pub member: String,
    pub role: String,
    pub inherit: bool,
    pub set: bool,
    pub admin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapSchema {
    pub name: String,
    pub owner: Option<String>,
    /// Who holds `USAGE`. `None` is `PUBLIC`.
    pub usage: BTreeSet<Option<String>>,
    /// Who holds `CREATE`. `None` is `PUBLIC`.
    pub create: BTreeSet<Option<String>>,
    /// Who holds `USAGE` and `CREATE` `WITH GRANT OPTION`. Owners need none.
    pub grantable_usage: BTreeSet<String>,
    pub grantable_create: BTreeSet<String>,
    pub groups: Vec<ObjectGroup>,
    /// What a table gets when it is created now, by who creates it.
    pub future: Vec<NewTables>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    Tables,
    Views,
    MaterializedViews,
    ForeignTables,
    /// Aggregates and window functions too.
    Functions,
    Procedures,
    /// PostgreSQL calls these for a trigger. Nobody else can.
    TriggerFunctions,
    /// The same for an event trigger. Only superusers can create those, so
    /// `EXECUTE` is of no use to anyone.
    EventTriggerFunctions,
    ForeignServers,
    ForeignDataWrappers,
    /// The tables that someone creates next.
    NewTables,
}

/// Objects of one kind and schema with the same owner and grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectGroup {
    pub kind: GroupKind,
    /// Empty in a review file, which only says that there are some.
    pub names: Vec<String>,
    pub owner: Option<String>,
    pub grants: Vec<MapGrant>,
    /// Row security can hide rows from whoever may read the table.
    pub row_security: bool,
    /// Functions that run with the rights of their owner (`SECURITY DEFINER`).
    pub as_owner: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTables {
    pub creator: String,
    pub grants: Vec<MapGrant>,
}

/// What one role holds. The owner's own privileges are listed too, because an
/// owner can revoke them from itself.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct MapGrant {
    /// `None` is `PUBLIC`.
    pub role: Option<String>,
    pub privileges: BTreeSet<String>,
    /// The part of `privileges` held `WITH GRANT OPTION`.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub grantable: BTreeSet<String>,
    /// Whether this covers only some columns.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub columns: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("This is not a pgroles review file.")]
pub struct NotAReview;

/// The graph in a review file, or in the output of `pgroles graph`. Only what
/// the map needs, so that a file from another version still opens.
#[derive(Deserialize)]
struct Graph {
    nodes: Vec<Node>,
    edges: Vec<Edge>,
}

#[derive(Deserialize)]
struct Node {
    label: String,
    kind: String,
    #[serde(default)]
    login: Option<bool>,
}

#[derive(Deserialize)]
struct Edge {
    source: String,
    target: String,
    kind: EdgeKind,
    label: String,
}

/// Reads the graph in a review file.
///
/// It doesn't say who may use a schema or whether a member may `SET ROLE`, so
/// everyone is taken to. Whoever shows the map has to say so.
pub fn from_review(file: serde_json::Value) -> Result<AccessMap, NotAReview> {
    let recorded = recorded(&file);
    let graph = file.pointer("/recorded/visual").cloned().unwrap_or(file);
    let Graph { nodes, edges } = serde_json::from_value(graph).map_err(|_| NotAReview)?;
    let grantee = |id: &str| {
        let name = id
            .strip_prefix("role:")
            .or_else(|| id.strip_prefix("external:"))
            .unwrap_or(id);
        // A role may be called `Public`, so the case matters.
        (name != PUBLIC_ROLE).then(|| name.to_string())
    };
    let mut memberships = Vec::new();
    let mut schemas: BTreeMap<String, BTreeMap<GroupKind, Vec<MapGrant>>> = BTreeMap::new();
    for edge in edges {
        match edge.kind {
            EdgeKind::Membership => {
                let (Some(member), Some(role)) = (grantee(&edge.source), grantee(&edge.target))
                else {
                    continue;
                };
                let options: Vec<&str> = edge.label.split(',').map(str::trim).collect();
                memberships.push(MapMembership {
                    member,
                    role,
                    inherit: !options.contains(&"NOINHERIT"),
                    set: true,
                    admin: options.contains(&"ADMIN"),
                });
            }
            EdgeKind::Grant => {
                // `grant:table:{schema}:*`, where the schema can have a colon.
                let target = edge.target.strip_prefix("grant:");
                let Some((kind, schema)) = target
                    .and_then(|target| target.strip_suffix(":*"))
                    .and_then(|target| target.split_once(':'))
                else {
                    continue;
                };
                let kind = match kind {
                    "table" => GroupKind::Tables,
                    "view" => GroupKind::Views,
                    "materialized_view" => GroupKind::MaterializedViews,
                    "foreign_table" => GroupKind::ForeignTables,
                    _ => continue,
                };
                let grants = schemas.entry(schema.to_string()).or_default();
                grants.entry(kind).or_default().push(MapGrant {
                    role: grantee(&edge.source),
                    privileges: edge.label.split(',').map(|p| p.trim().into()).collect(),
                    grantable: BTreeSet::new(),
                    columns: false,
                });
            }
            EdgeKind::DefaultPrivilege => {}
        }
    }
    let mut roles: Vec<MapRole> = nodes
        .into_iter()
        .filter(|node| node.label != PUBLIC_ROLE)
        .filter_map(|node| {
            let is_external = node.kind == "external_principal";
            (is_external || node.kind == "role").then_some(MapRole {
                name: node.label,
                login: is_external || node.login == Some(true),
                superuser: false,
                inherit: true,
                createrole: false,
                connect: true,
            })
        })
        .collect();
    roles.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(AccessMap {
        owner: None,
        server_version: 16,
        roles,
        memberships,
        schemas: schemas
            .into_iter()
            .map(|(name, groups)| MapSchema {
                name,
                owner: None,
                usage: BTreeSet::from([None]),
                create: BTreeSet::new(),
                grantable_usage: BTreeSet::new(),
                grantable_create: BTreeSet::new(),
                groups: groups
                    .into_iter()
                    .map(|(kind, grants)| ObjectGroup {
                        kind,
                        names: Vec::new(),
                        owner: None,
                        grants,
                        row_security: false,
                        as_owner: false,
                    })
                    .collect(),
                future: Vec::new(),
            })
            .collect(),
        servers: Vec::new(),
        vague: true,
        recorded: Some(recorded),
    })
}

fn recorded(file: &serde_json::Value) -> Recorded {
    let text = |pointer: &str| {
        let found = file.pointer(pointer).and_then(serde_json::Value::as_str);
        found.map(str::to_string)
    };
    // The graph in a review calls itself desired, but it is the database as the
    // plan leaves it. The two differ where the mode keeps what isn't declared.
    let state = if let Some(source) = text("/recorded/visual/meta/source") {
        match source.as_str() {
            "desired" => RecordedState::AfterPlan,
            "current" => RecordedState::Current,
            _ => RecordedState::Unknown,
        }
    } else {
        match text("/meta/source").as_deref() {
            Some("desired") => RecordedState::Declared,
            Some("current") => RecordedState::Current,
            _ => RecordedState::Unknown,
        }
    };
    Recorded {
        state,
        target: text("/provenance/target_label"),
        captured_at: text("/provenance/captured_at"),
        mode: text("/context/mode"),
    }
}
