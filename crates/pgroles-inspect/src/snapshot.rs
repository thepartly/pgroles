//! One scoped read of the database, many scoped inspections.
//!
//! [`crate::inspect_with_diagnostics`] answers a question about *one*
//! [`InspectConfig`]: these roles, these schemas, these wildcard patterns.
//! The operator asks that question repeatedly against the same database in a
//! single reconcile — once for the policy and once for every open candidate —
//! and each answer is scoped differently, because a candidate proposing a new
//! role has a role in scope the policy does not.
//!
//! The two halves of an inspection have different scope-sensitivity:
//!
//! * The **read** is a filter over `pg_catalog`. Every query is
//!   `WHERE schema = ANY(...) AND grantee = ANY(...)`, so a read over the
//!   *union* of several scopes contains, row for row, every read over a
//!   narrower scope inside it.
//! * The **derivation** — wildcard expansion, vacuous-wildcard synthesis,
//!   unsatisfiable-wildcard diagnostics — is scope-*dependent*, and must run
//!   per config against exactly that config's rows and patterns.
//!
//! [`RawInspection`] is that split. Read once over
//! [`InspectConfig::union_of`], then [`RawInspection::derive`] per config.
//! Deriving is in-memory except for one lazy, at-most-once grantability read
//! that only happens when some config has an unsatisfied wildcard — the same
//! query the narrow path issues, hoisted so N candidates cannot issue N of
//! them.
//!
//! `inspect_with_diagnostics` is itself read-then-derive over a single config,
//! so the shared path is not a second implementation that can drift from it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sqlx::PgPool;
use tracing::{Instrument, debug};

use pgroles_core::manifest::{ObjectType, Privilege};
use pgroles_core::model::{
    DefaultPrivKey, DefaultPrivState, DefaultPrivilegeScope, GrantKey, GrantState, Grantee,
    MembershipEdge, RoleGraph, SchemaState,
};

use crate::defaults::fetch_default_privileges;
use crate::memberships::{MembershipRow, fetch_memberships};
use crate::privileges::{
    self, RawGrantability, RawPrivilegeState, fetch_column_level_grants, fetch_database_privileges,
};
use crate::roles::{RoleRow, fetch_roles};
use crate::{
    ColumnLevelGrantDiagnostic, DefaultPrivScopePattern, InspectConfig, InspectError,
    InspectionDiagnostics, InspectionResult, InspectionStats, SchemaRow, fetch_schemas,
    remove_redundant_schema_owner_grants,
};

/// Bound CPU work across both ordinary and shared candidate inspections.
async fn bounded_cpu<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, InspectError> {
    static GATE: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    let permit = GATE
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(1)))
        .clone()
        .acquire_owned()
        .await
        .expect("derivation gate never closes");
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|error| InspectError::DerivationTask(error.to_string()))
}

/// A raw, uninterpreted read of the database over one scope.
///
/// Safe to derive any config whose scope is contained in the one that was
/// read — [`RawInspection::covers`] decides, and [`RawInspection::derive`]
/// refuses otherwise rather than quietly returning a narrower answer than the
/// caller asked for.
pub struct RawInspection {
    scope: InspectConfig,
    routines: crate::routines::RoutineCatalog,
    targets: crate::targets::TargetCatalog,
    roles: Vec<RoleRow>,
    memberships: Vec<MembershipRow>,
    schemas: Vec<SchemaRow>,
    privileges: RawPrivilegeState,
    column_level_grants: Vec<ColumnLevelGrantDiagnostic>,
    database_grants: BTreeMap<GrantKey, GrantState>,
    /// Owner-grantee keys among `database_grants` (see `AclRow::owner_name`).
    database_inherent_grants: BTreeSet<GrantKey>,
    default_privileges: BTreeMap<DefaultPrivKey, DefaultPrivState>,
    undeclared: Vec<crate::undeclared::UndeclaredRow>,
    /// Durations of the shared read's phases, copied into every derived
    /// [`InspectionStats`]: they describe the one read all derivations share.
    phase_durations: BTreeMap<&'static str, Duration>,
    /// Filled on the first derivation that finds an unsatisfied wildcard, and
    /// reused by every later one. Read over the *whole* scope's wildcard
    /// pairs with every privilege requested, which
    /// [`crate::privileges::GrantabilityRow::masked`] narrows per config.
    grantability: Mutex<Option<Arc<RawGrantability>>>,
}

/// The span for one phase of a read, named like the phase's duration metric.
fn phase(name: &'static str) -> tracing::Span {
    tracing::debug_span!("inspect_phase", phase = name)
}

impl RawInspection {
    /// Read every row inside `scope`.
    pub async fn read(pool: &PgPool, scope: &InspectConfig) -> Result<Self, InspectError> {
        let mut phase_durations: BTreeMap<&'static str, Duration> = BTreeMap::new();
        let mut record = |phase: &'static str, started: Instant| {
            phase_durations.insert(phase, started.elapsed());
        };

        if !scope.database_targets.is_empty() {
            let (connected,): (String,) = sqlx::query_as("SELECT current_database()::text")
                .fetch_one(pool)
                .await?;
            if let Some(target) = scope
                .database_targets
                .iter()
                .find(|target| target.as_str() != connected)
            {
                return Err(InspectError::DatabaseTargetMismatch {
                    target: target.clone(),
                    connected,
                });
            }
        }

        let started = Instant::now();
        let routines = crate::routines::RoutineCatalog::read(pool, scope)
            .instrument(phase("routine_targets"))
            .await?;
        record("routine_targets", started);
        let resolved_scope = routines.resolve_public_scopes(scope);
        let started = Instant::now();
        let targets = crate::targets::TargetCatalog::read(pool, scope)
            .instrument(phase("object_targets"))
            .await?;
        record("object_targets", started);

        let role_refs: Vec<&str> = scope.managed_roles.iter().map(String::as_str).collect();
        let schema_refs: Vec<&str> = scope.managed_schemas.iter().map(String::as_str).collect();
        let privilege_schema_refs: Vec<&str> =
            scope.privilege_schemas.iter().map(String::as_str).collect();

        debug!(
            roles = role_refs.len(),
            schemas = schema_refs.len(),
            privilege_schemas = privilege_schema_refs.len(),
            "reading raw database state"
        );

        let started = Instant::now();
        let roles = fetch_roles(pool, Some(&role_refs))
            .instrument(phase("roles"))
            .await?;
        record("roles", started);

        let started = Instant::now();
        // Membership inspection alone is widened by predefined grantors; the
        // role and privilege reads above stay scoped to managed roles.
        let membership_scope: Vec<&str> = role_refs
            .iter()
            .copied()
            .chain(scope.membership_grantors.iter().map(String::as_str))
            .collect();
        let memberships = fetch_memberships(pool, Some(&membership_scope))
            .instrument(phase("memberships"))
            .await?;
        record("memberships", started);

        let schemas = if schema_refs.is_empty() {
            Vec::new()
        } else {
            let started = Instant::now();
            let rows = fetch_schemas(pool, &schema_refs)
                .instrument(phase("schemas"))
                .await?;
            record("schemas", started);
            rows
        };

        // PUBLIC rows are scoped by the objects a manifest names instead of by
        // managed schema, so a manifest whose only PUBLIC rule targets the
        // database has PUBLIC state to read with no privilege schemas at all.
        // Foreign servers and wrappers belong to no schema either, and roles
        // may hold privileges on them that no rule mentions.
        let (privileges, column_level_grants) = if privilege_schema_refs.is_empty()
            && scope.public_object_scopes.is_empty()
            && role_refs.is_empty()
        {
            (
                RawPrivilegeState {
                    acl_rows: Vec::new(),
                    inventory: BTreeMap::new(),
                    public_acl_rows: Vec::new(),
                },
                Vec::new(),
            )
        } else {
            let wildcard_scopes = privileges::wildcard_scopes_of(&scope.wildcard_grants);

            let started = Instant::now();
            let privileges = privileges::read_raw_privileges(
                pool,
                &privilege_schema_refs,
                &role_refs,
                &wildcard_scopes,
                &resolved_scope.public_object_scopes,
            )
            .instrument(phase("object_privileges"))
            .await?;
            record("object_privileges", started);

            let column_level_grants = if privilege_schema_refs.is_empty() {
                Vec::new()
            } else {
                let started = Instant::now();
                let rows = fetch_column_level_grants(pool, &privilege_schema_refs)
                    .instrument(phase("column_level_grants"))
                    .await?;
                record("column_level_grants", started);
                rows
            };

            (privileges, column_level_grants)
        };

        // The global layer is keyed by declared (owner, object type) pairs
        // instead of by schema, so a scope with no privilege schemas can still
        // have default privileges to read.
        let default_privileges =
            if privilege_schema_refs.is_empty() && scope.default_priv_scopes.is_empty() {
                BTreeMap::new()
            } else {
                let started = Instant::now();
                let default_privileges = fetch_default_privileges(
                    pool,
                    &privilege_schema_refs,
                    &role_refs,
                    &scope.default_priv_scopes,
                )
                .instrument(phase("default_privileges"))
                .await?;
                record("default_privileges", started);
                default_privileges
            };

        let (database_grants, database_inherent_grants) = if scope.include_database_privileges {
            let started = Instant::now();
            let (grants, inherent) = fetch_database_privileges(pool, &role_refs)
                .instrument(phase("database_privileges"))
                .await?;
            record("database_privileges", started);
            (grants, inherent)
        } else {
            (BTreeMap::new(), BTreeSet::new())
        };

        let undeclared = if let Some(accounted) = &scope.accounted_roles {
            let started = Instant::now();
            let rows = crate::undeclared::read(
                pool,
                &scope.privilege_schemas,
                scope.include_database_privileges,
                &scope.default_priv_scopes,
                accounted,
            )
            .instrument(phase("undeclared_access"))
            .await?;
            record("undeclared_access", started);
            rows
        } else {
            Vec::new()
        };

        Ok(Self {
            scope: scope.clone(),
            routines,
            targets,
            roles,
            memberships,
            schemas,
            privileges,
            column_level_grants,
            database_grants,
            database_inherent_grants,
            default_privileges,
            undeclared,
            phase_durations,
            grantability: Mutex::new(None),
        })
    }

    /// The scope this snapshot was read over.
    pub fn scope(&self) -> &InspectConfig {
        &self.scope
    }

    /// Can `config` be derived from this snapshot without a further read?
    ///
    /// True exactly when every axis of `config`'s scope is contained in the
    /// scope that was read. Wildcard *privileges* deliberately play no part:
    /// the inventory read ignores them and the grantability read asks about
    /// all of them, so only the `(object_type, schema)` pairs must be covered.
    pub fn covers(&self, config: &InspectConfig) -> bool {
        self.uncovered_axis(config).is_none()
    }

    /// The first axis of `config` this snapshot did not read, described well
    /// enough to act on.
    ///
    /// `covers` alone cannot say *what* was missing, and the reconciler treats
    /// the resulting error as non-transient — so without this an operator sees
    /// a permanent inspection failure and no way to tell which role, schema or
    /// wildcard caused it.
    fn uncovered_axis(&self, config: &InspectConfig) -> Option<String> {
        if let Some((schema, name)) = self.routines.missing_target(config) {
            return Some(format!("routine {schema}.{name} was not resolved"));
        }
        if let Some(axis) = self.targets.missing_target(config) {
            return Some(axis);
        }
        let roles: BTreeSet<&str> = self
            .scope
            .managed_roles
            .iter()
            .map(String::as_str)
            .collect();
        let schemas: BTreeSet<&str> = self
            .scope
            .managed_schemas
            .iter()
            .map(String::as_str)
            .collect();
        let privilege_schemas: BTreeSet<&str> = self
            .scope
            .privilege_schemas
            .iter()
            .map(String::as_str)
            .collect();
        let wildcard_scopes = privileges::wildcard_scopes_of(&self.scope.wildcard_grants);
        let default_priv_scopes: BTreeSet<&DefaultPrivScopePattern> =
            self.scope.default_priv_scopes.iter().collect();
        // Privileges play no part, exactly as with wildcards: the PUBLIC
        // queries filter by object family and schema, and `derive` narrows to
        // each config's own privileges afterwards.
        let public_targets: BTreeSet<(ObjectType, Option<&str>, Option<&str>)> = self
            .scope
            .public_object_scopes
            .iter()
            .map(|public_scope| {
                (
                    public_scope.object_type,
                    public_scope.schema.as_deref(),
                    public_scope.name.as_deref(),
                )
            })
            .collect();

        if let Some(accounted) = &config.accounted_roles {
            match &self.scope.accounted_roles {
                None => return Some("access held by undeclared roles was not read".to_string()),
                Some(left_out) => {
                    if let Some(role) = left_out.difference(accounted).next() {
                        return Some(format!(
                            "access held by role {role:?} was left out of the read"
                        ));
                    }
                }
            }
        }
        if config.include_database_privileges && !self.scope.include_database_privileges {
            return Some("database privileges were not read".to_string());
        }
        let database_targets: BTreeSet<&str> = self
            .scope
            .database_targets
            .iter()
            .map(String::as_str)
            .collect();
        if let Some(target) = config
            .database_targets
            .iter()
            .find(|target| !database_targets.contains(target.as_str()))
        {
            return Some(format!("database target {target:?} was not read"));
        }
        if let Some(role) = config
            .managed_roles
            .iter()
            .find(|role| !roles.contains(role.as_str()))
        {
            return Some(format!("managed role {role:?} was not read"));
        }
        let membership_grantors: BTreeSet<&str> = self
            .scope
            .membership_grantors
            .iter()
            .map(String::as_str)
            .collect();
        if let Some(role) = config.membership_grantors.iter().find(|role| {
            !membership_grantors.contains(role.as_str()) && !roles.contains(role.as_str())
        }) {
            return Some(format!("membership grantor {role:?} was not read"));
        }
        if let Some(schema) = config
            .managed_schemas
            .iter()
            .find(|schema| !schemas.contains(schema.as_str()))
        {
            return Some(format!("managed schema {schema:?} was not read"));
        }
        if let Some(schema) = config
            .privilege_schemas
            .iter()
            .find(|schema| !privilege_schemas.contains(schema.as_str()))
        {
            return Some(format!("privilege schema {schema:?} was not read"));
        }
        if let Some((object_type, schema)) = privileges::wildcard_scopes_of(&config.wildcard_grants)
            .into_iter()
            .find(|scope| !wildcard_scopes.contains(scope))
        {
            return Some(format!(
                "wildcard scope {object_type:?} in schema {schema:?} was not read"
            ));
        }
        if let Some(public_scope) = config.public_object_scopes.iter().find(|public_scope| {
            !public_targets.contains(&(
                public_scope.object_type,
                public_scope.schema.as_deref(),
                public_scope.name.as_deref(),
            ))
        }) {
            return Some(format!(
                "PUBLIC scope {:?} {:?} in schema {:?} was not read",
                public_scope.object_type, public_scope.name, public_scope.schema
            ));
        }
        if let Some(pattern) = config
            .default_priv_scopes
            .iter()
            .find(|pattern| !default_priv_scopes.contains(pattern))
        {
            let where_ = match &pattern.schema {
                Some(schema) => format!("schema {schema:?}"),
                None => "global scope".to_string(),
            };
            return Some(format!(
                "default privileges for owner {:?} on {} in {where_} were not read",
                pattern.owner, pattern.on_type
            ));
        }
        None
    }

    /// Derive on one process-wide blocking worker, keeping CPU-heavy ACL
    /// folding off Tokio's async workers. The permit stays with the work even
    /// when its caller is cancelled. Arc shares the snapshot without cloning
    /// its ACL inventory. Lazy grantability reads remain async and never hold
    /// the CPU permit, so one stalled database cannot occupy the CPU lane.
    pub async fn derive_bounded(
        self: &Arc<Self>,
        pool: &PgPool,
        config: &InspectConfig,
    ) -> Result<InspectionResult, InspectError> {
        self.derive_impl(pool, config, Some(Arc::clone(self))).await
    }

    /// Produce the inspection `config` would have produced on its own.
    ///
    /// Pure except for the lazy grantability read, which happens at most once
    /// per snapshot and only when some config leaves a wildcard unsatisfied.
    pub async fn derive(
        &self,
        pool: &PgPool,
        config: &InspectConfig,
    ) -> Result<InspectionResult, InspectError> {
        self.derive_impl(pool, config, None).await
    }

    async fn derive_impl(
        &self,
        pool: &PgPool,
        config: &InspectConfig,
        offload: Option<Arc<Self>>,
    ) -> Result<InspectionResult, InspectError> {
        if let Some(axis) = self.uncovered_axis(config) {
            return Err(InspectError::ScopeNotCovered(axis));
        }

        self.targets.validate(config)?;
        self.routines.validate(config)?;
        let resolved_config = self.routines.resolve_public_scopes(config);
        let config = &resolved_config;

        let started = Instant::now();
        let managed_roles: BTreeSet<String> = config.managed_roles.iter().cloned().collect();
        let managed_schemas: BTreeSet<String> = config.managed_schemas.iter().cloned().collect();
        let privilege_schemas: BTreeSet<String> =
            config.privilege_schemas.iter().cloned().collect();

        let mut graph = RoleGraph {
            routine_aliases: self
                .routines
                .aliases
                .iter()
                .filter(|((schema, _), _)| privilege_schemas.contains(schema))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
            ..RoleGraph::default()
        };
        let mut diagnostics = InspectionDiagnostics::default();
        let mut stats = InspectionStats {
            phase_durations: self.phase_durations.clone(),
            acl_rows: self.privileges.acl_rows.len() + self.privileges.public_acl_rows.len(),
            ..InspectionStats::default()
        };

        // --- Roles ---
        for row in &self.roles {
            if managed_roles.contains(&row.rolname) {
                graph.roles.insert(row.rolname.clone(), row.to_role_state());
            }
        }
        stats.roles = graph.roles.len();

        // --- Memberships ---
        // Since PostgreSQL 16 one (role, member) pair can carry several
        // pg_auth_members edges with distinct grantors (and, in principle,
        // distinct options). Aggregate them into one effective edge —
        // inheritance and admin apply if any edge carries them — so the diff
        // compares one membership per pair instead of churning on duplicates,
        // and record every grantor so removals can target each edge with
        // `REVOKE ... GRANTED BY`.
        let membership_grantors: BTreeSet<String> =
            config.membership_grantors.iter().cloned().collect();
        let mut effective: BTreeMap<(String, String), MembershipEdge> = BTreeMap::new();
        for row in &self.memberships {
            if !(managed_roles.contains(&row.role_name)
                || membership_grantors.contains(&row.role_name))
            {
                continue;
            }
            let key = (row.role_name.clone(), row.member_name.clone());
            let edge = effective
                .entry(key.clone())
                .or_insert_with(|| row.to_membership_edge());
            edge.inherit |= row.inherit_option;
            edge.admin |= row.admin_option;
            if let Some(grantor) = &row.grantor {
                if row.executor_authority {
                    graph.executor_authority_edges.insert((
                        row.role_name.clone(),
                        row.member_name.clone(),
                        grantor.clone(),
                    ));
                }
                graph
                    .membership_edge_options
                    .entry(key.clone())
                    .or_default()
                    .insert(
                        grantor.clone(),
                        pgroles_core::model::MembershipOptions {
                            inherit: row.inherit_option,
                            admin: row.admin_option,
                            set: row.set_option,
                        },
                    );
                graph
                    .membership_edge_grantors
                    .entry(key)
                    .or_default()
                    .insert(grantor.clone());
            }
        }
        graph.memberships.extend(effective.into_values());
        stats.memberships = graph.memberships.len();

        // --- Schemas ---
        if !managed_schemas.is_empty() {
            for row in &self.schemas {
                if managed_schemas.contains(&row.schema_name) {
                    graph.schemas.insert(
                        row.schema_name.clone(),
                        SchemaState {
                            owner: Some(row.owner_name.clone()),
                            owner_privileges: row.owner_privileges(),
                        },
                    );
                }
            }
            stats.schemas = graph.schemas.len();
        }

        // --- Object privileges (+ wildcard expansion and diagnostics) ---
        // A PUBLIC rule names its own target, so one aimed at the database
        // carries no schema and must still be derived. So must what roles hold
        // on foreign servers and wrappers, declared or not.
        if !privilege_schemas.is_empty()
            || !config.public_object_scopes.is_empty()
            || !managed_roles.is_empty()
        {
            let derive_started = Instant::now();
            let derived = if let Some(snapshot) = offload.as_ref() {
                let snapshot = Arc::clone(snapshot);
                let schemas = privilege_schemas.clone();
                let roles = managed_roles.clone();
                let config = config.clone();
                bounded_cpu(move || {
                    privileges::derive_privileges(
                        &snapshot.privileges,
                        &schemas,
                        &roles,
                        &config.wildcard_grants,
                        &config.public_object_scopes,
                        &config.foreign_scope,
                    )
                })
                .await??
            } else {
                privileges::derive_privileges(
                    &self.privileges,
                    &privilege_schemas,
                    &managed_roles,
                    &config.wildcard_grants,
                    &config.public_object_scopes,
                    &config.foreign_scope,
                )?
            };
            stats
                .phase_durations
                .insert("privilege_derive", derive_started.elapsed());
            let (grantability, read_performed) = if derived.unsatisfied.is_empty() {
                (None, false)
            } else {
                let (raw, fetched) = self.grantability(pool).await?;
                (Some(raw), fetched)
            };
            let finish_started = Instant::now();
            let result = if offload.is_some() {
                bounded_cpu(move || derived.finish(grantability.as_deref(), read_performed)).await?
            } else {
                derived.finish(grantability.as_deref(), read_performed)
            };
            stats
                .phase_durations
                .insert("privilege_normalize", finish_started.elapsed());

            stats.wildcard = result.wildcard_stats;
            diagnostics
                .unsatisfiable_wildcard_grants
                .extend(result.diagnostics);
            diagnostics.unmanaged_foreign_grants = result.unmanaged_foreign_grants;
            for (key, state) in result.grants {
                graph.grants.insert(key, state);
            }
            graph.inherent_grants.extend(result.inherent);
            graph.grant_entry_grantors = result.entry_grantors;
            stats.grantor_keys = graph.grant_entry_grantors.len();
            remove_redundant_schema_owner_grants(&mut graph);
            stats.grants = graph.grants.len();

            diagnostics.column_level_grants = self
                .column_level_grants
                .iter()
                .filter(|diagnostic| privilege_schemas.contains(&diagnostic.schema))
                .cloned()
                .collect();
        }

        // --- Database-level privileges ---
        if config.include_database_privileges {
            for (key, state) in &self.database_grants {
                if let Grantee::Role(role) = &key.role
                    && managed_roles.contains(role)
                {
                    graph.grants.insert(key.clone(), state.clone());
                    if self.database_inherent_grants.contains(key) {
                        graph.inherent_grants.insert(key.clone());
                    }
                }
            }
            stats.grants = graph.grants.len();
        }

        // --- Default privileges ---
        // The two layers are scoped differently. A schema-layer row belongs to
        // this config when the config reads that schema's privileges; a global
        // row belongs to it only when the config declared that exact (owner,
        // object type) pair, because the global layer is fetched by assertion
        // rather than swept.
        let global_scopes: BTreeSet<(&str, ObjectType)> = config
            .default_priv_scopes
            .iter()
            .filter(|pattern| pattern.schema.is_none())
            .map(|pattern| (pattern.owner.as_str(), pattern.on_type))
            .collect();
        for (key, state) in &self.default_privileges {
            let in_scope = match &key.scope {
                DefaultPrivilegeScope::Schema { schema } => privilege_schemas.contains(schema),
                DefaultPrivilegeScope::Global => {
                    global_scopes.contains(&(key.owner.as_str(), key.on_type))
                }
            };
            if !in_scope {
                continue;
            }
            match &key.grantee {
                Grantee::Role(role) => {
                    if managed_roles.contains(role) {
                        graph.default_privileges.insert(key.clone(), state.clone());
                    }
                }
                // A PUBLIC default is assertion-scoped down to the individual
                // privilege. The shared read carries whatever any config in
                // the union named, and keeping one this config never mentioned
                // would let authoritative mode revoke it.
                Grantee::Public => {
                    let declared: BTreeSet<Privilege> = config
                        .default_priv_scopes
                        .iter()
                        .filter(|pattern| {
                            pattern.owner == key.owner
                                && pattern.schema.as_deref() == key.scope.schema()
                                && pattern.on_type == key.on_type
                        })
                        .flat_map(|pattern| pattern.public_privileges.iter().copied())
                        .collect();
                    let privileges: BTreeSet<Privilege> =
                        state.privileges.intersection(&declared).copied().collect();
                    if !privileges.is_empty() {
                        graph
                            .default_privileges
                            .insert(key.clone(), DefaultPrivState { privileges });
                    }
                }
            }
        }
        stats.default_privileges = graph.default_privileges.len();

        if let Some(accounted) = &config.accounted_roles {
            diagnostics.undeclared_grantees = crate::undeclared::derive(
                &self.undeclared,
                &privilege_schemas,
                config.include_database_privileges,
                &config.foreign_scope,
                &config.default_priv_scopes,
                accounted,
            );
        }

        stats.phase_durations.insert("derive", started.elapsed());

        Ok(InspectionResult {
            graph,
            diagnostics,
            stats,
        })
    }

    /// The grantability read, performed at most once per snapshot.
    /// Returns the grantability read and whether *this* call performed it, so
    /// the caller can attribute the query cost to the one derivation that paid
    /// it instead of to every derivation that read the cache.
    async fn grantability(
        &self,
        pool: &PgPool,
    ) -> Result<(Arc<RawGrantability>, bool), InspectError> {
        if let Some(cached) = self
            .grantability
            .lock()
            .expect("grantability cache poisoned")
            .clone()
        {
            return Ok((cached, false));
        }

        let scopes = privileges::wildcard_scopes_of(&self.scope.wildcard_grants);
        let fresh = Arc::new(privileges::read_raw_grantability(pool, &scopes).await?);

        let mut cache = self
            .grantability
            .lock()
            .expect("grantability cache poisoned");
        // Reported as a query even if another derivation raced ahead and its
        // value is the one cached: this call did hit the database, and the
        // metric is a count of queries issued, not of cache slots won.
        Ok((cache.get_or_insert(fresh).clone(), true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgroles_core::manifest::{ObjectType, Privilege};
    use pgroles_core::model::RoleState;

    use crate::WildcardGrantPattern;
    use crate::memberships::MembershipRow;
    use crate::privileges::AclRow;
    use crate::roles::RoleRow;

    fn role_row(name: &str) -> RoleRow {
        RoleRow {
            rolname: name.to_string(),
            rolsuper: false,
            rolinherit: true,
            rolcreaterole: false,
            rolcreatedb: false,
            rolcanlogin: false,
            rolreplication: false,
            rolbypassrls: false,
            rolconnlimit: -1,
            comment: None,
            rolvaliduntil: None,
            rolconfig: None,
        }
    }

    fn membership_row(role: &str, member: &str) -> MembershipRow {
        MembershipRow {
            set_option: true,
            grantor: None,
            executor_authority: false,
            role_name: role.to_string(),
            member_name: member.to_string(),
            admin_option: false,
            inherit_option: true,
        }
    }

    fn schema_row(name: &str, owner: &str) -> SchemaRow {
        SchemaRow {
            schema_name: name.to_string(),
            owner_name: owner.to_string(),
            owner_has_create: true,
            owner_has_usage: true,
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn bounded_derivation_works_on_a_single_worker_without_copying_snapshot() {
        let snapshot = Arc::new(snapshot());
        let config = config(&["alice"], &["app"], false, vec![]);
        let expected = snapshot.derive(&unreachable_pool(), &config).await.unwrap();
        let result = snapshot
            .derive_bounded(&unreachable_pool(), &config)
            .await
            .unwrap();
        assert_eq!(result.graph.grants, expected.graph.grants);
        assert_eq!(Arc::strong_count(&snapshot), 1);
    }

    #[test]
    fn shuffled_acl_rows_preserve_graph_and_diagnostics() {
        let mut snapshot = snapshot();
        let mut scope = config(
            &["alice"],
            &["app"],
            false,
            vec![WildcardGrantPattern {
                role: "alice".into(),
                object_type: ObjectType::Table,
                schema: "app".into(),
                privileges: BTreeSet::from([Privilege::Select]),
            }],
        );
        scope.public_object_scopes = vec![public_scope("app", "widgets", &[Privilege::Select])];
        let expected = derive_pure(&snapshot, &scope);
        snapshot.privileges.acl_rows.reverse();
        snapshot.privileges.public_acl_rows.reverse();
        snapshot.roles.reverse();
        snapshot.memberships.reverse();
        let actual = derive_pure(&snapshot, &scope);
        assert_eq!(actual.graph.grants, expected.graph.grants);
        assert_eq!(actual.graph.inherent_grants, expected.graph.inherent_grants);
        assert_eq!(
            actual.graph.grant_entry_grantors,
            expected.graph.grant_entry_grantors
        );
        assert_eq!(actual.graph.memberships, expected.graph.memberships);
        assert!(pgroles_core::diff::diff(&actual.graph, &expected.graph).is_empty());
        assert!(pgroles_core::diff::diff(&expected.graph, &actual.graph).is_empty());
        assert_eq!(actual.diagnostics, expected.diagnostics);
    }

    fn table_acl(schema: &str, table: &str, grantee: &str, privilege: &str) -> AclRow {
        AclRow {
            grantor: None,
            grantee: Some(grantee.to_string()),
            privilege_type: privilege.to_string(),
            schema_name: Some(schema.to_string()),
            object_name: table.to_string(),
            obj_type: "table".to_string(),
            owner_name: None,
        }
    }

    fn public_table_acl(schema: &str, table: &str, privilege: &str) -> AclRow {
        AclRow {
            grantor: None,
            grantee: None,
            privilege_type: privilege.to_string(),
            schema_name: Some(schema.to_string()),
            object_name: table.to_string(),
            obj_type: "table".to_string(),
            owner_name: None,
        }
    }

    fn public_scope(
        schema: &str,
        name: &str,
        privileges: &[Privilege],
    ) -> crate::PublicObjectScope {
        crate::PublicObjectScope {
            object_type: ObjectType::Table,
            schema: Some(schema.to_string()),
            name: Some(name.to_string()),
            privileges: privileges.iter().copied().collect(),
        }
    }

    fn schema_acl(schema: &str, grantee: &str, privilege: &str) -> AclRow {
        AclRow {
            grantor: None,
            grantee: Some(grantee.to_string()),
            privilege_type: privilege.to_string(),
            schema_name: None,
            object_name: schema.to_string(),
            obj_type: "schema".to_string(),
            owner_name: None,
        }
    }

    fn global_scope(owner: &str, on_type: ObjectType) -> DefaultPrivScopePattern {
        DefaultPrivScopePattern {
            owner: owner.to_string(),
            schema: None,
            on_type,
            public_privileges: BTreeSet::new(),
        }
    }

    fn config(
        roles: &[&str],
        schemas: &[&str],
        include_database_privileges: bool,
        wildcards: Vec<WildcardGrantPattern>,
    ) -> InspectConfig {
        InspectConfig {
            target_rules: Vec::new(),
            accounted_roles: None,
            routine_grants: Vec::new(),
            managed_roles: roles.iter().map(|r| r.to_string()).collect(),
            membership_grantors: Vec::new(),
            managed_schemas: schemas.iter().map(|s| s.to_string()).collect(),
            privilege_schemas: schemas.iter().map(|s| s.to_string()).collect(),
            include_database_privileges,
            foreign_scope: privileges::ForeignScope::default(),
            database_targets: Vec::new(),
            wildcard_grants: wildcards,
            default_priv_scopes: Vec::new(),
            public_object_scopes: Vec::new(),
        }
    }

    /// A snapshot over `{alice, bob} × {app, ops}` with a table grant to each
    /// role in each schema, plus one database grant to alice.
    fn snapshot() -> RawInspection {
        let mut database_grants = BTreeMap::new();
        database_grants.insert(
            GrantKey {
                role: Grantee::Role("alice".to_string()),
                object_type: ObjectType::Database,
                schema: None,
                name: Some("mydb".to_string()),
            },
            GrantState {
                privileges: BTreeSet::from([Privilege::Connect]),
            },
        );
        database_grants.insert(
            GrantKey {
                role: Grantee::Role("bob".to_string()),
                object_type: ObjectType::Database,
                schema: None,
                name: Some("mydb".to_string()),
            },
            GrantState {
                privileges: BTreeSet::from([Privilege::Connect]),
            },
        );

        let mut default_privileges = BTreeMap::new();
        for (schema, grantee) in [("app", "alice"), ("ops", "bob")] {
            default_privileges.insert(
                DefaultPrivKey {
                    owner: "owner".to_string(),
                    scope: DefaultPrivilegeScope::Schema {
                        schema: schema.to_string(),
                    },
                    on_type: ObjectType::Table,
                    grantee: Grantee::Role(grantee.to_string()),
                },
                DefaultPrivState {
                    privileges: BTreeSet::from([Privilege::Select]),
                },
            );
        }
        default_privileges.insert(
            DefaultPrivKey {
                owner: "owner".to_string(),
                scope: DefaultPrivilegeScope::Global,
                on_type: ObjectType::Table,
                grantee: Grantee::Role("alice".to_string()),
            },
            DefaultPrivState {
                privileges: BTreeSet::from([Privilege::Select]),
            },
        );

        let mut scope = config(
            &["alice", "bob"],
            &["app", "empty", "ops"],
            true,
            ["app", "empty", "ops"]
                .into_iter()
                .flat_map(|schema| {
                    ["alice", "bob"]
                        .into_iter()
                        .map(move |role| WildcardGrantPattern {
                            role: role.to_string(),
                            object_type: ObjectType::Table,
                            schema: schema.to_string(),
                            privileges: BTreeSet::from([Privilege::Select]),
                        })
                })
                .collect(),
        );
        scope.default_priv_scopes = vec![global_scope("owner", ObjectType::Table)];
        scope.public_object_scopes = vec![public_scope(
            "app",
            "widgets",
            &[Privilege::Select, Privilege::Update],
        )];

        RawInspection {
            targets: crate::targets::TargetCatalog::default(),
            routines: crate::routines::RoutineCatalog::default(),
            scope,
            undeclared: Vec::new(),
            roles: vec![role_row("alice"), role_row("bob")],
            memberships: vec![
                membership_row("alice", "bob"),
                membership_row("bob", "alice"),
            ],
            schemas: vec![schema_row("app", "owner"), schema_row("ops", "owner")],
            privileges: RawPrivilegeState {
                public_acl_rows: vec![
                    public_table_acl("app", "widgets", "r"),
                    public_table_acl("app", "widgets", "w"),
                ],
                acl_rows: vec![
                    table_acl("app", "widgets", "alice", "r"),
                    table_acl("app", "widgets", "bob", "r"),
                    table_acl("ops", "gadgets", "bob", "r"),
                    schema_acl("app", "alice", "U"),
                    schema_acl("ops", "bob", "U"),
                ],
                inventory: BTreeMap::from([
                    (
                        (ObjectType::Table, "app".to_string()),
                        BTreeSet::from(["widgets".to_string()]),
                    ),
                    (
                        (ObjectType::Table, "ops".to_string()),
                        BTreeSet::from(["gadgets".to_string(), "cogs".to_string()]),
                    ),
                ]),
            },
            column_level_grants: vec![
                ColumnLevelGrantDiagnostic {
                    schema: "app".to_string(),
                    relation: "widgets".to_string(),
                    grantee: "alice".to_string(),
                    columns: vec!["secret".to_string()],
                    skipped_columns: 0,
                    privileges: BTreeSet::from([Privilege::Select]),
                },
                ColumnLevelGrantDiagnostic {
                    schema: "ops".to_string(),
                    relation: "gadgets".to_string(),
                    grantee: "bob".to_string(),
                    columns: vec!["secret".to_string()],
                    skipped_columns: 0,
                    privileges: BTreeSet::from([Privilege::Select]),
                },
            ],
            database_grants,
            database_inherent_grants: BTreeSet::new(),
            default_privileges,
            phase_durations: BTreeMap::new(),
            grantability: Mutex::new(None),
        }
    }

    fn derive_pure(snapshot: &RawInspection, config: &InspectConfig) -> InspectionResult {
        // No fixture here reaches the lazy grantability read, so the pool
        // below is never connected to.
        with_runtime(async { snapshot.derive(&unreachable_pool(), config).await })
            .expect("derivation should succeed")
    }

    /// A `PgPool` handle that is never connected to — `derive` only touches it
    /// on the grantability path, which these fixtures never take. Built inside
    /// the runtime because even a lazy pool wants a Tokio context.
    fn unreachable_pool() -> PgPool {
        sqlx::pool::PoolOptions::new()
            .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/invalid")
            .expect("lazy pool construction never connects")
    }

    fn with_runtime<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Runtime::new()
            .expect("failed to create tokio runtime")
            .block_on(future)
    }

    #[test]
    fn derive_filters_roles_memberships_and_schemas_to_the_narrow_scope() {
        let snapshot = snapshot();
        let result = derive_pure(&snapshot, &config(&["alice"], &["app"], false, vec![]));

        assert_eq!(
            result.graph.roles.keys().collect::<Vec<_>>(),
            vec!["alice"],
            "a role outside the config must not appear"
        );
        assert_eq!(
            result
                .graph
                .memberships
                .iter()
                .map(|edge| edge.role.as_str())
                .collect::<Vec<_>>(),
            vec!["alice"],
            "memberships are scoped by the group role, as the query is"
        );
        assert_eq!(result.graph.schemas.keys().collect::<Vec<_>>(), vec!["app"]);
        assert_eq!(result.stats.roles, 1);
        assert_eq!(result.stats.memberships, 1);
        assert_eq!(result.stats.schemas, 1);
    }

    #[test]
    fn derive_filters_grants_by_both_role_and_schema() {
        let snapshot = snapshot();
        let result = derive_pure(&snapshot, &config(&["alice"], &["app"], false, vec![]));

        let keys: Vec<(&str, ObjectType, Option<&str>)> = result
            .graph
            .grants
            .keys()
            .map(|key| (key.role.as_str(), key.object_type, key.schema.as_deref()))
            .collect();
        assert_eq!(
            keys,
            vec![
                ("alice", ObjectType::Schema, None),
                ("alice", ObjectType::Table, Some("app")),
            ],
            "bob's grants and the ops schema are both out of scope"
        );
    }

    #[test]
    fn derive_scopes_schema_level_rows_by_their_object_name() {
        // Schema-level ACL rows carry the schema in `object_name`, not
        // `schema_name`; scoping them by the wrong column would drop every
        // schema grant from a narrowed derivation.
        let snapshot = snapshot();
        let result = derive_pure(&snapshot, &config(&["bob"], &["ops"], false, vec![]));

        assert!(
            result
                .graph
                .grants
                .keys()
                .any(|key| key.object_type == ObjectType::Schema
                    && key.name.as_deref() == Some("ops")),
            "the schema-level grant must survive narrowing"
        );
    }

    #[test]
    fn derive_honours_include_database_privileges_per_config() {
        let snapshot = snapshot();

        let with = derive_pure(&snapshot, &config(&["alice"], &["app"], true, vec![]));
        assert!(
            with.graph
                .grants
                .keys()
                .any(|key| key.object_type == ObjectType::Database),
            "a config that asks for database privileges must get them"
        );

        let without = derive_pure(&snapshot, &config(&["alice"], &["app"], false, vec![]));
        assert!(
            !without
                .graph
                .grants
                .keys()
                .any(|key| key.object_type == ObjectType::Database),
            "a config that does not ask for database privileges must not get them"
        );
    }

    #[test]
    fn derive_scopes_column_level_and_default_privilege_diagnostics() {
        let snapshot = snapshot();
        let result = derive_pure(&snapshot, &config(&["alice"], &["app"], false, vec![]));

        assert_eq!(result.diagnostics.column_level_grants.len(), 1);
        assert_eq!(result.diagnostics.column_level_grants[0].schema, "app");
        assert_eq!(
            result
                .graph
                .default_privileges
                .keys()
                .filter_map(|key| key.scope.schema())
                .collect::<Vec<_>>(),
            vec!["app"],
            "default privileges are scoped by schema and grantee"
        );
    }

    #[test]
    fn derive_keeps_a_global_default_only_for_a_config_that_declared_it() {
        let snapshot = snapshot();

        let undeclared = derive_pure(&snapshot, &config(&["alice"], &["app"], false, vec![]));
        assert!(
            undeclared
                .graph
                .default_privileges
                .keys()
                .all(|key| key.scope != DefaultPrivilegeScope::Global),
            "the global layer is read by assertion, so a config that declared \
             no global scope must not inherit one from the shared read"
        );

        let mut declared = config(&["alice"], &["app"], false, vec![]);
        declared.default_priv_scopes = vec![global_scope("owner", ObjectType::Table)];
        let result = derive_pure(&snapshot, &declared);
        assert!(
            result
                .graph
                .default_privileges
                .keys()
                .any(|key| key.scope == DefaultPrivilegeScope::Global
                    && key.owner == "owner"
                    && key.grantee == Grantee::Role("alice".to_string())),
            "a config declaring the (owner, type) pair gets the global row"
        );
    }

    #[test]
    fn derive_narrows_public_rows_to_each_configs_declared_privileges() {
        let snapshot = snapshot();

        let public_privileges = |config: &InspectConfig| {
            derive_pure(&snapshot, config)
                .graph
                .grants
                .into_iter()
                .filter(|(key, _)| key.role == Grantee::Public)
                .map(|(key, state)| (key.name.clone().unwrap(), state.privileges))
                .collect::<Vec<_>>()
        };

        let mut selects_only = config(&["alice"], &["app"], false, vec![]);
        selects_only.public_object_scopes =
            vec![public_scope("app", "widgets", &[Privilege::Select])];
        assert_eq!(
            public_privileges(&selects_only),
            vec![("widgets".to_string(), BTreeSet::from([Privilege::Select]))],
            "UPDATE was read for another config, so this one must not see it"
        );

        let mut both = config(&["alice"], &["app"], false, vec![]);
        both.public_object_scopes = vec![public_scope(
            "app",
            "widgets",
            &[Privilege::Select, Privilege::Update],
        )];
        assert_eq!(
            public_privileges(&both),
            vec![(
                "widgets".to_string(),
                BTreeSet::from([Privilege::Select, Privilege::Update])
            )]
        );

        let undeclared = config(&["alice"], &["app"], false, vec![]);
        assert!(
            public_privileges(&undeclared).is_empty(),
            "a config declaring no PUBLIC rule gets no PUBLIC state"
        );
    }

    #[test]
    fn derive_refuses_a_public_scope_the_snapshot_never_read() {
        let snapshot = snapshot();
        let mut config = config(&["alice"], &["app"], false, vec![]);
        config.public_object_scopes = vec![public_scope("app", "gizmos", &[Privilege::Select])];

        let error = with_runtime(async { snapshot.derive(&unreachable_pool(), &config).await })
            .expect_err("an unread PUBLIC scope is not derivable");
        let message = error.to_string();
        assert!(
            message.contains("gizmos") && message.contains("PUBLIC scope"),
            "the error names the scope that was missing, got: {message}"
        );
    }

    #[test]
    fn derive_refuses_a_global_scope_the_snapshot_never_read() {
        let snapshot = snapshot();
        let mut config = config(&["alice"], &["app"], false, vec![]);
        config.default_priv_scopes = vec![global_scope("other_owner", ObjectType::Table)];

        let error = with_runtime(async { snapshot.derive(&unreachable_pool(), &config).await })
            .expect_err("an unread global scope is not derivable");
        let message = error.to_string();
        assert!(
            message.contains("other_owner") && message.contains("global scope"),
            "the error names the scope that was missing, got: {message}"
        );
    }

    #[test]
    fn derive_runs_each_configs_own_wildcard_expansion() {
        let snapshot = snapshot();
        let wildcard = |role: &str, schema: &str| {
            vec![WildcardGrantPattern {
                role: role.to_string(),
                object_type: ObjectType::Table,
                schema: schema.to_string(),
                privileges: BTreeSet::from([Privilege::Select]),
            }]
        };

        // alice holds SELECT on the only table in `app`, so her wildcard
        // collapses into a single `*` grant.
        let collapsed = derive_pure(
            &snapshot,
            &config(&["alice"], &["app"], false, wildcard("alice", "app")),
        );
        assert!(
            collapsed
                .graph
                .grants
                .keys()
                .any(|key| key.name.as_deref() == Some("*")),
            "a fully-satisfied wildcard collapses to `*`"
        );
        assert_eq!(collapsed.stats.wildcard.unsatisfied_grants, 0);

        // The same snapshot, a config whose wildcard is NOT satisfied: `ops`
        // holds a second table bob has no grant on. Computing that verdict is
        // the pure half of the derivation — the grantability read that would
        // follow it is the operator's shared, at-most-once query.
        let derived = privileges::derive_privileges(
            &snapshot.privileges,
            &BTreeSet::from(["ops".to_string()]),
            &BTreeSet::from(["bob".to_string()]),
            &wildcard("bob", "ops"),
            &[],
            &privileges::ForeignScope::default(),
        )
        .unwrap();
        assert_eq!(
            derived.unsatisfied.len(),
            1,
            "the same snapshot yields a different wildcard verdict per config"
        );
        assert_eq!(
            derived.wildcard_stats.inventory_objects, 2,
            "both objects in the wildcard scope are considered"
        );

        // A wildcard over a schema with no objects at all is vacuously
        // satisfied and synthesized as a `*` grant.
        let vacuous = derive_pure(
            &snapshot,
            &config(&["alice"], &["app"], false, wildcard("alice", "empty")),
        );
        assert!(
            vacuous
                .graph
                .grants
                .keys()
                .any(|key| key.name.as_deref() == Some("*")
                    && key.schema.as_deref() == Some("empty")),
            "a wildcard matching nothing is vacuously satisfied"
        );
    }

    #[test]
    fn derive_refuses_a_config_the_snapshot_does_not_cover() {
        let snapshot = snapshot();
        let uncovered = config(&["carol"], &["app"], false, vec![]);

        assert!(!snapshot.covers(&uncovered));
        let error = with_runtime(async { snapshot.derive(&unreachable_pool(), &uncovered).await })
            .expect_err("deriving an uncovered scope must fail rather than under-report");
        assert!(matches!(error, InspectError::ScopeNotCovered(_)));
    }

    #[test]
    fn covers_checks_every_axis_of_the_scope() {
        let snapshot = snapshot();

        assert!(snapshot.covers(&config(&["alice"], &["app"], true, vec![])));
        assert!(
            !snapshot.covers(&config(&["alice"], &["nope"], false, vec![])),
            "an unread schema is not covered"
        );
        assert!(
            !snapshot.covers(&config(
                &["alice"],
                &["app"],
                false,
                vec![WildcardGrantPattern {
                    role: "alice".to_string(),
                    object_type: ObjectType::Function,
                    schema: "app".to_string(),
                    privileges: BTreeSet::from([Privilege::Execute]),
                }]
            )),
            "a wildcard over an object type whose inventory was never read is not covered"
        );
    }

    #[test]
    fn union_of_covers_every_member() {
        let a = config(&["alice"], &["app"], false, vec![]);
        let b = config(&["bob"], &["ops"], true, vec![]);
        let union = InspectConfig::union_of([&a, &b]);

        assert_eq!(union.managed_roles, vec!["alice", "bob"]);
        assert_eq!(union.managed_schemas, vec!["app", "ops"]);
        assert!(union.include_database_privileges);

        // A snapshot is only ever as wide as the scope it was read over, so
        // proving the union config contains both members proves coverage.
        let snapshot = RawInspection {
            targets: crate::targets::TargetCatalog::default(),
            routines: crate::routines::RoutineCatalog::default(),
            scope: union,
            roles: Vec::new(),
            memberships: Vec::new(),
            schemas: Vec::new(),
            privileges: RawPrivilegeState {
                public_acl_rows: Vec::new(),
                acl_rows: Vec::new(),
                inventory: BTreeMap::new(),
            },
            column_level_grants: Vec::new(),
            database_grants: BTreeMap::new(),
            database_inherent_grants: BTreeSet::new(),
            default_privileges: BTreeMap::new(),
            undeclared: Vec::new(),
            phase_durations: BTreeMap::new(),
            grantability: Mutex::new(None),
        };
        assert!(snapshot.covers(&a));
        assert!(snapshot.covers(&b));
    }

    #[test]
    fn union_merges_wildcard_privileges_for_the_same_pattern() {
        let pattern = |privilege: Privilege| WildcardGrantPattern {
            role: "alice".to_string(),
            object_type: ObjectType::Table,
            schema: "app".to_string(),
            privileges: BTreeSet::from([privilege]),
        };
        let a = config(
            &["alice"],
            &["app"],
            false,
            vec![pattern(Privilege::Select)],
        );
        let b = config(
            &["alice"],
            &["app"],
            false,
            vec![pattern(Privilege::Insert)],
        );

        let union = InspectConfig::union_of([&a, &b]);
        assert_eq!(union.wildcard_grants.len(), 1);
        assert_eq!(
            union.wildcard_grants[0].privileges,
            BTreeSet::from([Privilege::Select, Privilege::Insert])
        );
    }

    #[test]
    fn role_state_is_carried_through_unchanged() {
        let snapshot = snapshot();
        let result = derive_pure(&snapshot, &config(&["alice"], &[], false, vec![]));
        let expected: RoleState = role_row("alice").to_role_state();
        assert_eq!(result.graph.roles.get("alice"), Some(&expected));
    }
}
