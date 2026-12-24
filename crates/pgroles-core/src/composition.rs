use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::manifest::{
    AuthProvider, DefaultPrivilege, ExpandedManifest, Grant, ManifestError, Membership, ObjectType,
    PolicyManifest, Profile, RoleDefinition, RoleRetirement, SchemaBinding, SchemaBindingFacet,
    expand_manifest,
};
use crate::model::{DefaultPrivKey, GrantKey, RoleGraph};
use crate::ownership::{
    ManagedChangeSurface, ManagedScope, MembershipKey, OwnershipIndex, SchemaFacetKey,
};
use crate::report::BundleReportContext;

#[derive(Debug, Error)]
pub enum CompositionError {
    #[error("YAML parse error: {0}")]
    Yaml(#[from] serde_yaml::Error),

    #[error("policy bundle must declare at least one source")]
    MissingSources,

    #[error("policy document \"{document}\" defines role \"{role}\" outside its declared scope")]
    RoleOutOfScope { document: String, role: String },

    #[error(
        "policy document \"{document}\" manages schema \"{schema}\" owner outside its declared scope"
    )]
    SchemaOwnerOutOfScope { document: String, schema: String },

    #[error(
        "policy document \"{document}\" manages schema \"{schema}\" bindings outside its declared scope"
    )]
    SchemaBindingsOutOfScope { document: String, schema: String },

    #[error(
        "policy document \"{document}\" declares global default privileges for owner \"{owner}\" but does not own that role — global defaults affect every schema, so only the document with role \"{owner}\" in its scope may manage them"
    )]
    GlobalDefaultPrivilegeOutOfScope { document: String, owner: String },

    #[error(
        "schema \"{schema}\" declares no owner, so it would be transferred to the shared default_owner \"{owner}\", but no policy document manages that schema's owner — add the `owner` facet for \"{schema}\" to one document's scope, or set `owner` in the document that holds it"
    )]
    DefaultOwnerUnclaimed { schema: String, owner: String },

    #[error("policy documents \"{first}\" and \"{second}\" both claim database \"{database}\"")]
    DuplicateManagedDatabase {
        database: String,
        first: String,
        second: String,
    },

    #[error("policy documents reach outside their declared scope:{}", format_violations(.0))]
    ScopeViolations(Vec<ScopeViolation>),

    #[error("policy documents \"{first}\" and \"{second}\" both manage role \"{role}\"")]
    DuplicateManagedRole {
        role: String,
        first: String,
        second: String,
    },

    #[error(
        "policy documents \"{first}\" and \"{second}\" both manage schema facet \"{schema}.{facet}\""
    )]
    DuplicateManagedSchemaFacet {
        schema: String,
        facet: String,
        first: String,
        second: String,
    },

    #[error("policy documents \"{first}\" and \"{second}\" both manage grant {target}")]
    DuplicateManagedGrant {
        target: String,
        first: String,
        second: String,
    },

    #[error("policy documents \"{first}\" and \"{second}\" both manage default privilege {target}")]
    DuplicateManagedDefaultPrivilege {
        target: String,
        first: String,
        second: String,
    },

    #[error(
        "policy documents \"{first}\" and \"{second}\" both manage membership \"{role}\" -> \"{member}\""
    )]
    DuplicateManagedMembership {
        role: String,
        member: String,
        first: String,
        second: String,
    },

    #[error(
        "membership \"{role}\" is declared exclusive, but policy documents \"{first}\" and \"{second}\" both declare members for it — an exclusive member list must live in one document"
    )]
    ExclusiveMembershipSplit {
        role: String,
        first: String,
        second: String,
    },

    #[error("policy document \"{document}\" failed validation: {error}")]
    InvalidDocument {
        document: String,
        error: ManifestError,
    },

    #[error("composed policy failed validation: {0}")]
    InvalidComposedManifest(ManifestError),
}

/// A declaration that reaches outside its document's scope.
///
/// These are the checks [`ScopeEnforcement`] governs. Declarations that were
/// always bounded by scope (roles, schema facets, schema-object grants) are
/// [`CompositionError`]s in either mode.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScopeViolation {
    #[error(
        "policy documents \"{first}\" and \"{second}\" both claim role \"{role}\" — keep it in the scope of the document that manages it"
    )]
    SharedRoleClaim {
        role: String,
        first: String,
        second: String,
    },

    #[error(
        "policy document \"{document}\" declares members of role \"{role}\", which it does not own — move the membership to the document that owns \"{role}\", or add \"{role}\" to this document's `scope.roles` if none does"
    )]
    MembershipOutOfScope { document: String, role: String },

    #[error(
        "policy document \"{document}\" declares privileges on database \"{database}\" for \"{grantee}\", which it does not own — move the rule to the document that owns \"{grantee}\", or add \"{database}\" to this document's `scope.databases`"
    )]
    DatabaseGrantOutOfScope {
        document: String,
        database: String,
        grantee: String,
    },

    #[error(
        "policy document \"{document}\" declares privileges on database \"{database}\" for PUBLIC, which affects every role — add \"{database}\" to the `scope.databases` of the one document that manages it"
    )]
    PublicDatabaseGrantOutOfScope { document: String, database: String },

    // The rule names no database. A document that claims one is checked against
    // the connected database later.
    #[error(
        "policy document \"{document}\" declares privileges on {object_type} \"{name}\" for \"{grantee}\", which it does not own — move the rule to the document that owns \"{grantee}\", or add the database to the `scope.databases` of the one document that manages it"
    )]
    ForeignGrantOutOfScope {
        document: String,
        object_type: ObjectType,
        name: String,
        grantee: String,
    },

    // Only known once connected: see `ComposedPolicy::check_connected_database`.
    #[error(
        "policy document \"{document}\" declares privileges on {object_type} \"{name}\" for \"{grantee}\", which it does not own, and its `scope.databases` does not list \"{connected}\", the connected database"
    )]
    ForeignGrantInUnclaimedDatabase {
        document: String,
        connected: String,
        object_type: ObjectType,
        name: String,
        grantee: String,
    },
}

/// A foreign server or wrapper grant that rests on its document's
/// `scope.databases` alone, because the document does not own the grantee.
#[derive(Debug, Clone)]
struct DatabaseReliantGrant {
    document: String,
    databases: BTreeSet<String>,
    object_type: ObjectType,
    name: String,
    grantee: String,
}

fn format_violations(violations: &[ScopeViolation]) -> String {
    violations
        .iter()
        .map(|violation| format!("\n  - {violation}"))
        .collect()
}

/// What composition does with a [`ScopeViolation`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeEnforcement {
    /// Compose anyway and report each one in
    /// [`ComposedPolicy::scope_violations`].
    #[default]
    Warn,
    /// Fail composition.
    Strict,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyBundle {
    #[serde(default)]
    pub scope_enforcement: ScopeEnforcement,

    #[serde(default)]
    pub shared: SharedPolicy,

    #[serde(default)]
    pub sources: Vec<BundleSource>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SharedPolicy {
    /// Naming convention inherited by schema bindings without an override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_pattern: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_owner: Option<String>,

    #[serde(default)]
    pub auth_providers: Vec<AuthProvider>,

    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleSource {
    pub file: String,
}

#[derive(Debug, Clone)]
pub struct PolicyDocument {
    pub source: String,
    pub fragment: PolicyFragment,
}

impl PolicyDocument {
    pub fn label(&self) -> &str {
        self.fragment
            .policy
            .name
            .as_deref()
            .unwrap_or(self.source.as_str())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyFragment {
    /// Naming convention inherited by schema bindings without an override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_pattern: Option<String>,

    #[serde(default)]
    pub policy: FragmentMetadata,

    #[serde(default)]
    pub scope: FragmentScope,

    #[serde(default)]
    pub schemas: Vec<SchemaBinding>,

    #[serde(default)]
    pub roles: Vec<RoleDefinition>,

    #[serde(default)]
    pub grants: Vec<Grant>,

    #[serde(default)]
    pub default_privileges: Vec<DefaultPrivilege>,

    #[serde(default)]
    pub memberships: Vec<Membership>,

    #[serde(default)]
    pub retirements: Vec<RoleRetirement>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FragmentMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FragmentScope {
    #[serde(default)]
    pub roles: Vec<String>,

    #[serde(default)]
    pub schemas: Vec<ScopedSchema>,

    /// Databases whose `PUBLIC` privileges, and privileges for roles other
    /// documents own, this document manages. Foreign servers and wrappers
    /// count as part of the database.
    #[serde(default)]
    pub databases: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopedSchema {
    pub name: String,

    #[serde(default)]
    pub facets: Vec<SchemaBindingFacet>,
}

#[derive(Debug, Clone)]
pub struct ComposedPolicy {
    pub manifest: PolicyManifest,
    pub expanded: ExpandedManifest,
    pub desired: RoleGraph,
    pub ownership: OwnershipIndex,
    pub managed_scope: ManagedScope,
    pub managed_change_surface: ManagedChangeSurface,
    /// Always empty under [`ScopeEnforcement::Strict`].
    pub scope_violations: Vec<ScopeViolation>,
    scope_enforcement: ScopeEnforcement,
    database_reliant_grants: Vec<DatabaseReliantGrant>,
}

impl ComposedPolicy {
    /// Check the grants whose authority depends on which database they reach.
    ///
    /// A foreign server rule names no database, so composition can't tell
    /// whether the document claimed the right one. Call this once connected and
    /// before planning. Returns the violations to warn about, or an error under
    /// [`ScopeEnforcement::Strict`].
    pub fn check_connected_database(
        &self,
        connected: &str,
    ) -> Result<Vec<ScopeViolation>, CompositionError> {
        let violations: Vec<ScopeViolation> = self
            .database_reliant_grants
            .iter()
            .filter(|grant| !grant.databases.contains(connected))
            .map(|grant| ScopeViolation::ForeignGrantInUnclaimedDatabase {
                document: grant.document.clone(),
                connected: connected.to_string(),
                object_type: grant.object_type,
                name: grant.name.clone(),
                grantee: grant.grantee.clone(),
            })
            .collect();
        if self.scope_enforcement == ScopeEnforcement::Strict && !violations.is_empty() {
            return Err(CompositionError::ScopeViolations(violations));
        }
        Ok(violations)
    }

    /// Whether [`Self::check_connected_database`] has anything to check.
    pub fn depends_on_connected_database(&self) -> bool {
        !self.database_reliant_grants.is_empty()
    }

    pub fn report_context(&self) -> BundleReportContext<'_> {
        BundleReportContext {
            ownership: &self.ownership,
            managed_scope: &self.managed_scope,
        }
    }
}

pub fn parse_policy_bundle(yaml: &str) -> Result<PolicyBundle, CompositionError> {
    Ok(serde_yaml::from_str(yaml)?)
}

pub fn parse_policy_fragment(yaml: &str) -> Result<PolicyFragment, CompositionError> {
    Ok(serde_yaml::from_str(yaml)?)
}

pub fn compose_bundle(
    bundle: &PolicyBundle,
    documents: &[PolicyDocument],
) -> Result<ComposedPolicy, CompositionError> {
    if bundle.sources.is_empty() || documents.is_empty() {
        return Err(CompositionError::MissingSources);
    }

    let mut ownership = OwnershipIndex::default();
    let mut claims = ScopeClaims::default();
    let mut scope_violations = Vec::new();
    let mut merged_schemas: BTreeMap<String, SchemaBinding> = BTreeMap::new();
    let mut manifest = PolicyManifest {
        role_pattern: bundle.shared.role_pattern.clone(),
        default_owner: bundle.shared.default_owner.clone(),
        auth_providers: bundle.shared.auth_providers.clone(),
        profiles: bundle.shared.profiles.clone(),
        schemas: Vec::new(),
        roles: Vec::new(),
        grants: Vec::new(),
        default_privileges: Vec::new(),
        memberships: Vec::new(),
        retirements: Vec::new(),
    };

    for document in documents {
        validate_document_scope(bundle, document)?;
        claims.claim_databases(document)?;

        let document_manifest = document_manifest(bundle, &document.fragment);
        let expanded = crate::manifest::expand_manifest_unchecked_grantees(&document_manifest)
            .map_err(|error| CompositionError::InvalidDocument {
                document: document.label().to_string(),
                error,
            })?;
        let desired =
            RoleGraph::from_expanded(&expanded, document_manifest.default_owner.as_deref())
                .map_err(|error| CompositionError::InvalidDocument {
                    document: document.label().to_string(),
                    error,
                })?;

        register_document_ownership(&mut ownership, document, &expanded, &desired)?;
        claims.check_document(document, &expanded, &mut scope_violations);
        merge_document_manifest(&mut manifest, &mut merged_schemas, &document.fragment);
    }

    if bundle.scope_enforcement == ScopeEnforcement::Strict && !scope_violations.is_empty() {
        return Err(CompositionError::ScopeViolations(scope_violations));
    }

    // Checked once merged: a document that only binds profiles to a schema
    // need not know whether another one sets or claims its owner.
    if let Some(owner) = &bundle.shared.default_owner {
        for schema in merged_schemas.values() {
            let claimed = ownership.schema_facets.contains_key(&SchemaFacetKey {
                schema: schema.name.clone(),
                facet: SchemaBindingFacet::Owner,
            });
            if schema.owner.is_none() && !claimed {
                return Err(CompositionError::DefaultOwnerUnclaimed {
                    schema: schema.name.clone(),
                    owner: owner.clone(),
                });
            }
        }
    }

    manifest.schemas = merged_schemas.into_values().collect();

    let expanded = expand_manifest(&manifest).map_err(CompositionError::InvalidComposedManifest)?;
    let desired = RoleGraph::from_expanded(&expanded, manifest.default_owner.as_deref())
        .map_err(CompositionError::InvalidComposedManifest)?;
    let managed_scope = ownership.managed_scope();
    let managed_change_surface = ownership.managed_change_surface();

    Ok(ComposedPolicy {
        manifest,
        expanded,
        desired,
        ownership,
        managed_scope,
        managed_change_surface,
        scope_violations,
        scope_enforcement: bundle.scope_enforcement,
        database_reliant_grants: claims.database_reliant_grants,
    })
}

/// Roles and databases each document claims, by document label.
///
/// Separate from [`OwnershipIndex`], which decides what is inspected and
/// changed: listing a role in `scope.roles` reserves it without managing it.
#[derive(Default)]
struct ScopeClaims {
    roles: BTreeMap<String, String>,
    databases: BTreeMap<String, String>,
    database_reliant_grants: Vec<DatabaseReliantGrant>,
}

impl ScopeClaims {
    fn claim_databases(&mut self, document: &PolicyDocument) -> Result<(), CompositionError> {
        let databases: BTreeSet<&String> = document.fragment.scope.databases.iter().collect();
        for database in databases {
            if let Some(first) = self
                .databases
                .insert(database.clone(), document.label().to_string())
            {
                return Err(CompositionError::DuplicateManagedDatabase {
                    database: database.clone(),
                    first,
                    second: document.label().to_string(),
                });
            }
        }
        Ok(())
    }

    /// Authority follows the granted thing, not the grantee: a document may
    /// give access to what it owns to any role, and may not assert anything,
    /// present or absent, about what it does not own.
    fn check_document(
        &mut self,
        document: &PolicyDocument,
        expanded: &ExpandedManifest,
        violations: &mut Vec<ScopeViolation>,
    ) {
        let label = document.label();
        let fragment = &document.fragment;

        // Roles generated from the document's schema bindings are its own.
        // `PUBLIC` is every role, so listing it in `scope.roles` owns nothing.
        let owned_roles: BTreeSet<&str> = fragment
            .scope
            .roles
            .iter()
            .map(String::as_str)
            .chain(expanded.roles.iter().map(|role| role.name.as_str()))
            .filter(|role| *role != "PUBLIC")
            .collect();

        for role in &owned_roles {
            match self.roles.get(*role) {
                Some(first) => violations.push(ScopeViolation::SharedRoleClaim {
                    role: role.to_string(),
                    first: first.clone(),
                    second: label.to_string(),
                }),
                None => {
                    self.roles.insert(role.to_string(), label.to_string());
                }
            }
        }

        let membership_roles: BTreeSet<&str> = fragment
            .memberships
            .iter()
            .map(|membership| membership.role.as_str())
            .collect();
        for role in membership_roles {
            if !owned_roles.contains(role) {
                violations.push(ScopeViolation::MembershipOutOfScope {
                    document: label.to_string(),
                    role: role.to_string(),
                });
            }
        }

        let database_grants: BTreeSet<(&str, &str)> = fragment
            .grants
            .iter()
            .filter(|grant| grant.object.object_type == ObjectType::Database)
            .filter_map(|grant| Some((grant.object.name.as_deref()?, grant.role.as_str())))
            .collect();
        for (database, grantee) in database_grants {
            if fragment.scope.databases.iter().any(|name| name == database) {
                continue;
            }
            if grantee == "PUBLIC" {
                violations.push(ScopeViolation::PublicDatabaseGrantOutOfScope {
                    document: label.to_string(),
                    database: database.to_string(),
                });
            } else if !owned_roles.contains(grantee) {
                violations.push(ScopeViolation::DatabaseGrantOutOfScope {
                    document: label.to_string(),
                    database: database.to_string(),
                    grantee: grantee.to_string(),
                });
            }
        }

        // Foreign servers and wrappers belong to the database, not a schema.
        let foreign_grants: BTreeSet<(ObjectType, &str, &str)> = fragment
            .grants
            .iter()
            .filter(|grant| {
                matches!(
                    grant.object.object_type,
                    ObjectType::ForeignServer | ObjectType::ForeignDataWrapper
                )
            })
            .filter_map(|grant| {
                let name = grant.object.name.as_deref()?;
                Some((grant.object.object_type, name, grant.role.as_str()))
            })
            .collect();
        for (object_type, name, grantee) in foreign_grants {
            if owned_roles.contains(grantee) {
                continue;
            }
            if fragment.scope.databases.is_empty() {
                violations.push(ScopeViolation::ForeignGrantOutOfScope {
                    document: label.to_string(),
                    object_type,
                    name: name.to_string(),
                    grantee: grantee.to_string(),
                });
            } else {
                self.database_reliant_grants.push(DatabaseReliantGrant {
                    document: label.to_string(),
                    databases: fragment.scope.databases.iter().cloned().collect(),
                    object_type,
                    name: name.to_string(),
                    grantee: grantee.to_string(),
                });
            }
        }
    }
}

fn document_manifest(bundle: &PolicyBundle, fragment: &PolicyFragment) -> PolicyManifest {
    PolicyManifest {
        role_pattern: fragment
            .role_pattern
            .clone()
            .or_else(|| bundle.shared.role_pattern.clone()),
        default_owner: bundle.shared.default_owner.clone(),
        auth_providers: bundle.shared.auth_providers.clone(),
        profiles: bundle.shared.profiles.clone(),
        schemas: fragment.schemas.clone(),
        roles: fragment.roles.clone(),
        grants: fragment.grants.clone(),
        default_privileges: fragment.default_privileges.clone(),
        memberships: fragment.memberships.clone(),
        retirements: fragment.retirements.clone(),
    }
}

fn validate_document_scope(
    bundle: &PolicyBundle,
    document: &PolicyDocument,
) -> Result<(), CompositionError> {
    let owned_roles: BTreeSet<&str> = document
        .fragment
        .scope
        .roles
        .iter()
        .map(String::as_str)
        .collect();
    let schema_scope = schema_scope_map(&document.fragment.scope);
    let document_name = document.label().to_string();

    for role in &document.fragment.roles {
        if !owned_roles.contains(role.name.as_str()) {
            return Err(CompositionError::RoleOutOfScope {
                document: document_name.clone(),
                role: role.name.clone(),
            });
        }
    }

    for retirement in &document.fragment.retirements {
        if !owned_roles.contains(retirement.role.as_str()) {
            return Err(CompositionError::RoleOutOfScope {
                document: document_name.clone(),
                role: retirement.role.clone(),
            });
        }
    }

    for schema in &document.fragment.schemas {
        let manages_bindings = !schema.profiles.is_empty() || schema.role_pattern.is_some();
        if manages_bindings
            && !has_schema_facet(&schema_scope, &schema.name, SchemaBindingFacet::Bindings)
        {
            return Err(CompositionError::SchemaBindingsOutOfScope {
                document: document_name.clone(),
                schema: schema.name.clone(),
            });
        }

        if schema.owner.is_some()
            && !has_schema_facet(&schema_scope, &schema.name, SchemaBindingFacet::Owner)
        {
            return Err(CompositionError::SchemaOwnerOutOfScope {
                document: document_name.clone(),
                schema: schema.name.clone(),
            });
        }
    }

    for grant in &document.fragment.grants {
        if let Some(schema) = schema_name_for_grant(grant)
            && !has_schema_facet(&schema_scope, schema, SchemaBindingFacet::Bindings)
        {
            return Err(CompositionError::SchemaBindingsOutOfScope {
                document: document_name.clone(),
                schema: schema.to_string(),
            });
        }
    }

    for default_privilege in &document.fragment.default_privileges {
        let scope = default_privilege.resolved_scope().map_err(|error| {
            CompositionError::InvalidDocument {
                document: document_name.clone(),
                error,
            }
        })?;
        match scope {
            crate::model::DefaultPrivilegeScope::Schema { schema } => {
                if !has_schema_facet(&schema_scope, &schema, SchemaBindingFacet::Bindings) {
                    return Err(CompositionError::SchemaBindingsOutOfScope {
                        document: document_name.clone(),
                        schema,
                    });
                }
            }
            crate::model::DefaultPrivilegeScope::Global => {
                let owner = default_privilege
                    .owner
                    .as_deref()
                    .or(bundle.shared.default_owner.as_deref())
                    .unwrap_or("postgres");
                if !owned_roles.contains(owner) {
                    return Err(CompositionError::GlobalDefaultPrivilegeOutOfScope {
                        document: document_name.clone(),
                        owner: owner.to_string(),
                    });
                }
            }
        }
    }

    Ok(())
}

fn schema_scope_map(scope: &FragmentScope) -> BTreeMap<String, BTreeSet<SchemaBindingFacet>> {
    let mut result = BTreeMap::new();

    for schema in &scope.schemas {
        let entry = result
            .entry(schema.name.clone())
            .or_insert_with(BTreeSet::new);
        for facet in &schema.facets {
            entry.insert(*facet);
        }
    }

    result
}

fn has_schema_facet(
    scope: &BTreeMap<String, BTreeSet<SchemaBindingFacet>>,
    schema: &str,
    facet: SchemaBindingFacet,
) -> bool {
    scope
        .get(schema)
        .is_some_and(|facets| facets.contains(&facet))
}

fn schema_name_for_grant(grant: &Grant) -> Option<&str> {
    match grant.object.object_type {
        object_type if object_type.is_database_wide() => None,
        ObjectType::Schema => grant.object.name.as_deref(),
        _ => grant.object.schema.as_deref(),
    }
}

fn register_document_ownership(
    ownership: &mut OwnershipIndex,
    document: &PolicyDocument,
    expanded: &ExpandedManifest,
    desired: &RoleGraph,
) -> Result<(), CompositionError> {
    let label = document.label().to_string();

    for role in &expanded.roles {
        register_role_owner(ownership, &role.name, &label)?;
    }

    for retirement in &document.fragment.retirements {
        register_role_owner(ownership, &retirement.role, &label)?;
    }

    for schema in &document.fragment.scope.schemas {
        for facet in &schema.facets {
            register_schema_facet_owner(ownership, &schema.name, *facet, &label)?;
        }
    }

    // Absence keys claim ownership too: two fragments may not assert the same
    // key even with opposite ensure, and the index collision is what catches
    // a present-vs-absent split across fragments. One document may hold the
    // same key in both maps (disjoint privileges), so deduplicate first.
    let grant_keys: BTreeSet<&crate::model::GrantKey> = desired
        .grants
        .keys()
        .chain(desired.grant_absences.keys())
        .collect();
    for grant in grant_keys {
        register_grant_owner(ownership, grant, &label)?;
    }

    let default_privilege_keys: BTreeSet<&crate::model::DefaultPrivKey> = desired
        .default_privileges
        .keys()
        .chain(desired.default_privilege_absences.keys())
        .collect();
    for default_privilege in default_privilege_keys {
        register_default_privilege_owner(ownership, default_privilege, &label)?;
    }

    for membership in &desired.memberships {
        register_membership_owner(
            ownership,
            &MembershipKey {
                role: membership.role.clone(),
                member: membership.member.clone(),
            },
            &label,
        )?;
    }

    // An exclusive member list is an assertion about the whole role, so a
    // second document declaring members for the same role would silently
    // widen (or fight over) the asserted list. Non-exclusive stanzas may
    // still be split across documents; per-edge collisions are already
    // caught by `register_membership_owner`.
    for membership in &document.fragment.memberships {
        match ownership.membership_stanzas.get_mut(&membership.role) {
            None => {
                ownership.membership_stanzas.insert(
                    membership.role.clone(),
                    (label.clone(), membership.exclusive),
                );
            }
            Some((first, any_exclusive)) => {
                if *first != label && (*any_exclusive || membership.exclusive) {
                    return Err(CompositionError::ExclusiveMembershipSplit {
                        role: membership.role.clone(),
                        first: first.clone(),
                        second: label.clone(),
                    });
                }
                *any_exclusive = *any_exclusive || membership.exclusive;
            }
        }
    }

    Ok(())
}

fn register_role_owner(
    ownership: &mut OwnershipIndex,
    role: &str,
    owner: &str,
) -> Result<(), CompositionError> {
    if let Some(existing) = ownership.roles.insert(role.to_string(), owner.to_string()) {
        return Err(CompositionError::DuplicateManagedRole {
            role: role.to_string(),
            first: existing,
            second: owner.to_string(),
        });
    }

    Ok(())
}

fn register_schema_facet_owner(
    ownership: &mut OwnershipIndex,
    schema: &str,
    facet: SchemaBindingFacet,
    owner: &str,
) -> Result<(), CompositionError> {
    let key = SchemaFacetKey {
        schema: schema.to_string(),
        facet,
    };

    if let Some(existing) = ownership
        .schema_facets
        .insert(key.clone(), owner.to_string())
    {
        return Err(CompositionError::DuplicateManagedSchemaFacet {
            schema: schema.to_string(),
            facet: facet.to_string(),
            first: existing,
            second: owner.to_string(),
        });
    }

    Ok(())
}

fn register_grant_owner(
    ownership: &mut OwnershipIndex,
    key: &GrantKey,
    owner: &str,
) -> Result<(), CompositionError> {
    if let Some(existing) = ownership.grants.insert(key.clone(), owner.to_string()) {
        return Err(CompositionError::DuplicateManagedGrant {
            target: format_grant_key(key),
            first: existing,
            second: owner.to_string(),
        });
    }

    Ok(())
}

fn register_default_privilege_owner(
    ownership: &mut OwnershipIndex,
    key: &DefaultPrivKey,
    owner: &str,
) -> Result<(), CompositionError> {
    if let Some(existing) = ownership
        .default_privileges
        .insert(key.clone(), owner.to_string())
    {
        return Err(CompositionError::DuplicateManagedDefaultPrivilege {
            target: format_default_privilege_key(key),
            first: existing,
            second: owner.to_string(),
        });
    }

    Ok(())
}

fn register_membership_owner(
    ownership: &mut OwnershipIndex,
    key: &MembershipKey,
    owner: &str,
) -> Result<(), CompositionError> {
    if let Some(existing) = ownership.memberships.insert(key.clone(), owner.to_string()) {
        return Err(CompositionError::DuplicateManagedMembership {
            role: key.role.clone(),
            member: key.member.clone(),
            first: existing,
            second: owner.to_string(),
        });
    }

    Ok(())
}

fn format_grant_key(key: &GrantKey) -> String {
    let target = match (&key.schema, &key.name) {
        (Some(schema), Some(name)) => format!("{schema}.{name}"),
        (Some(schema), None) => schema.clone(),
        (None, Some(name)) => name.clone(),
        (None, None) => "<unnamed>".to_string(),
    };

    format!(
        "for role \"{}\" on {} \"{}\"",
        key.role, key.object_type, target
    )
}

fn format_default_privilege_key(key: &DefaultPrivKey) -> String {
    format!(
        "owner \"{}\" {} on {} to \"{}\"",
        key.owner, key.scope, key.on_type, key.grantee
    )
}

fn merge_document_manifest(
    manifest: &mut PolicyManifest,
    merged_schemas: &mut BTreeMap<String, SchemaBinding>,
    fragment: &PolicyFragment,
) {
    manifest.roles.extend(fragment.roles.clone());
    manifest.grants.extend(fragment.grants.clone());
    manifest
        .default_privileges
        .extend(fragment.default_privileges.clone());
    manifest.memberships.extend(fragment.memberships.clone());
    manifest.retirements.extend(fragment.retirements.clone());

    for schema in &fragment.schemas {
        let entry = merged_schemas
            .entry(schema.name.clone())
            .or_insert_with(|| SchemaBinding {
                name: schema.name.clone(),
                profiles: Vec::new(),
                role_pattern: None,
                owner: None,
            });

        if schema.owner.is_some() {
            entry.owner = schema.owner.clone();
        }

        if !schema.profiles.is_empty() {
            entry.profiles = schema.profiles.clone();
        }

        if !schema.profiles.is_empty() || schema.role_pattern.is_some() {
            entry.role_pattern = schema
                .role_pattern
                .clone()
                .or_else(|| fragment.role_pattern.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::Change;
    use crate::manifest::Privilege;
    use crate::ownership::{
        ManagedChangeError, ManagedChangeSurface, ManagedSchemaScope, OwnershipIndex,
        validate_changes_against_managed_surface,
    };

    fn bundle_with_editor_profile() -> PolicyBundle {
        let bundle = r#"
shared:
  profiles:
    editor:
      grants:
        - privileges: [USAGE]
          object: { type: schema }
sources:
  - file: platform.yaml
  - file: app.yaml
"#;
        parse_policy_bundle(bundle).expect("bundle should parse")
    }

    #[test]
    fn bundle_fragment_and_schema_patterns_preserve_precedence_when_merged() {
        let mut bundle = bundle_with_editor_profile();
        bundle.shared.role_pattern = Some("bundle_{schema}_{profile}".into());
        let documents: Vec<_> = [
            ("a", "", ""),
            ("b", "role_pattern: 'fragment_{schema}_{profile}'", ""),
            ("c", "role_pattern: 'fragment_{schema}_{profile}'", "    role_pattern: '{schema}-{profile}'"),
        ].into_iter().map(|(name, fragment_pattern, schema_pattern)| PolicyDocument {
            source: format!("{name}.yaml"),
            fragment: parse_policy_fragment(&format!("{fragment_pattern}\nscope:\n  schemas:\n    - name: {name}\n      facets: [bindings]\nschemas:\n  - name: {name}\n    profiles: [editor]\n{schema_pattern}\n")).unwrap(),
        }).collect();
        let composed = compose_bundle(&bundle, &documents).unwrap();
        let names: Vec<_> = composed
            .expanded
            .roles
            .iter()
            .map(|role| role.name.as_str())
            .collect();
        assert_eq!(names, ["bundle_a_editor", "fragment_b_editor", "c-editor"]);
        let yaml = serde_yaml::to_string(&composed.manifest).unwrap();
        let restored = expand_manifest(&crate::manifest::parse_manifest(&yaml).unwrap()).unwrap();
        assert_eq!(
            names,
            restored
                .roles
                .iter()
                .map(|role| role.name.as_str())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn compose_bundle_merges_schema_owner_and_bindings() {
        let bundle = bundle_with_editor_profile();
        let platform = PolicyDocument {
            source: "platform.yaml".to_string(),
            fragment: parse_policy_fragment(
                r#"
policy:
  name: platform
scope:
  roles: [app_owner]
  schemas:
    - name: inventory
      facets: [owner]
roles:
  - name: app_owner
    login: false
schemas:
  - name: inventory
    owner: app_owner
"#,
            )
            .expect("platform fragment should parse"),
        };
        let app = PolicyDocument {
            source: "app.yaml".to_string(),
            fragment: parse_policy_fragment(
                r#"
policy:
  name: app
scope:
  schemas:
    - name: inventory
      facets: [bindings]
schemas:
  - name: inventory
    profiles: [editor]
"#,
            )
            .expect("app fragment should parse"),
        };

        let composed = compose_bundle(&bundle, &[platform, app]).expect("bundle should compose");

        assert_eq!(composed.expanded.schemas.len(), 1);
        assert_eq!(
            composed.expanded.schemas[0].owner.as_deref(),
            Some("app_owner")
        );
        assert!(composed.desired.roles.contains_key("inventory-editor"));
        assert!(composed.ownership.roles.contains_key("inventory-editor"));
        assert_eq!(
            composed.managed_scope.schemas.get("inventory"),
            Some(&ManagedSchemaScope {
                owner: true,
                bindings: true
            })
        );
    }

    #[test]
    fn compose_bundle_rejects_role_outside_scope() {
        let bundle = PolicyBundle {
            scope_enforcement: ScopeEnforcement::default(),
            shared: SharedPolicy::default(),
            sources: vec![BundleSource {
                file: "app.yaml".to_string(),
            }],
        };
        let document = PolicyDocument {
            source: "app.yaml".to_string(),
            fragment: parse_policy_fragment(
                r#"
roles:
  - name: app
    login: true
"#,
            )
            .expect("fragment should parse"),
        };

        let error = compose_bundle(&bundle, &[document]).expect_err("scope validation should fail");
        assert!(matches!(
            error,
            CompositionError::RoleOutOfScope { role, .. } if role == "app"
        ));
    }

    #[test]
    fn compose_bundle_rejects_duplicate_generated_roles() {
        let bundle = PolicyBundle {
            scope_enforcement: ScopeEnforcement::default(),
            shared: SharedPolicy {
                profiles: BTreeMap::from([(
                    "viewer".to_string(),
                    Profile {
                        login: None,
                        inherit: None,
                        grants: vec![],
                        default_privileges: vec![],
                        config: BTreeMap::new(),
                    },
                )]),
                ..SharedPolicy::default()
            },
            sources: vec![
                BundleSource {
                    file: "a.yaml".to_string(),
                },
                BundleSource {
                    file: "b.yaml".to_string(),
                },
            ],
        };
        let first = PolicyDocument {
            source: "a.yaml".to_string(),
            fragment: parse_policy_fragment(
                r#"
policy:
  name: first
scope:
  schemas:
    - name: inventory
      facets: [bindings]
schemas:
  - name: inventory
    profiles: [viewer]
"#,
            )
            .expect("first fragment should parse"),
        };
        let second = PolicyDocument {
            source: "b.yaml".to_string(),
            fragment: parse_policy_fragment(
                r#"
policy:
  name: second
scope:
  roles: [inventory-viewer]
roles:
  - name: inventory-viewer
    login: true
"#,
            )
            .expect("second fragment should parse"),
        };

        let error =
            compose_bundle(&bundle, &[first, second]).expect_err("generated role should conflict");
        assert!(matches!(
            error,
            CompositionError::DuplicateManagedRole { role, .. } if role == "inventory-viewer"
        ));
    }

    #[test]
    fn compose_bundle_rejects_duplicate_grants() {
        let bundle = PolicyBundle {
            scope_enforcement: ScopeEnforcement::default(),
            shared: SharedPolicy::default(),
            sources: vec![
                BundleSource {
                    file: "a.yaml".to_string(),
                },
                BundleSource {
                    file: "b.yaml".to_string(),
                },
            ],
        };
        let first = PolicyDocument {
            source: "a.yaml".to_string(),
            fragment: parse_policy_fragment(
                r#"
policy:
  name: first
scope:
  roles: [app]
roles:
  - name: app
grants:
  - role: app
    privileges: [CONNECT]
    object: { type: database, name: appdb }
"#,
            )
            .expect("first fragment should parse"),
        };
        let second = PolicyDocument {
            source: "b.yaml".to_string(),
            fragment: parse_policy_fragment(
                r#"
policy:
  name: second
grants:
  - role: app
    privileges: [CREATE]
    object: { type: database, name: appdb }
"#,
            )
            .expect("second fragment should parse"),
        };

        let error =
            compose_bundle(&bundle, &[first, second]).expect_err("grant ownership should conflict");
        assert!(matches!(
            error,
            CompositionError::DuplicateManagedGrant { first, second, .. }
                if first == "first" && second == "second"
        ));
    }

    #[test]
    fn register_default_privilege_owner_rejects_duplicates() {
        let mut ownership = OwnershipIndex::default();
        let key = DefaultPrivKey {
            owner: "app_owner".to_string(),
            scope: crate::model::DefaultPrivilegeScope::Schema {
                schema: "inventory".to_string(),
            },
            on_type: ObjectType::Table,
            grantee: "app".into(),
        };

        register_default_privilege_owner(&mut ownership, &key, "first")
            .expect("first owner should register");
        let error = register_default_privilege_owner(&mut ownership, &key, "second")
            .expect_err("default privilege ownership should conflict");
        assert!(matches!(
            error,
            CompositionError::DuplicateManagedDefaultPrivilege { first, second, .. }
                if first == "first" && second == "second"
        ));
    }

    #[test]
    fn compose_bundle_rejects_split_exclusive_membership() {
        let bundle = PolicyBundle {
            scope_enforcement: ScopeEnforcement::default(),
            shared: SharedPolicy::default(),
            sources: vec![
                BundleSource {
                    file: "a.yaml".to_string(),
                },
                BundleSource {
                    file: "b.yaml".to_string(),
                },
            ],
        };
        let first = PolicyDocument {
            source: "a.yaml".to_string(),
            fragment: parse_policy_fragment(
                r#"
policy:
  name: first
memberships:
  - role: pg_read_all_data
    exclusive: true
    members:
      - name: auditor
"#,
            )
            .expect("first fragment should parse"),
        };
        let second = PolicyDocument {
            source: "b.yaml".to_string(),
            fragment: parse_policy_fragment(
                r#"
policy:
  name: second
memberships:
  - role: pg_read_all_data
    members:
      - name: analyst_service
"#,
            )
            .expect("second fragment should parse"),
        };

        let error = compose_bundle(&bundle, &[first, second])
            .expect_err("split exclusive membership should conflict");
        assert!(matches!(
            error,
            CompositionError::ExclusiveMembershipSplit { role, .. }
                if role == "pg_read_all_data"
        ));
    }

    #[test]
    fn compose_bundle_accepts_non_exclusive_membership_split() {
        let bundle = PolicyBundle {
            scope_enforcement: ScopeEnforcement::default(),
            shared: SharedPolicy::default(),
            sources: vec![
                BundleSource {
                    file: "a.yaml".to_string(),
                },
                BundleSource {
                    file: "b.yaml".to_string(),
                },
            ],
        };
        let first = PolicyDocument {
            source: "a.yaml".to_string(),
            fragment: parse_policy_fragment(
                r#"
policy:
  name: first
memberships:
  - role: pg_read_all_data
    members:
      - name: auditor
"#,
            )
            .expect("first fragment should parse"),
        };
        let second = PolicyDocument {
            source: "b.yaml".to_string(),
            fragment: parse_policy_fragment(
                r#"
policy:
  name: second
memberships:
  - role: pg_read_all_data
    members:
      - name: analyst_service
"#,
            )
            .expect("second fragment should parse"),
        };

        compose_bundle(&bundle, &[first, second])
            .expect("disjoint non-exclusive stanzas should compose");
    }

    #[test]
    fn compose_bundle_rejects_duplicate_membership_selectors() {
        let bundle = PolicyBundle {
            scope_enforcement: ScopeEnforcement::default(),
            shared: SharedPolicy::default(),
            sources: vec![
                BundleSource {
                    file: "a.yaml".to_string(),
                },
                BundleSource {
                    file: "b.yaml".to_string(),
                },
            ],
        };
        let first = PolicyDocument {
            source: "a.yaml".to_string(),
            fragment: parse_policy_fragment(
                r#"
policy:
  name: first
memberships:
  - role: editor
    members:
      - name: app
"#,
            )
            .expect("first fragment should parse"),
        };
        let second = PolicyDocument {
            source: "b.yaml".to_string(),
            fragment: parse_policy_fragment(
                r#"
policy:
  name: second
memberships:
  - role: editor
    members:
      - name: app
        admin: true
"#,
            )
            .expect("second fragment should parse"),
        };

        let error = compose_bundle(&bundle, &[first, second])
            .expect_err("membership ownership should conflict");
        assert!(matches!(
            error,
            CompositionError::DuplicateManagedMembership { role, member, .. }
                if role == "editor" && member == "app"
        ));
    }

    #[test]
    fn managed_surface_allows_revoke_of_removed_database_grant_for_managed_role() {
        let surface = ManagedChangeSurface {
            roles: BTreeSet::from(["app".to_string()]),
            ..ManagedChangeSurface::default()
        };

        let result = validate_changes_against_managed_surface(
            &[Change::Revoke {
                grantor: None,
                role: "app".into(),
                privileges: BTreeSet::from([Privilege::Connect]),
                object_type: ObjectType::Database,
                schema: None,
                name: Some("appdb".to_string()),
            }],
            &surface,
        );

        assert!(result.is_ok(), "managed role should own database revokes");
    }

    #[test]
    fn managed_surface_rejects_unmanaged_membership_removal() {
        let surface = ManagedChangeSurface::default();

        let error = validate_changes_against_managed_surface(
            &[Change::RemoveMember {
                grantor: None,
                role: "editor".to_string(),
                member: "app".to_string(),
            }],
            &surface,
        )
        .expect_err("unmanaged membership removal should be rejected");

        assert!(matches!(
            error,
            ManagedChangeError::OutOfScope { change } if change.contains("remove membership")
        ));
    }

    #[test]
    fn schema_scope_facet_display_matches_yaml_values() {
        assert_eq!(SchemaBindingFacet::Owner.to_string(), "owner");
        assert_eq!(SchemaBindingFacet::Bindings.to_string(), "bindings");
        assert_eq!(Privilege::Usage.to_string(), "USAGE");
    }

    // -----------------------------------------------------------------------
    // Global default privileges and absence assertions across fragments
    // -----------------------------------------------------------------------

    fn single_source_bundle(file: &str) -> PolicyBundle {
        PolicyBundle {
            scope_enforcement: ScopeEnforcement::default(),
            shared: SharedPolicy::default(),
            sources: vec![BundleSource {
                file: file.to_string(),
            }],
        }
    }

    fn document(source: &str, yaml: &str) -> PolicyDocument {
        PolicyDocument {
            source: source.to_string(),
            fragment: parse_policy_fragment(yaml).expect("fragment should parse"),
        }
    }

    #[test]
    fn global_default_privileges_require_owning_the_owner_role() {
        let owned = document(
            "api.yaml",
            r#"
scope:
  roles: [api_owner]
roles:
  - name: api_owner
default_privileges:
  - owner: api_owner
    scope: { type: global }
    grant:
      - role: PUBLIC
        ensure: absent
        privileges: [EXECUTE]
        on_type: function
"#,
        );
        compose_bundle(&single_source_bundle("api.yaml"), &[owned])
            .expect("owning the role should allow managing its global defaults");

        // A global default reaches every schema in the database, so a document
        // that does not own the role must not declare one.
        let unowned = document(
            "api.yaml",
            r#"
scope:
  roles: [someone_else]
default_privileges:
  - owner: api_owner
    scope: { type: global }
    grant:
      - role: PUBLIC
        ensure: absent
        privileges: [EXECUTE]
        on_type: function
"#,
        );
        let error = compose_bundle(&single_source_bundle("api.yaml"), &[unowned])
            .expect_err("scope validation should fail");
        assert!(matches!(
            error,
            CompositionError::GlobalDefaultPrivilegeOutOfScope { owner, .. } if owner == "api_owner"
        ));
    }

    #[test]
    fn fragments_may_grant_to_roles_declared_in_another_fragment() {
        let bundle = PolicyBundle {
            scope_enforcement: ScopeEnforcement::default(),
            shared: SharedPolicy::default(),
            sources: vec![
                BundleSource {
                    file: "a.yaml".to_string(),
                },
                BundleSource {
                    file: "b.yaml".to_string(),
                },
            ],
        };
        let declares = document(
            "a.yaml",
            r#"
policy:
  name: identities
scope:
  roles: [reporting]
roles:
  - name: reporting
"#,
        );
        let grants = document(
            "b.yaml",
            r#"
policy:
  name: analytics
scope:
  schemas:
    - name: analytics
      facets: [bindings]
grants:
  - role: reporting
    privileges: [USAGE]
    object: { type: schema, name: analytics }
"#,
        );
        compose_bundle(&bundle, &[declares, grants])
            .expect("a role declared in a sibling fragment is a declared grantee");
    }

    #[test]
    fn compose_bundle_rejects_grantees_no_fragment_declares() {
        let fragment = document(
            "api.yaml",
            r#"
policy:
  name: api
scope:
  schemas:
    - name: api
      facets: [bindings]
grants:
  - role: reporting
    privileges: [USAGE]
    object: { type: schema, name: api }
"#,
        );
        let error = compose_bundle(&single_source_bundle("api.yaml"), &[fragment])
            .expect_err("an undeclared grantee should be rejected");
        assert!(matches!(
            error,
            CompositionError::InvalidComposedManifest(ManifestError::UndeclaredGrantee { role, .. })
                if role == "reporting"
        ));
    }

    #[test]
    fn two_fragments_may_not_split_one_assertion_into_present_and_absent() {
        let bundle = PolicyBundle {
            scope_enforcement: ScopeEnforcement::default(),
            shared: SharedPolicy::default(),
            sources: vec![
                BundleSource {
                    file: "a.yaml".to_string(),
                },
                BundleSource {
                    file: "b.yaml".to_string(),
                },
            ],
        };
        let present = document(
            "a.yaml",
            r#"
policy:
  name: a
scope:
  schemas:
    - name: api
      facets: [bindings]
grants:
  - role: PUBLIC
    privileges: [EXECUTE]
    object: { type: function, schema: api, name: "f()" }
"#,
        );
        let absent = document(
            "b.yaml",
            r#"
policy:
  name: b
scope:
  schemas:
    - name: api
      facets: [bindings]
grants:
  - role: PUBLIC
    ensure: absent
    privileges: [EXECUTE]
    object: { type: function, schema: api, name: "f()" }
"#,
        );

        // Managing a schema's grants requires its `bindings` facet, and one
        // facet has exactly one owner, so the split is caught before the
        // grant keys are even compared.
        let error = compose_bundle(&bundle, &[present, absent])
            .expect_err("the same key claimed twice must fail");
        assert!(
            matches!(
                error,
                CompositionError::DuplicateManagedSchemaFacet { ref schema, .. } if schema == "api"
            ),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn one_fragment_may_not_split_an_assertion_into_present_and_absent() {
        let document = document(
            "api.yaml",
            r#"
scope:
  schemas:
    - name: api
      facets: [bindings]
grants:
  - role: PUBLIC
    privileges: [EXECUTE]
    object: { type: function, schema: api, name: "f()" }
  - role: PUBLIC
    ensure: absent
    privileges: [EXECUTE]
    object: { type: function, schema: api, name: "f()" }
"#,
        );

        let error = compose_bundle(&single_source_bundle("api.yaml"), &[document])
            .expect_err("conflicting ensure must fail");
        assert!(
            matches!(
                error,
                CompositionError::InvalidDocument {
                    error: ManifestError::ConflictingGrantEnsure { .. },
                    ..
                }
            ),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn managed_surface_allows_global_defaults_only_for_owned_owners() {
        let mut surface = ManagedChangeSurface {
            roles: BTreeSet::from(["api_owner".to_string()]),
            ..ManagedChangeSurface::default()
        };

        let change_for = |owner: &str| Change::RevokeDefaultPrivilege {
            owner: owner.to_string(),
            scope: crate::model::DefaultPrivilegeScope::Global,
            on_type: ObjectType::Function,
            grantee: crate::model::Grantee::Public,
            privileges: BTreeSet::from([Privilege::Execute]),
        };

        validate_changes_against_managed_surface(&[change_for("api_owner")], &surface)
            .expect("owned owner is in scope");

        let error = validate_changes_against_managed_surface(&[change_for("stranger")], &surface)
            .expect_err("unowned owner is out of scope");
        assert!(matches!(error, ManagedChangeError::OutOfScope { .. }));

        // An explicitly claimed key is allowed regardless of role ownership.
        surface
            .explicit_default_privileges
            .insert(crate::model::DefaultPrivKey {
                owner: "stranger".to_string(),
                scope: crate::model::DefaultPrivilegeScope::Global,
                on_type: ObjectType::Function,
                grantee: crate::model::Grantee::Public,
            });
        validate_changes_against_managed_surface(&[change_for("stranger")], &surface)
            .expect("explicit claim is in scope");
    }

    // -----------------------------------------------------------------------
    // Scope enforcement
    // -----------------------------------------------------------------------

    const PLATFORM: &str = r#"
policy: { name: platform }
scope: { roles: [platform_admin] }
roles: [{ name: platform_admin, createrole: true }]
"#;

    /// Compose `platform` with one team fragment, in both modes. Returns the
    /// violations `warn` reports, having checked that `strict` fails with
    /// exactly those.
    fn team_violations(team: &str) -> Vec<ScopeViolation> {
        let documents = [
            document("platform.yaml", PLATFORM),
            document("team.yaml", &format!("policy: {{ name: team }}\n{team}")),
        ];
        let mut bundle = single_source_bundle("platform.yaml");
        assert_eq!(bundle.scope_enforcement, ScopeEnforcement::Warn);
        let violations = compose_bundle(&bundle, &documents)
            .expect("warn mode composes")
            .scope_violations;

        bundle.scope_enforcement = ScopeEnforcement::Strict;
        match compose_bundle(&bundle, &documents) {
            Ok(composed) => {
                assert!(violations.is_empty(), "strict accepted {violations:?}");
                assert!(composed.scope_violations.is_empty());
            }
            Err(CompositionError::ScopeViolations(strict)) => assert_eq!(strict, violations),
            Err(error) => panic!("unexpected error: {error}"),
        }
        violations
    }

    #[test]
    fn memberships_need_the_granted_role() {
        let outside = |role: &str| ScopeViolation::MembershipOutOfScope {
            document: "team".to_string(),
            role: role.to_string(),
        };
        assert_eq!(
            team_violations(
                r#"
scope: { roles: [team_app] }
roles: [{ name: team_app, login: true }]
memberships:
  - role: platform_admin
    members: [{ name: team_app, admin: true }]
  - role: pg_read_all_data
    exclusive: true
    members: [{ name: team_app }]
"#
            ),
            [outside("pg_read_all_data"), outside("platform_admin")]
        );

        // A document decides who joins its own roles, including predefined
        // roles it claims, whoever owns the member.
        assert_eq!(
            team_violations(
                r#"
scope: { roles: [team_app, pg_monitor] }
roles: [{ name: team_app }]
memberships:
  - role: team_app
    members: [{ name: platform_admin }]
  - role: pg_monitor
    members: [{ name: team_app }]
"#
            ),
            []
        );
    }

    #[test]
    fn database_grants_need_the_grantee_or_the_database() {
        for ensure in ["present", "absent"] {
            let grants = format!(
                r#"
roles: [{{ name: team_app }}]
grants:
  - role: team_app
    ensure: {ensure}
    privileges: [CONNECT]
    object: {{ type: database, name: appdb }}
  - role: platform_admin
    ensure: {ensure}
    privileges: [CONNECT]
    object: {{ type: database, name: appdb }}
  - role: PUBLIC
    ensure: {ensure}
    privileges: [CONNECT]
    object: {{ type: database, name: appdb }}
"#
            );
            assert_eq!(
                team_violations(&format!("scope: {{ roles: [team_app] }}{grants}")),
                [
                    ScopeViolation::PublicDatabaseGrantOutOfScope {
                        document: "team".to_string(),
                        database: "appdb".to_string(),
                    },
                    ScopeViolation::DatabaseGrantOutOfScope {
                        document: "team".to_string(),
                        database: "appdb".to_string(),
                        grantee: "platform_admin".to_string(),
                    },
                ]
            );
            assert_eq!(
                team_violations(&format!(
                    "scope: {{ roles: [team_app], databases: [appdb] }}{grants}"
                )),
                []
            );
            // Claiming one database gives nothing on another.
            assert_eq!(
                team_violations(&format!(
                    "scope: {{ roles: [team_app], databases: [other] }}{grants}"
                ))
                .len(),
                2
            );
        }
    }

    #[test]
    fn foreign_server_grants_need_the_grantee_or_a_database() {
        for (object_type, name) in [
            (ObjectType::ForeignServer, "foreign_server"),
            (ObjectType::ForeignDataWrapper, "foreign_data_wrapper"),
        ] {
            let grant = |role: &str| {
                format!(
                    "  - {{ role: {role}, privileges: [USAGE], object: {{ type: {name}, name: remote }} }}\n"
                )
            };
            let rules = format!(
                "roles: [{{ name: team_app }}]\ngrants:\n{}{}{}",
                grant("team_app"),
                grant("platform_admin"),
                grant("PUBLIC")
            );
            let outside = |grantee: &str| ScopeViolation::ForeignGrantOutOfScope {
                document: "team".to_string(),
                object_type,
                name: "remote".to_string(),
                grantee: grantee.to_string(),
            };
            assert_eq!(
                team_violations(&format!("scope: {{ roles: [team_app] }}\n{rules}")),
                [outside("PUBLIC"), outside("platform_admin")]
            );
            assert_eq!(
                team_violations(&format!(
                    "scope: {{ roles: [team_app], databases: [appdb] }}\n{rules}"
                )),
                []
            );
        }
    }

    #[test]
    fn listing_public_as_a_role_owns_nothing() {
        for object in [
            "{ type: foreign_server, name: remote }",
            "{ type: foreign_data_wrapper, name: remote }",
        ] {
            let violations = team_violations(&format!(
                "scope: {{ roles: [PUBLIC] }}\ngrants:\n  - {{ role: PUBLIC, privileges: [USAGE], object: {object} }}\n"
            ));
            assert!(
                matches!(
                    &violations[..],
                    [ScopeViolation::ForeignGrantOutOfScope { grantee, .. }] if grantee == "PUBLIC"
                ),
                "{violations:?}"
            );
        }
    }

    #[test]
    fn a_database_claim_covers_foreign_servers_of_that_database_only() {
        let compose = |enforcement: &str| {
            let bundle = parse_policy_bundle(&format!(
                "scope_enforcement: {enforcement}\nsources: [{{ file: team.yaml }}]\n"
            ))
            .unwrap();
            let team = document(
                "team.yaml",
                r#"
policy: { name: team }
scope: { roles: [team_app], databases: [appdb] }
roles: [{ name: team_app }]
grants:
  - { role: team_app, privileges: [USAGE], object: { type: foreign_server, name: own } }
  - { role: PUBLIC, privileges: [USAGE], object: { type: foreign_server, name: shared } }
"#,
            );
            compose_bundle(&bundle, &[team]).unwrap()
        };
        let expected = [ScopeViolation::ForeignGrantInUnclaimedDatabase {
            document: "team".to_string(),
            connected: "otherdb".to_string(),
            object_type: ObjectType::ForeignServer,
            name: "shared".to_string(),
            grantee: "PUBLIC".to_string(),
        }];

        let warned = compose("warn");
        assert!(warned.depends_on_connected_database());
        assert_eq!(warned.check_connected_database("appdb").unwrap(), []);
        assert_eq!(
            warned.check_connected_database("otherdb").unwrap(),
            expected
        );

        let strict = compose("strict");
        assert_eq!(strict.check_connected_database("appdb").unwrap(), []);
        assert!(matches!(
            strict.check_connected_database("otherdb"),
            Err(CompositionError::ScopeViolations(violations)) if violations == expected
        ));
    }

    #[test]
    fn listing_another_documents_role_is_a_violation() {
        // Without the claim check, listing the role would authorize both
        // rules below.
        assert_eq!(
            team_violations(
                r#"
scope: { roles: [team_app, platform_admin] }
roles: [{ name: team_app }]
memberships:
  - role: platform_admin
    members: [{ name: team_app }]
default_privileges:
  - owner: platform_admin
    scope: { type: global }
    grant: [{ role: team_app, privileges: [SELECT], on_type: table }]
"#
            ),
            [ScopeViolation::SharedRoleClaim {
                role: "platform_admin".to_string(),
                first: "platform".to_string(),
                second: "team".to_string(),
            }]
        );
    }

    #[test]
    fn roles_listed_but_not_defined_are_reserved_not_managed() {
        let composed = compose_bundle(
            &single_source_bundle("a.yaml"),
            &[document("a.yaml", "scope: { roles: [reserved] }")],
        )
        .unwrap();
        assert!(!composed.managed_scope.roles.contains("reserved"));
        assert!(!composed.managed_change_surface.roles.contains("reserved"));
    }

    #[test]
    fn generated_roles_belong_to_the_document_that_binds_them() {
        let mut bundle = bundle_with_editor_profile();
        bundle.scope_enforcement = ScopeEnforcement::Strict;
        let app = document(
            "app.yaml",
            r#"
scope: { schemas: [{ name: inventory, facets: [bindings] }] }
schemas: [{ name: inventory, profiles: [editor] }]
memberships:
  - role: inventory-editor
    members: [{ name: someone }]
grants:
  - role: inventory-editor
    privileges: [CONNECT]
    object: { type: database, name: appdb }
"#,
        );
        compose_bundle(&bundle, std::slice::from_ref(&app)).expect("the document owns the role");

        let squatter = document("squatter.yaml", "scope: { roles: [inventory-editor] }");
        for documents in [[app.clone(), squatter.clone()], [squatter, app]] {
            assert!(matches!(
                compose_bundle(&bundle, &documents),
                Err(CompositionError::ScopeViolations(violations))
                    if matches!(&violations[..], [ScopeViolation::SharedRoleClaim { role, .. }] if role == "inventory-editor")
            ));
        }
    }

    #[test]
    fn a_database_has_one_claimant_in_either_mode() {
        let claims = |source| document(source, "scope: { databases: [appdb] }");
        let error = compose_bundle(
            &single_source_bundle("a.yaml"),
            &[claims("a.yaml"), claims("b.yaml")],
        )
        .expect_err("two claims collide");
        assert!(matches!(
            error,
            CompositionError::DuplicateManagedDatabase { database, first, second }
                if database == "appdb" && first == "a.yaml" && second == "b.yaml"
        ));
    }

    #[test]
    fn default_owner_needs_one_document_to_hold_the_owner_facet() {
        let mut bundle = bundle_with_editor_profile();
        bundle.shared.default_owner = Some("app_owner".to_string());
        let app = document(
            "app.yaml",
            r#"
scope: { schemas: [{ name: inventory, facets: [bindings] }] }
schemas: [{ name: inventory, profiles: [editor] }]
"#,
        );
        let owner = document(
            "platform.yaml",
            r#"
scope: { schemas: [{ name: inventory, facets: [owner] }] }
schemas: [{ name: inventory }]
"#,
        );

        let composed = compose_bundle(&bundle, &[app.clone(), owner])
            .expect("the owner facet is held by another document");
        assert_eq!(
            composed.expanded.schemas[0].owner.as_deref(),
            Some("app_owner")
        );
        assert!(matches!(
            compose_bundle(&bundle, &[app]),
            Err(CompositionError::DefaultOwnerUnclaimed { schema, owner })
                if schema == "inventory" && owner == "app_owner"
        ));
    }

    #[test]
    fn a_grant_without_a_schema_does_not_escape_scope() {
        for (privilege, object) in [
            ("SELECT", "{ type: table, name: customers }"),
            ("SELECT", "{ type: table, name: '*' }"),
            ("EXECUTE", "{ type: function, name: 'f()' }"),
            ("CREATE", "{ type: schema }"),
        ] {
            let fragment = document(
                "billing.yaml",
                &format!(
                    r#"
scope: {{ roles: [billing_api], schemas: [{{ name: billing, facets: [bindings] }}] }}
roles: [{{ name: billing_api }}]
grants: [{{ role: billing_api, privileges: [{privilege}], object: {object} }}]
"#
                ),
            );
            let error = compose_bundle(&single_source_bundle("billing.yaml"), &[fragment])
                .expect_err("the grant names no schema");
            assert!(
                matches!(
                    error,
                    CompositionError::InvalidDocument {
                        error: ManifestError::IncompleteGrantTarget { .. },
                        ..
                    }
                ),
                "unexpected error: {error}"
            );
        }
    }
}
