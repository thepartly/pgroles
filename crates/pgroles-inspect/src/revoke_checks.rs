//! Object revokes that would fail or affect grants outside the plan.

use std::collections::{BTreeMap, BTreeSet};

use pgroles_core::diff::Change;
use pgroles_core::manifest::{ObjectType, Privilege};
use sqlx::PgPool;

use crate::preflight::AuthorityIssue;

/// Revokes that run as a grantor who can't look up the object, for want of
/// `USAGE` on its schema.
pub(crate) async fn grantors_without_schema_usage(
    pool: &PgPool,
    changes: &[Change],
) -> Result<Vec<AuthorityIssue>, sqlx::Error> {
    let needed: BTreeSet<(&str, &str)> = changes
        .iter()
        .filter_map(|change| match change {
            Change::Revoke {
                grantor: Some(grantor),
                schema: Some(schema),
                ..
            } => Some((grantor.as_str(), schema.as_str())),
            _ => None,
        })
        .collect();
    if needed.is_empty() {
        return Ok(Vec::new());
    }
    // What the plan gives before its first revoke. `None` stands for PUBLIC.
    let given: Vec<(Option<&str>, &str)> = changes
        .iter()
        .filter_map(|change| match change {
            Change::Grant {
                role,
                privileges,
                object_type: ObjectType::Schema,
                name: Some(schema),
                ..
            } if privileges.contains(&Privilege::Usage) => {
                Some(((!role.is_public()).then(|| role.as_str()), schema.as_str()))
            }
            Change::EnsureSchemaOwnerPrivileges {
                name,
                owner,
                privileges,
            } if privileges.contains(&Privilege::Usage) => {
                Some((Some(owner.as_str()), name.as_str()))
            }
            Change::AlterSchemaOwner { name, owner } => Some((Some(owner.as_str()), name.as_str())),
            _ => None,
        })
        .collect();
    let (grantors, schemas): (Vec<&str>, Vec<&str>) = needed.into_iter().unzip();
    let (given_to, given_on): (Vec<Option<&str>>, Vec<&str>) = given.into_iter().unzip();
    let missing: Vec<(String, String)> = sqlx::query_as(
        "SELECT g.rolname::text, n.nspname::text \
         FROM unnest($1::text[], $2::text[]) AS needed(grantor, schema) \
         JOIN pg_roles g ON g.rolname = needed.grantor \
         JOIN pg_namespace n ON n.nspname = needed.schema \
         WHERE NOT has_schema_privilege(g.oid, n.oid, 'USAGE') \
           AND NOT EXISTS ( \
               SELECT FROM unnest($3::text[], $4::text[]) AS given(role, schema) \
               LEFT JOIN pg_roles r ON r.rolname = given.role \
               WHERE given.schema = needed.schema \
                 AND (given.role IS NULL OR pg_has_role(g.oid, r.oid, 'USAGE')) \
           ) \
         ORDER BY 1, 2",
    )
    .bind(&grantors)
    .bind(&schemas)
    .bind(&given_to)
    .bind(&given_on)
    .fetch_all(pool)
    .await?;
    Ok(missing
        .into_iter()
        .map(|(grantor, schema)| AuthorityIssue::GrantorLacksSchemaUsage { grantor, schema })
        .collect())
}

/// PostgreSQL also revokes matching explicit column grants when revoking
/// relation privileges, even with RESTRICT. Check the exact ACL entries:
/// another grantor's column privilege survives. Return one example column
/// per conflict rather than trusting the truncated inspection diagnostics.
pub(crate) async fn column_grant_overlaps(
    pool: &PgPool,
    changes: &[Change],
) -> Result<Vec<AuthorityIssue>, sqlx::Error> {
    let mut schemas = Vec::new();
    let mut relations = Vec::new();
    let mut grantees = Vec::new();
    let mut grantors = Vec::new();
    let mut revoked = Vec::new();
    for change in changes {
        let Change::Revoke {
            role,
            privileges,
            object_type:
                ObjectType::Table
                | ObjectType::View
                | ObjectType::MaterializedView
                | ObjectType::ForeignTable,
            schema: Some(schema),
            name: Some(name),
            grantor,
        } = change
        else {
            continue;
        };
        for privilege in privileges {
            if matches!(
                privilege,
                Privilege::Select | Privilege::Insert | Privilege::Update | Privilege::References
            ) {
                schemas.push(schema.as_str());
                relations.push(name.as_str());
                grantees.push((!role.is_public()).then(|| role.as_str()));
                grantors.push(grantor.as_deref());
                revoked.push(privilege.to_string());
            }
        }
    }
    if revoked.is_empty() {
        return Ok(Vec::new());
    }

    let conflicts = sqlx::query_as(
        r#"
        SELECT r.schema_name, r.relation_name, coalesce(r.grantee, 'PUBLIC'),
               pg_get_userbyid(acl.grantor)::text, r.privilege, min(a.attname::text)
        FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[])
          AS r(schema_name, relation_name, grantee, grantor, privilege)
        JOIN pg_namespace n ON n.nspname = r.schema_name
        JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = r.relation_name
        JOIN pg_attribute a ON a.attrelid = c.oid AND NOT a.attisdropped AND a.attacl IS NOT NULL
        CROSS JOIN LATERAL aclexplode(a.attacl) acl
        WHERE acl.privilege_type = r.privilege
          AND ((acl.grantee = 0 AND r.grantee IS NULL)
               OR (acl.grantee <> 0 AND pg_get_userbyid(acl.grantee)::text = r.grantee))
          AND pg_get_userbyid(acl.grantor)::text = coalesce(r.grantor, pg_get_userbyid(c.relowner)::text)
        GROUP BY 1, 2, 3, 4, 5
        ORDER BY 1, 2, 3, 4, 5
        "#,
    )
    .bind(schemas)
    .bind(relations)
    .bind(grantees)
    .bind(grantors)
    .bind(revoked)
    .fetch_all(pool)
    .await?;

    Ok(conflicts
        .into_iter()
        .map(|(schema, relation, grantee, grantor, privilege, column)| {
            AuthorityIssue::ColumnGrantOverlap {
                schema,
                relation,
                grantee,
                grantor,
                privilege,
                column,
            }
        })
        .collect())
}

#[derive(sqlx::FromRow)]
struct AclEntryRow {
    object_type: String,
    schema_name: Option<String>,
    object_name: String,
    owner: String,
    grantor: String,
    /// `None` is `PUBLIC`.
    grantee: Option<String>,
    privilege: String,
    grantable: bool,
}

fn type_label(object_type: ObjectType) -> String {
    object_type.to_string()
}

type Target = (String, Option<String>, String);
/// Who loses a privilege, and who granted it. `None` is `PUBLIC`, or a revoke
/// that names no grantor.
type Lost<'a> = (Option<&'a str>, Option<&'a str>);

/// Revokes from a role that has passed the privilege on to someone who keeps
/// it. PostgreSQL refuses those without `CASCADE`, which pgroles never uses, as
/// it would take access away that the plan doesn't show.
pub(crate) async fn revokes_with_dependents(
    pool: &PgPool,
    changes: &[Change],
) -> Result<Vec<AuthorityIssue>, sqlx::Error> {
    // Per object and privilege: who loses it, and from which grantor.
    let mut revoked: BTreeMap<(Target, String), BTreeSet<Lost>> = BTreeMap::new();
    let mut roles: BTreeSet<&str> = BTreeSet::new();
    for change in changes {
        let Change::Revoke {
            role,
            privileges,
            object_type,
            schema,
            name: Some(name),
            grantor,
        } = change
        else {
            continue;
        };
        let grantee = (!role.is_public()).then(|| role.as_str());
        roles.extend(grantee);
        let target = (type_label(*object_type), schema.clone(), name.clone());
        for privilege in privileges {
            revoked
                .entry((target.clone(), privilege.to_string()))
                .or_default()
                .insert((grantee, grantor.as_deref()));
        }
    }
    if roles.is_empty() {
        return Ok(Vec::new());
    }
    let roles: Vec<&str> = roles.into_iter().collect();
    // Only objects on which one of these roles gave something to others.
    let rows: Vec<AclEntryRow> = sqlx::query_as(
        "WITH objects AS ( \
             SELECT CASE c.relkind WHEN 'v' THEN $2 WHEN 'm' THEN $3 WHEN 'S' THEN $4 \
                                    WHEN 'f' THEN $10 ELSE $1 END \
                        AS object_type, \
                    n.nspname::text AS schema_name, c.relname::text AS object_name, \
                    c.relowner AS owner, c.relacl AS acl \
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f') \
             UNION ALL \
             SELECT $5, n.nspname::text, \
                    p.proname || '(' || pg_catalog.oidvectortypes(p.proargtypes) || ')', \
                    p.proowner, p.proacl \
             FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
             UNION ALL \
             SELECT $6, n.nspname::text, t.typname::text, t.typowner, t.typacl \
             FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace \
             UNION ALL \
             SELECT $7, NULL, nspname::text, nspowner, nspacl FROM pg_namespace \
             UNION ALL \
             SELECT $8, NULL, datname::text, datdba, datacl FROM pg_database \
             WHERE datname = current_database() \
             UNION ALL \
             SELECT $11, NULL, srvname::text, srvowner, srvacl FROM pg_foreign_server \
             UNION ALL \
             SELECT $12, NULL, fdwname::text, fdwowner, fdwacl FROM pg_foreign_data_wrapper \
         ) \
         SELECT o.object_type, o.schema_name, o.object_name, \
                pg_get_userbyid(o.owner)::text AS owner, \
                pg_get_userbyid(x.grantor)::text AS grantor, \
                CASE WHEN x.grantee <> 0 THEN pg_get_userbyid(x.grantee)::text END AS grantee, \
                x.privilege_type::text AS privilege, x.is_grantable AS grantable \
         FROM objects o CROSS JOIN LATERAL aclexplode(o.acl) x \
         WHERE EXISTS ( \
             SELECT FROM aclexplode(o.acl) given JOIN pg_roles r ON r.oid = given.grantor \
             WHERE given.grantor <> o.owner AND r.rolname = ANY($9)) \
         ORDER BY 1, 2, 3, 7, 5, 6",
    )
    .bind(type_label(ObjectType::Table))
    .bind(type_label(ObjectType::View))
    .bind(type_label(ObjectType::MaterializedView))
    .bind(type_label(ObjectType::Sequence))
    .bind(type_label(ObjectType::Function))
    .bind(type_label(ObjectType::Type))
    .bind(type_label(ObjectType::Schema))
    .bind(type_label(ObjectType::Database))
    .bind(&roles)
    .bind(type_label(ObjectType::ForeignTable))
    .bind(type_label(ObjectType::ForeignServer))
    .bind(type_label(ObjectType::ForeignDataWrapper))
    .fetch_all(pool)
    .await?;

    let mut entries: BTreeMap<(Target, String), Vec<AclEntryRow>> = BTreeMap::new();
    for row in rows {
        let target = (
            row.object_type.clone(),
            row.schema_name.clone(),
            row.object_name.clone(),
        );
        entries
            .entry((target, row.privilege.clone()))
            .or_default()
            .push(row);
    }
    let mut issues = BTreeMap::new();
    for (key, revoked) in &revoked {
        let Some(entries) = entries.get(key) else {
            continue;
        };
        // A revoke that names no grantor acts as the owner.
        let is_kept = |entry: &AclEntryRow| {
            !revoked.iter().any(|(grantee, grantor)| {
                *grantee == entry.grantee.as_deref()
                    && grantor.unwrap_or(&entry.owner) == entry.grantor
            })
        };
        for (grantee, _) in revoked {
            let Some(role) = *grantee else { continue };
            let still_grants = entries.iter().any(|entry| {
                entry.owner == role
                    || (entry.grantee.as_deref() == Some(role) && entry.grantable && is_kept(entry))
            });
            if still_grants {
                continue;
            }
            for entry in entries.iter().filter(|e| e.grantor == role && is_kept(e)) {
                let (object_type, schema, name) = key.0.clone();
                let grantee = entry.grantee.clone();
                issues
                    .entry((role, key.0.clone(), grantee.clone()))
                    .or_insert_with(|| AuthorityIssue::DependentGrant {
                        role: role.to_string(),
                        object_type,
                        schema,
                        name,
                        grantee: grantee.unwrap_or_else(|| "PUBLIC".to_string()),
                    });
            }
        }
    }
    Ok(issues.into_values().collect())
}
