---
name: pgroles-policy
description: Author, review, migrate, and troubleshoot pgroles YAML policies for PostgreSQL roles, profiles, grants, memberships, schema ownership, default privileges, external identities, and role retirement. Use when changing a pgroles manifest, adopting an existing database, or investigating an unexpected SQL plan.
license: MIT
compatibility: Requires a pgroles CLI compatible with the manifest version; database diff and apply workflows require PostgreSQL access.
---

# Pgroles Policy

Use the pgroles version installed by the project. Read its matching documentation
or checked-out source before using fields introduced in newer releases.

## Choose The Source Of Truth

Use pgroles for steady-state roles, memberships, grants, schema ownership, and
default privileges. Keep provider identities and cloud login plumbing in the
cloud/IaC system. Use migrations for ordered object changes that desired-state
reconciliation cannot infer, such as reassigning existing object ownership or
creating `SECURITY DEFINER` functions.

Do not manage the same role attribute, membership, or grant in two systems after
the migration window ends.

## Authoring Workflow

1. Identify the database, PostgreSQL version, executor identity, and installed
   pgroles version.
2. Inspect nearby manifests and the actual database. For brownfield adoption,
   start with `pgroles generate`; use `--suggest-profiles` only after reviewing
   that the refactoring preserves the exact expanded state.
3. Define reusable profiles by access shape, then bind them to schemas. Profiles
   create concrete roles using `role_pattern`: schema override, then policy
   default, then `{schema}-{profile}`. Bundles resolve schema → fragment →
   `shared.role_pattern` → built-in default. Every declared pattern requires
   `{profile}`. Review naming changes as role changes, not cosmetic edits.
4. Declare managed roles and memberships explicitly. Use `external: true` for a role whose lifecycle belongs to a provider or another system. For roles the policy creates, declare the executor's membership explicitly. PostgreSQL 16+ gives the creating role only `ADMIN` unless its session sets `createrole_self_grant`, and a value set on a role reached through `SET ROLE` does not apply. pgroles grants a membership that has no existing edge right after creating and altering roles, before schemas and default privileges.
5. Model current and future objects separately: ordinary grants cover existing
   objects; default privileges cover only future objects created by the named
   owner.
6. Validate, inspect the expanded graph, and review the SQL diff before apply.

Useful commands:

```bash
pgroles validate -f pgroles.yaml
pgroles graph desired -f pgroles.yaml
pgroles diff -f pgroles.yaml --database-url "$DATABASE_URL"
```

Use
`pgroles diff --format markdown` for a review artifact and retain stderr
warnings. Bundle changes are attributed to their owning source document. The
redacted report fingerprint identifies that report, not database state or an
execution approval; it excludes password values and database identity. Record
the target environment alongside it. Markdown records declared
password changes without reading their environment variables. Review the SQL and effective
privileges as well as the conservative change priorities.

For offline review, add `--review-out review.pgroles.json` to that same `diff`
run and import the file into the explorer. `--review-out` needs pgroles 0.13.0
or later and works with any `--format`; the artifact never reads password
variables. Preserve its recorded changes, preflight evidence, and provenance;
opening a recorded review does not replan. The exporter omits exploration
inputs, sensitive values, and any SQL preview affected by those omissions.
Treat omissions as unavailable information, not absent policy state. Pass an
environment name to `--target-label`; values containing `://` are rejected. The
Markdown report and stderr name the artifact's review fingerprint, which matches
the file. Use `--executor-role` only as an intended-identity label: checks
performed by the inspecting connection do not establish another executor's
authority. Inspect again and run live preflight before deployment. In CI, exit
code 2 means drift only if the review file was written, because usage errors
also exit 2. For the artifact and CI workflow, read
[recorded reviews](https://thepartly.github.io/pgroles/docs/recorded-reviews/)
and [the CI recipe](https://thepartly.github.io/pgroles/docs/ci-cd/#diff-as-a-pr-comment).

Never print database URLs, passwords, or rendered Secrets in logs.

## Routine Grants

For named functions/procedures, use input type signatures such as
`backoff_duration(smallint, smallint)`. Live inspection resolves PostgreSQL type
aliases and legacy catalog signatures with argument names; offline validation
does not establish routine identity. An unresolvable target fails inspection and
lists the input-type signatures to use instead. Review overloads and PUBLIC
access using
[the grants reference](../../docs/src/pages/docs/grants.md#function-signatures).

## Reconciliation Modes

The CLI `--mode` and operator `spec.reconciliation_mode` select which computed
changes remain in the plan:

- `additive`: preserves undeclared access while enforcing explicit `ensure: absent`
  grants and default privileges. Membership removals, existing schema-owner
  transfers, existing-role rewrites and retirement stay filtered, as do role
  comments. Configured password updates are a deliberate exception. Exclusive
  membership removals remain ignored with a warning. Review explicit revocations
  before applying. After convergence an absence rule can be removed; retain it
  if future reintroductions should also be revoked.
- `adopt`: authoritative convergence except role drops and their retirement
  steps. Revokes and membership removals still occur.
- `authoritative`: retains every change computed within pgroles' managed
  inspection scope.

Authoritative mode is scoped. It does not inventory and delete every role or
schema in PostgreSQL. Inspection follows managed roles, referenced schemas,
managed grantees, and explicitly retired roles.

For a brownfield database, use this progression:

1. generate and review the current state
2. diff in `additive` mode
3. apply additive changes and test effective privileges
4. review an `adopt` or `authoritative` diff, especially every revocation
5. switch modes only when the manifest covers the intended managed state

An additive no-op does not prove that existing role attributes or undeclared
access match the manifest.

## External Roles

`external: true` is a lifecycle filter, not provisioning or validation. pgroles
will not create, alter, drop, or password-manage that role. It may still grant
privileges to it, use it as a schema/default privilege owner, or add it as a
member of a managed group.

Memberships granted **from** an external role follow declared intent: members
listed in a `memberships` stanza converge (e.g. `GRANT rds_iam TO app_user`
can be policy); undeclared live members are left untouched; a stanza-level
`exclusive: true` asserts the member list is complete and plans a REVOKE for
anyone else.

The external role must already exist whenever retained SQL references it. Ensure
the provider or IaC rollout completes before pgroles apply.

Every grantee in `grants` and `default_privileges`, other than `PUBLIC`, must be
declared under `roles:`, `pg_*` roles included. pgroles inspects privileges only
for declared roles, so validation rejects a rule for an undeclared grantee: it
would replan forever, or, as `ensure: absent`, never revoke. Declare a role that
another system manages with `external: true`. In a bundle, a role declared in
any fragment counts. Members and default-privilege owners need no declaration.

## Membership SET Option

pgroles manages effective `inherit` and `admin`, without declaring SET.
PG16+ option planning requires complete per-grantor facts. Reductions use
`REVOKE ... OPTION FOR ... GRANTED BY ... RESTRICT` on every supplier, preserving
membership and SET. Do not substitute `GRANT ADMIN FALSE`: its upsert bypasses
ADMIN-revoke dependency checks. Stage explicitly reviewed onward-grant removals
before a last-support ADMIN reduction, then replan. Never add CASCADE.

Increases prefer an existing usable attribution, then create a usable attribution
with SET FALSE and only required positive options. Exception: when the executor's
only edge into a role is its ADMIN-only creation edge, a declared membership that
differs from it is a new grant with default SET, as in a same-plan creation. The actual executor must inherit
the selected grantor's direct ADMIN authority; SET-only paths do not qualify.
Independent foreign edges stay intact. The reviewed change binds executor,
grantor, exact tuple/absence, every independent tuple and SET effect. Apply rechecks and requires replacement
review after changed expectations. Authority removed by earlier operations cannot
justify later ones. External writers can still race after final preflight, because
GRANT is an upsert; coordinate their writes with pgroles's advisory lock or quiesce
them during apply. Full membership absence revokes every attribution with RESTRICT.
New memberships use PostgreSQL's SET default; a clean diff does not validate a
declared SET boundary.

## Predefined (pg_*) Roles

PostgreSQL's predefined roles (`pg_read_all_data`, `pg_monitor`, ...) may be
named directly as a membership grantor with no `roles:` entry; declaring one
under `roles:` requires `external: true`, and its lifecycle is never managed.
Declared members converge; `exclusive: true` revokes undeclared members —
except members that are themselves `pg_*` roles, so PostgreSQL's built-in
hierarchy is never modified. Like every absence assertion, `exclusive`
revocations are skipped (with a warning) under additive reconciliation —
use adopt or authoritative mode to enforce them. Exclusive revocation does
apply to provider management roles such as `rds_superuser`, so account for
every member the platform needs before asserting exclusivity. Granting a predefined role requires the executor
to hold ADMIN OPTION on it (PG16+; CREATEROLE alone is not sufficient) — the
preflight warns at plan and blocks at apply, and also reports a referenced
predefined role the server does not have, with the version that introduced it.
`pgroles inspect` lists all `pg_*` memberships informationally; `pgroles
generate` exports them.

For brownfield roles whose full grant surface is not yet declared,
`preserve_undeclared_grants: true` preserves undeclared object grants through
convergence; explicit `ensure: absent` assertions still revoke. The flag does
not preserve default privileges for future objects or change membership
reconciliation, role attributes, or other convergence behavior. Review those
changes separately before applying an adoption plan. Remove the flag once the
manifest declares the role's full object-grant surface. Adopt mode refuses to
transfer schema ownership away from the live owner unless apply passes
`--allow-schema-owner-transfers`. `diff` runs the same apply guards and warns
`apply would refuse this plan`; pass it the same flag the apply will get, and
its recorded review reports the `schema_owner_transfer` check (format v3; v2
files from 0.13 still open).

## Ownership And ACLs

Schema ownership is modeled specially: pgroles converges the declared owner and
ensures that owner has effective `CREATE` and `USAGE` on the schema.

Table, sequence, function, and type ownership is not modeled. pgroles preserves
existing owner-grantee ACL entries and omits them from `generate`. This is a
pgroles reconciliation choice: PostgreSQL permits owners to revoke their own
ordinary privileges. Declared owner grants produce no SQL when already held;
missing declared privileges can still be granted.

PostgreSQL materializes an object's ACL on the first grant or revoke, including
a revoke of implicit PUBLIC access. Inspection protects owner entries, so
materialization alone should not require an extra owner-repair pass.

Ownership rights such as altering or dropping an object, and the owner's
implicit grant options, remain PostgreSQL behavior outside the object ACL model.

Database grants must set `object.name` explicitly, and that name must match
`current_database()` for the connection used by diff or apply. pgroles never
inspects one database while rendering ACL changes for another.

Default privileges are per creating role, scope, and object type, where a scope
is one schema or the owner-wide global layer. A default owner declaration does
not retroactively grant existing objects and does not cover objects created by
another role.

When a non-superuser plan creates an owner and grants its defaults before membership additions, PostgreSQL 16+ needs `CREATEROLE` and `createrole_self_grant = 'inherit'` (or `'set, inherit'`) on the connection for immediate inherited authority. `'set'` alone is insufficient. Configure the authenticated login/session: `SET ROLE` does not load target-role settings. pgroles checks what `CREATE ROLE` actually grants with a rolled-back probe and doesn't enable the setting; AlloyDB grants an `alloydbsuperuser` executor nothing whatever it says. Later default revokes can instead use inherited authority established by the plan's membership additions; removals and inheritance downgrades must not leave them without authority. A planned grant requires a surviving usable administrator, not just membership or SET access to one. Preflight conservatively excludes administrator paths established by other additions; stage those bootstrap steps separately.

On PostgreSQL 16+, a non-superuser executor never plans to revoke a membership edge that gives it `ADMIN OPTION`, or to remove `ADMIN` from one. That includes the bootstrap-superuser edge PostgreSQL adds when the executor creates a role. Leave those memberships undeclared, or declare them. Declaring the executor with `admin: false` does not remove its `ADMIN`.

Schema defaults add to the global layer and cannot subtract from it. Removing
PostgreSQL's built-in `PUBLIC EXECUTE` on functions therefore needs a global
rule with `ensure: absent`; a schema-scoped one only removes a schema-scoped
re-grant. Global rules reach every schema in the database, so only the bundle
document that owns the owner role may declare them.

## Privilege Review

Review effective and transitive privileges, not role names alone.

- Sequence `USAGE` permits `nextval`; grant `SELECT` alone when advancement is
  not required.
- `REFERENCES` is needed by the role that creates a foreign key, not by runtime
  writers solely for referential-integrity enforcement.
- Treat `TRIGGER`, `UPDATE`, `DELETE`, `TRUNCATE`, routine `EXECUTE`, and
  schema-wide wildcards as security-sensitive.
- Owner, definer, and other group roles may carry much broader inherited access
  than the new membership suggests.
- Review unmanaged column grants reported by `ColumnLevelGrant`. When a
  relation revoke would remove a column grant for the same privilege, grantee
  and grantor, `ColumnGrantOverlap` blocks apply. Keep the relation grant if
  intended, or arrange an explicit transition with the grantor and rerun diff.
- `type: table` never covers foreign tables; use `foreign_table`. Naming a
  relation with the wrong one of the two is an error once connected. Foreign
  tables, `foreign_server` and `foreign_data_wrapper` are each managed only once
  a rule for a role names the kind. Read `UnmanagedForeignGrant` warnings: until
  then a clean diff leaves such privileges in place. The first such rule also
  revokes other undeclared grants of that kind. User mappings are not managed.
- `TRIGGER` and `EXECUTE` on a trigger function are checked when the trigger is
  created, never when it fires, so runtime writers need neither.
- pgroles does not model `MAINTAIN` (introduced in PostgreSQL 17). Inspection
  omits it and manifests cannot declare it; verify maintenance access separately
  even when the diff is clean.
- PUBLIC is reconciled only where a rule names it. A privilege PUBLIC holds that
  no rule mentions is left alone in every mode, so deleting a `present` PUBLIC
  rule does not revoke anything — switch it to `ensure: absent` instead.

Wildcard revocations preserve concrete grantor attribution. Review per-object
changes and ensure the executor can act as every recorded grantor. Do not
replace those statements with a broad plain REVOKE.

## Safe Removal

Removing a role from `roles:` is not sufficient evidence that dropping it is
safe. Use an explicit retirement so pgroles can inspect dependencies and express
the intended cleanup. Review active-session termination, ownership reassignment,
`DROP OWNED`, and the final role drop before applying authoritative mode.

Deleting a Kubernetes `PostgresPolicy` stops management; it does not undo the
database state.

## Validation

Before completing a change:

1. run `pgroles validate`
2. render bundles before reviewing their effective policy, and resolve every
   scope warning; set `scope_enforcement: strict` in the bundle root when
   fragments belong to teams that must not change each other's access
3. inspect `pgroles graph` and the complete SQL diff
4. read the undeclared-role warning from `diff`: the plan does not revoke
   that access. Declare each with `external: true` plus the grants, default
   privileges and memberships it should keep, or retire it, then diff again:
   `adopt` and `authoritative` can revoke what the declaration leaves out
5. confirm external roles and referenced undeclared schemas already exist
6. verify executor authority for each SQL phase: `ADMIN` manages role
   memberships, `INHERIT` makes owner privileges available, and `SET` permits
   switching roles. Default-privilege grants precede membership additions, so a
   membership declared in the same plan cannot bootstrap those grants. Schema
   assignment needs a usable SET path; transferring an existing schema also
   requires database `CREATE` for its new owner
7. apply first in a non-production environment when possible
8. for sensitive objects, run `pgroles access --schema S --name T` and confirm that
   only the intended logins appear; keep the answer in an access checks file for CI
9. run positive and negative SQL checks as the actual login roles
10. run a second diff and require no changes within the selected mode

Read the matching-version documentation for manifest syntax, staged adoption,
executor privileges, managed-provider limitations, and tooling details.
