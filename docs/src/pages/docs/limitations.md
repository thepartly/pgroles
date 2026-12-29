---
title: Limitations
description: What pgroles does not manage today, and what happens if you rely on those features anyway.
---

What pgroles does not cover, so you know where the edges of the declared-state model are before you hit them. {% .lead %}

---

## Roles outside the manifest

pgroles never revokes privileges from a role the manifest does not name, though
it can remove that role from roles the manifest manages. It reports those that
hold direct access in the managed schemas; see
[undeclared roles](/docs/adoption#undeclared-roles).

## Column-level grants

The manifest describes relation privileges. `pgroles generate` omits grants
on individual columns. In schemas whose privileges the policy manages,
`diff` and `apply` report these grants as `ColumnLevelGrant` warnings.

PostgreSQL also removes matching column grants when it revokes a privilege
on the whole relation, even without `CASCADE`. For example, revoking
`SELECT ON app.orders` from a reader also removes `SELECT (id)` granted to
that reader by the same grantor. This applies to foreign tables and to
`PUBLIC` as well.

When a planned revoke would do this, `diff` reports `ColumnGrantOverlap`
and `apply` stops before executing the plan. The check uses the live column
ACLs, including columns omitted from the warning summary. If the reader
should keep the relation privilege, declare it in the policy. To narrow
access to specific columns, have the grantor revoke the relation privilege
and grant the intended columns in one transaction, then run `diff` again.
A column grant from a different grantor or for another privilege does not
block the revoke.

## MAINTAIN privilege

PostgreSQL 17 introduced the table-level `MAINTAIN` privilege; it is also
available in PostgreSQL 18. pgroles cannot declare or reconcile it, and
its ACL inspection omits it. A clean diff therefore does not verify maintenance
access. Review it directly in PostgreSQL. See the
[PostgreSQL 17 release notes](https://www.postgresql.org/docs/17/release-17.html).

## Membership SET option

On PostgreSQL 15 and older there is no per-membership `INHERIT` option at all: inheritance is governed solely by the member role's `INHERIT` attribute, which pgroles already manages as a role attribute. Inspection on those versions reports the member's attribute as the edge's `inherit` value, so a membership whose member role sets `inherit: false` diffs against the edge default of `true` and plans a revoke-and-regrant that cannot change anything — the plan re-appears on every run. On pre-16 servers, leave the per-member `inherit` field unset and manage inheritance through the role's own `inherit` attribute.

PostgreSQL 16 separates `INHERIT`, `SET`, and `ADMIN` on each role-membership edge. pgroles models and converges `inherit` and `admin`, but does not inspect or manage `pg_auth_members.set_option`. A membership created by pgroles gets PostgreSQL's default `SET TRUE`. An existing `SET FALSE` edge can appear to match, but converging a changed `inherit` or `admin` value revokes and recreates the edge without a `SET` clause, restoring `SET TRUE`. Do not place a `SET FALSE` security boundary on a pgroles-managed membership.

## Grant options and effective access

The manifest does not model `WITH GRANT OPTION` for application grantees. pgroles performs a separate executor-grantability preflight for wildcard safety, but it does not converge who may delegate an object privilege onward.

Delegation also constrains what a `REVOKE` can do, because PostgreSQL attributes every grant to a grantor and a plain revoke removes only grants attributed to the revoker (see the upstream [REVOKE](https://www.postgresql.org/docs/current/sql-revoke.html) and [GRANT](https://www.postgresql.org/docs/current/sql-grant.html) documentation): "a user can only revoke privileges that were granted directly by that user", and a superuser's revoke "is performed as though it were issued by the owner of the affected object" — for role memberships (PostgreSQL 16+, which records a grantor per edge), by the bootstrap superuser. A plain revoke matching no such entry **succeeds silently** (object privileges) or with only a `WARNING` (memberships), leaving the grant in place.

pgroles plans object revokes per concrete object and recorded grantor, including
wildcard rules and PUBLIC. It runs each revoke as `SET ROLE <grantor>` inside the
apply transaction, then restores the configured execution role. Membership
revokes use `REVOKE ... GRANTED BY <grantor>`.

| Operation | Executor authority required |
| --- | --- |
| Object revoke | Ability to `SET ROLE` to each recorded grantor, who needs `USAGE` on the schema |
| Membership revoke | Usable privileges of each recorded grantor, through inheritance |

Preflight reports `UnsatisfiableRevoke` when that authority is missing: `diff`
warns and `apply` blocks. It checks authority against the plan's execution order,
so removing a membership cannot silently invalidate a later statement's authority.

pgroles reads grant options to order revokes. It removes downstream grants
before the grant options they depend on and keeps schema `USAGE` available
for the grantors that need it, including through groups and `PUBLIC`. If two
privileges were delegated in opposite directions, the plan can split their
revokes into separate statements.

pgroles never uses `CASCADE`. If the plan would remove a grant option and
leave a dependent object grant in place, PostgreSQL would refuse the revoke.
Preflight names the dependent grant. See [column-level grants](#column-level-grants)
for the separate check on implicit removal of column privileges.

Wildcard revocations expand to concrete changes because different objects may
have different owners and grantors. pgroles preserves existing owner-grantee
ACL entries. This is a reconciliation choice: PostgreSQL allows an owner to
revoke ordinary privileges from itself, while ownership rights and implicit
grant options remain inherent. Missing declared owner privileges can still be
granted. See [PostgreSQL privileges](https://www.postgresql.org/docs/18/ddl-priv.html).
The plan can therefore contain more entries than the wildcard rules in the
manifest; review its complete SQL.

If identical effects remain after apply, the operator reports `NonConvergentPlan`
and retries at the policy interval. Investigate the retained ACL and authority
instead of repeatedly approving the same changes.

More generally, pgroles converges managed direct ACLs; it does not claim that absence from a manifest means absence of effective access. Membership, ownership, `PUBLIC`, column grants, row security, or unmodeled object types may change the answer. Use [`pgroles access`](/docs/effective-access) to see who can use an object and by what route, or PostgreSQL's `has_*_privilege` and `pg_has_role` functions directly. Work through [The permission chain](/docs/postgresql-access-model) and [The security review](/docs/postgresql-security-review) to test those paths interactively.

## Predefined roles

Predefined capabilities require more than an ACL review: `pg_read_all_data` and `pg_write_all_data` provide broad data access without per-object grants and without bypassing RLS; monitoring roles supply observation capabilities. `pg_database_owner` instead has implicit membership for the current database owner and cannot be granted. Explicitly grantable predefined-role **memberships** are manageable: a membership stanza may name a `pg_*` role directly, declared members converge, and `exclusive: true` asserts the complete member list — see [memberships](/docs/memberships#predefined-and-external-granted-roles). What stays out of scope: the role objects themselves are never created, altered, or dropped, and undeclared members are never revoked without an explicit `exclusive` assertion, so provider-granted memberships survive adoption. `pgroles inspect` reports all `pg_*` memberships informationally, and `pgroles generate` exports them. [The security review](/docs/postgresql-security-review#review-predefined-roles-by-capability) compares the categories.

## PUBLIC inspection is deliberately scoped

pgroles can reconcile a declared `PUBLIC` object or default-privilege rule, including `ensure: absent`, and it supports both schema and global default scopes. It does not treat every undeclared `PUBLIC` privilege as drift: only an explicit rule opts that target into desired-state management. `pgroles generate` does not emit `PUBLIC` or absence rules.

`pgroles inspect` also reports `PUBLIC` grants on the current database and its non-system schemas as informational output. That report is useful evidence, but it is not a complete inventory of every object type or every effective-access path.

## Per-database role settings

`ALTER ROLE ... IN DATABASE ... SET` entries are not managed. pgroles only manages the cluster-wide role settings in `pg_roles.rolconfig` via `roles[].config` — see [role configuration defaults](/docs/manifest-reference#role-configuration-defaults). A per-database `SET` is left untouched by diff and apply, silently, in every reconciliation mode. If you need per-database overrides, set them manually outside pgroles.

## Server configuration

pgroles does not touch server-level configuration. `ALTER SYSTEM`, `postgresql.conf`, and the PostgreSQL 15+ `GRANT SET`/`GRANT ALTER SYSTEM ON PARAMETER` privilege are all out of scope. Use your infrastructure-as-code tool or PostgreSQL operator for server configuration; pgroles only manages roles, schemas, and privileges within a database.

## Extensions

`CREATE EXTENSION` and objects owned directly by an extension are not managed — pgroles does not install, upgrade, or drop extensions, and it does not track extension ownership. Wildcard grants (`name: "*"`) do cover tables and functions an extension creates inside a schema pgroles manages, so extension-installed objects still pick up the schema's standard grants; the extension lifecycle itself is just not something pgroles reasons about.

## Row-level security

### RLS policies are outside pgroles’ managed scope

RLS policies (`CREATE POLICY`, `ALTER TABLE ... ENABLE ROW LEVEL SECURITY`) are not modeled, inspected, or applied. This is on the roadmap — see [ROADMAP.md](https://github.com/thepartly/pgroles/blob/main/ROADMAP.md) on GitHub — but there is no current workaround beyond managing policies with raw SQL outside pgroles.

## Unmodeled grant object types

pgroles' grant model covers `table`, `view`, `materialized_view`, `sequence`, `function`, `schema`, `database`, `type` (which includes domains), `foreign_table`, `foreign_server`, and `foreign_data_wrapper`. Languages, tablespaces, large objects, and publications/subscriptions are not modeled object types. Grants on these are ignored by `diff` (they never appear as drift, in either direction) and are silently dropped from the manifest by `generate` — a brownfield export will not round-trip a `GRANT USAGE ON LANGUAGE ...`, for example. Manage privileges on these object types with raw SQL.

Privileges on foreign objects are managed only once the manifest names that kind; until then pgroles warns about them. See [foreign tables and servers](/docs/grants#foreign-tables-and-servers). User mappings are not managed.

## Password drift

PostgreSQL does not expose password hashes for comparison, so pgroles cannot detect when a password has been changed directly in the database outside of pgroles. Passwords are re-applied on every `apply` from the configured source (CLI environment variable or operator Secret), and password-only changes are excluded from `diff --exit-code` drift detection since they always appear in the plan. See [passwords and drift detection](/docs/manifest-reference#roles) in the manifest reference.

## Databases themselves

pgroles grants privileges *on* a database (`CONNECT`, `CREATE`, `TEMPORARY`) but does not create, drop, or rename databases, and does not manage database ownership (`ALTER DATABASE ... OWNER TO`). Provision the database itself with your migration tooling or infrastructure-as-code before pointing a pgroles manifest at it.
