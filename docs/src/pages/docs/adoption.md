---
title: Staged adoption
description: How to adopt pgroles incrementally in an existing database, including app-owned schema lifecycles and PUBLIC privilege caveats.
---

Guide to rolling out pgroles against existing databases without disruption. {% .lead %}

---

## Brownfield vs greenfield

If your database already has roles, grants, and schemas, you are in a **brownfield** scenario. pgroles is designed for this — use `additive` mode to layer managed roles on top of existing state without revoking undeclared access or rewriting pre-existing role attributes during the first rollout.

{% explorer-scenario scenario="acme-adoption" /%}

For new databases where pgroles owns everything from the start, `authoritative` mode is appropriate.

## Recommended rollout

### 1. Generate a baseline manifest

Start by capturing what already exists:

```shell
pgroles generate --database-url $DATABASE_URL > pgroles.yaml
```

This produces a flat manifest you can refine into profiles and schema bindings.

For databases where multiple schemas share the same access pattern (a `*_reader`, `*_editor`, `*_app` role per schema), add `--suggest-profiles` to skip the manual refactoring step:

```shell
pgroles generate --database-url $DATABASE_URL --suggest-profiles > pgroles.yaml
```

The suggester extracts reusable [profiles](/docs/profiles) deterministically and only commits to them when round-trip equivalence with the flat manifest is verified. Roles that don't fit a uniform pattern stay flat. See the [CLI reference](/docs/cli#refining-with-suggest-profiles) for details.

### 2. Observe mode first

Deploy with `mode: observe` to see what pgroles *would* do without executing any SQL:

```yaml
spec:
  mode: observe
  approval: manual
  reconciliation_mode: additive
```

The operator will report planned changes in the CRD status, including the full SQL.

### 3. Validate with diff

Run `pgroles diff` locally to review changes before enabling apply:

```shell
pgroles diff --database-url $DATABASE_URL -f pgroles.yaml --mode additive
```

If the output is `-- No changes needed`, there are no pending changes within additive mode. Excess grants on declared roles and pre-existing attributes may still differ.

### 4. Enable additive apply

Switch to `mode: apply` with `reconciliation_mode: additive`. This applies all non-destructive changes — creating roles and declared schemas, adding grants and memberships, and setting default privileges when their owner context is already valid — and enforces explicit `ensure: absent` grants and default privileges. It preserves undeclared privileges and never rewrites attributes/comments/config defaults on pre-existing roles, transfers schema ownership, removes memberships, or drops roles. Review explicit absences before applying. If a schema's desired `owner` differs from the current owner, pgroles defers owner-bound follow-up steps such as `ALTER DEFAULT PRIVILEGES FOR ROLE <owner> ...` until a mode that allows the ownership transfer.

```yaml
spec:
  mode: apply
  approval: auto
  reconciliation_mode: additive
```

### 5. Adopt declared roles

Preview with `pgroles diff --mode adopt -f pgroles.yaml`. Adopt retains revocations and membership removals, but filters role drops and retirement steps. Review every removal and verify application access before setting `reconciliation_mode: adopt`. You can stay in adopt mode permanently.

For roles whose object grants are not yet fully declared, `preserve_undeclared_grants: true` preserves undeclared object grants while still enforcing explicit `ensure: absent` assertions. It does not protect default privileges for future objects or change membership reconciliation. Review those parts of the plan separately before leaving additive mode — see [preserving undeclared grants](/docs/manifest-reference#preserving-undeclared-grants). Adopt mode additionally refuses to transfer schema ownership unless `--allow-schema-owner-transfers` is passed (CLI) or `spec.allow_schema_owner_transfers: true` is set (operator) — reviewing or approving a plan does not bypass the guard.

### 6. Authoritative control (optional)

Use authoritative mode when your policy should also retire eligible roles in its managed scope. Preview `pgroles diff --mode authoritative -f pgroles.yaml`, review explicit retirements and their side effects, then change the operator mode. This does not give pgroles ownership of every role in the database.

## Undeclared roles

pgroles only changes roles the manifest declares. Cloud providers, other tools
and other teams create roles too, so revoking everything unrecognised would
break them. The cost is that a plan with no changes does not mean the manifest
describes everyone with access: a role deleted from the manifest keeps its login
and its grants, and so does a role someone created by hand.

`diff` and `apply` therefore warn about roles the manifest does not declare that
hold direct privileges in the schemas it manages:

```text
Warning: 2 role(s) the manifest does not declare hold direct access in the schemas it manages. The plan does not revoke it, but can remove such a role from a role the manifest declares:
  - "alice" (can log in): USAGE on schema "app"; DELETE, SELECT on 12 tables in "app" such as invoices
  - "etl_vendor" (can log in): SELECT on table "app".orders
```

The operator reports the same roles in the `UndeclaredAccess` condition, leaving
out any that another policy on the same database names. `Ready` is not affected.

The privileges in the report stay. Membership is different: if an undeclared
role belongs to a role the manifest manages, `adopt` and `authoritative` remove
it from that role, as they do any member the manifest does not list.

Decide each role once. `external: true` alone only stops pgroles creating,
altering or dropping the role. It also makes its access the manifest's business,
so whatever you leave out can be revoked. Declare each part it should keep:

| It holds | To keep it, declare |
| --- | --- |
| Privileges on schemas and objects | the grants under `grants`, or [preserve its undeclared grants](/docs/manifest-reference#preserving-undeclared-grants) |
| Default privileges on future objects | the same rules under `default_privileges` |
| Membership in a role the manifest manages | the role as a member under `memberships` |

To take its access away but leave the role, declare it `external: true` with
none of these. To remove the role, add it under
[`retirements`](/docs/manifest-reference#retirements).

Read the plan from `pgroles diff` before applying. In `adopt` and
`authoritative` modes it shows every revoke and membership removal; `additive`
makes none. Only `authoritative` drops a role.

Once the list is empty, keep it empty in CI:

```shell
pgroles diff -f pgroles.yaml --database-url $DATABASE_URL --fail-on-undeclared
```

The report covers grants on schemas, relations, columns, functions and types,
and default privileges. In a manifest that names no schema, it covers the global
default privileges the manifest has rules for. It covers the database when the manifest has a database
grant, and foreign servers or foreign-data wrappers when it
[manages that kind](/docs/grants#foreign-tables-and-servers). It leaves out `PUBLIC`, an object's owner, superusers and the managed
services' equivalents, `pg_*` roles, and the role pgroles connects as. Those can
hold access too, as can members of a role that is reported or declared. To see
everyone who can use an object, run [`pgroles access`](/docs/effective-access).

## Multi-team adoption with bundles

If platform and application teams need separate ownership boundaries, use CLI bundle mode instead of forcing everyone into one large manifest.

- put shared profiles in the bundle root
- set each schema's `owner` explicitly in the source document that holds its `owner` facet; a shared `default_owner` would make every document that lists the schema claim its ownership
- let one source document manage schema `owner` facets
- let another source document manage schema `bindings` facets
- run `validate`, `diff`, and `apply` against the bundle so pgroles rejects overlapping ownership before any database work begins

This split is especially useful when platform owns schema creation/ownership, while application teams own the profile bindings and memberships that sit on top of those schemas.

## App-owned schemas

Applications that create their own schemas via migrations (e.g. `app`, `analytics`) have two viable patterns:

1. **Let pgroles manage the schema** — declare it under `schemas:` with an optional `owner`, and pgroles can create it before grants/default privileges are applied.
2. **Let the application manage the schema** — keep using a two-stage manifest where migrations create the schema first, then pgroles applies schema/object grants afterward.

```yaml
# Stage 1: bootstrap (pre-migration)
roles:
  - name: app_runtime
    login: true
grants:
  - role: app_runtime
    privileges: [CONNECT]
    object:
      type: database
      name: myapp
```

```yaml
# Stage 2: full (pgroles manages schema)
schemas:
  - name: app_schema
    owner: app_owner
    profiles: [editor, viewer]
```

{% callout type="note" title="Declared vs referenced schemas" %}
pgroles can create schemas that are explicitly declared under `schemas:`. Schemas that are only referenced from top-level `grants:` or `default_privileges:` must still exist before apply.
{% /callout %}

## PUBLIC privilege caveats

PostgreSQL grants some privileges to the `PUBLIC` pseudo-role on every database,
such as `CONNECT` and `TEMPORARY` on the database, `EXECUTE` on every function,
and `USAGE` on every type. Several of these have no ACL entry behind them, so
they are invisible until you look for them.

pgroles manages a `PUBLIC` privilege only where a rule names it. Until you write
one, `PUBLIC` behaves exactly as it did before:

- A role may hold effective privileges that `pgroles inspect` does not list
  among its grants.
- A manifest that omits `TEMPORARY` does not prove the role lacks it, because it
  may still reach it through `PUBLIC`.
- `additive` mode reporting "no changes needed" does not mean effective
  privileges match the manifest.

To close a gap, assert it:

```yaml
grants:
  - role: PUBLIC
    ensure: absent
    privileges: [TEMPORARY]
    object: { type: database, name: mydb }
  - role: PUBLIC
    ensure: absent
    privileges: [CREATE]
    object: { type: schema, name: public }
```

Read [Grants](/docs/grants#public) for how `PUBLIC` rules behave, and
[Default privileges](/docs/default-privileges#removing-public-privileges) for
removing the built-in `EXECUTE` on future functions.

{% callout type="warning" title="Revoking from PUBLIC affects every role" %}
A `PUBLIC` revoke reaches every role in the database, not only the ones your
policy manages. Decide these deliberately, and check the plan before applying.
{% /callout %}
