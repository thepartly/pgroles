---
title: Grants & privileges
description: How pgroles manages object privileges via GRANT and REVOKE statements.
---

Grants define direct ACL entries for roles on database objects. pgroles supports granting on specific objects, all objects of a type in a schema, schemas themselves, and databases. {% .lead %}

---

## Grant syntax

```yaml
grants:
  - role: analytics
    privileges: [SELECT]
    object:
      type: table
      schema: public
      name: "*"
```

The preferred key is `object`. pgroles still accepts a quoted legacy `"on"` key when parsing older manifests, but new manifests should use `object` to avoid YAML 1.1 boolean coercion.

{% callout type="note" title="Declare every grantee" %}
The grantee must be `PUBLIC` or a role declared under `roles:`. pgroles only inspects the privileges of declared roles, so a grant to an undeclared role could never converge, and validation rejects it. Declare roles that another system manages with `external: true`. The examples below leave out the `roles:` entries for brevity.
{% /callout %}

## Naming the target

| `type` | `schema` | `name` |
| --- | --- | --- |
| `schema` | leave out | the schema |
| `database` | leave out | the connected database |
| `type` | required | one type; `"*"` is not supported |
| anything else | required | one object, or `"*"` for all of that type |

Validation rejects any other combination. In a profile, leave out `schema`, and
leave out `name` too for a `schema` target: the schema comes from the binding.

## Function signatures

Name individual functions and procedures by their input argument types:

```yaml
grants:
  - role: app_runtime
    privileges: [EXECUTE]
    object:
      type: function
      schema: app
      name: "backoff_duration(smallint, smallint)"
```

Parameter names, defaults, and output-only arguments are not part of PostgreSQL's
routine identity. Include the input type of `INOUT` arguments and the array type
of variadic arguments. Schema-qualify custom types when necessary.

Live inspection resolves type aliases through PostgreSQL (`int2` and `smallint`,
for example) and accepts the catalog's named-argument signatures emitted by
older `pgroles generate` versions, spelled exactly as
`pg_get_function_identity_arguments` formats them. New exports use input types
only. Equivalent spellings converge to one target; opposite present/absent rules
for that target are rejected during inspection, before apply. Offline validation
cannot resolve catalog identities. Bare names resolve only when the routine is
unambiguous.

A target that PostgreSQL cannot resolve fails inspection for the policy that
names it and lists the input-type signatures of routines with that name in the
schema. This covers an ambiguous bare name, a named-argument signature spelled
differently from the catalog, and an `ensure: present` rule for a routine that
does not exist. An `ensure: absent` rule for a routine that does not exist is
already satisfied.

## Trigger functions

A trigger involves two privileges, and both are checked only when it is created:

- `TRIGGER` on the table lets a role create triggers on it.
- `EXECUTE` on the trigger function lets that role attach the function.

Firing the trigger checks neither, so the roles that write to the table do not
need `EXECUTE` on the function. The function runs with the privileges of the
role that made the change, or of the function's owner when it is
`SECURITY DEFINER`. Grant `TRIGGER` to the role that runs migrations, not to
runtime roles: a role that may add a trigger can run its own code as whoever
next writes to the table.

Event triggers have no privileges of their own.

## Privilege types

| Privilege | Applies to |
|---|---|
| `SELECT` | tables, views, foreign tables, sequences |
| `INSERT` | tables, views, foreign tables |
| `UPDATE` | tables, views, foreign tables, sequences |
| `DELETE` | tables, views, foreign tables |
| `TRUNCATE` | tables, foreign tables |
| `REFERENCES` | tables |
| `TRIGGER` | tables, views, foreign tables |
| `EXECUTE` | functions and procedures (`function` targets render as PostgreSQL routines) |
| `USAGE` | schemas, sequences, types, foreign servers, foreign-data wrappers |
| `CREATE` | schemas, databases |
| `CONNECT` | databases |
| `TEMPORARY` | databases |

## Grant targets

### Schema-level

Grant privileges on the schema itself (e.g. `USAGE` to allow accessing objects within it):

```yaml
grants:
  - role: analytics
    privileges: [USAGE]
    object: { type: schema, name: public }
```

Generates: `GRANT USAGE ON SCHEMA "public" TO "analytics";`

Schema `USAGE` is a separate namespace gate. A table grant does not imply it, and putting a schema in `search_path` grants no access. The [PostgreSQL access course](/docs/postgresql-access-model#keep-one-rule) makes both gates runnable.

### Database-level

```yaml
grants:
  - role: analytics
    privileges: [CONNECT]
    object: { type: database, name: mydb }
```

Generates: `GRANT CONNECT ON DATABASE "mydb" TO "analytics";`

Database targets are deliberately concrete: `name` is required and must equal
the database named by the current connection (`current_database()`). pgroles
inspects and reconciles only that database's ACL. A different name fails before
planning instead of emitting SQL against a database the connection did not
inspect.

### Wildcard (all objects of a type in schema)

Use `name: "*"` to grant on all existing objects of a type:

```yaml
grants:
  - role: analytics
    privileges: [SELECT]
    object: { type: table, schema: public, name: "*" }
```

pgroles expands wildcard relation grants against the current objects of the
requested type in that schema. That keeps `table`, `view`, `materialized_view`,
and `foreign_table` grants scoped correctly instead of letting one subtype
touch the others.

If a schema has no objects of the declared type (e.g. no sequences yet), the wildcard grant is treated as vacuously satisfied — pgroles will not re-issue the statement on subsequent reconciles. When objects are later added, the next reconcile detects the new objects and applies the appropriate grants.

Wildcard grants are strict desired state. `name: "*"` means every matching
current object in the schema, not only the objects the current executor happens
to own. During `diff`, `plan`, and `apply`, pgroles checks whether each missing
wildcard privilege is grantable by the connected database user. If a matching
object is missing the requested privilege and the executor lacks the matching
`WITH GRANT OPTION`, pgroles stops with `UnsatisfiableWildcardGrant` instead of
printing or applying a wildcard `GRANT` that would churn on every reconcile.

The diagnostic includes the role, object type, schema, requested privileges,
executor, skipped object count, and example object names with owners. To resolve
it, run pgroles as a role that can grant the requested privileges on every
matching object, transfer ownership, grant the executor the needed grant option,
or narrow the manifest to objects that are intentionally managed by that
executor.

### Foreign tables and servers

A role that reads a foreign table needs `SELECT` on it, like any table. A role
that creates foreign tables or user mappings needs `USAGE` on the foreign
server, and one that creates servers needs `USAGE` on the foreign-data wrapper:

```yaml
grants:
  - role: analytics
    privileges: [SELECT]
    object: { type: foreign_table, schema: warehouse, name: "*" }
  - role: migrator
    privileges: [USAGE]
    object: { type: foreign_server, name: reporting }
  - role: platform
    privileges: [USAGE]
    object: { type: foreign_data_wrapper, name: postgres_fdw }
```

Servers and wrappers belong to no schema. Name each one: `"*"` is not accepted,
and a profile cannot grant on them.

`type: table` never covers foreign tables, not even with `name: "*"`. Default
privileges are different: PostgreSQL treats a foreign table as a table there, so
`on_type: table` also applies to foreign tables created later.

pgroles leaves privileges on foreign objects alone until the manifest names that
kind in a rule for a role:

| Rule | What it brings under management |
|---|---|
| `foreign_table` in a schema | what declared roles hold on every foreign table in that schema |
| `foreign_server` | what declared roles hold on every foreign server in the database |
| `foreign_data_wrapper` | what declared roles hold on every foreign-data wrapper in the database |

From then on, privileges you do not declare are revoked as usual. Until then,
`diff` and `apply` warn with `UnmanagedForeignGrant` about each declared role
that holds some, and leave them in place. An `ensure: absent` rule counts, so
keep one if you want a kind managed with nothing granted.

pgroles does not manage user mappings. They hold the credentials used on the
remote server, which decide what a foreign table can return.

### Specific object

```yaml
grants:
  - role: analytics
    privileges: [SELECT]
    object: { type: table, schema: public, name: users }
```

Generates: `GRANT SELECT ON TABLE "public"."users" TO "analytics";`

The object must exist, and `type` must match its kind: declare a view as `view`,
a materialized view as `materialized_view` and a foreign table as
`foreign_table`, even though PostgreSQL's own `GRANT ... ON TABLE` accepts them.
Partitioned tables are `table`. Foreign servers and foreign-data wrappers must
exist too. `diff` and `apply` stop before planning and list every target that is
missing or is of another kind. An `ensure: absent` rule for an object that does not exist is
already satisfied.

The schema of every rule must exist too, unless the policy declares it under
`schemas:`.

## Privilege merging

If multiple grant entries target the same role and object, their privileges are merged:

```yaml
grants:
  - role: app
    privileges: [SELECT]
    object: { type: table, schema: public, name: "*" }
  - role: app
    privileges: [INSERT, UPDATE]
    object: { type: table, schema: public, name: "*" }
```

This is equivalent to granting `SELECT, INSERT, UPDATE` on all tables.

## Convergent revocation

Privileges present in the database but absent from the manifest are revoked. If a role has `DELETE` on a table but your manifest only grants `SELECT`, pgroles will generate a `REVOKE DELETE` statement.

Revocation is driven by the manifest as a whole, so removing a grant entry is
enough to revoke it. `PUBLIC` is the exception, described below.

## Asserting a privilege is absent

Some privileges exist without anyone granting them. PostgreSQL gives `EXECUTE`
on every function to `PUBLIC`, `USAGE` on every type to `PUBLIC`, and `CONNECT`
plus `TEMPORARY` on the database to `PUBLIC`. There is no ACL entry to delete,
so leaving them out of the manifest changes nothing.

`ensure: absent` states that a privilege must not exist:

```yaml
grants:
  - role: PUBLIC
    ensure: absent
    privileges: [EXECUTE]
    object: { type: function, schema: privileged_api, name: "*" }
```

```sql
REVOKE EXECUTE ON ALL ROUTINES IN SCHEMA "privileged_api" FROM PUBLIC;
```

Every grant entry carries `ensure`, which defaults to `present`. An absent rule
revokes only the privileges it lists, and only where they are actually held. If
nothing holds them, it plans nothing.

`additive` reconciliation enforces explicit grant and default-privilege absences while preserving undeclared access. `adopt` and `authoritative` also enforce them. See [additive reconciliation](/docs/cli#additive).

After the revoke converges, the absence rule can be removed: additive mode will not grant the privilege back. Retain it if future reintroductions should also be revoked.

`ensure: absent` is not a PostgreSQL deny. It controls one ACL edge. A role that
also reaches the object through membership or ownership still reaches it.

Use `ensure: absent` on the objects that exist today, and pair it with a global
default-privilege rule for the objects created tomorrow. See
[Default privileges](/docs/default-privileges#removing-public-privileges).

## PUBLIC

`PUBLIC` is the PostgreSQL pseudo-role that every role belongs to. Write it as
the exact uppercase value `PUBLIC` in a `role:` field:

```yaml
grants:
  - role: PUBLIC
    privileges: [USAGE]
    object: { type: schema, name: public_api }
```

The name is reserved. pgroles rejects a manifest that declares a role, a
membership, a retirement, a schema owner, or a default-privilege owner called
`PUBLIC`. A role whose name merely resembles the keyword is an ordinary role and
is quoted as one in the generated SQL.

pgroles manages a `PUBLIC` privilege only where a rule names it. This differs
from ordinary roles:

- A `PUBLIC` privilege no rule mentions is left alone, even in authoritative
  mode. Databases are full of `PUBLIC` grants that extensions and PostgreSQL
  itself created, and revoking them wholesale would break things pgroles was
  never asked to manage.
- Deleting a `present` rule for `PUBLIC` therefore does not revoke anything.
  Change it to `ensure: absent` when you want the privilege gone.

`pgroles generate` never emits `PUBLIC` rules or `ensure: absent`. A privilege
that happens to be missing today is not evidence you want pgroles to keep it
missing.

{% callout title="Migrations still matter" %}
Reconciliation is not part of your migration transaction. A function created
between two pgroles runs carries the built-in `PUBLIC EXECUTE` until the next
run. Apply the global default rule before the migration that creates the
function, or revoke inside the migration itself.
{% /callout %}

This converges the managed direct ACL, not every way PostgreSQL can authorize a
role. The role might still reach the privilege through membership, ownership,
or `PUBLIC`. pgroles also does not model `WITH GRANT OPTION` for application
grantees; the executor grantability check described above is a safety preflight,
not desired-state management of those grant options. See
[The permission chain](/docs/postgresql-access-model#keep-one-rule)
and [Limitations](/docs/limitations#grant-options-and-effective-access).
