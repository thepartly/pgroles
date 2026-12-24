---
title: Effective access checks
description: List every login that can use a database object, by any route, and fail CI when the wrong one can.
---

A policy says which privileges you granted. `pgroles access` says who can use an object, whatever gave them the access. {% .lead %}

---

## See who can use an object

```shell
pgroles access --schema payments --name cards --privilege SELECT
```

```text
table "payments"."cards"
  "billing_app": SELECT (granted directly)
  "dana": SELECT (granted to "payments_read", via dana > support > payments_read)
  "deploy": SELECT ("app_owner" is a superuser, via deploy > app_owner, after SET ROLE "app_owner")
  "postgres": SELECT (superuser)
  "reporting": SELECT (granted directly (some columns))
```

PostgreSQL gives the answer through its own privilege functions, so all of these
count, whether or not a manifest declares them:

- grants to the login, to a role it belongs to, or to `PUBLIC`
- roles it can switch to with `SET ROLE`, even when it does not inherit them
- ownership, superusers, and predefined roles such as `pg_read_all_data`
- grants on single columns, marked `some columns`

A login is listed when it can connect to the database and one role, the login or
one it can switch to, holds both the privilege and `USAGE` on the schema. Roles
that cannot log in are not listed; they appear in the route of the logins that
use them. One route is shown for each privilege, so removing it can uncover
another. Run the command again after a change.

`--type` selects another kind of object, `--name "*"` covers every object of that
type in the schema, and `--format json` prints the same data for scripts. For
types, `"*"` leaves out generated array types and the row type of each table; name
a row type to check it. Databases, schemas, foreign servers and foreign-data
wrappers take no `--schema`.

## Check it in CI

Write down who should have access:

```yaml
# access-checks.yaml
checks:
  - name: only billing can read cards
    object: { type: table, schema: payments, name: cards }
    privileges: [SELECT]
    only: [billing_app]

  - name: reporting never writes to payments
    object: { type: table, schema: payments, name: "*" }
    privileges: [INSERT, UPDATE, DELETE, TRUNCATE]
    denied: [reporting]
```

```shell
pgroles access --check access-checks.yaml
```

```text
FAIL only billing can read cards
  "dana" has SELECT on table "payments"."cards": granted to "payments_read", via dana > support > payments_read
  note: superusers always have access: postgres
PASS reporting never writes to payments
2 check(s), 1 failed
```

| Field | Passes when |
| --- | --- |
| `only` | no login outside the list holds any of the privileges. `[]` means nobody may |
| `required` | every listed login holds all of the privileges on the whole object |
| `denied` | no listed login holds any of the privileges |

Lists name logins, not the groups they belong to. A check needs at least one of
the three. Superusers outside `only` are noted instead of failing, because
no privilege can be withheld from them; name one under `denied` to make it fail.

The command exits with `0` when every check passes, `2` when one fails, and `1`
when it could not check, including when a check matches no object. Command-line
usage errors also exit with `2`.

The checks live in their own file. They only read, need no policy, and can cover
objects pgroles does not manage. The connecting role needs no special privileges.

## What it does not cover

- **Other ways to the same data.** A view, a `SECURITY DEFINER` function, or a
  partition's parent table can expose rows of a table the login cannot read.
  Check those objects too.
- **Row security.** A login may be listed and still see no rows.
- **Access a role could give itself.** An owner can restore its own revoked
  privileges, and a role with `ADMIN OPTION` on another role can join it.
- **Network and authentication rules** in `pg_hba.conf` or the provider.
- **`MAINTAIN`** on PostgreSQL 17 and later.

To see roles outside your policy that hold direct grants, read
[undeclared roles](/docs/adoption#undeclared-roles).
