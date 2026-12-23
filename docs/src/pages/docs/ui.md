---
title: Review in a browser
description: Run pgroles ui to decide plans, handle temporary access requests and see who has access to a database.
---

Decide plans, handle temporary access, and see who can reach which tables, from a page on your own machine. {% .lead %}

---

`pgroles ui` serves a page from your machine and talks to the Kubernetes API
with your kubeconfig. It installs nothing in the cluster and has no permissions
of its own.

```shell
pgroles ui
```

Open the address it prints. The part after `#` is a key that changes on every
run, so other programs on your machine can't use the page as you. Treat the
whole address like a credential until you stop the command.

To look around without a cluster, use made-up data:

```shell
pgroles ui --demo
```

## What the page shows

| Tab | What you can do |
|---|---|
| Plans | Read each plan's changes and SQL, and approve or deny the ones waiting for a person. Candidate plans are included. |
| Temporary access | Ask for access, approve or deny requests, and end access early. |
| Who has access | See what every login can do in every schema, and why. Needs `--database-url` or a review file. |
| Policies | See whether each policy matches its database, any condition that needs attention, and the roles, grants, memberships and default privileges it declares once its profiles are expanded. |

The page refreshes every few seconds and shows one namespace at a time. If the
Kubernetes API is slow to answer, it says how old the information is.

## Who has access

Give the page a database, with or without a cluster:

```shell
pgroles ui --database-url postgres://me@db.internal/orders
```

pgroles reads the catalogs in one read-only transaction and changes nothing. Any
role that may connect can do this. The database doesn't have to be managed by
pgroles.

The map has a row for each login and a column for each schema, with similar
access side by side. Foreign servers and wrappers are in no schema, so they share
a column of their own. Choose what it shows:

| Show who can | What it covers |
|---|---|
| use the tables | Reading, changing and deleting rows, now or after `SET ROLE`. |
| own or hand out | Owning the schema or what is in it, creating tables and functions, and giving access to others through `ADMIN` or a grant option. |
| use the next table | What a table gets when one of the listed roles creates it now, from default privileges. |
| call functions, use foreign servers | `EXECUTE` on functions, procedures and trigger functions, and `USAGE` on foreign servers and foreign-data wrappers. |

Click a square to see the memberships and grants behind it, a login to list all
its access, or a schema to split it into what it holds. Tables or functions with
the same owner and grants share a column. Arrow keys, Enter and Escape work too.

An orange corner points out what the squares alone would hide:

- Under **use the tables** and **call functions, use foreign servers**, the login
  could give itself more, because it owns the object or has `ADMIN` or a grant
  option that leads to more access.
- Under **use the next table**, the login can use a table that is there today but
  gets nothing on the next one by a listed creator. Default privileges belong to
  the role that creates the table, so look at which role that is.

The listed creators are the owner of the schema, owners of its tables and roles
with default privileges. The page also names the other roles that can create
tables there. Nobody but the creator has a grant on those tables. Members of the
creator, and of roles like `pg_read_all_data`, may still have access.

### Functions and triggers

PostgreSQL lets everyone call a new function, so most squares under **call
functions, use foreign servers** are pale. Look for the dark ones: there the login
can call a `SECURITY DEFINER` function, which runs with the rights of its owner.
The page also lists the ones that `PUBLIC` may call, and says when the owner is a
superuser.

`EXECUTE` on a trigger function only allows adding triggers that run it, together
with `TRIGGER` on a table. A trigger that is there runs for whoever changes the
table, with or without `EXECUTE`. Only superusers can create event triggers, so
the functions for those are only under **own or hand out**. See
[Grants](/docs/grants).

{% callout title="What the map leaves out" %}
It covers tables, views, materialized views, foreign tables, functions, foreign
servers and foreign-data wrappers. It doesn't cover sequences, other databases,
user mappings, default privileges on functions, which triggers a table has, or
what a function or view does with its owner's rights. Members of
`pg_read_server_files`, `pg_write_server_files` and `pg_execute_server_program`
can get around every grant, and the map doesn't mark them. Logins that may not
connect to the database are named but not drawn. Row security can hide rows from
someone who may read a table, and the page says where it is on.
{% /callout %}

You can also open the review file from `pgroles diff`, or the JSON from
`pgroles graph`. It stays on your machine. A review shows the access there would
be **after** its plan has run, not what the database allows now, and the page
labels it that way. These files don't say who may use a schema or `SET ROLE`, who
is a superuser, who owns what, or which tables a grant covers.

## What happens when you decide

The page writes the same status update as the `kubectl` commands in
[Deciding a plan](/docs/operator-plan-approval#deciding-a-plan). RBAC, the CRD
rules and your admission policies check it as usual.

{% callout type="warning" title="Names need the admission policies" %}
The page records the name your API server knows you by. Without the reference
admission policies, anyone who can patch plan status can still record any name,
with or without this page. See [Who may
decide](/docs/operator-plan-approval#who-may-decide).
{% /callout %}

It also makes sure you decide what you read:

- The decision applies only if the plan still has the digest that was on the
  page. For temporary access, the bundle hash and duration must match.
- SQL that doesn't match the hash recorded on the plan can't be approved. Nor can
  SQL that changed after the page showed it, even if the recorded hash changed
  with it.
- If the SQL is truncated, you may not read it, or the plan has no hash to check
  it against, you have to confirm that you are approving all the same.
- Before you approve temporary access, the page lists each membership from the
  resolved bundle, whether it is inherited or needs `SET ROLE`, the exact
  duration and the database's identity.

Role names are sent exactly as you type them. PostgreSQL treats `ben` and
`"ben "` as different roles, so the page puts unusual names in quotes. If an
access policy is changed or replaced while you fill in a request for it, you
have to choose it again.

## Permissions

The page works with whatever your account may do and explains what it can't
show. These roles cover each task:

| Task | ClusterRole |
|---|---|
| Decide plans | `pgroles-plan-approver` |
| Ask for temporary access | `pgroles-ephemeral-access-requester` |
| Decide temporary access | `pgroles-ephemeral-access-approver` |
| Decide requests from people without `use` | `pgroles-ephemeral-access-escalation-approver` |

Large plans keep their SQL in a ConfigMap, which `pgroles-plan-approver` can't
read. Approvers of large plans also need `get` on ConfigMaps in the namespace.

## Options

| Flag | Description |
|---|---|
| `--port` | Port on `127.0.0.1` (default: `8432`) |
| `-n`, `--namespace` | Namespace to show first (default: the context's namespace) |
| `--context` | Kubeconfig context to use instead of the current one |
| `--database-url` | Database to show who has access to. `DATABASE_URL` is not read. |
| `--auth` | Get a short-lived password for `--database-url` from a token provider, as for [other commands](/docs/cli) |
| `--demo` | Use made-up data and connect to nothing |
