---
title: Review in a terminal
description: Install the kubectl pgroles plugin to read, approve and deny plans without a browser.
---

Read a plan's SQL and decide it from the command line, or from a script. {% .lead %}

---

The `kubectl pgroles` plugin acts on the cluster as you, with your kubeconfig.
It installs nothing in the cluster and has no permissions of its own.

## Install

The plugin is a program named `kubectl-pgroles`. `cargo install pgroles-cli`
installs it next to `pgroles`, and the [release
archives](https://github.com/thepartly/pgroles/releases) contain both. `kubectl`
finds it anywhere on your `PATH`:

```shell
kubectl pgroles --help
```

## Decide a plan

Find the plan, then approve or deny it:

```shell
kubectl get pgplan
kubectl pgroles approve orders-plan-9f21c4
```

`approve` shows the plan before it asks:

```text
Plan      orders-plan-9f21c4
Policy    orders (namespace databases)
Changes   1 grant revoked, 2 grants added
Digest    sha256:4be1…
Effect    If you approve, the operator checks that the changes are still the same and then runs them right away.

  GRANT SELECT ON TABLE "sales"."orders" TO "reporting";
  …

1 of 3 changes takes access away.
You act as dana@example.com on prod-eu.
Approve this plan? [y/N]
```

`deny` asks in the same way, without the SQL. A decision is final. Use `-m` to
record a note with it.

`kubectl pgroles show` prints the same and asks nothing. It also reads SQL that
is too large for the plan and stored in a ConfigMap.

## Decide from a script

Without a terminal, name the digest of the plan that was reviewed:

```shell
kubectl pgroles approve orders-plan-9f21c4 -n databases --digest sha256:4be1…
```

The decision applies only if the plan still has that digest. Take the digest from
the review, not from the plan just before approving it, or the check means
nothing.

## What it checks

The plugin writes the same status update as the `kubectl patch` commands in
[Deciding a plan](/docs/operator-plan-approval#deciding-a-plan). RBAC, the CRD
rules and your admission policies check it as usual. It also refuses to:

- decide a plan that changed after it was shown
- approve SQL that doesn't match the hash recorded on the plan, or that changed
  while it was asking you
- approve a plan whose SQL is truncated, that you may not read, or that has no
  recorded hash to check it against, unless you pass `--without-sql`

Control characters and invisible characters in names and SQL are shown as escapes
such as `\u{1b}`. They can't change what your terminal displays or hide in a
name.

{% callout type="warning" title="Names need the admission policies" %}
Without the reference admission policies, anyone who can patch plan status can
record any name as the decider, with or without this plugin. See [Who may
decide](/docs/operator-plan-approval#who-may-decide).
{% /callout %}

## Permissions

`pgroles-plan-approver` covers reading and deciding plans. Large plans keep their
SQL in a ConfigMap, which that role can't read, so approvers of large plans also
need `get` on ConfigMaps in the namespace.

## Commands

| Command | Description |
|---|---|
| `kubectl pgroles show PLAN` | Show what approving would do, the digest and the SQL |
| `kubectl pgroles approve PLAN` | Show the plan and approve it |
| `kubectl pgroles deny PLAN` | Show the plan's summary and deny it |
| `kubectl pgroles ui` | Open the [browser page](/docs/ui). The same as `pgroles ui`. |

| Flag | Description |
|---|---|
| `-n`, `--namespace` | Namespace of the plan (default: the context's namespace) |
| `--context` | Kubeconfig context to use instead of the current one |
| `--digest` | Digest you reviewed. Decides without asking. |
| `-m`, `--message` | Note to record with the decision |
| `--without-sql` | Approve although not all of the SQL can be shown, or not checked |

Put flags after `pgroles`. `kubectl` doesn't accept them before a plugin's name.
