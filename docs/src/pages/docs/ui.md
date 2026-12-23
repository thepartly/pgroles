---
title: Review in a browser
description: Run pgroles ui to decide plans and handle temporary access requests with your own kubeconfig.
---

Read a plan's SQL, decide it, and ask for or approve temporary access from a page on your own machine. {% .lead %}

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
| Policies | See whether each policy matches its database, and any condition that needs attention. |

The page refreshes every few seconds and shows one namespace at a time. If the
Kubernetes API is slow to answer, it says how old the information is.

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
| `--demo` | Use made-up data and connect to nothing |
