---
title: Upgrading the operator
description: Upgrade version-matched CRDs and the controller, review changed approvals, and verify convergence.
---

Upgrade the API and controller as one reviewed change. {% .lead %}

## Before upgrading

Read the target release's upgrade notes. Save your current chart version, values,
and policy manifests in your deployment repository. Keep database recovery
procedures separate: rolling back a controller does not reverse committed SQL.

Set the exact release you reviewed, for example `VERSION=0.19.0`. Render and review its resources using your existing values:

```bash
VERSION=0.19.0
helm template pgroles-operator oci://ghcr.io/thepartly/charts/pgroles-operator \
  --version "$VERSION" --namespace pgroles-system --include-crds \
  --values values.yaml > operator-rendered.yaml
```

Check the image, resource limits, admission policies, and CRD changes. The API is
`v1alpha1` with no conversion webhook. Do not assume an older controller can read
newer resources or approvals.

## Update CRDs, then the controller

Helm installs CRDs but does not upgrade them. Extract the CRDs from the **same
chart version**, inspect the diff, then apply them before upgrading:

```bash
set -euo pipefail
helm show crds oci://ghcr.io/thepartly/charts/pgroles-operator \
  --version "$VERSION" > operator-crds.yaml
test -s operator-crds.yaml
kubectl diff --server-side -f operator-crds.yaml
```

`kubectl diff` exits 1 when differences exist. After reviewing them, run:

```bash
kubectl apply --server-side -f operator-crds.yaml
helm upgrade pgroles-operator oci://ghcr.io/thepartly/charts/pgroles-operator \
  --version "$VERSION" --namespace pgroles-system --values values.yaml --wait
```

## Moving from 0.18 to 0.19

There are no CRD changes. Upgrade the operator image in place, and the CLI if you
run `pgroles apply`. Review these first:

- **Every operator process that manages a database must act as the same role there.** The reconcile lock now ignores sessions that are not pgroles, and it recognises pgroles by its database role. Check this if you run separate installs against one database, or patched the Deployment to run several replicas. Use the same login everywhere, or set the same `connection.params.setRole` on every policy for the database. A single replica needs no change, whichever logins its policies use. When you rotate logins, remove the old one from the role only after every operator has moved to the new one.
- **Use a dedicated role for `setRole`.** Any login that can `SET ROLE` to it can hold up reconciles, so application logins should not be members.
- **Do not run the old and new versions side by side.** They normally wait for each other when they act as the same role, but not in every case. The chart's `Recreate` strategy already stops the old operator first.
- **A policy can stop with `ColumnGrantOverlap`.** Revoking a privilege on a whole table also removes matching column grants, which pgroles does not manage. Earlier versions removed them silently. Now the operator applies nothing for that policy until the overlap is [resolved](/docs/limitations). The condition reason is `ExecutorAuthority`, and its message names the table and column. To find these policies before upgrading, run `pgroles diff` from the new version against each database.

Plans waiting for approval stay valid unless their changes differ. To roll back,
stop the new operator before starting the old one. Older versions ignore
`PGROLES_ALLOWED_HOSTS`, so they connect to any host a policy names.

## Moving from 0.18.1 to 0.18.2

A security patch for the operator's logs. Upgrade the operator image in place;
there are no CRD or API changes. See the
[changelog](https://github.com/thepartly/pgroles/blob/main/CHANGELOG.md).

The log line for an unrecognised connection URL parameter no longer names the
parameter. If you see `connection URL has a parameter that is not recognised and
is ignored`, check the URL in that policy's Secret.

## Moving from 0.18.0 to 0.18.1

A security and observability patch. There are no CRD or API changes, so upgrade
the operator image in place (and the CLI, if you run `pgroles apply`).

Review these:

- **The operator now exports traces wherever `OTEL_EXPORTER_OTLP_ENDPOINT` is set.** Set `OTEL_TRACES_EXPORTER=none` if your Collector has no traces pipeline. With the chart's default `RUST_LOG`, traces include the SQL pgroles runs, with passwords redacted.
- **Some operator log lines changed.** A failed reconcile is now one `reconcile failed` line at `ERROR`; waiting on a lock or on temporary-access revocation is `reconcile deferred` at `INFO`. Update any alert that matched the old lines. The operator also raises a `ReconcileLockContention` Warning Event when its advisory lock stays unavailable for over a minute.
- **`search_path` is pinned on every connection.** A routine grant generated before this change that names a `public` argument type without its schema (`area(rvshape, integer)`) still resolves; a type from a schema the retry path does not include (for example `extensions`) must be named with its schema.
- **Password verifiers no longer reach the driver's statement log.** If logs from 0.18.0 or earlier are widely readable, search them for `SCRAM-SHA-256$` and rotate the passwords you find.

There are no new fields, so a downgrade needs nothing undone.

## Moving from 0.17 to 0.18

Upgrade in this order: CRDs, then the operator, then the reference admission
policies if you use them. The new policies write `spec.entitlement`, which older
CRDs prune and an older operator ignores.

Review these before upgrading, because the operator acts on them at the first
reconcile:

- **Additive policies now enforce `ensure: absent`** for grants and default privileges. Look for `AbsenceAssertionsIgnored` with reason `AdditiveModeNeverRevokes`. With `approval: auto` the revoke runs before anyone sees a plan, so set `approval: manual` or `mode: observe` for the upgrade. An absence for a privilege another executor granted now fails with `ForeignGrantorRevoke`.
- **Undeclared grants on types whose names start with an underscore are now revoked** in `authoritative` and `adopt` mode. Earlier versions could not see them. Declare the ones to keep.

These policies stop reconciling until they are corrected. Nothing is applied or
revoked meanwhile:

- A grant naming an object of another kind reports `InvalidObjectTarget`. Declare views as `view` and foreign tables as `foreign_table`. A grant naming an object that does not exist reports `MissingDatabaseObject`.
- A grant or default privilege for a role missing from `roles` reports `InvalidSpec`. Declare the role, with `external: true` if something else manages it.
- A grant without a schema or object name, a wildcard on `type: type`, and `schema` beside the `name` of a `schema` or `database` target are rejected.
- A generated password Secret that the operator did not record reports `UntrustedGeneratedSecret`. Secrets that an earlier version was already using stay trusted, and their passwords do not change, unless they were edited since the policy last applied. Otherwise delete the Secret to rotate the password, or set `password.generate.adoptExistingSecret: true` to keep it.

Also expect:

- Plans waiting for approval stay valid unless their changes differ. Plans that revoke access which was passed on are reordered and need fresh approval.
- `UndeclaredAccess` lists roles outside every policy that hold access in managed schemas. It does not affect `Ready`.
- With the updated admission policies, a temporary access request from someone without `use` is accepted and then denied by the controller, instead of being refused on creation.

To roll back, restore the previous admission policies first. Delete requests with
`spec.entitlement: Unentitled` or `status.approvalRequirement: Escalated` before
downgrading the operator or CRDs.

## Moving from 0.15 to 0.16

- The `PostgresPolicy` CRD adds the `status.resolved_database_target` status field. Apply the version-matched CRDs before the controller; until then the API server prunes the field and conflict detection compares connections, as in 0.15. Chart values are unchanged.
- Policies are compared by the database and server their connections reach, across every watched namespace, so policies that reach one database through different Secrets or namespaces can now report `ConflictingPolicy`. If several policies declare one role, keep the full declaration in the policy that creates it and set `external: true` in the others. `status.owned_roles` lists only the roles a policy manages, and `observe`-mode or suspended policies no longer block others.
- On PostgreSQL 16+, a declared executor membership is granted before the schemas, grants and default privileges that use it. A policy that declares that membership as `inherit: false` and sets default privileges for the role needs `inherit: true`.
- The Azure workload identity token exchange trusts the operating system's certificate store. The published images include a CA bundle; a CLI binary on a host without one needs a CA bundle installed.

## Moving from 0.14 to 0.15

- The `PostgresPolicy` CRD adds `azure_workload_identity` to `connection.params.auth.type`. Apply the version-matched CRDs before the controller; until then the API server rejects policies that use it.
- The chart adds `operator.podLabels`, for example `azure.workload.identity/use: "true"` when authenticating with [AKS Workload Identity](/docs/operator-connections). Existing values are unchanged.
- On PostgreSQL 16+, plans no longer revoke the executor's own `ADMIN` memberships or remove its `ADMIN`. A policy blocked by `UnsatisfiableRevoke` on such a membership converges after the upgrade. Executor membership declarations added as a workaround can stay.

## Moving from 0.13 to 0.14

- The CRDs add status fields only: `status.lastAttemptedReconcileAt` on policies, `status.executionPreflight` on candidates, and a `members_options_changed` count in change summaries. Apply the version-matched CRDs before the controller. Chart values are unchanged.
- An automatically applied plan that the executor lacks the authority to run now waits for that authority instead of being abandoned and planned again. Check alerts on plan phases against [how such a plan waits](/docs/operator-plan-approval).
- Candidates are checked against every guard apply runs. A candidate that apply would refuse, such as an adopt-mode schema ownership transfer the policy does not allow, now reports `Ready=False/ExecutionBlocked` with its issues in `status.executionPreflight`.
- On PostgreSQL 16+, membership option changes are planned per grantor. Expect replanned SQL for policies whose `inherit` or `admin` options differ from the database.
- `pgroles diff --review-out` writes review format v3. The explorer still opens v2 files written by 0.13.

## Moving from 0.12 to 0.13

- CRDs and chart values are unchanged. Continue using the chart's version-matched CRDs.
- Function and procedure grants are matched by input types. A policy whose routine grant names a routine that does not exist, a bare name shared by several overloads, or a named-argument signature spelled differently from the catalog now reports `InvalidRoutineTarget`. In 0.12 the first two planned a grant that failed on apply; the third applied, then lost its grant on every second reconcile in authoritative and adopt modes. The condition message lists the signatures to use, such as `process(integer)`. Policies generated by earlier `pgroles generate` versions keep working.

## Moving from 0.11 to 0.12

- Readiness now requires all watches to finish initial synchronization and clears during relists or shutdown. A policy error does not by itself make the operator unready. Allow time for watch initialization during rollout.
- Candidate planning now preserves undeclared object grants when requested by the proposed role definitions. Review replanned candidates; changed effects remain subject to the usual approval checks, and preserved-only drift yields `NoEffects` without an approval plan.
- Consecutive revokes attributed to the same grantor share a role block without reordering effects. Diagnostic SQL hashes and statement counts can change; the semantic approval digest is independent of SQL formatting.
- Metrics and logs share service-instance identity and standard SDK metadata. Review resource-label mapping and per-replica counter aggregation using the [monitoring guide](/docs/operator-monitoring). Duration units remain milliseconds.
- Default-owner bootstrap preflight now recognizes PostgreSQL 16+ `createrole_self_grant=inherit`. This does not grant authority itself; configure the executor as described in [Executor privileges](/docs/executor-privileges).

## Moving from 0.10 to 0.11

- Apply all five version-matched CRDs before starting the new controller. The
  plan schema adds the optional diagnostic `passwordSourceDigest` field; it
  does not replace the approval digest or authorize execution.
- Wildcard revocations now retain each concrete object's grantor. Plans can
  contain more revoke statements, and changed effects require fresh approval.
  Review replacement plans and the executor's authority to act as each grantor.
- Plan creation now distinguishes interrupted creates from collisions with
  existing plans. Changes to password source versions also replace stale plans; review
  and approve the replacement when manual approval is required.
- A policy-level `role_pattern` now supplies the naming convention for schemas
  that omit their own pattern. Previously ignored top-level patterns in CLI
  manifests now take effect. Review generated role names and the resulting plan
  before applying; keep explicit schema patterns where names must stay unchanged.
  The old Kubernetes API pruned the unsupported policy-level field, so reapply
  it after upgrading the CRDs. Existing resources may also contain schema-level
  patterns inserted by the previous CRD's defaulting. Inspect the live resource:
  those values still override the policy pattern. Remove an override only when
  you intend that schema to inherit the new convention. Inspect outstanding
  candidates and plans after the upgrade; review any replacement plans before
  approving them.
- Reconciliation concurrency still defaults to one. Retain that setting unless
  measurements justify increasing it.

The CLI's new Markdown report fingerprint identifies report content. It is not
an approval digest or a database identity check; approve operator plans through
the existing plan workflow.

## Moving from 0.9 to 0.10

- Open plans need fresh approval because the effect digest encoding changed to
  v3. Inspect replacement plans; old decisions do not transfer.
- Replace deprecated `mode: plan` with `mode: observe`.
- Database grant targets must include `object.name`, matching the connected database.
- Review declared memberships in external roles: they now take effect.
- Adopt-mode schema-owner transfers require a separate explicit opt-in.
- Validate policy size limits and UTC whole-second `password_valid_until` values.
- Update JSON consumers for tagged default-privilege `scope`. Bundle output is
  `pgroles.bundle_plan.v2`; ordinary diff JSON remains unversioned, so pin its
  producer version.

Version 0.10.1 changes each controller's default reconciliation concurrency to
one. Keep that default until measurements support a higher value; see
[running the operator](/docs/operator-operations#reconcile-concurrency).

## Verify after upgrading

For each policy, inspect conditions, observed generation, current plan, and
warnings. For apply-mode convergence, require the observed generation to match,
`Ready=True` with reason `Reconciled`, and `Drifted=False`; no plan should remain
Pending, Approved, or Applying. An Applied plan may remain referenced.

Observe mode and manual approval can legitimately have pending changes. Review
replacement plans before approving, then test allowed and denied operations as
actual service identities. Check operator restarts and inspection latency.

If the upgrade fails, inspect [troubleshooting](/docs/operator-troubleshooting)
before retrying. Reverting the chart alone neither downgrades CRDs nor undoes SQL.
