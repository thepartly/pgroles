---
name: pgroles-operator
description: Configure, review, operate, and troubleshoot the pgroles Kubernetes operator and PostgresPolicy resources. Use when editing a PostgresPolicy or Helm release, reviewing or approving plans, diagnosing conflicts or status conditions, forcing reconciliation, or coordinating maintenance with the operator.
license: MIT
compatibility: Live operations require Kubernetes access; CLI workflows require a pgroles version compatible with the deployed operator and CRDs.
---

# Pgroles Operator

Use the deployed chart and CRD as the schema authority. Do not copy fields from
newer upstream documentation into an older cluster.

Load the `pgroles-policy` skill as well when changing roles, profiles, grants,
memberships, ownership, default privileges, or retirements.

Install or upgrade with the Helm instructions for the target release. Always
inspect chart values and rendered resources before applying an upgrade:

```bash
helm show values oci://ghcr.io/thepartly/charts/pgroles-operator \
  --version <version>
helm template pgroles-operator \
  oci://ghcr.io/thepartly/charts/pgroles-operator \
  --version <version> --namespace pgroles-system --include-crds \
  --values values.yaml > pgroles-operator-rendered.yaml
```

Helm does not upgrade objects shipped in a chart's `crds/` directory. Apply the
version-matched CRDs explicitly before upgrading the controller:

```bash
set -euo pipefail
helm show crds oci://ghcr.io/thepartly/charts/pgroles-operator \
  --version <version> > pgroles-operator-crds.yaml
test -s pgroles-operator-crds.yaml
kubectl apply --server-side -f pgroles-operator-crds.yaml
helm upgrade --install pgroles-operator \
  oci://ghcr.io/thepartly/charts/pgroles-operator \
  --version <version> --namespace pgroles-system --create-namespace \
  --values values.yaml
```

Review the rendered CRD and workload diff before applying it. The API is
`v1alpha1` and has no conversion webhook; check release notes for compatibility
and rollback implications.

## Execution And Reconciliation

Two independent controls determine behavior:

- `spec.mode: observe` computes and publishes a filtered plan without executing
  PostgreSQL SQL.
- `spec.mode: apply` may execute the filtered plan, subject to `spec.approval`.
- `spec.reconciliation_mode` selects `additive`, `adopt`, or `authoritative`
  filtering. See the policy skill before changing it.

Treat `observe` to `apply`, approval changes, and stronger reconciliation modes as
operational database migrations. Review generated SQL and replacement access
before enabling execution.

## Policy Scope And Conflicts

Prefer one policy per database. Multiple policies may share a database, or the
databases of one server, only when neither can undo the other's work.

A policy claims the roles it creates, the schemas it declares and each grant it
asserts; a role it only grants to is a reference. `adopt` and `authoritative`
revoke undeclared privileges of declared roles (external included) in the
schemas the policy names, on the database if it declares a database grant, and
in global default privileges of owners it names, and remove undeclared members
of roles it creates or lists `exclusive`. `additive` revokes only what it names.
Read the `ConflictingPolicy` message: it names the peer and each rule. The
full rule list is in the operator troubleshooting guide.

For a shared role, create it in one policy and declare it `external: true` in
the others. That is safe in any mode while no two policies name the same
schema; otherwise run the non-creating policies `additive`.

Peers are matched by the server's own report (`status.resolved_database_target`),
not by Secret, across every namespace the operator watches. Policies on other
databases of the same server are compared on role, membership and retirement
rules only. A peer is compared only after it has connected once, so two new
policies can each apply once before both report the conflict. Separate
namespace-scoped operator installs do not see each other.

For Azure Database for PostgreSQL Flexible Server on AKS, use structured
`connection.params` with `auth.type: azure_workload_identity`. Set the operator
ServiceAccount annotation `azure.workload.identity/client-id` and pod label
`azure.workload.identity/use: "true"`; the AKS webhook supplies the projected
assertion and Azure identity environment. Do not set `password` or
`passwordSecret`. Declare the Entra PostgreSQL principal as `external: true`
when referenced in the policy, and verify its server-side mapping and executor
privileges separately. See [operator connections](https://thepartly.github.io/pgroles/docs/operator-connections/#aks-workload-identity-for-azure-postgresql-flexible-server)
for the full configuration. Azure policies share the Entra identity supplied by
the operator pod environment; per-policy impersonation is not supported.
Configuration is loaded once at startup; restart the operator after changing
identity settings or `AZURE_AUTHORITY_HOST`. The assertion file is re-read on
every exchange.

Azure may attribute creator ADMIN memberships to `azuresu`; inspect and
preserve their actual options. When a plan creates a role and declares the
executor as its member with `admin: true`, pgroles grants that membership
without ADMIN, because `CREATE ROLE` already gave it. pgroles verifies that
edge with a rolled-back probe first. On AlloyDB an executor holding
`alloydbsuperuser` gets no creator edge and its grants are recorded as the
bootstrap superuser's, so ADMIN stays in the grant and those memberships are
changed or revoked without `GRANTED BY`. Token authentication success alone
does not certify the SQL lifecycle; see the Azure connection guide.

Observe-only and suspended policies do not block peers, since they cannot
execute. An observe policy still reports its own conflict, and either kind runs
the check again before it next applies. A policy that can no longer connect
keeps its last target and can keep blocking a peer; suspend or delete it.

## Rollout Workflow

1. Verify the target chart version, CRDs, connection configuration, executor privileges,
   and provider/IaC prerequisites.
2. Render the actual Kubernetes overlay or Helm release.
3. Start in `mode: observe` for brownfield or high-impact changes.
4. Inspect the `PostgresPolicyPlan`, SQL, change summary, revocations, role
   retirements, and transitive memberships.
5. Move to `mode: apply` with the smallest safe reconciliation mode and approval
   policy.
6. Wait for apply-mode convergence, then test positive and negative operations
   as the actual service identities.
7. Remove temporary grants or old credentials only after the replacement access
   and workload rollout are verified.

Argo CD `Synced`, resource creation, or a `Ready=True` condition alone does not
prove database convergence.

## Status Interpretation

`Ready=True` records a completed successful controller outcome. It may remain
while another reconcile starts or contends for a lock, and it can mean
`Planned` rather than applied.

`Drifted=True` means the latest successfully computed, reconciliation-mode-
filtered plan has pending changes. The condition may be absent during
reconciliation, suspension, conflict, or failure; absence is not in-sync proof.

For convergence within the selected reconciliation mode, require all of:

- `spec.mode: apply`
- `status.observed_generation == metadata.generation`
- `Ready=True` with reason `Reconciled`
- `Drifted=False`
- no current plan in `Pending`, `Approved`, or `Applying`

An `Applied` plan may remain referenced. Only authoritative mode represents full
convergence within pgroles' managed inspection scope; additive mode can leave
existing attributes and undeclared access untouched.

## Force Reconciliation

Prefer the version-matched CLI and specify the namespace:

```bash
pgroles reconcile postgrespolicy/<name> -n <namespace> --wait --timeout 2m
kubectl -n <namespace> get postgrespolicy <name> -o yaml
```

`--wait` succeeds when `status.lastHandledReconcileAt` shows the request
reached a successful planning or reconciliation outcome; it does not guarantee
SQL was applied. It fails with the `Ready` reason as soon as
`status.lastAttemptedReconcileAt` shows the request ran and was suspended,
conflicted, refused or failed. Lock contention leaves both unset: that
reconcile has not run yet.

## Plans And Approval

Before approving a plan:

- confirm it targets the current policy generation and database state
- inspect SQL and the change summary, not only the total count
- verify external identities and referenced schemas exist
- inspect revocations, membership removals, ownership changes, and retirements
- reject or allow supersession rather than approving a stale plan
- check `status.targetPhysicalIdentity` and `status.targetLogicalFingerprint`
  name the database you intend. Both are bound into the approval, so a plan
  whose target moved — a repointed connection Secret, a restore, a major
  version upgrade, a blue-green cutover — is superseded instead of executing,
  and needs a fresh approval. Set
  `spec.connection.requirePhysicalIdentity: true` to refuse to proceed at all
  when `pg_control_system().system_identifier` cannot be read.

Approve or reject the current plan explicitly:

A decision is a write to the plan's status subresource: one terminal `Approved`
or `Denied` condition plus the deciding identity, in the same write. There are
no approval annotations — setting `pgroles.io/approved` does nothing.

Prefer the `kubectl pgroles` plugin. It refuses if the plan is no longer the one
that was reviewed. Decide only when a person asked for that decision on that
plan, and pass the digest they reviewed:

```bash
kubectl pgroles show <plan-name> -n <namespace>
kubectl pgroles approve <plan-name> -n <namespace> --digest <reviewed-digest>
```

A person can also decide in a browser with `pgroles ui`. Without either:

```bash
kubectl -n <namespace> patch pgplan <plan-name> \
  --subresource=status --type=merge -p '{
    "status": {
      "conditions": [{
        "type": "Approved", "status": "True",
        "reason": "ApprovedByReviewer",
        "message": "reviewed change summary",
        "lastTransitionTime": "'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'"
      }],
      "decidedBy": {"username": "'"$(kubectl auth whoami -o jsonpath='{.status.userInfo.username}')"'"}
    }
  }'
```

Reject by writing `Denied` with reason `DeniedByReviewer` in place of
`Approved`. A merge patch replaces the whole `conditions` array — never append a
second `Approved` entry alongside the `Approved=False` a plan is created with,
or the CRD's terminality rule wedges the plan. A decision is terminal and
write-once; iterating means a new plan, not an edited decision.

Under `approval: auto`, a plan stays `Pending` while the executor lacks the
authority it needs (`Ready=False`, reason `ExecutorAuthority`); nothing runs, and
later reconciles reuse that plan rather than opening new ones. Fix the authority
gap or change the policy — do not grant broad provider administration to get
past the check. Denying the waiting plan voids only that plan; set
`approval: manual` or `suspend` to stop automatic execution.

After approval, wait for `Applied` and then verify the parent policy's convergence
conditions. A plan object supports review and recent history, but is not
independent proof of current database state and may be removed by terminal-plan
retention.

## Preview A Change Beside An Enforcing Policy

To see what a proposed change would do while the live policy keeps enforcing,
file a `PostgresPolicyCandidate` — do not flip the policy to `mode: observe`,
which stops enforcement for everything, and do not edit the live spec to read
the diff.

```yaml
apiVersion: pgroles.io/v1alpha1
kind: PostgresPolicyCandidate
metadata:
  name: <policy>-add-reporting-x7k2p
  namespace: <namespace>
spec:
  policyRef:
    name: <policy>
  # The full proposed policy content — what spec would become, not a delta.
  content:
    roles:
      - name: reporting_reader
        login: false
    grants:
      - role: reporting_reader
        object: { type: database, name: app }
        privileges: [CONNECT]
```

The operator plans the candidate inside the parent's reconcile, with the same
credentials and locks, against post-enforcement state. Read the result from the
candidate's own plan:

```bash
kubectl -n <namespace> get pgcand <candidate>
PLAN="$(kubectl -n <namespace> get pgcand <candidate> -o jsonpath='{.status.planRef.name}')"
kubectl -n <namespace> get pgplan "$PLAN" -o jsonpath='{.status.sqlInline}'
```

Interpretation:

- `content` is the whole desired state; the plan is the diff from current
  reality, so an unchanged section produces no SQL.
- `Ready=False, reason=BlockedByActivePolicy` means the parent is failing or
  has its own plan awaiting a decision; the candidate is planned once the
  parent settles. A parent whose plan an apply guard refused before any SQL
  ran (`ExecutorAuthority`, `OwnerTransferBlocked`, `UnsafeRoleDrops`) is the
  exception: candidates are still planned, with
  `executionPreflight.parentState=ExecutionBlocked`, so a repair can be
  previewed while the policy it fixes is degraded.
- Candidate planning filters undeclared object-grant revokes using the proposed roles' `preserve_undeclared_grants` setting, before SQL and approval digest generation. Explicit absence, default privileges, and memberships retain their normal semantics.
- Candidate planning runs every apply guard — executor authority, the
  adopt-mode schema-owner-transfer refusal and role-drop safety — on the final
  filtered changes and actual target, with the parent's execution settings
  (`mode`, `allow_schema_owner_transfers`). They are the functions apply calls,
  so a preview and the apply it predicts cannot disagree. Gate each
  environment's candidate: a staging parent that allows ownership transfers
  says nothing about a production parent that does not. Same-database
  overrides keep their own executor pool while sharing only database locks.
  Status writes use UID and resourceVersion preconditions; conflicting
  invalidation rechecks current ownership and terminal state. Known blockers
  leave the review SQL and plan reference available with
  `Ready=False/ExecutionBlocked` and phase `Planned`.
  `status.executionPreflight` carries `Blocked` or `NoKnownBlockers`
  eligibility, guard/code/message diagnostics, and the `evaluatedAt`,
  `parentGeneration` and `parentState` it was computed against. For SQL
  previews, CI requires candidate Ready=True and NoKnownBlockers,
  `parentGeneration` equal to the parent's current generation, an
  `evaluatedAt` newer than the gate's start, and `parentState=Converged` (or
  `ExecutionBlocked` when reviewing a repair of that policy). Absence of a
  current result must fail the gate. NoEffects is the separate no-SQL outcome.
  Apply reruns every guard against fresh state. Advisory warnings are not
  guards and do not affect eligibility. Changed effects require a replacement
  plan at promotion; the approved digest does not bypass execution checks.
- Preflight covers current parent settings. A CI gate claiming apply eligibility
  requires `spec.mode=apply`, matching parent generation and a fresh evaluation.
  Observe executes nothing and permits review of ownership transfers; its
  passing result does not establish future apply eligibility. Mode changes
  re-evaluate guards. Flag-only edits retain identical SQL and approval while
  refreshing eligibility. Covered local retirement hazards are warnings;
  foreign-database dependencies remain blockers, and preview runs no cleanup.
  NoEffects clears the preflight result. Offline validate/graph/WASM cannot
  assess parent settings or live drop dependencies; these checks are uncovered.
- The spec is immutable. Revise by filing a successor that names this
  candidate in `spec.replaces`.
- Approving the candidate's plan executes nothing by itself. Execution happens
  only when the same content is merged into the policy spec, at which point the
  operator recognises the promotion and runs the plan that was reviewed —
  still digest-checked against fresh effects.
- `spec.target.connectionRef` previews the content against a different
  database; such a plan is a preview only and can never be promoted onto the
  parent's target.

## Ephemeral Access

Use `EphemeralAccessPolicy` for a GitOps-managed, bounded bundle of concrete
memberships and `EphemeralAccessRequest` for one runtime lease. Do not patch
`PostgresPolicy` memberships for just-in-time access. When a provider provisions logins
independently, `subjectMode: ExistingLogin` allows them without declaring them
in the target policy. Enforce requester-to-login mapping before enabling it.

For `approval.mode: Required`, first choose an admission-enforced or trusted
broker model. Kubernetes RBAC cannot isolate approval writes on a CRD's
`/status` subresource. The version-matched Kyverno and RBAC manifests under
`k8s/security/` are the CI-tested reference implementation, not an operator
runtime dependency. Any alternative must authenticate requester and decision
identities, define who may select each PostgreSQL subject, authorize the logical
`use`, `approve`, `approve-unentitled`, and `manage` actions, bind the exact
resolved bundle hash and duration, restrict cross-request deletion, reject
client-owned finalizers, and protect controller-owned lifecycle state. The reference `use` check delegates
selection of any concrete subject; add an identity mapping where that is too
broad. Verify `status.observedGeneration`, request phase, expiry, request-owned
scoped plan, and database membership rather than treating creation or approval
alone as success.

Every request supplies `spec.requestedBy`. The supplied Kyverno reference policy
replaces it from authenticated admission `userInfo` and records the identity
which approves or denies in write-once `status.decidedBy`. Without that
admission boundary both fields are broker assertions, not independent proof.
A requester without `use` still gets a request object: admission records
`spec.entitlement: Unentitled` and the controller decides. Under the default
`approval.unentitledRequesters: Reject` the request ends in phase `Denied` with
reason `RequesterNotEntitled` and no resolved bundle; that is the expected
answer, not a fault. With `RequireApproval` it waits in `PendingApproval` with
`status.approvalRequirement: Escalated`, and only a holder of
`approve-unentitled` other than the requester can approve it, with
`approvalRequirement: Escalated` on the `Approved` condition. Never set
`spec.entitlement` by hand, and do not grant `use` merely to make a denial go
away. The controller keeps the newest entitlement denials only
(`EPHEMERAL_REQUEST_RETENTION_UNENTITLED`, default 5 per requester); label a
request `pgroles.io/keep=true` to retain it.

Apply a namespace `ResourceQuota` for
`count/ephemeralaccessrequests.pgroles.io` and
`count/ephemeralaccesspolicies.pgroles.io`; the repository ships
`k8s/security/ephemeral-access-resource-quota.yaml` as a tunable example.
For a single-namespace installation, set the Helm value
`operator.watchNamespace`; this scopes all watches and changes the chart RBAC
from cluster-wide roles to a namespaced `Role` and `RoleBinding`.

Deleting a request revokes its final-owner memberships through a finalizer.
Deleting an access policy is revoke-all, while suspension blocks new activation
and leaves active requests on their existing deadlines. Never force-remove
finalizers: authoritative reconciliation may repair the edge later, but
additive reconciliation can strand access. Membership expiry does not terminate
an existing session which already executed `SET ROLE`; apply a separate session
or pool lifetime when that guarantee is required.

## Suspension And Maintenance

`spec.suspend: true` prevents new work after a reconcile observes the suspended
spec. It does not cancel SQL already executing. The in-flight apply transaction
continues to commit or roll back.

`Paused=True` shows that a reconcile observed suspension. It is not a general
cross-replica drain barrier because suspension is handled before pgroles acquires
the per-database advisory lock. For destructive database maintenance, coordinate
an explicit operator writer drain appropriate to the deployment, such as safely
scaling the operator to zero and waiting for pod termination. Account for the
cluster-wide impact before doing so.

Resume reconciliation before removing recovery or maintenance-blocking state,
then force reconciliation and verify recovery.

## Generated-password crash recovery

The operator writes a generated password Secret after approval and before SQL.
If it crashes between those steps, preserve that Secret. A changed password
source supersedes the old plan with `PasswordSourceChanged`; review and approve
the replacement plan, which reuses the credential. Do not delete the Secret or
reapprove the superseded plan. Verify the replacement is `Applied`, the parent
policy converges, and the credential authenticates without exposing its value.
New plans record a diagnostic `passwordSourceDigest`; older plans without it
still fail closed through the approval digest and may show a generic replacement
reason.

For `PlanNameCollision`, allow the operator to retry with a fresh name. It
preserves the existing plan and decision; do not delete a decided plan to
unblock replacement creation.

## Troubleshooting Order

1. Confirm Kubernetes context, namespace, chart version, CRD, and policy
   generation.
2. Read all conditions, `last_error`, current plan, and recent Events.
3. Inspect operator logs without exposing Secrets or database URLs.
4. Confirm the connection identity and referenced Secrets exist.
5. Check policy ownership conflicts and overlapping role/schema claims.
6. Verify the executor's PostgreSQL ownership, grant options, role administration,
   and managed-provider limitations. For `ColumnGrantOverlap`, review the named
   relation and column with the grantor. PostgreSQL would remove a column
   privilege outside the plan. Resolve the overlap before retrying.
7. Recompute the plan only after resolving prerequisites; do not repeatedly
   approve unchanged failing SQL.

Policy deletion means stop managing. The operator intentionally leaves roles and
grants in the database.

## Monitoring

Use the version-matched `examples/monitoring` reference for optional Collector
and Kubernetes policy-state collection. Keep monitoring inventory independent
of the operator: empty installations need a runtime signal, and expected-policy
records distinguish missing extraction from intentional absence. Policy alerts
should retain cluster, namespace, name and UID, while dropping changing failure
reasons from their identity. Give never-successful policies a creation-time
grace, exclude suspension and observe mode from enforcement alerts, and tune
`monitoring.pgroles.io/stale-after-seconds` with `spec.interval`. Manual approval
waiting normally reports Ready=True and is not a failure.

Verify actual exported metric names and units before applying dashboard queries.
Counters count observations/reconciliations, not distinct policies. Preserve
resource instance identity across replicas, use only one log ingestion path, and
retain lifecycle audit events externally. Validate monitoring changes with
`scripts/check-monitoring.sh` and `scripts/check-monitoring-e2e.sh`.
