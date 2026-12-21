---
title: Securing ephemeral access
description: Trust models, admission controls, audit, and abuse resistance for ephemeral PostgreSQL access.
---

The pgroles operator enforces bounded PostgreSQL membership and safe lifecycle
transitions. Your deployment must establish who may request, approve, and
administer that lifecycle, and must retain authenticated evidence outside the
mutable Kubernetes objects.

{% callout type="warning" title="Required approval needs a real trust boundary" %}
RBAC on `EphemeralAccessRequest/status` alone cannot separate approval from
other status management. Use admission enforcement for direct Kubernetes API
access, or restrict request APIs to a trusted broker which authenticates users
and records decisions itself.
{% /callout %}

## Choose a trust model

| Model | Who writes requests and decisions | Identity authority | Deployment requirement |
|---|---|---|---|
| Direct Kubernetes API with admission enforcement | Authenticated Kubernetes users or service accounts | Admission `userInfo` | Enforce every control below. The supplied Kyverno policy is a CI-tested starting point. |
| Trusted broker | Only the broker and pgroles controller | The broker's authentication and audit trail | Deny users direct write access; have the broker populate actor fields and preserve its authenticated human-level audit record. |
| Trusted status writers | Any identity holding request/status RBAC | Writer-supplied assertions | Suitable only where every writer is already trusted to request, approve, and manage lifecycle state. This is not independent approval separation. |

`approval.mode: Automatic` removes the approver but does not change the
requester boundary: whoever holds `use` and can create a request can activate
the bundle. `approval.mode: Required` additionally needs an independently
authorized decision maker. A requester without `use` never activates anything
alone: the controller refuses their request, or, where the policy sets
`approval.unentitledRequesters: RequireApproval`, waits for someone else who
holds `approve-unentitled`.

## Required enforcement contract

An admission implementation or trusted broker must provide all of these
controls:

1. Derive `spec.requestedBy` from the authenticated requester rather than
   trusting submitted identity fields.
2. Define who the requester may name as `spec.subject.role`: derive it from an
   identity mapping, authorize the requester-to-subject relationship, or
   deliberately treat `use` as authority to nominate any concrete subject.
3. Evaluate a logical `use` action against the referenced
   `EphemeralAccessPolicy` and record the outcome in `spec.entitlement`,
   overwriting whatever the client sent. Either record `Unentitled` and admit
   the request, leaving the outcome to the controller, or refuse it; never
   admit an unentitled requester as `Entitled` or with the field unset.
4. Authorize a logical `approve` action before accepting an `Approved` or
   `Denied` condition, and the separate `approve-unentitled` action instead
   when the request is recorded as `Unentitled`. A holder of `manage` may
   record the controller's own refusal, reason `RequesterNotEntitled`, without
   either. Reserve that reason for holders of `manage`: retention deletes
   requests by it, so a reviewer must not be able to give their own decision
   the same reason. Nothing waives the check for `Approved` or for a refusal
   with any other reason.
5. Record `status.decidedBy` from the same authenticated decision maker in the
   same update as the terminal condition, for every writer including the
   operator.
6. Bind approval to the exact write-once bundle hash and granted duration, and
   for an escalated request to `approvalRequirement: Escalated`.
7. Let a requester delete only their own request; require lifecycle-management
   authority to delete another request during normal operation, without
   blocking cleanup of a namespace that is already terminating.
8. Prevent requesters and approvers from modifying controller-owned lifecycle
   status or removing finalizers; reserve that authority for a logical `manage`
   action and the operator.
9. Reject client-supplied request finalizers and constrain any other permitted
   metadata according to the deployment's object-size budget.
10. Preserve authenticated create, decision, status, and deletion evidence in an
   independently retained audit system.
11. Bound how many open requests one identity without `use` may hold, so
   admitting them does not let anyone fill the namespace quota or an
   approver's queue.
12. Reserve the `pgroles.io/keep` label, which exempts a request from the
   controller's retention, for holders of `manage`.

The CRD itself enforces immutable request specs, write-once resolution, terminal
decisions, and the required pairing between a decision and `decidedBy`. It also
ties the recorded entitlement to the approval a request needs: a resolved
`Unentitled` request is always `Escalated`, nothing that needs approval reaches
`Applying` or `Active` without `Approved=True`, an escalated approval must
attest the requirement and cannot name the requester as its decision maker, and
a decision is refused once the request can no longer act on it. Those rules
protect object integrity but cannot establish who authenticated to make a
request or decision, or whether the recorded entitlement is true.

### How this relates to plan approval

`PostgresPolicyPlan` decisions and request decisions follow one design, with
these differences:

| Plan decisions | Request decisions |
|---|---|
| A decision is a terminal `Approved` or `Denied` condition plus `decidedBy`, in one status write; the phase follows the condition. | The same, including when the controller wrote the decision. |
| The controller may author a decision; the reason names the mechanism (`AutoApproved`) and `decidedBy` the authenticated writer. | The controller authors refusals only, with reason `RequesterNotEntitled`. `decidedBy` is the operator's ServiceAccount under admission, or the reserved name `system:pgroles-operator(requester-entitlement)` without it. |
| The `approve` check is waived for holders of `manage`, decided by SubjectAccessReview and never by account name. | The waiver covers one refusal only, the controller's `RequesterNotEntitled`, and only a `manage` holder may record that reason. The operator can never approve. |
| Under `approval: auto` the operator records `Approved`. | `Automatic` requests activate without a decision; `status.approvalRequirement: NotRequired` records why. |
| A decision on a plan that cannot use it is accepted and signalled with `ApprovalIgnored`. | A decision that could have no effect is refused by the API server. |
| A plan whose inputs change is superseded and a replacement is opened. | The request is cancelled with `AccessPolicyChanged`; the requester submits a new one. |
| Terminal plans are pruned by count; `pgroles.io/keep=true` exempts one. | The same, for the controller's `RequesterNotEntitled` refusals only. |

### Who may change approval settings

`approval.mode` and `approval.unentitledRequesters` decide whether a person
gates access, so treat write access to `EphemeralAccessPolicy` as a platform
responsibility: its author already chooses the memberships in the bundle.

- `unentitledRequesters: RequireApproval` widens who can reach an approver but
  grants nothing until someone holds `approve-unentitled`. That verb is RBAC, so
  a policy editor cannot complete the widening alone. If nobody holds it,
  escalated requests wait until they expire.
- A policy editor can still change `mode: Required` to `Automatic`. Changing
  either field cancels requests pending under the old value, so the settings
  cannot be weakened underneath a request an approver is looking at.

Where policy editors are not the platform team, restrict the block in
admission. This example lets only one group change it; bind it with the `Deny`
action:

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: pgroles-protect-ephemeral-approval-settings
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [pgroles.io]
        apiVersions: [v1alpha1]
        operations: [CREATE, UPDATE]
        resources: [ephemeralaccesspolicies]
  validations:
    - expression: >-
        'platform-admins' in request.userInfo.groups ||
        (oldObject != null && object.spec.approval == oldObject.spec.approval)
      message: Only platform administrators may set or change spec.approval.
```

## Why status RBAC is insufficient

Kubernetes custom resources support only the optional `/status` and `/scale`
subresources; a CRD cannot define a separately authorizable `/approval`
subresource. The
[Kubernetes CRD documentation](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/#subresources)
describes the available subresources.

Consequently, permission to patch `EphemeralAccessRequest/status` is broad
enough to submit approval conditions as well as ordinary lifecycle status.
Admission enforcement must inspect the actual transition and authorize the
logical operation, or a trusted broker must be the only non-controller status
writer.

## CI-tested Kyverno reference implementation

pgroles ships tested authorization and lifecycle controls for clusters which
already use Kyverno:

- `k8s/security/ephemeral-access-rbac.yaml` defines the logical `use`,
  `approve`, `approve-unentitled`, and `manage` roles.
- `k8s/security/ephemeral-access-kyverno.yaml` authenticates actor fields,
  performs `SubjectAccessReview` checks, and protects lifecycle status and
  finalizers. The Helm chart renders the same policies from
  `admissionPolicies.enabled`.
- `k8s/security/plan-decision-kyverno.yaml` does the equivalent for
  `PostgresPolicyPlan` approvals.

The reference profile is tested in CI with Kyverno 1.18.2. Other Kyverno
versions are not currently verified by pgroles. Install Kyverno using the
supported method for your cluster, then apply the pgroles manifests:

```shell
kubectl apply -f k8s/security/ephemeral-access-rbac.yaml
helm upgrade pgroles-operator oci://ghcr.io/thepartly/charts/pgroles-operator \
  --namespace pgroles-system --reuse-values \
  --set admissionPolicies.enabled=true
```

Prefer the chart for the admission policies. `admissionPolicies.enabled`
defaults to `false` — the policies are Kyverno custom resources, so enabling
them without Kyverno present fails the install — but leaving it off means
decisions are unattributed and `approval.mode: Required` is not an approval
boundary. Turn it on as soon as Kyverno is in the cluster. Both policies
recognise the operator's own writes by authorization rather than by
ServiceAccount name, so a non-default `operator.serviceAccount.name` or
namespace needs no adjustment. Per-policy flags
`admissionPolicies.planDecision.enabled` and
`admissionPolicies.ephemeralAccess.enabled` are on by default under it.

If you are not using the chart, apply the mirrored manifests. They carry
nothing install-specific:

```shell
kubectl apply -f k8s/security/ephemeral-access-kyverno.yaml
kubectl apply -f k8s/security/plan-decision-kyverno.yaml
```

Whichever path you use, the operator's own role must grant the logical `manage`
verb — on `ephemeralaccesspolicies` for the ephemeral policies and on
`postgrespolicies` for plan decisions. Both shipped operator roles do. Grant it
to controllers only: on `postgrespolicies` it exempts the holder from the
approve-verb check on plan decisions.

Bind the requester and approver ClusterRoles to deployment-specific users,
groups, or brokers. Prefer namespace-scoped `RoleBinding` objects so access to
one namespace does not imply access to every pgroles installation:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: database-access-requesters
  namespace: pgroles-system
subjects:
  - kind: Group
    name: database-users
    apiGroup: rbac.authorization.k8s.io
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: pgroles-ephemeral-access-requester
```

Create an equivalent namespaced binding to
`pgroles-ephemeral-access-approver` for the approver group, and bind
`pgroles-ephemeral-access-escalation-approver` only where a policy sets
`unentitledRequesters: RequireApproval`. The two approval verbs are
independent: holding `approve` does not let someone approve an escalated
request. A role that grants `*` verbs on `ephemeralaccesspolicies` confers
both. The pgroles operator service account deliberately has none of `use`,
`approve`, or `approve-unentitled`; its controller ClusterRole carries `manage`,
through which it can refuse a request and can never approve one.

Any authenticated identity that can `create` requests in the namespace can now
have one stored, and can read back whatever the controller writes to it. Grant
`create` as narrowly as before; `use` decides the outcome, not who may reach
the API.

The reference implementation:

- replaces `spec.requestedBy` with the authenticated request creator;
- records in `spec.entitlement` whether that creator holds `use` on the
  referenced access policy, replacing any submitted value, and refuses a write
  whose stored value differs from a fresh check;
- admits at most three open requests per requester recorded as `Unentitled` in
  a namespace, counting `Pending`, `PendingApproval`, `Applying`, `Active`, and
  `Revoking`;
- lets requesters delete their own requests but requires `manage` to delete
  another caller's request during normal operation;
- allows the namespace controller to complete deletion once the namespace is
  already terminating, without admission blocking pgroles finalizer attempts;
- requires `approve` for terminal decisions, or `approve-unentitled` when the
  request is recorded as `Unentitled`, except that a holder of `manage` may
  record the `RequesterNotEntitled` refusal;
- requires `manage` to record that reason, so a reviewer's decision can never
  be mistaken for the controller's and pruned;
- replaces `status.decidedBy` with the authenticated decision maker;
- requires `manage` to set or change the `pgroles.io/keep` label;
- restricts approvers to their decision conditions;
- rejects client-supplied request finalizers and requires `manage` for
  operator-owned status and finalizer changes; and
- validates an approval's bundle hash and duration, and
  `approvalRequirement: Escalated` on the approval of an escalated request.

{% callout type="warning" title="Bind the requester to the database login" %}
The reference Kyverno profile authenticates the requester and checks `use`.
It allows that requester to nominate any subject the access policy accepts.
With `subjectMode: ExistingLogin`, that includes logins outside the target
policy. The PostgreSQL role OID protects against replacement of a login.
It cannot establish who owns it.
{% /callout %}

For self-service access where Kubernetes usernames exactly match database
login names, add this CEL validation to a fail-closed admission policy for
`CREATE` on `pgroles.io/v1alpha1` `ephemeralaccessrequests` and bind it with
the `Deny` action in every namespace that offers self-service access.

```yaml
validations:
  - expression: object.spec.subject.role == request.userInfo.username
    message: Request access only for your own database login.
```

Keep the existing entitlement rules. If names differ, use an authoritative
identity mapping in admission or a trusted broker. Test that a requester
with `use` can request their own login and is denied for a second valid
login. Apply this check for both automatic and approved requests.

Namespace deletion does not guarantee PostgreSQL revocation. Kubernetes may
delete the connection Secret, access policy, target policy, or scoped plan
before a request finalizer can use them. Before deleting a namespace, delete
its ephemeral access requests and access policies, wait for their finalizers to
complete, and verify that active memberships have been revoked. The namespace
termination exception prevents admission deadlock; it does not replace that
drain procedure.

Kyverno mutation occurs before schema validation, so client-supplied actor
fields are replaced before the CRD validates and persists the object. The
[Kyverno mutation documentation](https://kyverno.io/docs/policy-types/cluster-policy/mutate/)
describes that admission order.

These manifests are a reference implementation, not an operator runtime
dependency. Complete the deployment-specific subject mapping and metadata
budget choices described above. An alternative admission controller or broker
is acceptable if it satisfies the same enforcement contract. Test create,
approve, deny, delete, lifecycle-status, finalizer, and forged-identity paths
before enabling user access.

## Switching to ExistingLogin

Admission checks on `CREATE` do not run again when the controller retries an
old request. A request can exist without any status if the controller has
not seen it yet. Before changing an existing access policy, freeze new
requests for that policy from all writers, including brokers. Install and
test the requester-to-login check above. Suspending the policy alone still
allows requests to accumulate.

Set `ns` and `policy` to the namespace and access policy name. List every
request without an immutable bundle, including requests with no status.

```sh
kubectl -n "$ns" get ephemeralaccessrequests.pgroles.io -o json |
  jq -r --arg policy "$policy" '
    .items[] | select(.spec.accessPolicyRef.name == $policy and
                      .status.resolvedAccess == null) |
    [.metadata.name, .metadata.creationTimestamp, .spec.requestedBy.username,
     .spec.subject.role, .status.lastError] | @tsv'
```

Review the results and delete each unresolved request by name while writes
remain frozen. Leave finalizers in place.

```sh
kubectl -n "$ns" delete ephemeralaccessrequests.pgroles.io "$name" --wait=true
```

Rerun the query and verify it succeeds with no rows. Switch the policy to
`ExistingLogin`, wait for the new generation to be accepted, then reopen
submissions. Ask affected users to submit fresh requests through admission.

## Identity and durable audit

`spec.requestedBy` and `status.decidedBy` make the current request and lifecycle
logs self-describing. They are authoritative only to the extent that admission
or the broker prevents callers from choosing them.

In-cluster policy, request, plan, status, and Event objects are operational
state. They are **not the system of record**: finalizers, retention, garbage
collection, administrators, and etcd lifecycle can remove or rewrite them.
Retain Kubernetes API audit events or broker audit events in an off-cluster
backend with an independent retention policy.

This Kubernetes audit-policy fragment records request and response bodies for
security-relevant pgroles mutations. It is API-server configuration, not a
Kubernetes object to apply with `kubectl`; configure it through the control
plane or the audit controls exposed by your managed Kubernetes provider.

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages:
  - RequestReceived
rules:
  - level: RequestResponse
    verbs: [create, update, patch, delete]
    resources:
      - group: pgroles.io
        resources:
          - ephemeralaccesspolicies
          - ephemeralaccessrequests
          - ephemeralaccessrequests/status
          - postgrespolicyplans
          - postgrespolicyplans/status
  - level: Metadata
    resources:
      - group: pgroles.io
        resources: ["*"]
```

`RequestResponse` captures subjects and justifications, so protect the audit
backend accordingly. At minimum, retain request creation, status decisions, and
deletion with the authenticated caller and admission result. In the trusted
broker model, Kubernetes sees the broker identity; the broker must separately
retain the authenticated end-user identity.

Every request lifecycle transition also emits a structured
`pgroles.ephemeral_access.lifecycle` log with request UID, access-policy UID,
target-policy UID, bundle hash, subject, requester, decision maker, old and new
phase, reason, and lifecycle timestamps. Configure OTLP export or another
container-log pipeline to append-only or otherwise tamper-resistant off-cluster
storage. Kubernetes Events and metrics are operational signals, not durable
audit records.

## Bound resource consumption

The CRD bounds every user-controlled ephemeral spec and status string and
collection. One access policy may contain at most 32 memberships, one actor at
most 64 groups, and justification and description text at most 2 KiB.
Kubernetes `metadata` has separate platform limits and is not governed by the
CRD's nested schema; the reference admission policy rejects client-supplied
request finalizers, but deployments which permit annotations or labels should
also bound them in admission. Per-object bounds do not limit how many objects a
caller can create.

Apply a Kubernetes `ResourceQuota` in every namespace where ephemeral access is
enabled. The supplied example permits 50 access policies and 500 retained
requests:

```shell
kubectl apply -f k8s/security/ephemeral-access-resource-quota.yaml
```

Edit its namespace and limits for expected request volume and retention. The
quota rejects excess objects before they enter the controller cache or
reconciliation queue. It limits persisted requests, not simultaneous active
grants; policy-level concurrency limits are tracked separately in
[issue #163](https://github.com/thepartly/pgroles/issues/163).

Admitting requests from identities without `use` adds two bounds of its own.
The reference admission policy caps open requests per such requester, and the
controller keeps only its newest `RequesterNotEntitled` refusals per requester and per
namespace (`EPHEMERAL_REQUEST_RETENTION_UNENTITLED`, default 5, and
`EPHEMERAL_REQUEST_RETENTION_UNENTITLED_CEILING`, default 200), deleting older
ones. Each refusal also emits one Warning Event and one lifecycle log record.
Size the namespace quota above the ceiling plus expected legitimate volume.

Delete other terminal request objects according to an explicit retention policy
after their durable audit records have been exported.

## Residual risks

- Revocation prevents a new `SET ROLE` but does not de-elevate a session which
  already assumed the granted role. Bound or evict pooled sessions when access
  must end at a wall-clock deadline.
- A cluster administrator can bypass admission, alter objects, or remove
  finalizers. Cluster-admin activity must be covered by the external audit
  boundary.
- Force-removing a request or policy finalizer can strand membership. Durable
  authoritative reconciliation may heal it; additive mode may not.
- A namespace `ResourceQuota` limits object count, not active database access.
  Choose a conservative quota until policy-level concurrency ceilings exist.
- `use` is evaluated at request creation and recorded. Removing that
  permission later does not cancel a pending request or revoke an active one,
  and granting it later does not revive a refused one; delete the request or its
  access policy to trigger revocation, or submit a new request.
- `spec.entitlement` is trustworthy only under admission enforcement or a
  trusted broker. Without one, any writer can record `Entitled`, exactly as
  they can choose `requestedBy`.
- An escalated request discloses its resolved bundle, role names included, to a
  requester who lacks `use`. Leave `unentitledRequesters` at `Reject` where that
  matters.
- Without admission enforcement any status writer can record the
  `RequesterNotEntitled` reason, and retention will treat that request as the
  controller's.
- The retention bound deletes the controller's oldest refusals. The
  off-cluster audit stream is the record of those attempts.
- OTLP logs, Kubernetes Events, and in-cluster status improve operations but do
  not replace authenticated, independently retained audit evidence.
