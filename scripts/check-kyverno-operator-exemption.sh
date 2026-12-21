#!/usr/bin/env bash
# Assert the plan-decision and ephemeral-access Kyverno policies tell the
# operator's own status writes from a reviewer's decision by authorization,
# not by identity.
#
# The exemption decides whether a status write is subject to the approve-verb
# check. Keying it on a ServiceAccount username makes it install-specific, and
# wrong in two silent ways: it stalls plans when it names an account the
# operator does not run as, and it hands the approve-verb bypass to whoever can
# create that account when it names one this install does not own. The policy
# therefore asks a SubjectAccessReview for the logical `manage` verb, which the
# operator's controller role grants.
#
# What that shape has to keep true is checked here rather than eyeballed: the
# policy renders identically for every install, it names no ServiceAccount, it
# actually performs the `manage` review, and `manage` is granted to controllers
# and withheld from reviewers.
#
# The ephemeral-access policy carries a narrower form of the same exemption:
# a `manage` holder may record the `RequesterNotEntitled` denial (the operator
# denies a requester that lacks `use`), no other denial, and never an approval;
# and only a `manage` holder may record that reason. Its assertions are at the
# end.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

chart=charts/pgroles-operator
policy_file="$chart/files/kyverno-plan-decision.yaml"
mirror=k8s/security/plan-decision-kyverno.yaml

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

failed=0

# Reads a manifest stream on stdin and exits 0 when the named Role or
# ClusterRole authorizes a verb (default `manage`) on a pgroles.io resource
# (default postgrespolicies).
#
# RBAC's `*` matches every value in its list, so a rule carrying it confers
# `manage` just as a literal does. The negative assertion below is the one that
# matters here — a reviewer role with a wildcard would be exempt from the
# approve check while a literal-only match reported it clean.
grants_manage="$tmpdir/grants_manage.py"
cat >"$grants_manage" <<'PY'
import sys
import yaml


def covers(values, wanted):
    return "*" in (values or []) or wanted in (values or [])


role = sys.argv[1]
resource = sys.argv[2] if len(sys.argv) > 2 else "postgrespolicies"
verb = sys.argv[3] if len(sys.argv) > 3 else "manage"
for doc in yaml.safe_load_all(sys.stdin):
    if not doc or doc.get("kind") not in ("Role", "ClusterRole"):
        continue
    if doc["metadata"]["name"] != role:
        continue
    for rule in doc.get("rules") or []:
        if (covers(rule.get("apiGroups"), "pgroles.io")
                and covers(rule.get("resources"), resource)
                and covers(rule.get("verbs"), verb)):
            sys.exit(0)
sys.exit(1)
PY

# Render only the admission policies, so install-specific objects such as the
# Deployment and the ServiceAccount stay out of the comparison, and nothing
# belonging to the ephemeral-access policy can satisfy an assertion here.
render_policy() {
  helm template pgroles-operator "$chart" \
    --show-only templates/admission-policies.yaml \
    --set admissionPolicies.enabled=true \
    --set admissionPolicies.ephemeralAccess.enabled=false \
    "$@"
}

render_rbac() {
  helm template pgroles-operator "$chart" \
    --show-only templates/clusterrole.yaml "$@"
}

# Guard against a vacuous pass: every assertion below is a search over rendered
# output, and an empty render satisfies most of them.
default_render="$(render_policy --namespace pgroles-system)"
if ! grep -q 'name: pgroles-plan-decision-authorization' <<<"$default_render"; then
  echo "::error::the chart did not render the plan-decision ClusterPolicy; the assertions below would be meaningless"
  exit 1
fi

# The regression this exists for: nothing about the install may reach the
# policy. Byte-identical renders across names and namespaces is the strongest
# statement of that, and it fails for any substitution that creeps back in.
alt_render="$(render_policy --namespace pgroles-alt \
  --set operator.serviceAccount.name=pgroles-operator-alt)"
preprovisioned_render="$(render_policy --namespace pgroles-elsewhere \
  --set operator.serviceAccount.create=false \
  --set operator.serviceAccount.name=preprovisioned-sa)"

if [ "$default_render" != "$alt_render" ]; then
  echo "::error::the rendered plan-decision policy changes with operator.serviceAccount.name and the release namespace"
  diff <(printf '%s\n' "$default_render") <(printf '%s\n' "$alt_render") || true
  failed=1
fi
if [ "$default_render" != "$preprovisioned_render" ]; then
  echo "::error::the rendered plan-decision policy changes with an externally managed ServiceAccount"
  diff <(printf '%s\n' "$default_render") <(printf '%s\n' "$preprovisioned_render") || true
  failed=1
fi

# Identical-but-wrong is still possible: a literal default is identical
# everywhere too. Neither copy may name a ServiceAccount subject at all.
for file in "$policy_file" "$mirror"; do
  if grep -nE '^[^#]*system:serviceaccount:' "$file"; then
    echo "::error::${file} names a ServiceAccount subject. The operator exemption is authorization-based; it must not depend on an identity."
    failed=1
  fi
done
if grep -q 'system:serviceaccount:' <<<"$default_render"; then
  echo "::error::the rendered plan-decision policy names a ServiceAccount subject"
  failed=1
fi

# ...and the replacement must actually be present. Exactly one rule carries the
# review: the approve check. The `decidedBy` stamp must not, or a controller
# could name a decider of its choosing, so a second review here is a
# regression, not an improvement.
manage_reviews="$(grep -c 'verb: manage' <<<"$default_render" || true)"
if [ "$manage_reviews" -ne 1 ]; then
  echo "::error::the rendered plan-decision policy performs ${manage_reviews} manage reviews, expected exactly 1 (the approve check)"
  failed=1
fi

# The stamp applies to every newly terminal decision. Its rule may gate on the
# decision becoming true — that is what keeps write-once `decidedBy`
# satisfiable — but never on the writer's authorization.
if ! python3 - "$policy_file" <<'PY'
import sys
import yaml

policy = [doc for doc in yaml.safe_load_all(open(sys.argv[1]))
          if doc and doc["kind"] == "ClusterPolicy"][0]
rule = [r for r in policy["spec"]["rules"]
        if r["name"] == "record-authenticated-decision-maker"][0]
if rule.get("context"):
    sys.exit(1)
if "managereview" in yaml.safe_dump(rule):
    sys.exit(1)
sys.exit(0)
PY
then
  echo "::error::record-authenticated-decision-maker gates the decidedBy stamp on an authorization review; the stamp must apply to every newly terminal decision"
  failed=1
fi

# The exemption is only as narrow as the grant. `manage` on postgrespolicies
# must come from the operator's controller role, and must not ride along with
# the reviewer role — a reviewer holding it would be exempt from the very check
# the reviewer role exists to enforce.
assert_grants_manage() {
  local label="$1" role="$2"
  if ! python3 "$grants_manage" "$role" >/dev/null; then
    echo "::error::${label}: ${role} does not grant manage on postgrespolicies"
    failed=1
  fi
}

assert_withholds_manage() {
  local label="$1" role="$2"
  if python3 "$grants_manage" "$role" >/dev/null; then
    echo "::error::${label}: ${role} grants manage on postgrespolicies; that exempts it from the approve-verb check"
    failed=1
  fi
}

assert_grants_manage "chart" pgroles-operator \
  <<<"$(render_rbac --namespace pgroles-system)"
assert_grants_manage "chart with watchNamespace" pgroles-operator \
  <<<"$(render_rbac --namespace pgroles-system --set operator.watchNamespace=apps)"
assert_grants_manage "k8s/deploy/rbac.yaml" pgroles-operator \
  <"k8s/deploy/rbac.yaml"

# The reviewer role ships inside the policy manifest itself.
assert_withholds_manage "chart" pgroles-plan-approver <<<"$default_render"
assert_withholds_manage "$mirror" pgroles-plan-approver <"$mirror"

# ---------------------------------------------------------------------------
# Ephemeral access
# ---------------------------------------------------------------------------
ephemeral_policy_file="$chart/files/kyverno-ephemeral-access.yaml"
ephemeral_mirror=k8s/security/ephemeral-access-kyverno.yaml
ephemeral_rbac=k8s/security/ephemeral-access-rbac.yaml

render_ephemeral_policy() {
  helm template pgroles-operator "$chart" \
    --show-only templates/admission-policies.yaml \
    --set admissionPolicies.enabled=true \
    --set admissionPolicies.planDecision.enabled=false \
    "$@"
}

ephemeral_render="$(render_ephemeral_policy --namespace pgroles-system)"
if ! grep -q 'name: pgroles-ephemeral-access-authorization' <<<"$ephemeral_render"; then
  echo "::error::the chart did not render the ephemeral-access ClusterPolicy; the assertions below would be meaningless"
  exit 1
fi

ephemeral_alt_render="$(render_ephemeral_policy --namespace pgroles-alt \
  --set operator.serviceAccount.create=false \
  --set operator.serviceAccount.name=preprovisioned-sa)"
if [ "$ephemeral_render" != "$ephemeral_alt_render" ]; then
  echo "::error::the rendered ephemeral-access policy changes with the operator ServiceAccount or the release namespace"
  diff <(printf '%s\n' "$ephemeral_render") <(printf '%s\n' "$ephemeral_alt_render") || true
  failed=1
fi

for file in "$ephemeral_policy_file" "$ephemeral_mirror"; do
  if grep -nE '^[^#]*system:serviceaccount:' "$file"; then
    echo "::error::${file} names a ServiceAccount subject. The operator's denial waiver is authorization-based; it must not depend on an identity."
    failed=1
  fi
done
if grep -q 'system:serviceaccount:' <<<"$ephemeral_render"; then
  echo "::error::the rendered ephemeral-access policy names a ServiceAccount subject"
  failed=1
fi

# The waiver's shape. It must be decided by the `manage` review, and it must
# not cover a write that records an approval: a `manage` holder that could
# approve would be an approver nobody granted `approve` to. The decidedBy
# stamp is never waived, so an operator-written denial is attributed to the
# operator's authenticated identity.
for file in "$ephemeral_policy_file" "$ephemeral_mirror"; do
  if ! python3 - "$file" <<'PY'
import sys
import yaml

policy = [doc for doc in yaml.safe_load_all(open(sys.argv[1]))
          if doc and doc["kind"] == "ClusterPolicy"][0]
rules = {rule["name"]: rule for rule in policy["spec"]["rules"]}


def fail(message):
    print(message, file=sys.stderr)
    sys.exit(1)


approve = rules["require-approve-on-decision-change"]
reviews = {entry["name"]: entry for entry in approve.get("context") or []}
if "managereview" not in reviews:
    fail("require-approve-on-decision-change performs no manage review")
attributes = [item["value"] for item in reviews["managereview"]["apiCall"]["data"]
              if item["key"] == "spec"][0]["resourceAttributes"]
if attributes["verb"] != "manage" or attributes["resource"] != "ephemeralaccesspolicies":
    fail("managereview does not ask for manage on ephemeralaccesspolicies")

waivers = [condition for condition in (approve.get("preconditions") or {}).get("all") or []
           if "managereview.status.allowed" in str(condition.get("key"))]
if len(waivers) != 1:
    fail("expected exactly one manage waiver among the rule's `all` preconditions")
waiver = waivers[0]
key = " ".join(str(waiver["key"]).split())
if waiver.get("operator") != "NotEquals" or waiver.get("value") is not True:
    fail("the manage waiver must skip the check only when its key is true")
no_approval = ("&& length(request.object.status.conditions"
               "[?type == 'Approved' && status == 'True'] || `[]`) == `0`")
if no_approval not in key:
    fail("the manage waiver is not limited to writes that carry no Approved=True")
own_denial_only = ("&& length(request.object.status.conditions"
                   "[?type == 'Denied' && status == 'True' && reason != 'RequesterNotEntitled']"
                   " || `[]`) == `0`")
if own_denial_only not in key:
    fail("the manage waiver is not limited to the RequesterNotEntitled denial")
if "||" in key.replace("|| `[]`", ""):
    fail("the manage waiver has an alternative that could bypass its clauses")

# That reason is in turn reserved for `manage` holders, so a reviewer cannot
# make their own denial look like the controller's and have retention prune it.
reserve = rules.get("reserve-entitlement-denial-reason")
if reserve is None:
    fail("no rule reserves the RequesterNotEntitled reason")
reserve_reviews = {entry["name"]: entry for entry in reserve.get("context") or []}
reserve_attributes = [item["value"] for item in reserve_reviews["managereview"]["apiCall"]["data"]
                      if item["key"] == "spec"][0]["resourceAttributes"]
if reserve_attributes["verb"] != "manage" or reserve_attributes["resource"] != "ephemeralaccesspolicies":
    fail("the reason reservation does not ask for manage on ephemeralaccesspolicies")
denies = reserve["validate"]["deny"]["conditions"]["any"]
if denies != [{"key": "{{ managereview.status.allowed }}", "operator": "NotEquals", "value": True}]:
    fail("the reason reservation does not deny exactly when manage is missing")
reason_filter = "[?type == 'Denied' && status == 'True' && reason == 'RequesterNotEntitled']"
gates = (reserve.get("preconditions") or {}).get("all") or []
if (len(gates) != 1 or (reserve.get("preconditions") or {}).get("any")
        or gates[0].get("operator") != "GreaterThan"
        or f"request.object.status.conditions{reason_filter}" not in str(gates[0].get("key"))
        or f"request.oldObject.status.conditions{reason_filter}" not in str(gates[0].get("value"))):
    fail("the reason reservation does not apply to every newly recorded RequesterNotEntitled denial")

# Every other mention of the review would be a second way past the check.
elsewhere = yaml.safe_dump({name: rule for name, rule in rules.items()
                            if name not in ("require-approve-on-decision-change",
                                            "reserve-entitlement-denial-reason")})
if "managereview" in elsewhere:
    fail("managereview is consulted outside the decision rules")

stamp = rules["record-authenticated-decision-maker"]
if stamp.get("context") or "review" in yaml.safe_dump(stamp):
    fail("record-authenticated-decision-maker gates the decidedBy stamp on an authorization review")
PY
  then
    echo "::error::${file}: the operator's denial waiver does not have the required shape"
    failed=1
  fi
done

# `manage` on ephemeralaccesspolicies comes from the operator's controller
# role and from nowhere else in the reference roles: a requester or approver
# holding it could deny, cancel, and delete other people's requests. The
# operator in turn holds none of the reviewer verbs, literal or wildcard.
assert_grants() {
  local label="$1" role="$2" resource="$3" verb="$4"
  if ! python3 "$grants_manage" "$role" "$resource" "$verb" >/dev/null; then
    echo "::error::${label}: ${role} does not grant ${verb} on ${resource}"
    failed=1
  fi
}

assert_withholds() {
  local label="$1" role="$2" resource="$3" verb="$4"
  if python3 "$grants_manage" "$role" "$resource" "$verb" >/dev/null; then
    echo "::error::${label}: ${role} grants ${verb} on ${resource}"
    failed=1
  fi
}

for role in pgroles-ephemeral-access-requester pgroles-ephemeral-access-approver \
  pgroles-ephemeral-access-escalation-approver; do
  if ! grep -q "name: ${role}\$" "$ephemeral_rbac"; then
    echo "::error::${ephemeral_rbac} no longer defines ${role}; the assertion on it would be vacuous"
    failed=1
  fi
  assert_withholds "$ephemeral_rbac" "$role" ephemeralaccesspolicies manage <"$ephemeral_rbac"
done
assert_grants "$ephemeral_rbac" pgroles-ephemeral-access-escalation-approver \
  ephemeralaccesspolicies approve-unentitled <"$ephemeral_rbac"
assert_withholds "$ephemeral_rbac" pgroles-ephemeral-access-approver \
  ephemeralaccesspolicies approve-unentitled <"$ephemeral_rbac"
assert_withholds "$ephemeral_rbac" pgroles-ephemeral-access-requester \
  ephemeralaccesspolicies approve-unentitled <"$ephemeral_rbac"

chart_rbac="$(render_rbac --namespace pgroles-system)"
chart_rbac_namespaced="$(render_rbac --namespace pgroles-system --set operator.watchNamespace=apps)"
assert_grants "chart" pgroles-operator ephemeralaccesspolicies manage <<<"$chart_rbac"
assert_grants "chart with watchNamespace" pgroles-operator ephemeralaccesspolicies manage \
  <<<"$chart_rbac_namespaced"
assert_grants "k8s/deploy/rbac.yaml" pgroles-operator ephemeralaccesspolicies manage \
  <"k8s/deploy/rbac.yaml"
for verb in use approve approve-unentitled; do
  assert_withholds "chart" pgroles-operator ephemeralaccesspolicies "$verb" <<<"$chart_rbac"
  assert_withholds "chart with watchNamespace" pgroles-operator ephemeralaccesspolicies "$verb" \
    <<<"$chart_rbac_namespaced"
  assert_withholds "k8s/deploy/rbac.yaml" pgroles-operator ephemeralaccesspolicies "$verb" \
    <"k8s/deploy/rbac.yaml"
done

if [ "$failed" -ne 0 ]; then
  exit 1
fi

echo "The plan-decision and ephemeral-access operator exemptions are authorization-based and install-independent."
