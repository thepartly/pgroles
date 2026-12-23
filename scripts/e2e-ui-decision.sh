#!/usr/bin/env bash
# Deny a plan through `pgroles ui` on a live API server.
#
# The CLI's own tests drive the UI against an in-memory API, which does not
# evaluate the CRD's CEL rules. This checks that the decision the UI writes is
# one the real CRD accepts, and that a decision on other effects than the plan
# holds is refused. It also checks that the UI can read the content of the plan's
# policy, which the API server returns with the CRD's own defaults.
#
# Usage: scripts/e2e-ui-decision.sh NAMESPACE PLAN
set -euo pipefail

namespace="$1"
plan="$2"
output="$(mktemp)"

pgroles ui --port 0 --namespace "$namespace" >"$output" 2>&1 &
ui=$!
trap 'kill "$ui" 2>/dev/null || true; rm -f "$output"' EXIT

address=""
for _ in $(seq 1 30); do
  address="$(sed -n 's/^Open //p' "$output")"
  [ -n "$address" ] && break
  sleep 1
done
if [ -z "$address" ]; then
  echo "::error::pgroles ui did not start"
  cat "$output"
  exit 1
fi
url="${address%%#*}api/${namespace}/plans/${plan}/decision"
token="${address#*#}"

policy="$(kubectl -n "$namespace" get pgplan "$plan" -o jsonpath='{.spec.policyRef.name}')"
curl --silent --fail --header "x-pgroles-token: ${token}" \
  "${address%%#*}api/${namespace}/policies/${policy}" |
  jq --exit-status '.error == null and (.roles | length > 0)' >/dev/null || {
  echo "::error::pgroles ui could not show what ${policy} declares"
  exit 1
}

decide() {
  curl --silent --output /dev/stderr --write-out '%{http_code}' \
    --header "x-pgroles-token: ${token}" --json "$1" "$url"
}

shown="$(kubectl -n "$namespace" get pgplan "$plan" -o json |
  jq '{approved: false, message: "denied by e2e", uid: .metadata.uid, changeDigest: .status.changeDigest}')"

status="$(decide "$(jq '.changeDigest = "sha256:other"' <<<"$shown")")"
if [ "$status" != 409 ]; then
  echo "::error::a decision on another digest returned ${status}, expected 409"
  exit 1
fi

status="$(decide "$shown")"
if [ "$status" != 200 ]; then
  echo "::error::denying ${plan} returned ${status}, expected 200"
  exit 1
fi

kubectl -n "$namespace" get pgplan "$plan" -o json | jq --exit-status '
  (.status.conditions | map(select(.type == "Denied" and .status == "True")) | length == 1)
  and (.status.decidedBy.username | length > 0)' >/dev/null || {
  echo "::error::the denial is not recorded on ${plan}"
  kubectl -n "$namespace" get pgplan "$plan" -o yaml
  exit 1
}
echo "pgroles ui denied ${plan}"
