#!/usr/bin/env bash
# Approve a plan with the `kubectl pgroles` plugin on a live API server.
#
# The plugin's own tests run against an in-memory API, which does not evaluate
# the CRD's CEL rules. This checks that kubectl finds the plugin, that it shows
# the plan's SQL, that a script can't approve without the reviewed digest, and
# that the real CRD accepts the approval it writes.
#
# Usage: scripts/e2e-plugin-decision.sh NAMESPACE PLAN
set -euo pipefail

namespace="$1"
plan="$2"
output="$(mktemp)"
trap 'rm -f "$output"' EXIT

fail() {
  echo "::error::$1"
  cat "$output"
  kubectl -n "$namespace" get pgplan "$plan" -o yaml
  exit 1
}

refuses() {
  if kubectl pgroles approve "$plan" -n "$namespace" "$@" </dev/null >"$output" 2>&1; then
    fail "kubectl pgroles approved ${plan} without the reviewed digest"
  fi
  if [ -n "$(kubectl -n "$namespace" get pgplan "$plan" -o jsonpath='{.status.decidedBy.username}')" ]; then
    fail "a refused approval was recorded on ${plan}"
  fi
}

digest="$(kubectl -n "$namespace" get pgplan "$plan" -o jsonpath='{.status.changeDigest}')"
statement="$(kubectl -n "$namespace" get pgplan "$plan" -o jsonpath='{.status.sqlInline}' |
  grep -m1 ';$')"

kubectl pgroles show "$plan" -n "$namespace" >"$output" 2>&1 || fail "kubectl pgroles show failed"
grep --quiet --fixed-strings "$digest" "$output" || fail "show omits the digest"
grep --quiet --fixed-strings "$statement" "$output" || fail "show omits the SQL"

refuses
refuses --digest sha256:other

kubectl pgroles approve "$plan" -n "$namespace" --digest "$digest" --message "approved by e2e" \
  </dev/null >"$output" 2>&1 || fail "kubectl pgroles could not approve ${plan}"
cat "$output"

kubectl -n "$namespace" get pgplan "$plan" -o json | jq --exit-status '
  (.status.conditions | map(select(.type == "Approved")) | length == 1 and .[0].status == "True")
  and (.status.decidedBy.username | length > 0)' >/dev/null ||
  fail "the approval is not recorded on ${plan}"
