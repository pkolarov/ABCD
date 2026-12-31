#!/usr/bin/env bash
# Test of require-green-ci.sh with a stand-in for gh. Needs bash and jq.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
box="$(mktemp -d)"; trap 'rm -rf "$box"' EXIT
export PATH="$box:$PATH" BOX="$box" GITHUB_REPOSITORY=o/r GITHUB_SHA=abc WAIT_MINUTES=0 WAIT_SECONDS=0
# gh api URL --jq FILTER: answers with 1.json, then 2.json, ...; the last one stays.
cat > "$box/gh" <<'G'
#!/usr/bin/env bash
[[ "$2" == *"/ci.yml/runs?head_sha=abc&"* ]] || { echo "wrong address: $2" >&2; exit 9; }
n=$(($(cat "$BOX/n" 2>/dev/null || echo 0) + 1))
[[ -f "$BOX/$n.json" ]] || n=$((n - 1))
echo "$n" > "$BOX/n"
[[ -s "$BOX/$n.json" ]] || exit 1
jq -r "$4" "$BOX/$n.json"
G
chmod +x "$box/gh"
wrong=0
run() { printf '{"event":"%s","status":"%s","conclusion":%s,"created_at":"%s","html_url":"http://run/%s"}' "$@"; }
# check NAME EXIT TEXT ANSWER...
check() {
  local name="$1" want="$2" text="$3" out code i=0; shift 3
  rm -f "$box"/*.json "$box/n"
  for answer in "$@"; do i=$((i + 1)); printf '%s' "$answer" > "$box/$i.json"; done
  out="$("$here/require-green-ci.sh" 2>&1)"; code=$?
  if [[ $code == "$want" && "$out" == *"$text"* ]]; then echo "ok    $name"
  else echo "WRONG $name (exit $code): $out"; wrong=$((wrong + 1)); fi
}
good="$(run push completed '"success"' 2026-01-02 good)"
bad="$(run push completed '"failure"' 2026-01-01 bad)"
busy="$(run push in_progress null 2026-01-03 busy)"
pull="$(run pull_request completed '"success"' 2026-01-04 pull)"
hand="$(run workflow_dispatch completed '"success"' 2026-01-05 hand)"
check "passed" 0 "http://run/good" "{\"workflow_runs\":[$good]}"
check "failed" 1 "ended with 'failure'" "{\"workflow_runs\":[$bad]}"
check "the newest run counts" 0 "http://run/good" "{\"workflow_runs\":[$bad,$good]}"
check "never ran" 1 "has not run" '{"workflow_runs":[]}'
check "only a pull request run" 1 "has not run" "{\"workflow_runs\":[$pull]}"
check "started by hand" 0 "http://run/hand" "{\"workflow_runs\":[$bad,$hand]}"
check "still running at the end of the wait" 1 "still running" "{\"workflow_runs\":[$busy]}"
check "GitHub does not answer" 1 "did not answer" ""
export WAIT_MINUTES=1
check "waits for a running one" 0 "http://run/good" "{\"workflow_runs\":[$busy]}" "" "{\"workflow_runs\":[$good]}"
exit $((wrong > 0))
