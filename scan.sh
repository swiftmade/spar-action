#!/usr/bin/env bash
# Runs the scanners and writes their reports, plus manifest.json, to $RUNNER_TEMP/spar-results.
# A scanner that fails is recorded as failed, so spar never closes its findings on the strength of a broken run.
set -uo pipefail

OUT="$RUNNER_TEMP/spar-results"
rm -rf "$OUT" && mkdir -p "$OUT"
declare -A status

run() { # name, command...
  local name=$1; shift
  if "$@" >"$OUT/$name.log" 2>&1; then status[$name]=ok; else status[$name]=failed; echo "::warning::$name failed; see $name.log in the spar-results artifact"; fi
}

# Dependencies with known vulnerabilities, and infrastructure-as-code misconfigurations.
run trivy "$SPAR_TOOLS/trivy" fs --scanners vuln,misconfig --format json --output "$OUT/trivy.json" \
  --cache-dir "$HOME/.cache/spar/trivy" --quiet .

# Code patterns. On pull requests, only issues the PR introduces (needs the full history: fetch-depth 0).
baseline=()
if [ -n "${SPAR_BASE_SHA:-}" ]; then baseline=(--baseline-commit "$SPAR_BASE_SHA"); fi
run opengrep "$SPAR_TOOLS/opengrep" scan --config "$GITHUB_ACTION_PATH/rules" --json --output "$OUT/opengrep.json" \
  --disable-version-check "${baseline[@]}" .

# opengrep prefixes rule ids with the rules directory's path (home.runner.work...rules.spar.js.x): keep spar's own id.
if [ "${status[opengrep]}" = ok ]; then
  python3 - "$OUT/opengrep.json" <<'PY'
import json, re, sys
report = json.load(open(sys.argv[1]))
for r in report.get("results", []):
    r["check_id"] = re.sub(r"^.*?(?=spar\.)", "", r["check_id"])
json.dump(report, open(sys.argv[1], "w"))
PY
fi

# Secrets. The raw report holds the secrets themselves, so it stays on the runner: spar only receives a
# SHA-256 of each secret, enough to recognise the same secret in several files.
raw="$RUNNER_TEMP/gitleaks-raw.json"
run gitleaks "$SPAR_TOOLS/gitleaks" dir . --report-format json --report-path "$raw" --exit-code 0 --no-banner
if [ "${status[gitleaks]}" = ok ]; then
  python3 - "$raw" "$OUT/gitleaks.json" <<'PY'
import hashlib, json, sys
findings = json.load(open(sys.argv[1]))
safe = [
    {
        "RuleID": f.get("RuleID"),
        "Description": f.get("Description"),
        "File": f.get("File"),
        "StartLine": f.get("StartLine"),
        "SecretSha256": hashlib.sha256((f.get("Secret") or "").encode()).hexdigest(),
    }
    for f in findings
]
json.dump(safe, open(sys.argv[2], "w"))
PY
fi
rm -f "$raw"

python3 - "$OUT/manifest.json" <<PY
import json, os, sys
json.dump({
    "schema": 1,
    "event": os.environ["GITHUB_EVENT_NAME"],
    "ref": os.environ["GITHUB_REF"],
    "sha": os.environ["GITHUB_SHA"],
    "baseSha": os.environ.get("SPAR_BASE_SHA") or None,
    "job": os.environ.get("SPAR_JOB") or None,
    "tools": {
        "trivy": {"version": os.environ["SPAR_TRIVY_VERSION"], "status": "${status[trivy]}"},
        "opengrep": {"version": os.environ["SPAR_OPENGREP_VERSION"], "status": "${status[opengrep]}", "baseline": bool(os.environ.get("SPAR_BASE_SHA"))},
        "gitleaks": {"version": os.environ["SPAR_GITLEAKS_VERSION"], "status": "${status[gitleaks]}"},
    },
}, open(sys.argv[1], "w"), indent=2)
PY
echo "spar: trivy ${status[trivy]}, opengrep ${status[opengrep]}, gitleaks ${status[gitleaks]}"
