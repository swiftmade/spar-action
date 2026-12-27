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
# --list-all-pkgs: every package, not only vulnerable ones, so spar can match them against advisories
# published after this scan. Development dependencies too, marked as such: spar puts those aside.
run trivy "$SPAR_TOOLS/trivy" fs --scanners vuln,misconfig --list-all-pkgs --include-dev-deps --format json --output "$OUT/trivy.json" \
  --cache-dir "$HOME/.cache/spar/trivy" --quiet .

# Where the code imports those packages: names, files and line numbers. Only a convenience, so a failure is
# a warning and spar shows nothing about it.
if [ "${status[trivy]}" = ok ]; then
  python3 -I "$GITHUB_ACTION_PATH/usage.py" "$OUT/trivy.json" "$OUT/usage.json" || { rm -f "$OUT/usage.json"; echo "::warning::Looking up where packages are used failed"; }
fi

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

# Secrets that were deleted from the code but are still in git history. spar tells them apart by what is in the code,
# so only after a complete look at that.
history=
if [ -s "$OUT/gitleaks.json" ]; then
  "$GITHUB_ACTION_PATH/history.sh"
  case $? in 0) history=ok ;; 3) history=shallow ;; 4) ;; *) history=failed ;; esac
fi

# spar reads the statuses of the tools and of history; the rest is context for whoever opens the artifact while debugging.
TRIVY_STATUS=${status[trivy]} OPENGREP_STATUS=${status[opengrep]} GITLEAKS_STATUS=${status[gitleaks]} HISTORY_STATUS=$history \
python3 - "$OUT/manifest.json" <<'PY'
import json, os, sys
env = os.environ
json.dump({
    "schema": 1,
    "event": env["GITHUB_EVENT_NAME"],
    "ref": env["GITHUB_REF"],
    "sha": env["GITHUB_SHA"],
    "baseSha": env.get("SPAR_BASE_SHA") or None,
    "job": env.get("SPAR_JOB") or None,
    "tools": {
        tool: {"version": env[f"SPAR_{tool.upper()}_VERSION"], "status": env[f"{tool.upper()}_STATUS"]}
        for tool in ("trivy", "opengrep", "gitleaks")
    },
    "history": env["HISTORY_STATUS"] or None,  # ok, shallow or failed; null when it was not due
}, open(sys.argv[1], "w"), indent=2)
PY
echo "spar: trivy ${status[trivy]}, opengrep ${status[opengrep]}, gitleaks ${status[gitleaks]}"
