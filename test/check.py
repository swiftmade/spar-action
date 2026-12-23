"""Checks that every "expect:" marker in the fixtures was found, and that each scanner produced results."""
import json, os, pathlib, re, sys

out = pathlib.Path(os.environ["RUNNER_TEMP"]) / "spar-results"
manifest = json.loads((out / "manifest.json").read_text())
problems = [f"{name} {t['status']}" for name, t in manifest["tools"].items() if t["status"] != "ok"]

opengrep = json.loads((out / "opengrep.json").read_text())
found = {(r["path"], r["start"]["line"], r["check_id"]) for r in opengrep["results"]}
scanned = opengrep.get("paths", {}).get("scanned", [])
if not any(p.startswith("fixtures/") for p in scanned):
    problems.append(f"opengrep scanned no fixture files (scanned: {scanned[:20]})")
if opengrep.get("errors"):
    problems.append(f"opengrep errors: {json.dumps(opengrep['errors'])[:2000]}")
for path in pathlib.Path("fixtures").rglob("*"):
    if path.suffix not in {".js", ".tsx", ".py", ".go"}:
        continue
    for n, line in enumerate(path.read_text().splitlines(), 1):
        m = re.search(r"expect: (\S+)", line)
        if m and (str(path), n, m.group(1)) not in found:
            problems.append(f"missed {m.group(1)} at {path}:{n}")
        if "# fine" in line or "// fine" in line:
            hits = [c for (p, l, c) in found if p == str(path) and l == n]
            if hits:
                problems.append(f"false positive {hits} at {path}:{n}")

trivy = json.loads((out / "trivy.json").read_text())
vulns = {v["VulnerabilityID"] for r in trivy.get("Results", []) for v in r.get("Vulnerabilities") or []}
misconfigs = {m["ID"] for r in trivy.get("Results", []) for m in r.get("Misconfigurations") or []}
if "CVE-2021-23337" not in vulns:
    problems.append(f"trivy missed CVE-2021-23337 in lodash 4.17.20 (found {sorted(vulns)[:10]})")
if not misconfigs:
    problems.append("trivy found no Dockerfile misconfiguration")
packages = {(r.get("Type"), p["Name"], p.get("Version")) for r in trivy.get("Results", []) for p in r.get("Packages") or []}
if ("npm", "lodash", "4.17.20") not in packages:
    problems.append(f"trivy did not list the packages (found {sorted(packages)[:10]})")

usage = json.loads((out / "usage.json").read_text())
lodash = [p for p in usage["packages"] if p["name"] == "lodash"]
if not lodash or lodash[0]["places"] != [{"file": "fixtures/js/View.tsx", "line": 1}]:
    problems.append(f"usage.py did not find where lodash is imported (found {usage})")

secrets = json.loads((out / "gitleaks.json").read_text())
if not any(s["File"].endswith("settings.py") for s in secrets):
    problems.append(f"gitleaks missed the fixture secret (found {secrets})")
if any("Secret" in s or "Match" in s for s in secrets):
    problems.append("raw secret text leaked into the results")

print(f"opengrep {len(found)} results, trivy {len(vulns)} vulns / {len(misconfigs)} misconfigs, gitleaks {len(secrets)}")
if problems:
    print("\n".join(problems))
    sys.exit(1)
print("all expectations met")
