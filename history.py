"""Secrets that are in git history, from gitleaks' own report.

Usage: history.py raw.json gitleaks-history.json. Writes each secret once, as its SHA-256, with the first commit it was
in and the files it was ever in. Never the secret itself, nor who committed it. Secrets that are still in the code are
in it too: spar tells them apart by gitleaks.json, and learns where else they once were.
"""
import hashlib, json, sys

SECRETS = 1000
LOCATIONS = 20  # not below spar's MAX_LOCATIONS: it takes a shorter list for a complete one


def in_history(raw):
    secrets = {}
    for f in sorted(raw, key=lambda f: (f.get("Date") or "9999", f["File"], f.get("StartLine") or 0)):  # oldest first
        # The same hash as in scan.sh, or spar would list a secret twice.
        key = (f["RuleID"], hashlib.sha256((f.get("Secret") or "").encode()).hexdigest())
        s = secrets.setdefault(key, {
            "RuleID": key[0],
            "Description": f.get("Description"),
            "SecretSha256": key[1],
            "Commit": f["Commit"],
            "Date": f.get("Date") or None,
            "Locations": [],
        })
        if len(s["Locations"]) < LOCATIONS and all(l["File"] != f["File"] for l in s["Locations"]):
            s["Locations"].append({"File": f["File"], "StartLine": f.get("StartLine")})
    newest = sorted(secrets.values(), key=lambda s: s["Date"] or "", reverse=True)
    return {"schema": 1, "secrets": newest[:SECRETS]}


if __name__ == "__main__":
    with open(sys.argv[1]) as raw, open(sys.argv[2], "w") as out:
        json.dump(in_history(json.load(raw)), out)
