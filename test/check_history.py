"""Checks history.sh, and what scan.sh says about it, on repositories made here, as the fixtures cannot hold a git history of their own.

Needs git and the installed gitleaks (SPAR_TOOLS), so it runs after the action itself.
"""
import hashlib, json, os, pathlib, subprocess, sys, tempfile

ACTION = pathlib.Path(__file__).resolve().parent.parent
COMMIT = "Zq8vN2xR7tLp4WmK" + "9sYc3HbG6dFj1TnV"  # made up, and in two halves so nobody's scanner takes them for real
CURRENT = "Hw5kT9bQ3nXz7RfV" + "2mJc8PyL4sGd6AuE"
AUTHOR = {"name": "Someone Else", "email": "someone@example.invalid"}
problems = []


def check(ok, what):
    if not ok:
        problems.append(what)


def git(repo, *args, date="2024-01-01T00:00:00Z"):
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
    for who in ("AUTHOR", "COMMITTER"):
        env |= {f"GIT_{who}_NAME": AUTHOR["name"], f"GIT_{who}_EMAIL": AUTHOR["email"]}
    return subprocess.run(["git", "-C", repo, *args], env=env, check=True, capture_output=True, text=True).stdout.strip()


def commit(repo, date, files):
    for name, text in files.items():
        path = repo / name
        if text is None:
            path.unlink()
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "A change", date=date)
    return git(repo, "rev-parse", "HEAD")


def scan(repo, event="schedule", **env):
    """Runs scan.sh, with only gitleaks for real. Returns how looking at history went, its report, and everything printed."""
    temp = pathlib.Path(tempfile.mkdtemp(dir=work))
    run = subprocess.run(
        [ACTION / "scan.sh"], cwd=repo, capture_output=True, text=True,
        env={
            **os.environ, "SPAR_TOOLS": str(tools), "SPAR_TRIVY_VERSION": "1", "SPAR_OPENGREP_VERSION": "1", "SPAR_GITLEAKS_VERSION": "1",
            "RUNNER_TEMP": str(temp), "GITHUB_ACTION_PATH": str(ACTION), "GITHUB_EVENT_NAME": event, "GITHUB_REF": "refs/heads/main", "GITHUB_SHA": "c" * 40, **env,
        },
    )
    check(run.returncode == 0, f"scan.sh exited with {run.returncode}: {run.stderr}")
    out = temp / "spar-results"
    left = {str(p.relative_to(temp)) for p in temp.rglob("*") if p.is_file() and p.parent != out}
    check(not left, f"files left behind: {left}")
    texts = {p.name: p.read_text() for p in out.iterdir()}
    for private in (COMMIT, CURRENT, *AUTHOR.values()):
        check(private not in "".join(texts.values()) + run.stdout + run.stderr, "a secret or an author got out")
    manifest = json.loads(texts["manifest.json"])
    check(all(t["status"] == "ok" for t in manifest["tools"].values()), f"looking at history changed another result: {manifest}")
    report = texts.get("gitleaks-history.json")
    return manifest.get("history"), (json.loads(report) if report else None), run.stdout + run.stderr


sha = lambda s: hashlib.sha256(s.encode()).hexdigest()

with tempfile.TemporaryDirectory() as tmp:
    work = pathlib.Path(tmp)
    tools = work / "tools"
    tools.mkdir()
    (tools / "gitleaks").symlink_to(pathlib.Path(os.environ["SPAR_TOOLS"]) / "gitleaks")
    for name, report in (("trivy", '{"Results": []}'), ("opengrep", '{"results": []}')):
        (tools / name).write_text(f"""#!/bin/sh
while [ "$1" != --output ]; do shift; done
echo '{report}' >"$2"
""")
        (tools / name).chmod(0o755)
    repo = work / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    first = commit(repo, "2024-01-02T03:04:05Z", {"old.py": f'api_key = "{COMMIT}"\n', "now.py": f'api_key = "{CURRENT}"\n'})
    commit(repo, "2024-02-01T00:00:00Z", {"src/again.py": f'x = 1\napi_key = "{COMMIT}"\n'})
    commit(repo, "2024-03-01T00:00:00Z", {"old.py": None, "src/again.py": None})

    status, report, _ = scan(repo)
    # What is still in the code too: spar tells the two apart, and learns where else a secret once was.
    expected = {sha(CURRENT): [{"File": "now.py", "StartLine": 1}], sha(COMMIT): [{"File": "old.py", "StartLine": 1}, {"File": "src/again.py", "StartLine": 2}]}
    check(status == "ok" and report == {"schema": 1, "secrets": [{
        "RuleID": "generic-api-key",
        "Description": report and report["secrets"][0]["Description"],
        "SecretSha256": secret,
        "Commit": first,
        "Date": "2024-01-02T03:04:05Z",
        "Locations": locations,
    } for secret, locations in expected.items()]}, f"wrong report of what is in history: {status} {report}")

    for event in ("push", "pull_request", "workflow_dispatch"):
        check(scan(repo, event=event)[:2] == (None, None), f"looked at history on {event}")

    git(work, "clone", "-q", "--depth", "1", repo.as_uri(), "shallow")
    status, report, said = scan(work / "shallow")
    check((status, report) == ("shallow", None) and "fetch-depth" in said and "::warning::" not in said, f"a shallow checkout: {status} {report} {said}")

    # gitleaks exits with 0 when git fails halfway, so what it found by then would pass for everything.
    git(work, "clone", "-q", "--no-local", repo.as_uri(), "broken")
    pack = next((work / "broken/.git/objects/pack").glob("*.pack"))
    pack.chmod(0o600)
    pack.write_bytes(pack.read_bytes()[:-60])
    status, report, said = scan(work / "broken")
    check((status, report) == ("failed", None) and "::warning::" in said, f"a broken repository: {status} {report} {said}")

    (work / "plain").mkdir()
    status, report, said = scan(work / "plain", GIT_CEILING_DIRECTORIES=str(work))
    check((status, report) == ("failed", None) and "fetch-depth" not in said, f"not a repository: {status} {report} {said}")

    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ACTION))
    import history
    many = [{"RuleID": "r", "Secret": str(n), "File": f"{n % 30}.env", "StartLine": 1, "Commit": "c" * 40, "Date": f"2024-01-01T00:{n // 60:02}:{n % 60:02}Z"} for n in range(1500)]
    same = [{**many[0], "Secret": "same", "File": f"{n}.env"} for n in range(50)]
    kept = history.in_history(many + same)["secrets"]
    check(len(kept) == 1000 and kept[0]["SecretSha256"] == sha("1499"), "did not keep the 1,000 newest secrets")
    check(len(history.in_history(same)["secrets"][0]["Locations"]) == 20, "did not keep 20 locations")

if problems:
    print("\n".join(problems))
    sys.exit(1)
print("history: all expectations met")
