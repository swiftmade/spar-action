# spar-action

The GitHub Action behind [spar](https://github.com/swiftmade), a self-hosted security platform. It runs
open-source security scanners in your repository's CI and leaves the results for your spar server to
collect. The results hold what the scanners report: package names, file paths, line numbers and, for code
findings, the lines concerned. The rest of your code stays on GitHub.

You don't add this action by hand: when you connect a repository to spar, spar opens a PR adding a
workflow that calls it:

```yaml
- uses: swiftmade/spar-action@v1
  with:
    job: ${{ inputs.job }}
```

## Inputs

| Input | Required | |
|---|---|---|
| `server` | no | Unused since v1.1: spar collects results itself. Accepted so older workflows keep working. |
| `job` | no | Set by spar when it starts a scan or a fix through `workflow_dispatch`. |

## What it runs

| Scanner | Finds | Version |
|---|---|---|
| [trivy](https://github.com/aquasecurity/trivy) | Vulnerable dependencies (from lockfiles), infrastructure-as-code misconfigurations. Also lists every dependency with its version, so spar can match them against advisories published after the scan | 0.77.0 |
| [opengrep](https://github.com/opengrep/opengrep) | Risky code patterns, with spar's own rules in [`rules/`](rules) (Apache-2.0). On pull requests, only issues the PR introduces | 2.2.0 |
| [gitleaks](https://github.com/gitleaks/gitleaks) | Leaked secrets. The secret itself never leaves the runner: the results carry only its SHA-256. On the weekly scan also those that are only in git history | 8.30.1 |

Only the weekly scan (`schedule`) looks at git history, and only when it is checked out in full (`fetch-depth: 0`), as
in the workflow spar proposes. For each secret in it, the results carry the first commit it was in, its date and the
files it was ever in, but not who made it ([`history.sh`](history.sh), [`history.py`](history.py)). If that fails or takes
over 20 minutes, the other results are complete without it, and `manifest.json` says so.

It also looks up where your JavaScript, TypeScript, Python and Go code imports its dependencies
([`usage.py`](usage.py)): file paths and line numbers only.

Each scanner is downloaded from its GitHub release, checked against a pinned SHA-256, and cached between
runs. The reports are left as a `spar-results` workflow artifact (kept 7 days) for spar to collect through
the GitHub API, so nothing in CI needs to reach your spar server.

The rules are tested against deliberately vulnerable samples in [`fixtures/`](fixtures) on every push.

## License

Apache-2.0
