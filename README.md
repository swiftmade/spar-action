# spar-action

The GitHub Action behind [spar](https://github.com/swiftmade), a self-hosted security platform. It runs
open-source security scanners in your repository's CI and sends the findings to your spar server. Your
code never leaves your CI; spar only receives the results.

You don't add this action by hand: when you connect a repository to spar, spar opens a PR adding a
workflow that calls it:

```yaml
- uses: swiftmade/spar-action@v1
  with:
    server: https://spar.example.com
    job: ${{ inputs.job }}
```

## Inputs

| Input | Required | |
|---|---|---|
| `server` | yes | URL of your spar server. |
| `job` | no | Set by spar when it starts a scan or a fix through `workflow_dispatch`. |

## Status

Placeholder: it confirms the connection to spar. Scanning (trivy, opengrep, gitleaks) arrives in the next
release, under the same `v1` tag, so connected repositories need no changes.

## License

Apache-2.0
