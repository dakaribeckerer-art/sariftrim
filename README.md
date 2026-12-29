# SarifTrim

**Local-first SARIF 2.1.0 aggregator, deterministic deduplicator, CISA KEV / EPSS prioritizer, and contextual PR/Jira Gate.**

![SarifTrim Demo](assets/demo.gif)

## Why SarifTrim?

Running Semgrep, Trivy, Betterleaks, and CodeQL in CI produces dozens of duplicate findings across mismatched runner paths (`/home/runner/work/app/app/src/...` vs `src/...`), informational noise, and empty Jira tickets lacking code context.

**SarifTrim** runs **100% locally** (zero source code, `.env`, or SARIF uploads to any third-party server):
- **Cross-CI URI Normalization & Deterministic Deduplication:** collapses multi-scanner duplicates across `%SRCROOT%`, `originalUriBaseIds`, GitHub Actions, GitLab CI, and Windows paths while preserving all source scanners (`tools`, `rule_ids`, `duplicate_count`).
- **Baseline Diff & Expiring Ignores:** gate PRs on *new* findings only (`--baseline prev.sarif`) and enforce `.sariftrim-ignore.yml` with mandatory `reason` and ISO-8601 `expires_at` (expired rules stop suppressing findings, are reported in the PR comment, and fail the run with exit code `2`).
- **CISA KEV + EPSS Prioritization & 5-Line Code Snippets:** ranks actively exploited CVEs to the top and attaches safe, traversal-checked 5-line source snippets + remediation guidance to every ticket.
- **Drop-In Outputs:** clean SARIF 2.1.0 (`--out`), Jira REST v3 payloads (`--jira-json`), Linear issues (`--linear-json`), and Jinja2 GitHub PR Markdown (`--pr-md`).

## Quickstart

```bash
# Run without global installation
uvx --from git+https://github.com/dakaribeckerer-art/sariftrim.git sariftrim --help

# Or install locally with uv / pip
pip install sariftrim
```

### Merge, Deduplicate & Export Contextual Jira Tickets

```bash
sariftrim merge semgrep.sarif trivy.sarif betterleaks.sarif \
  --baseline prev.sarif \
  --ignore-file .sariftrim-ignore.yml \
  --repo-root . \
  --kev-cache kev.json \
  --epss-cache epss.csv \
  --out clean.sarif \
  --jira-json tickets.json \
  --pr-md pr-comment.md \
  --fail-on HIGH
```

### Expiring Ignore Policy (`.sariftrim-ignore.yml`)

```yaml
ignores:
  - rule_id: "semgrep.python.low-entropy-token"
    path_glob: "tests/**"
    reason: "Test fixtures use deterministic dummy tokens (SEC-412)"
    expires_at: "2027-03-01"
```

Validate policy files in CI (catches missing `reason` / `expires_at` and flags expired entries):

```bash
sariftrim validate-ignore .sariftrim-ignore.yml
```

## GitHub Actions Usage

```yaml
- uses: dakaribeckerer-art/sariftrim@v0.1.0
  with:
    sarif-files: |
      semgrep.sarif
      trivy.sarif
      betterleaks.sarif
    baseline: prev.sarif
    ignore-file: .sariftrim-ignore.yml
    out-sarif: clean.sarif
    jira-json: tickets.json
    pr-md: pr-comment.md
    fail-on: HIGH
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean — no findings at or above `--fail-on` |
| `1` | Blocking findings detected |
| `2` | Configuration, malformed SARIF/YAML, expired ignore rules (`merge --ignore-file` or `validate-ignore`; takes precedence over `--fail-on`), symlink destination, or license error |

## Privacy & Offline Licensing

- **100% Local-First:** SarifTrim never phones home or transmits source code or SARIF data. External CISA KEV fetches are strictly opt-in.
- **Offline Ed25519 Pro Keys:** when `SARIFTRIM_LICENSE_PUBLIC_KEY` is configured, `--license-key` is verified offline using Ed25519 with zero network calls.

## License

MIT
