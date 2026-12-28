# Changelog

All notable changes to `sariftrim` are documented here.

## [0.1.0] - 2026-12-28

### Added
- SARIF 2.1.0 multi-scanner parser with cross-CI URI normalization (`%SRCROOT%`, `originalUriBaseIds`, GitHub Actions, GitLab CI, Bitbucket, Windows paths).
- Deterministic fingerprinting and deduplication preserving full scanner provenance (`tools`, `rule_ids`, `duplicate_count`, `raw_results`).
- Baseline diff filtering and expiring `.sariftrim-ignore.yml` policy engine (mandatory `reason` and ISO-8601 `expires_at`; expired rules never suppress findings).
- Local-first CISA KEV + FIRST EPSS cache enrichment, priority scoring, actionable remediation hints, and symlink/traversal-safe 5-line source code snippet extractor.
- Clean SARIF 2.1.0, Jira REST v3 JSON, Linear JSON, and Jinja2 GitHub PR Markdown exporters with idempotent PR commenter.
- Composite Python 3.12 GitHub Action (`action.yml`) and offline Ed25519 Pro license verification.
