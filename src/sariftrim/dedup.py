"""Filter and merge findings using repository paths, line buckets, and identifiers."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path

from sariftrim.models import SEVERITY_RANK, DeduplicatedFinding, RawFinding, Severity
from sariftrim.parser import normalize_uri


def _canonical_id(cwe_ids: Sequence[str], cve_ids: Sequence[str], rule_id: str) -> str:
    if cve_ids or cwe_ids:
        return ",".join(sorted(cve_ids or cwe_ids))
    return rule_id.strip().lower()


def compute_fingerprint(
    norm_path: str,
    start_line: int,
    cwe_ids: Sequence[str],
    cve_ids: Sequence[str],
    rule_id: str,
    line_window: int = 3,
) -> str:
    """Hash the path, line bucket, and highest-priority identifier set."""
    canonical_id = _canonical_id(cwe_ids, cve_ids, rule_id)
    line_bucket = max(0, start_line) // max(1, line_window)
    key = f"{norm_path}|{line_bucket}|{canonical_id}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def _finding_order(finding: RawFinding) -> tuple[int, bool, int, str, str, str, str, str]:
    return (
        -SEVERITY_RANK[finding.severity],
        finding.start_line == 0,
        finding.start_line,
        finding.tool_name,
        finding.rule_id,
        finding.message,
        finding.help_text,
        json.dumps(finding.raw_result, sort_keys=True),
    )


def _merge(fingerprint: str, group: list[tuple[str, RawFinding]]) -> DeduplicatedFinding:
    ordered = sorted((finding for _, finding in group), key=_finding_order)
    representative = ordered[0]
    start_line = min((finding.start_line for finding in ordered if finding.start_line), default=0)
    cwe_ids = tuple(sorted({cwe for finding in ordered for cwe in finding.cwe_ids}))
    cve_ids = tuple(sorted({cve for finding in ordered for cve in finding.cve_ids}))
    return DeduplicatedFinding(
        fingerprint=fingerprint,
        norm_path=min(path for path, _ in group),
        start_line=start_line,
        end_line=max(finding.end_line for finding in ordered),
        severity=representative.severity,
        primary_id=_canonical_id(cwe_ids, cve_ids, representative.rule_id),
        rule_ids=tuple(sorted({finding.rule_id for finding in ordered})),
        tools=tuple(sorted({finding.tool_name for finding in ordered})),
        cwe_ids=cwe_ids,
        cve_ids=cve_ids,
        message=representative.message,
        help_text=representative.help_text,
        duplicate_count=len(ordered),
        raw_results=tuple(finding.raw_result for finding in ordered),
    )


def deduplicate_findings(
    findings: Sequence[RawFinding],
    *,
    min_severity: Severity = "LOW",
    line_window: int = 3,
    repo_root: Path | None = None,
) -> tuple[list[DeduplicatedFinding], int, int]:
    """Filter by severity, then merge matching fingerprints with their provenance."""
    groups: dict[str, list[tuple[str, RawFinding]]] = {}
    noise_filtered = 0
    min_rank = SEVERITY_RANK[min_severity]
    for finding in findings:
        if SEVERITY_RANK[finding.severity] < min_rank:
            noise_filtered += 1
            continue
        norm_path = normalize_uri(finding.raw_uri, repo_root=repo_root)
        fingerprint = compute_fingerprint(
            norm_path,
            finding.start_line,
            finding.cwe_ids,
            finding.cve_ids,
            finding.rule_id,
            line_window,
        )
        groups.setdefault(fingerprint, []).append((norm_path, finding))

    deduplicated = [_merge(fingerprint, group) for fingerprint, group in sorted(groups.items())]
    return deduplicated, noise_filtered, len(findings) - noise_filtered - len(deduplicated)
