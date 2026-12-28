"""Enrich and prioritize findings with repository sources and vulnerability catalogs."""

from __future__ import annotations

import csv
import json
from collections.abc import Sequence
from dataclasses import replace
from itertools import islice
from pathlib import Path, PureWindowsPath
from typing import cast

import httpx

from sariftrim.models import SEVERITY_RANK, CodeSnippet, DeduplicatedFinding, KevEpssEntry

_CWE_REMEDIATION = {
    "CWE-89": "Use parameterized queries and bind inputs as parameters.",
    "CWE-79": "Apply context-specific output encoding to untrusted values before rendering.",
    "CWE-78": "Avoid shell=True and pass the executable and validated arguments as a list.",
    "CWE-798": "Rotate the exposed secret and use an environment variable or a vault.",
}


def _object(value: object, context: str) -> dict[str, object]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"{context} must be an object")
    return cast(dict[str, object], value)


def _cve_id(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Catalog entries must specify a CVE ID")
    return value.strip().upper()


def _probability(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValueError("EPSS values must be numeric")
    score = float(value)
    if not 0.0 <= score <= 1.0:
        raise ValueError("EPSS values must be between 0 and 1")
    return score


def _kev_entry(cve_id: str, entry: dict[str, object]) -> KevEpssEntry:
    date_added = entry.get("kev_date_added", entry.get("dateAdded", entry.get("date_added")))
    due_date = entry.get("kev_due_date", entry.get("dueDate", entry.get("due_date")))
    in_kev = entry.get("in_kev", True)
    if not isinstance(in_kev, bool):
        raise ValueError(f"KEV entry {cve_id} in_kev must be a boolean")
    score = entry.get("epss_score")
    percentile = entry.get("epss_percentile")
    return KevEpssEntry(
        cve_id=cve_id,
        in_kev=in_kev,
        kev_date_added=date_added if isinstance(date_added, str) else None,
        kev_due_date=due_date if isinstance(due_date, str) else None,
        epss_score=_probability(score) if score is not None else None,
        epss_percentile=_probability(percentile) if percentile is not None else None,
    )


def _parse_kev_catalog(value: object) -> dict[str, KevEpssEntry]:
    catalog = _object(value, "KEV catalog")
    results: dict[str, KevEpssEntry] = {}
    if "vulnerabilities" not in catalog:
        for key, entry in catalog.items():
            cve_id = _cve_id(key)
            results[cve_id] = _kev_entry(cve_id, _object(entry, "KEV entry"))
        return results

    entries = catalog["vulnerabilities"]
    if not isinstance(entries, list):
        raise ValueError("KEV vulnerabilities must be a list")
    for value_entry in entries:
        entry = _object(value_entry, "KEV vulnerability")
        cve_id = _cve_id(entry.get("cveID"))
        results[cve_id] = _kev_entry(cve_id, entry)
    return results


def load_kev_cache(path: Path) -> dict[str, KevEpssEntry]:
    """Load an official CISA catalog or a JSON object keyed by CVE ID."""
    with path.open(encoding="utf-8-sig") as cache:
        return _parse_kev_catalog(json.load(cache))


def fetch_kev_catalog(url: str, *, timeout: float = 15.0) -> dict[str, KevEpssEntry]:
    """Fetch a KEV catalog when explicitly requested by the caller."""
    response = httpx.get(url, timeout=timeout)
    response.raise_for_status()
    return _parse_kev_catalog(response.json())


def _parse_epss_json(value: object) -> dict[str, float]:
    catalog = _object(value, "EPSS catalog")
    if "data" not in catalog:
        return {_cve_id(key): _probability(score) for key, score in catalog.items()}

    entries = catalog["data"]
    if not isinstance(entries, list):
        raise ValueError("EPSS data must be a list")
    results: dict[str, float] = {}
    for value_entry in entries:
        entry = _object(value_entry, "EPSS entry")
        results[_cve_id(entry.get("cve"))] = _probability(entry.get("epss"))
    return results


def load_epss_cache(path: Path) -> dict[str, float]:
    """Load FIRST API JSON, a CSV export, or a JSON object keyed by CVE ID."""
    with path.open(encoding="utf-8-sig", newline="") as cache:
        first_line = next((line.lstrip() for line in cache if line.strip()), "")
        cache.seek(0)
        if first_line.startswith("{"):
            return _parse_epss_json(json.load(cache))

        rows = csv.DictReader(line for line in cache if line.strip() and not line.startswith("#"))
        if rows.fieldnames is None or not {"cve", "epss"}.issubset(rows.fieldnames):
            raise ValueError("EPSS CSV must contain cve and epss columns")
        return {_cve_id(row["cve"]): _probability(row["epss"]) for row in rows}


def extract_code_snippet(
    repo_root: Path, norm_path: str, line: int, context_lines: int = 2
) -> CodeSnippet | None:
    """Read a source line and its surrounding context from inside the repository."""
    relative = Path(norm_path)
    windows_path = PureWindowsPath(norm_path)
    if line < 1 or context_lines < 0 or windows_path.anchor or ".." in windows_path.parts:
        return None
    start_line = max(1, line - context_lines)
    try:
        root = repo_root.resolve(strict=True)
        source = (root / relative).resolve(strict=True)
        if source == root or not source.is_relative_to(root) or not source.is_file():
            return None
        with source.open(encoding="utf-8") as file:
            lines = tuple(
                text.rstrip("\n") for text in islice(file, start_line - 1, line + context_lines)
            )
    except (OSError, RuntimeError, ValueError):
        return None

    if len(lines) <= line - start_line:
        return None
    return CodeSnippet(start_line=start_line, highlight_line=line, lines=lines)


def build_remediation(finding: DeduplicatedFinding) -> str:
    """Return a patch action for a known weakness, affected dependency, or scanner rule."""
    for cwe_id in finding.cwe_ids:
        if advice := _CWE_REMEDIATION.get(cwe_id.upper()):
            return advice
    if finding.cve_ids:
        cves = ", ".join(finding.cve_ids)
        return f"Upgrade the affected dependency to a version that fixes {cves}."
    return finding.help_text.strip() or "Review the flagged code and fix the reported issue."


def _enrich_finding(
    finding: DeduplicatedFinding,
    repo_root: Path | None,
    kev_map: dict[str, KevEpssEntry],
    epss_map: dict[str, float],
) -> DeduplicatedFinding:
    in_kev = False
    scores: list[float] = []
    for identifier in finding.cve_ids:
        cve_id = identifier.upper()
        entry = kev_map.get(cve_id)
        score = epss_map.get(cve_id)
        if entry is not None:
            in_kev = in_kev or entry.in_kev
            if score is None:
                score = entry.epss_score
        if score is not None:
            scores.append(score)

    epss_score = max(scores, default=None)
    priority = (100 if in_kev else 0) + (epss_score or 0.0) * 50
    priority += SEVERITY_RANK[finding.severity] * 10
    snippet = (
        extract_code_snippet(repo_root, finding.norm_path, finding.start_line)
        if repo_root is not None
        else None
    )
    return replace(
        finding,
        in_kev=in_kev,
        epss_score=epss_score,
        priority_score=priority,
        snippet=snippet,
        remediation=build_remediation(finding),
    )


def enrich_and_prioritize(
    findings: Sequence[DeduplicatedFinding],
    *,
    repo_root: Path | None = None,
    kev_map: dict[str, KevEpssEntry] | None = None,
    epss_map: dict[str, float] | None = None,
) -> list[DeduplicatedFinding]:
    """Enrich from supplied local inputs and sort by descending priority and tie-breakers."""
    kev = kev_map if kev_map is not None else {}
    epss = epss_map if epss_map is not None else {}
    return sorted(
        (_enrich_finding(finding, repo_root, kev, epss) for finding in findings),
        key=lambda finding: (
            finding.priority_score,
            SEVERITY_RANK[finding.severity],
            finding.norm_path,
            finding.start_line,
            finding.fingerprint,
        ),
        reverse=True,
    )
