"""Core immutable data contracts for SarifTrim."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_CONFIG_ERROR = 2

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

SEVERITY_RANK: dict[Severity, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}


@dataclass(frozen=True)
class CodeSnippet:
    start_line: int
    highlight_line: int
    lines: tuple[str, ...] = ()


@dataclass(frozen=True)
class RawFinding:
    tool_name: str
    rule_id: str
    message: str
    raw_uri: str
    uri_base_id: str | None
    start_line: int
    end_line: int
    level: str
    severity: Severity
    cwe_ids: tuple[str, ...] = ()
    cve_ids: tuple[str, ...] = ()
    help_text: str = ""
    raw_result: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class DeduplicatedFinding:
    fingerprint: str
    norm_path: str
    start_line: int
    end_line: int
    severity: Severity
    primary_id: str
    rule_ids: tuple[str, ...]
    tools: tuple[str, ...]
    cwe_ids: tuple[str, ...]
    cve_ids: tuple[str, ...]
    message: str
    help_text: str = ""
    duplicate_count: int = 1
    in_kev: bool = False
    epss_score: float | None = None
    priority_score: float = 0.0
    snippet: CodeSnippet | None = None
    remediation: str = ""
    raw_results: tuple[dict[str, object], ...] = ()


@dataclass(frozen=True)
class IgnoreRule:
    fingerprint: str | None = None
    rule_id: str | None = None
    path_glob: str | None = None
    reason: str = ""
    expires_at: str = ""


@dataclass(frozen=True)
class KevEpssEntry:
    cve_id: str
    in_kev: bool = False
    kev_date_added: str | None = None
    kev_due_date: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None


@dataclass(frozen=True)
class MergeStats:
    total_input: int
    noise_filtered: int
    duplicates_collapsed: int
    baseline_filtered: int
    ignored_active: int
    ignored_expired: int
    final_count: int
