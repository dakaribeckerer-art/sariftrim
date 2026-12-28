"""Verify SARIF extraction, path normalization, and cross-scanner deduplication."""

from __future__ import annotations

import hashlib
import json
from itertools import permutations
from pathlib import Path

import pytest

from sariftrim.dedup import compute_fingerprint, deduplicate_findings
from sariftrim.models import Severity
from sariftrim.parser import SarifParseError, load_sarif_file, normalize_uri, parse_sarif_document


@pytest.mark.parametrize(
    "uri",
    [
        "/home/runner/work/app/app/src/auth.py",
        "/github/workspace/src/auth.py",
        "/workspace/src/auth.py",
        "/builds/team/app/src/auth.py",
        "/opt/atlassian/pipelines/agent/build/src/auth.py",
        "%SRCROOT%/src/auth.py",
        "file:///%SRCROOT%/src/auth.py",
        "file:///workspace/src/%61uth.py",
        "file://localhost/workspace/src/auth.py",
        "file:///C:/workspace/src/auth.py",
        r"C:\workspace\src\auth.py",
        r".\src\auth.py",
        "/./src/./auth.py",
        "/./workspace//src/./auth.py",
        "./../../src/other/../auth.py",
        "/workspace/../%2e%2e/src/auth.py",
    ],
)
def test_normalize_uri(uri: str) -> None:
    assert normalize_uri(uri) == "src/auth.py"


def test_normalize_uri_base_id() -> None:
    bases = {"WORKTREE": "file:///home/runner/work/app/app"}
    assert normalize_uri("./src/auth.py", "WORKTREE", bases) == "src/auth.py"
    assert normalize_uri("/workspace/src/auth.py", "WORKTREE", bases) == "src/auth.py"
    assert normalize_uri("src/auth.py", "UNKNOWN", bases) == "src/auth.py"
    assert normalize_uri("src/login%20form.py", "WORKTREE", bases) == "src/login form.py"


def _result(
    rule_id: str,
    uri: str,
    *,
    start_line: int = 0,
    end_line: int | None = None,
    level: str = "warning",
    base_id: str | None = None,
) -> dict[str, object]:
    artifact: dict[str, object] = {"uri": uri}
    if base_id is not None:
        artifact["uriBaseId"] = base_id
    region = {"startLine": start_line}
    if end_line is not None:
        region["endLine"] = end_line
    return {
        "ruleId": rule_id,
        "message": {"text": f"Finding from {rule_id}"},
        "level": level,
        "locations": [{"physicalLocation": {"artifactLocation": artifact, "region": region}}],
    }


def _run(
    name: str, result: dict[str, object], rule: dict[str, object] | None = None
) -> dict[str, object]:
    return {
        "tool": {"driver": {"name": name, "rules": [rule] if rule is not None else []}},
        "results": [result],
    }


def test_parse_and_merge_cross_scanner_findings(tmp_path: Path) -> None:
    semgrep = _result(
        "semgrep.cwe-798", "/home/runner/work/app/app/src/auth.py", start_line=12, end_line=12
    )
    semgrep["properties"] = {"tags": ["security:cve-2026-12345"]}
    trivy = _result(
        "trivy-cve-2026-12345", "src/auth.py", start_line=13, end_line=16, base_id="PROJECT"
    )
    trivy["taxa"] = [{"id": "cwe-798"}, {"id": "CWE-259"}]
    trivy_rule = {
        "id": "trivy-cve-2026-12345",
        "properties": {"security-severity": "9.1"},
        "help": {"text": "Rotate the credentials. See CVE-2026-12345."},
    }
    trivy_run = _run("Trivy", trivy, trivy_rule)
    trivy_run["originalUriBaseIds"] = {
        "PROJECT": {"uri": "app/", "uriBaseId": "GROUP"},
        "GROUP": {"uri": "file:///builds/team/"},
    }
    betterleaks = _result(
        "betterleaks-secret", "/github/workspace/src/auth.py", start_line=12, end_line=14
    )
    betterleaks["message"] = {"text": "Hardcoded credential from cve-2026-12345."}
    betterleaks_rule = {
        "id": "betterleaks-secret",
        "properties": {"tags": ["CWE-798", "cwe-798"], "severity": "high"},
        "help": {"markdown": "See cwe-522."},
    }
    doc = {
        "version": "2.1.0",
        "runs": [
            _run("Semgrep", semgrep),
            trivy_run,
            _run("Betterleaks", betterleaks, betterleaks_rule),
        ],
    }
    path = tmp_path / "scanners.sarif"
    path.write_text(json.dumps(doc), encoding="utf-8")
    findings = load_sarif_file(path)

    assert [finding.tool_name for finding in findings] == ["Semgrep", "Trivy", "Betterleaks"]
    assert findings[1].uri_base_id == "PROJECT"
    assert findings[2].cwe_ids == ("CWE-522", "CWE-798")
    assert all(finding.cve_ids == ("CVE-2026-12345",) for finding in findings)
    expected = deduplicate_findings(findings)
    assert all(deduplicate_findings(order) == expected for order in permutations(findings))

    merged, noise_filtered, duplicates_collapsed = expected
    assert (len(merged), noise_filtered, duplicates_collapsed) == (1, 0, 2)
    finding = merged[0]
    assert finding.duplicate_count == 3
    assert finding.norm_path == "src/auth.py"
    assert (finding.start_line, finding.end_line) == (12, 16)
    assert finding.severity == "CRITICAL"
    assert finding.tools == ("Betterleaks", "Semgrep", "Trivy")
    assert finding.rule_ids == ("betterleaks-secret", "semgrep.cwe-798", "trivy-cve-2026-12345")
    assert finding.cwe_ids == ("CWE-259", "CWE-522", "CWE-798")
    assert finding.cve_ids == ("CVE-2026-12345",)
    assert finding.primary_id == "CVE-2026-12345"
    assert finding.raw_results == (trivy, betterleaks, semgrep)
    assert finding.message == "Finding from trivy-cve-2026-12345"
    assert finding.help_text == "Rotate the credentials. See CVE-2026-12345."


def test_fingerprint_prioritizes_sorted_identifiers_and_buckets_lines() -> None:
    path = "src/auth.py"
    key = f"{path}|4|CVE-2026-1234,CVE-2026-98765"
    expected = hashlib.sha256(key.encode()).hexdigest()[:16]
    cves = ("CVE-2026-98765", "CVE-2026-1234")
    assert compute_fingerprint(path, 12, ("CWE-798",), cves, "rule-1") == expected
    assert compute_fingerprint(path, 14, (), cves[::-1], "rule-2") == expected
    assert compute_fingerprint(path, 15, (), cves, "rule-2") != expected
    assert compute_fingerprint(path, 12, ("CWE-798",), (), "rule-1") == compute_fingerprint(
        path, 12, ("CWE-798",), (), "rule-2"
    )
    assert compute_fingerprint(path, -1, (), (), " Rule ", 0) == compute_fingerprint(
        path, 0, (), (), "rule", 1
    )


def test_filter_noise_before_deduplication_and_ignore_unknown_start_line() -> None:
    info = _result("cwe-798", "src/auth.py", level="note")
    warning = _result("cwe-798", "src/auth.py", start_line=2)
    error = _result("cwe-798", "src/auth.py", end_line=3, level="error")
    findings = parse_sarif_document(
        {"runs": [_run("Info", info), _run("Warning", warning), _run("Error", error)]}
    )
    merged, noise_filtered, duplicates_collapsed = deduplicate_findings(findings)
    assert (len(merged), noise_filtered, duplicates_collapsed) == (1, 1, 1)
    assert (merged[0].start_line, merged[0].end_line) == (2, 3)
    assert merged[0].tools == ("Error", "Warning")
    assert merged[0].severity == "HIGH"
    assert deduplicate_findings(findings, min_severity="INFO")[1:] == (0, 2)


def test_deduplication_orders_groups_and_tied_provenance_consistently() -> None:
    first = _result("rule", "src/auth.py", start_line=2)
    first["properties"] = {"instance": "first"}
    second = _result("rule", "src/auth.py", start_line=2)
    second["properties"] = {"instance": "second"}
    separate = _result("rule", "src/auth.py", start_line=3)
    run = _run("Scanner", first)
    run["results"] = [first, second, separate]
    findings = parse_sarif_document({"runs": [run]})

    expected = deduplicate_findings(findings)
    assert all(deduplicate_findings(order) == expected for order in permutations(findings))
    merged, noise_filtered, duplicates_collapsed = expected
    assert (len(merged), noise_filtered, duplicates_collapsed) == (2, 0, 1)
    assert [finding.raw_results for finding in merged if finding.duplicate_count == 2] == [
        (first, second)
    ]


@pytest.mark.parametrize(
    ("score", "explicit", "level", "expected"),
    [
        (9, "LOW", "note", "CRITICAL"),
        ("7.0", "CRITICAL", "error", "HIGH"),
        (4, "LOW", "note", "MEDIUM"),
        (0.1, "HIGH", "error", "LOW"),
        (0, " high ", "note", "HIGH"),
        ("bad score", "unknown", "warning", "MEDIUM"),
        ("inf", None, "none", "INFO"),
    ],
)
def test_severity_precedence(
    score: object, explicit: object, level: str, expected: Severity
) -> None:
    result = _result("rule", "src/auth.py", level=level)
    result["properties"] = {"security-severity": score, "severity": explicit}
    assert parse_sarif_document({"runs": [_run("Scanner", result)]})[0].severity == expected


@pytest.mark.parametrize(
    "doc",
    [
        {},
        {"runs": {}},
        {"runs": [None]},
        {"runs": [{"tool": {"driver": {"name": 1}}}]},
        {"runs": [{"tool": {"driver": {"name": "Scanner"}}, "results": {}}]},
        {"runs": [_run("Scanner", {"message": "invalid"})]},
        {"runs": [_run("Scanner", {"message": {"text": "Invalid"}, "locations": [None]})]},
        {"version": "1.0.0", "runs": []},
    ],
)
def test_reject_invalid_document_structure(doc: dict[str, object]) -> None:
    with pytest.raises(SarifParseError):
        parse_sarif_document(doc)


@pytest.mark.parametrize("contents", [b'{"runs":', b"[]", b"\xff", b'{"runs": [], "other": NaN}'])
def test_reject_malformed_sarif_file(tmp_path: Path, contents: bytes) -> None:
    path = tmp_path / "invalid.sarif"
    path.write_bytes(contents)
    with pytest.raises(SarifParseError):
        load_sarif_file(path)
