"""Verify baseline and ignore policies, catalog enrichment, and source snippets."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime
from itertools import permutations
from pathlib import Path

import httpx
import pytest

from sariftrim.baseline import (
    IgnoreConfigError,
    apply_ignore_rules,
    filter_baseline,
    load_ignore_rules,
)
from sariftrim.enrich import (
    build_remediation,
    enrich_and_prioritize,
    extract_code_snippet,
    fetch_kev_catalog,
    load_epss_cache,
    load_kev_cache,
)
from sariftrim.models import CodeSnippet, DeduplicatedFinding, KevEpssEntry

_KEV_CVE = "CVE-2025-1234"
_OTHER_CVE = "CVE-2025-9876"


@pytest.fixture
def finding() -> DeduplicatedFinding:
    return DeduplicatedFinding(
        fingerprint="existing",
        norm_path="src/app.py",
        start_line=4,
        end_line=4,
        severity="HIGH",
        primary_id="CWE-89",
        rule_ids=("query", "scanner-query"),
        tools=("scanner",),
        cwe_ids=("CWE-89",),
        cve_ids=(),
        message="Untrusted input reaches a database query.",
    )


def test_baseline_keeps_only_new_fingerprints(finding: DeduplicatedFinding) -> None:
    new = replace(finding, fingerprint="new")
    another_new = replace(finding, fingerprint="another")
    baseline = replace(finding, start_line=5, message="Older report")

    assert filter_baseline([new, finding, another_new, finding], [baseline]) == (
        [new, another_new],
        2,
    )


def test_ignore_expiration_and_matching(tmp_path: Path, finding: DeduplicatedFinding) -> None:
    policy = tmp_path / ".sariftrim-ignore.yml"
    policy.write_text(
        """\
ignores:
  - fingerprint: existing
    rule_id: scanner-query
    path_glob: src/*.py
    reason: Tracked until the next release
    expires_at: 2026-02-01
  - rule_id: expired
    reason: Temporary exception
    expires_at: 2026-01-02T03:00:00+03:00
""",
        encoding="utf-8",
    )
    rules = load_ignore_rules(policy)
    other_fingerprint = replace(finding, fingerprint="new")
    other_path = replace(finding, norm_path="tests/app.py")
    other_rule = replace(finding, rule_ids=("expired",))
    findings = [other_fingerprint, finding, other_path, other_rule]

    assert apply_ignore_rules(findings, rules, now=datetime(2026, 1, 2, tzinfo=UTC)) == (
        [other_fingerprint, other_path, other_rule],
        [finding],
        [rules[1]],
    )
    assert apply_ignore_rules(findings, rules, now=datetime(2026, 2, 1, tzinfo=UTC)) == (
        findings,
        [],
        rules,
    )


@pytest.mark.parametrize(
    ("policy_text", "error"),
    [
        ("ignores: [{rule_id: query, reason: tracked}]", "expires_at"),
        ("ignores: [{rule_id: query, expires_at: 2026-01-02}]", "reason"),
        ("ignores: [{rule_id: query, reason: ' ', expires_at: 2026-01-02}]", "reason"),
        ("ignores: [{rule_id: query, reason: tracked, expires_at: 2026-02-31}]", "expires_at"),
        ("ignores: [{rule_id: query, reason: tracked, expires_at: 123}]", "expires_at"),
        ("ignores: [{reason: tracked, expires_at: 2026-01-02}]", "must specify"),
        ("ignores: [", "Unable to read ignore policy"),
    ],
)
def test_ignore_policy_fails_closed(tmp_path: Path, policy_text: str, error: str) -> None:
    policy = tmp_path / ".sariftrim-ignore.yml"
    policy.write_text(policy_text, encoding="utf-8")

    with pytest.raises(IgnoreConfigError, match=error):
        load_ignore_rules(policy)


@pytest.mark.parametrize(
    "kev_document",
    [
        {
            "vulnerabilities": [
                {"cveID": _KEV_CVE, "dateAdded": "2025-02-01", "dueDate": "2025-02-15"}
            ],
        },
        {_KEV_CVE: {"kev_date_added": "2025-02-01", "kev_due_date": "2025-02-15"}},
    ],
)
@pytest.mark.parametrize(
    "epss_text",
    [
        json.dumps({"data": [{"cve": _OTHER_CVE, "epss": "0.91"}]}),
        f"#model_version:v2025.03.14\ncve,epss,percentile\n{_OTHER_CVE},0.91,0.99\n",
        json.dumps({_OTHER_CVE: 0.91}),
    ],
)
def test_catalogs_prioritize_kev(
    tmp_path: Path,
    finding: DeduplicatedFinding,
    kev_document: dict[str, object],
    epss_text: str,
) -> None:
    kev_path = tmp_path / "kev.json"
    kev_path.write_text(json.dumps(kev_document), encoding="utf-8")
    epss_path = tmp_path / "epss"
    epss_path.write_text(epss_text, encoding="utf-8")
    kev_map = load_kev_cache(kev_path)
    epss_map = load_epss_cache(epss_path)

    assert kev_map == {
        _KEV_CVE: KevEpssEntry(
            _KEV_CVE, in_kev=True, kev_date_added="2025-02-01", kev_due_date="2025-02-15"
        )
    }
    assert epss_map == {_OTHER_CVE: 0.91}
    critical = replace(
        finding, fingerprint="critical", severity="CRITICAL", cve_ids=(_OTHER_CVE,), cwe_ids=()
    )
    exploited = replace(
        finding, fingerprint="exploited", severity="LOW", cve_ids=(_KEV_CVE, _OTHER_CVE)
    )
    results = enrich_and_prioritize(
        [critical, exploited, finding], kev_map=kev_map, epss_map=epss_map
    )

    assert [item.fingerprint for item in results] == ["exploited", "critical", "existing"]
    assert [item.in_kev for item in results] == [True, False, False]
    assert [item.epss_score for item in results] == [0.91, 0.91, None]
    assert [item.priority_score for item in results] == [155.5, 85.5, 30.0]
    assert "Upgrade the affected dependency" in results[1].remediation
    assert "parameterized queries" in results[2].remediation


def test_priority_tie_breakers(finding: DeduplicatedFinding) -> None:
    findings = [
        finding,
        replace(finding, fingerprint="later", start_line=5),
        replace(finding, fingerprint="z"),
        replace(finding, fingerprint="path", norm_path="src/db.py"),
    ]

    for order in permutations(findings):
        results = enrich_and_prioritize(order)
        assert [item.fingerprint for item in results] == ["path", "later", "z", "existing"]


def test_kev_fetch_checks_status(monkeypatch: pytest.MonkeyPatch) -> None:
    url = "https://example.test/kev.json"
    calls: list[tuple[str, float]] = []

    def get(request_url: str, *, timeout: float) -> httpx.Response:
        calls.append((request_url, timeout))
        return httpx.Response(503, request=httpx.Request("GET", request_url), json={})

    monkeypatch.setattr(httpx, "get", get)
    with pytest.raises(httpx.HTTPStatusError):
        fetch_kev_catalog(url, timeout=1.5)
    assert calls == [(url, 1.5)]


def test_remediation_uses_scanner_help(finding: DeduplicatedFinding) -> None:
    finding = replace(finding, cwe_ids=("CWE-9999",), help_text="  Validate the input.\n")
    assert build_remediation(finding) == "Validate the input."


def test_snippet_extracts_five_lines(tmp_path: Path, finding: DeduplicatedFinding) -> None:
    source = tmp_path / finding.norm_path
    source.parent.mkdir()
    source.write_text("one\r\n  two\r\nthree\r\nfour\r\nfive\r\nsix\r\nseven", encoding="utf-8")
    expected = CodeSnippet(2, 4, ("  two", "three", "four", "five", "six"))

    assert extract_code_snippet(tmp_path, finding.norm_path, 4) == expected
    assert enrich_and_prioritize([finding], repo_root=tmp_path)[0].snippet == expected
    assert extract_code_snippet(tmp_path, finding.norm_path, 1) == CodeSnippet(
        1, 1, ("one", "  two", "three")
    )
    assert extract_code_snippet(tmp_path, finding.norm_path, 7) == CodeSnippet(
        5, 7, ("five", "six", "seven")
    )
    assert extract_code_snippet(tmp_path, finding.norm_path, 8) is None


def test_snippet_blocks_traversal_and_external_symlinks(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    source = repo / "safe.py"
    source.write_text("allowed\n", encoding="utf-8")
    outside = tmp_path / "repo-other"
    outside.mkdir()
    secret = outside / "secret.py"
    secret.write_text("outside the repository\n", encoding="utf-8")
    (repo / "external.py").symlink_to(secret)
    (repo / "external-dir").symlink_to(outside, target_is_directory=True)
    (repo / "internal.py").symlink_to(source)

    assert extract_code_snippet(repo, "internal.py", 1) == CodeSnippet(1, 1, ("allowed",))
    for path in (
        "../repo-other/secret.py",
        "../repo/safe.py",
        r"..\repo-other\secret.py",
        str(secret),
        "external.py",
        "external-dir/secret.py",
    ):
        assert extract_code_snippet(repo, path, 1) is None
