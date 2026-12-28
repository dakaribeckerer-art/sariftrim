"""End-to-end merge, policy, export, and PR publishing tests."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from typer.testing import CliRunner

from sariftrim.cli import app
from sariftrim.exporters import post_github_pr_comment, write_json_safe, write_text_safe

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_TOOLS = ("Semgrep", "Trivy", "Betterleaks")
_CVES = ("CVE-2021-44228", "CVE-2021-45046", "CVE-2022-22965", "CVE-2023-38545", "CVE-2024-3094")
_RUNNER = CliRunner()


def _result(
    rule: str,
    uri: str,
    message: str,
    *,
    tags: tuple[str, ...] = (),
    level: str = "error",
    line: int = 6,
) -> dict[str, object]:
    return {
        "ruleId": rule,
        "level": level,
        "message": {"text": message},
        "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}
        ],
        "properties": {"tags": list(tags)},
        "partialFingerprints": {f"{rule}/v1": f"scanner:{uri}:{line}"},
    }


def _write_sarif(path: Path, tool: str, results: list[dict[str, object]]) -> None:
    rules = [{"id": rule} for rule in sorted({str(result["ruleId"]) for result in results})]
    document = {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": tool, "rules": rules}}, "results": results}],
    }
    path.write_text(json.dumps(document), encoding="utf-8")


def _source(repo: Path, relative: str, lines: tuple[str, ...]) -> None:
    path = repo / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines[:1] * 5 + lines[1:] + lines[:1] * 5) + "\n", encoding="utf-8")


@dataclass(frozen=True)
class _Scans:
    paths: tuple[Path, ...]
    baseline: Path
    kev: Path
    epss: Path
    findings: dict[str, str]
    old_results: list[dict[str, object]]


@pytest.fixture
def scans(tmp_path: Path) -> _Scans:
    semgrep: list[dict[str, object]] = []
    trivy: list[dict[str, object]] = []
    betterleaks: list[dict[str, object]] = []
    findings: dict[str, str] = {}
    for index, cve in enumerate(_CVES):
        source = f"src/service{index}/views.py"
        dependency = f"src/service{index}/requirements.txt"
        config = f"src/service{index}/settings.py"
        _source(tmp_path, source, ("# View configuration", "output = render_html(display_name)"))
        _source(tmp_path, dependency, ("# Resolved dependencies", "example-package==1.0.0"))
        _source(tmp_path, config, ("# Service settings", 'API_TOKEN = "placeholder-for-tests"'))
        findings.update(
            {source: "render_html", dependency: "example-package", config: "placeholder-for-tests"}
        )
        semgrep.append(
            _result(
                "python.unescaped-template-expression",
                f"file:///home/runner/work/app/app/{source}",
                "A template renders an unescaped display name.",
                tags=("CWE-79",),
            )
        )
        trivy.append(
            _result(cve, dependency, f"A pinned dependency is affected by {cve}.", tags=(cve,))
        )
        betterleaks.append(
            _result(
                "generic-api-key",
                f"/github/workspace/{config}",
                "An API token is stored in source code.",
                tags=("CWE-798",),
            )
        )
        for rule in ("generic-api-key", "hardcoded-token", "secret-assignment", "api-credential"):
            semgrep.append(
                _result(
                    f"semgrep.{rule}",
                    f"/home/runner/work/app/app/{config}",
                    "A credential is assigned in service settings.",
                    tags=("CWE-798",),
                    line=7,
                )
            )
        for rule in ("generic-secret", "token-pattern", "hardcoded-credential"):
            trivy.append(
                _result(
                    rule, config, "Possible API credential in settings.", tags=("CWE-798",), line=8
                )
            )

    scanner_results = (semgrep, trivy, betterleaks)
    for index in range(50):
        scanner_results[index % 3].append(
            _result(
                "review-informational",
                f"src/notes_{index}.py",
                "Optional scanner review note.",
                level="note",
                line=1,
            )
        )
    assert sum(map(len, scanner_results)) == 100
    paths = tuple(tmp_path / f"{tool.lower()}.sarif" for tool in _TOOLS)
    for path, tool, results in zip(paths, _TOOLS, scanner_results, strict=True):
        _write_sarif(path, tool, results)
    old_results = [
        _result(
            "python.legacy-template",
            f"src/legacy{index}/views.py",
            "Existing finding tracked in the baseline.",
            tags=("CWE-79",),
        )
        for index in range(3)
    ]
    baseline = tmp_path / "prev.sarif"
    _write_sarif(baseline, "Semgrep", old_results)
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"vulnerabilities": [{"cveID": _CVES[0]}]}), encoding="utf-8")
    epss = tmp_path / "epss.csv"
    epss.write_text(
        f"cve,epss,percentile\n{_CVES[0]},0.85,0.99\n{_CVES[1]},0.0,0.01\n", encoding="utf-8"
    )
    return _Scans(paths, baseline, kev, epss, findings, old_results)


def test_merge_poc_100_to_15(tmp_path: Path, scans: _Scans) -> None:
    clean = tmp_path / "clean.sarif"
    jira = tmp_path / "tickets.json"
    linear = tmp_path / "linear.json"
    pr = tmp_path / "pr.md"
    run = _RUNNER.invoke(
        app,
        [
            "merge",
            *map(str, scans.paths),
            "--baseline", str(scans.baseline),
            "--repo-root", str(tmp_path),
            "--kev-cache", str(scans.kev),
            "--epss-cache", str(scans.epss),
            "--out", str(clean),
            "--jira-json", str(jira),
            "--linear-json", str(linear),
            "--pr-md", str(pr),
            "--jira-project", "APPSEC",
        ],
    )
    assert run.exit_code == 1, run.output

    report = json.loads(clean.read_text(encoding="utf-8"))
    assert report["version"] == "2.1.0"
    assert report["$schema"].endswith(".json")
    sarif_run, = report["runs"]
    assert sarif_run["tool"]["driver"]["name"] == "SarifTrim"
    assert sarif_run["properties"]["sariftrim"] == {
        "total_input": 100,
        "noise_filtered": 50,
        "duplicates_collapsed": 35,
        "baseline_filtered": 0,
        "ignored_active": 0,
        "ignored_expired": 0,
        "final_count": 15,
    }
    results = sarif_run["results"]
    assert len(results) == 15
    assert results[0]["ruleId"] == _CVES[0]
    assert results[0]["properties"]["sariftrim"]["inKev"] is True
    assert results[0]["properties"]["sariftrim"]["epssScore"] == 0.85
    tickets = json.loads(jira.read_text(encoding="utf-8"))
    issues = json.loads(linear.read_text(encoding="utf-8"))
    assert len(tickets) == len(issues) == 15
    assert {ticket["file_path"] for ticket in tickets} == scans.findings.keys()
    assert tickets[0]["cve_ids"] == [_CVES[0]]
    assert tickets[0]["priority_score"] == 172.5
    assert issues[0]["linear_payload"]["priority"] == 2
    assert issues[0]["linear_payload"]["teamKey"] == "SEC"
    for result, ticket, issue in zip(results, tickets, issues, strict=True):
        location, = result["locations"]
        physical = location["physicalLocation"]
        assert physical["artifactLocation"]["uri"] == ticket["file_path"]
        assert physical["region"]["startLine"] == ticket["line"] == 6
        fingerprints = result["partialFingerprints"]
        assert fingerprints["sariftrim/v1"] == ticket["fingerprint"] == issue["fingerprint"]
        assert any(value.startswith("scanner:") for value in fingerprints.values())
        metadata = result["properties"]["sariftrim"]
        if ticket["file_path"].endswith("settings.py"):
            assert metadata["tools"] == sorted(_TOOLS)
            assert metadata["duplicateCount"] == 8
            assert len(fingerprints) == 9
        assert ticket["cwe_ids"] or ticket["cve_ids"]
        assert ticket["in_kev"] == metadata["inKev"]
        assert ticket["epss_score"] == metadata["epssScore"]
        assert ticket["recommended_patch"] == metadata["remediation"]
        assert ticket["recommended_patch"]
        snippet = ticket["code_snippet"]
        assert (snippet["start_line"], snippet["highlight_line"]) == (4, 6)
        assert len(snippet["lines"]) == 5
        assert scans.findings[ticket["file_path"]] in snippet["lines"][2]
        fields = ticket["jira_payload"]["fields"]
        assert fields["project"] == {"key": "APPSEC"}
        assert fields["issuetype"] == {"name": "Bug"}
        assert ticket["recommended_patch"] in fields["description"]
        assert fields["priority"] == {"name": "High"}
        assert "sariftrim" in fields["labels"]
    assert {ticket["epss_score"] for ticket in tickets} == {None, 0.0, 0.85}
    markdown = pr.read_text(encoding="utf-8")
    assert "## SarifTrim report" in markdown
    assert "| Remaining findings | 15 |" in markdown
    assert "**KEV** **EPSS 85.00%**" in markdown
    assert "**EPSS 0.00%**" in markdown
    snippets = re.findall(r"^`{3}\n(.*?)\n`{3}$", markdown, re.MULTILINE | re.DOTALL)
    assert len(snippets) == 15
    assert all(len(snippet.splitlines()) == 5 for snippet in snippets)


def test_baseline_removes_old_findings_and_fail_on_none(tmp_path: Path, scans: _Scans) -> None:
    mixed = tmp_path / "mixed.sarif"
    first_scan = json.loads(scans.paths[0].read_text(encoding="utf-8"))
    _write_sarif(mixed, "Semgrep", first_scan["runs"][0]["results"] + scans.old_results)
    args = ["merge", str(mixed), *map(str, scans.paths[1:]), "--format", "json"]
    run = _RUNNER.invoke(app, args)
    assert run.exit_code == 1, run.output
    assert json.loads(run.stdout)["stats"]["final_count"] == 18

    clean = tmp_path / "clean.sarif"
    run = _RUNNER.invoke(
        app,
        [*args, "--baseline", str(scans.baseline), "--fail-on", "NONE", "--out", str(clean)],
    )
    assert run.exit_code == 0, run.output
    report = json.loads(run.stdout)
    assert report["stats"]["baseline_filtered"] == 3
    assert report["stats"]["final_count"] == 15
    assert {finding["norm_path"] for finding in report["findings"]} == scans.findings.keys()

    run = _RUNNER.invoke(app, [*args, "--baseline", str(clean)])
    assert run.exit_code == 1, run.output
    assert json.loads(run.stdout)["stats"]["final_count"] == 3


def test_clean_input_exits_zero(tmp_path: Path) -> None:
    clean = tmp_path / "empty.sarif"
    _write_sarif(clean, "Semgrep", [])
    run = _RUNNER.invoke(app, ["merge", str(clean), "--format", "sarif"])
    assert run.exit_code == 0, run.output
    assert json.loads(run.stdout)["runs"][0]["results"] == []


@pytest.mark.parametrize("contents", [None, "{ broken", '{"version": "2.1.0", "runs": {}}'])
def test_invalid_sarif_exits_two(tmp_path: Path, contents: str | None) -> None:
    path = tmp_path / "invalid.sarif"
    if contents is not None:
        path.write_text(contents, encoding="utf-8")
    run = _RUNNER.invoke(app, ["merge", str(path)])
    assert run.exit_code == 2, run.output
    assert "Error:" in run.stderr


def test_ignore_validation_and_expired_alert(tmp_path: Path) -> None:
    scan = tmp_path / "scan.sarif"
    _write_sarif(scan, "Semgrep", [_result("check", "src/app.py", "Review the flagged line.")])
    policy = tmp_path / ".sariftrim-ignore.yml"
    markdown = tmp_path / "pr.md"
    merge = ["merge", str(scan), "--ignore-file", str(policy), "--pr-md", str(markdown)]
    validate = ["validate-ignore", str(policy)]
    policy.write_text("ignores: [", encoding="utf-8")
    assert _RUNNER.invoke(app, merge).exit_code == 2
    assert _RUNNER.invoke(app, validate).exit_code == 2
    assert not markdown.exists()

    policy.write_text(
        "ignores:\n  - rule_id: check\n    reason: Tracked elsewhere\n    expires_at: 2000-01-01\n",
        encoding="utf-8",
    )
    run = _RUNNER.invoke(app, validate)
    assert run.exit_code == 2, run.output
    assert "Expired ignore rule" in run.stderr
    run = _RUNNER.invoke(app, merge)
    assert run.exit_code == 2, run.output
    rendered = markdown.read_text(encoding="utf-8")
    assert "> **Expired ignore rules**" in rendered
    assert "> - Rule check. Expired 2000-01-01. Tracked elsewhere" in rendered
    assert "| Remaining findings | 1 |" in rendered

    policy.write_text(
        "ignores:\n  - rule_id: check\n    reason: Tracked elsewhere\n    expires_at: 2999-01-01\n",
        encoding="utf-8",
    )
    assert _RUNNER.invoke(app, validate).exit_code == 0
    run = _RUNNER.invoke(app, merge)
    assert run.exit_code == 0, run.output
    assert "| Active ignores applied | 1 |" in markdown.read_text(encoding="utf-8")


def test_output_refuses_parent_and_file_symlinks(tmp_path: Path) -> None:
    source = tmp_path / "empty.sarif"
    _write_sarif(source, "Semgrep", [])
    destination = tmp_path / "actual"
    destination.mkdir()
    parent_link = tmp_path / "parent"
    parent_link.symlink_to(destination, target_is_directory=True)
    output = parent_link / "report.sarif"
    run = _RUNNER.invoke(app, ["merge", str(source), "--out", str(output)])
    assert run.exit_code == 2, run.output
    assert "symlink" in run.stderr
    assert not (destination / "report.sarif").exists()
    with pytest.raises(ValueError, match="symlink"):
        write_text_safe(parent_link / ".." / "report.md", "report")

    leaf = tmp_path / "leaf.json"
    real_leaf = tmp_path / "missing.json"
    leaf.symlink_to(real_leaf)
    with pytest.raises(ValueError, match="symlink"):
        write_json_safe(leaf, {"finding": "example"})
    assert not real_leaf.exists()


def test_merge_verifies_optional_offline_license(tmp_path: Path) -> None:
    source = tmp_path / "empty.sarif"
    _write_sarif(source, "Semgrep", [])
    private_key = Ed25519PrivateKey.generate()
    raw_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    env = {"SARIFTRIM_LICENSE_PUBLIC_KEY": base64.urlsafe_b64encode(raw_key).decode("ascii")}
    args = ["merge", str(source)]
    assert _RUNNER.invoke(app, args, env=env).exit_code == 0
    fails = _RUNNER.invoke(app, [*args, "--license-key", "invalid"], env=env)
    assert fails.exit_code == 2, fails.output
    assert "Invalid license" in fails.stderr

    payload = b'{"email":"sec@example.org","tier":"pro","issued_at":"2026-01-01"}'
    token = ".".join(
        base64.urlsafe_b64encode(part).decode("ascii")
        for part in (payload, private_key.sign(payload))
    )
    assert _RUNNER.invoke(app, [*args, "--license-key", token], env=env).exit_code == 0


def test_post_github_pr_comment_creates_then_updates(monkeypatch: pytest.MonkeyPatch) -> None:
    marker = "<!-- sariftrim-report -->"
    api_base = "https://github.example.test/api/v3"
    comments = "/api/v3/repos/team/app/issues/7/comments"
    comment_url = "https://github.example.test/team/app/pull/7#issuecomment-42"
    requests: list[tuple[str, str]] = []
    stored_body: str | None = None

    def handle(request: httpx.Request) -> httpx.Response:
        nonlocal stored_body
        path = request.url.path
        requests.append((request.method, path))
        assert request.headers["Authorization"] == "Bearer test-token"
        if request.method == "GET":
            assert path == comments
            if request.url.params.get("page") == "2":
                return httpx.Response(200, json=[{"id": 42, "body": stored_body}])
            headers = {}
            if stored_body is not None:
                headers["Link"] = f'<https://github.example.test{comments}?page=2>; rel="next"'
            return httpx.Response(200, json=[{"id": 1, "body": "Existing review"}], headers=headers)
        body = json.loads(request.content)["body"]
        assert body.startswith(marker + "\n\n")
        assert body.count(marker) == 1
        stored_body = body
        status = 201 if request.method == "POST" else 200
        return httpx.Response(status, json={"html_url": comment_url})

    class MockClient(httpx.Client):
        def __init__(self, *, base_url: str, timeout: float, headers: dict[str, str]) -> None:
            super().__init__(
                base_url=base_url,
                timeout=timeout,
                headers=headers,
                transport=httpx.MockTransport(handle),
            )

    monkeypatch.setattr(httpx, "Client", MockClient)
    assert post_github_pr_comment("team/app", 7, "First", "test-token", api_base=api_base) == (
        comment_url
    )
    assert stored_body == f"{marker}\n\nFirst"
    assert post_github_pr_comment("team/app", 7, "Updated", "test-token", api_base=api_base) == (
        comment_url
    )
    assert stored_body == f"{marker}\n\nUpdated"
    assert requests == [
        ("GET", comments),
        ("POST", comments),
        ("GET", comments),
        ("GET", comments),
        ("PATCH", "/api/v3/repos/team/app/issues/comments/42"),
    ]
