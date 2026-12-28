"""Export merged findings and publish PR reports."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import asdict
from html import escape
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import cast
from urllib.parse import quote

import httpx
from jinja2 import Environment

from sariftrim.models import (
    CodeSnippet,
    DeduplicatedFinding,
    IgnoreRule,
    MergeStats,
    Severity,
)
from sariftrim.parser import normalize_uri

_SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
_SARIF_LEVEL: dict[Severity, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "warning",
    "INFO": "note",
}
_JIRA_PRIORITY: dict[Severity, str] = {
    "CRITICAL": "Highest",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "INFO": "Lowest",
}
_LINEAR_PRIORITY: dict[Severity, int] = {
    "CRITICAL": 1,
    "HIGH": 2,
    "MEDIUM": 3,
    "LOW": 4,
    "INFO": 0,
}
_COMMENT_MARKER = "<!-- sariftrim-report -->"
_MARKDOWN_PUNCTUATION = re.compile(r"([\\`*_{}\[\]#!|~])")


def _reject_symlinks(path: Path) -> None:
    for component in (*reversed(path.parents), path):
        if component.is_symlink():
            raise ValueError(f"Refusing to write through symlink: {component}")


def write_text_safe(path: Path, content: str) -> None:
    """Write UTF-8 text atomically after checking the destination and its parents."""
    path = path.absolute()
    _reject_symlinks(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(content)
            file.close()
            _reject_symlinks(path)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def write_json_safe(path: Path, data: object) -> None:
    """Write indented UTF-8 JSON with a trailing newline."""
    write_text_safe(path, json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n")


def _location_coordinates(physical: dict[str, object]) -> dict[str, int]:
    region = physical.get("region")
    if not isinstance(region, dict):
        return {}
    return {
        key: value
        for key in ("startLine", "endLine", "startColumn", "endColumn")
        if type(value := region.get(key)) is int and value > 0
    }


def _sarif_locations(
    finding: DeduplicatedFinding, repo_root: Path | None = None
) -> list[dict[str, object]]:
    primary: dict[str, object] = {}
    region: dict[str, object] = {}
    if finding.norm_path:
        primary["artifactLocation"] = {"uri": quote(finding.norm_path)}
    if finding.start_line > 0:
        region["startLine"] = finding.start_line
        region["endLine"] = max(finding.start_line, finding.end_line)
        primary["region"] = region

    locations: list[dict[str, object]] = []
    for result in finding.raw_results:
        raw_locations = result.get("locations")
        if not isinstance(raw_locations, list):
            continue
        for index, location in enumerate(cast(list[object], raw_locations)):
            physical = location.get("physicalLocation") if isinstance(location, dict) else None
            if not isinstance(physical, dict):
                continue
            coordinates = _location_coordinates(physical)
            if index == 0:
                # The merged model already holds the run-resolved path of each primary location.
                start_line = coordinates.get("startLine")
                end_line = coordinates.get("endLine", start_line)
                if region and "startColumn" in coordinates and start_line == region["startLine"]:
                    region.setdefault("startColumn", coordinates["startColumn"])
                if region and "endColumn" in coordinates and end_line == region["endLine"]:
                    region.setdefault("endColumn", coordinates["endColumn"])
                continue
            artifact = physical.get("artifactLocation")
            uri = artifact.get("uri") if isinstance(artifact, dict) else None
            path = normalize_uri(uri, repo_root=repo_root) if isinstance(uri, str) else ""
            if not path:
                continue
            secondary: dict[str, object] = {"artifactLocation": {"uri": quote(path)}}
            if "startLine" in coordinates:
                secondary["region"] = coordinates
            entry: dict[str, object] = {"physicalLocation": secondary}
            if entry not in locations:
                locations.append(entry)
    if primary:
        locations.insert(0, {"physicalLocation": primary})
    return locations


def _sarif_result(
    finding: DeduplicatedFinding, repo_root: Path | None = None
) -> dict[str, object]:
    fingerprints = {"sariftrim/v1": finding.fingerprint}
    for result in finding.raw_results:
        partial = result.get("partialFingerprints")
        if isinstance(partial, dict):
            for key, value in partial.items():
                if isinstance(key, str) and isinstance(value, str):
                    fingerprints.setdefault(key, value)
    return {
        "ruleId": finding.primary_id,
        "level": _SARIF_LEVEL[finding.severity],
        "message": {"text": finding.message},
        "partialFingerprints": fingerprints,
        "locations": _sarif_locations(finding, repo_root=repo_root),
        "properties": {
            "severity": finding.severity,
            "tags": [*finding.cwe_ids, *finding.cve_ids],
            "sariftrim": {
                "tools": list(finding.tools),
                "ruleIds": list(finding.rule_ids),
                "duplicateCount": finding.duplicate_count,
                "inKev": finding.in_kev,
                "epssScore": finding.epss_score,
                "priorityScore": finding.priority_score,
                "remediation": finding.remediation,
            },
        },
    }


def build_clean_sarif(
    findings: Sequence[DeduplicatedFinding],
    stats: MergeStats,
    *,
    repo_root: Path | None = None,
) -> dict[str, object]:
    """Build a single SARIF run with normalized source locations and merge metadata."""
    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SarifTrim",
                        "rules": [
                            {"id": rule_id}
                            for rule_id in sorted({item.primary_id for item in findings} - {""})
                        ],
                    }
                },
                "results": [
                    _sarif_result(finding, repo_root=repo_root) for finding in findings
                ],
                "properties": {"sariftrim": asdict(stats)},
            }
        ],
    }


def _ticket_fields(finding: DeduplicatedFinding) -> dict[str, object]:
    return {
        "fingerprint": finding.fingerprint,
        "file_path": finding.norm_path,
        "line": finding.start_line,
        "severity": finding.severity,
        "cwe_ids": list(finding.cwe_ids),
        "cve_ids": list(finding.cve_ids),
        "in_kev": finding.in_kev,
        "epss_score": finding.epss_score,
        "priority_score": finding.priority_score,
        "tools": list(finding.tools),
        "code_snippet": asdict(finding.snippet) if finding.snippet is not None else None,
        "recommended_patch": finding.remediation,
        "message": finding.message,
    }


def _ticket_title(finding: DeduplicatedFinding) -> str:
    location = f" in {finding.norm_path}:{finding.start_line}" if finding.norm_path else ""
    return f"[{finding.severity}] {finding.primary_id}{location}"[:255]


def _ticket_description(finding: DeduplicatedFinding, *, markdown: bool = False) -> str:
    identifiers = ", ".join((*finding.cwe_ids, *finding.cve_ids))
    epss = f"{finding.epss_score:.2%}" if finding.epss_score is not None else "Unavailable"
    parts = [
        finding.message,
        f"Location: {finding.norm_path}:{finding.start_line}",
        f"Scanners: {', '.join(finding.tools)}",
        f"Identifiers: {identifiers or 'None'}",
        f"KEV: {'Yes' if finding.in_kev else 'No'} · EPSS: {epss}",
        f"Recommended patch: {finding.remediation}",
    ]
    if finding.snippet is not None and finding.snippet.lines:
        code = _snippet_code(finding.snippet)
        parts.append(_fenced(code) if markdown else code)
    return "\n\n".join(parts)


def build_jira_tickets(
    findings: Sequence[DeduplicatedFinding], *, project_key: str = "SEC"
) -> list[dict[str, object]]:
    """Build contextual tickets with Jira REST v2 create-issue payloads."""
    return [
        {
            **_ticket_fields(finding),
            "jira_payload": {
                "fields": {
                    "project": {"key": project_key},
                    "summary": _ticket_title(finding),
                    "description": _ticket_description(finding),
                    "issuetype": {"name": "Bug"},
                    "priority": {"name": _JIRA_PRIORITY[finding.severity]},
                    "labels": ["sariftrim", finding.severity.lower()],
                }
            },
        }
        for finding in findings
    ]


def build_linear_issues(
    findings: Sequence[DeduplicatedFinding], *, team_key: str = "SEC"
) -> list[dict[str, object]]:
    """Build issue data with a Linear team lookup key and numeric priority."""
    return [
        {
            **_ticket_fields(finding),
            "linear_payload": {
                "teamKey": team_key,
                "title": _ticket_title(finding),
                "description": _ticket_description(finding, markdown=True),
                "priority": _LINEAR_PRIORITY[finding.severity],
            },
        }
        for finding in findings
    ]


def _markdown(value: str) -> str:
    text = escape(" ".join(value.splitlines()), quote=False)
    return _MARKDOWN_PUNCTUATION.sub(r"\\\1", text).replace("@", "&#64;")


def _snippet_code(snippet: CodeSnippet) -> str:
    start = max(0, snippet.highlight_line - snippet.start_line - 2)
    return "\n".join(snippet.lines[start : start + 5])


def _fenced(code: str) -> str:
    fence = "`" * max(3, max((len(run) + 1 for run in re.findall(r"`+", code)), default=0))
    return f"{fence}\n{code}\n{fence}"


_PR_ENV = Environment(autoescape=False, trim_blocks=True, lstrip_blocks=True)
_PR_ENV.filters.update(md=_markdown, fenced=_fenced)
_PR_TEMPLATE = _PR_ENV.from_string(
    """## SarifTrim report

| Metric | Count |
| --- | ---: |
| Input findings | {{ stats.total_input }} |
| Below minimum severity | {{ stats.noise_filtered }} |
| Duplicates collapsed | {{ stats.duplicates_collapsed }} |
| Baseline findings filtered | {{ stats.baseline_filtered }} |
| Active ignores applied | {{ stats.ignored_active }} |
| Expired ignore rules | {{ stats.ignored_expired }} |
| Remaining findings | {{ stats.final_count }} |

{% if expired_ignores %}
> [!WARNING]
> **Expired ignore rules**
{% for rule in expired_ignores %}
> - {% if rule.fingerprint %}Fingerprint {{ rule.fingerprint | md }}. {% endif -%}
{% if rule.rule_id %}Rule {{ rule.rule_id | md }}. {% endif -%}
{% if rule.path_glob %}Path {{ rule.path_glob | md }}. {% endif -%}
Expired {{ rule.expires_at | md }}. {{ rule.reason | md }}
{% endfor %}

{% endif %}
{% for finding in findings %}
### {{ finding.severity }} · {{ finding.primary_id | md }}

{% if finding.norm_path %}
**Location:** {{ finding.norm_path | md }}
{%- if finding.start_line %}:{{ finding.start_line }}{% endif %}

{% endif %}
**Scanners:** {{ finding.tools | join(", ") | md }}
{% if finding.in_kev or finding.epss_score is not none %}

{% if finding.in_kev %}**KEV** {% endif -%}
{% if finding.epss_score is not none -%}
**EPSS {{ "%.2f" | format(finding.epss_score * 100) }}%**{% endif %}

{% endif %}

{{ finding.message | md }}

{% if finding.snippet and finding.snippet.lines %}
{{ snippet(finding.snippet) | fenced }}

{% endif %}
{% if finding.remediation %}
**Recommended patch:** {{ finding.remediation | md }}

{% endif %}
{% else %}
No findings remain.
{% endfor %}
"""
)


def render_pr_markdown(
    findings: Sequence[DeduplicatedFinding],
    stats: MergeStats,
    *,
    expired_ignores: Sequence[IgnoreRule] = (),
) -> str:
    """Render the merge summary and contextual findings for a PR comment."""
    return _PR_TEMPLATE.render(
        findings=findings, stats=stats, expired_ignores=expired_ignores, snippet=_snippet_code
    ).rstrip() + "\n"


def post_github_pr_comment(
    repo: str,
    pr_number: int,
    body: str,
    token: str,
    *,
    api_base: str = "https://api.github.com",
    timeout: float = 15.0,
) -> str:
    """Create or update the marked issue comment and return its GitHub URL."""
    payload = {"body": body if _COMMENT_MARKER in body else f"{_COMMENT_MARKER}\n\n{body}"}
    comments = f"repos/{repo}/issues/{pr_number}/comments"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    with httpx.Client(base_url=api_base, timeout=timeout, headers=headers) as client:
        response = client.get(comments, params={"per_page": 100})
        while True:
            response.raise_for_status()
            for comment in response.json():
                if _COMMENT_MARKER in (comment.get("body") or ""):
                    updated = client.patch(
                        f"repos/{repo}/issues/comments/{comment['id']}", json=payload
                    )
                    return _github_comment_url(updated)
            next_link = response.links.get("next")
            if next_link is None:
                break
            next_url = response.url.join(next_link["url"])
            if (next_url.scheme, next_url.netloc) != (response.url.scheme, response.url.netloc):
                raise ValueError("GitHub comment pagination must stay on the API origin")
            response = client.get(next_url)
        return _github_comment_url(client.post(comments, json=payload))


def _github_comment_url(response: httpx.Response) -> str:
    response.raise_for_status()
    url = response.json().get("html_url")
    if not isinstance(url, str):
        raise ValueError("GitHub comment response is missing html_url")
    return url
