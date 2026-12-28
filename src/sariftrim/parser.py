"""Read SARIF results and normalize repository paths across CI runners."""

from __future__ import annotations

import json
import math
import posixpath
import re
from collections.abc import Iterator
from pathlib import Path
from typing import cast
from urllib.parse import unquote, urlsplit

from sariftrim.models import SEVERITY_RANK, RawFinding, Severity

_CI_WORKSPACE = re.compile(
    r"^/+(?:home/runner/work/[^/]+/[^/]+|github/workspace|workspace"
    r"|builds/[^/]+/[^/]+|opt/atlassian/pipelines/agent/build)(?:/|$)"
)
_CURRENT_DIRECTORY = re.compile(r"^(?:\./)+")
_WINDOWS_DRIVE = re.compile(r"^/?[a-zA-Z]:(?=/|$)")
_SRCROOT = re.compile(r"^/*%SRCROOT%(?=/|$)", re.IGNORECASE)
_IDENTIFIER = re.compile(
    r"(?<![a-z0-9])(?:CWE-\d+|CVE-\d{4}-\d{4,7})(?![a-z0-9])", re.IGNORECASE | re.ASCII
)
_SEVERITY_NAMES: dict[str, Severity] = {severity: severity for severity in SEVERITY_RANK}
_LEVEL_SEVERITY: dict[str, Severity] = {
    "error": "HIGH",
    "warning": "MEDIUM",
    "note": "INFO",
    "none": "INFO",
}


class SarifParseError(ValueError):
    """A SARIF input could not be decoded or has an invalid structure."""


def _resolve_uri(raw_uri: str, base_uri: str) -> str:
    if not base_uri:
        return raw_uri
    path = _CURRENT_DIRECTORY.sub("", unquote(raw_uri).replace("\\", "/"))
    if (
        path.startswith("/")
        or path.lower().startswith("file:")
        or _WINDOWS_DRIVE.match(path)
        or _SRCROOT.match(path)
    ):
        return raw_uri
    if not raw_uri:
        return base_uri
    base_uri = base_uri.replace("\\", "/")
    separator = "" if base_uri.endswith("/") else "/"
    return f"{base_uri}{separator}{raw_uri}"


def _repo_root_prefixes(repo_root: Path) -> tuple[str, ...]:
    candidates: list[str] = []
    for candidate_path in (repo_root.absolute(), repo_root.resolve()):
        raw = _WINDOWS_DRIVE.sub("", str(candidate_path).replace("\\", "/"))
        norm = posixpath.normpath("/" + raw.lstrip("/")).lstrip("/")
        if norm and norm != "." and norm not in candidates:
            candidates.append(norm)
    return tuple(sorted(candidates, key=len, reverse=True))


def normalize_uri(
    raw_uri: str,
    uri_base_id: str | None = None,
    original_uri_base_ids: dict[str, str] | None = None,
    *,
    repo_root: Path | None = None,
) -> str:
    """Return a slash-separated repository path with parent traversal clamped at the root."""
    base_uri = (original_uri_base_ids or {}).get(uri_base_id, "") if uri_base_id else ""
    uri = _resolve_uri(raw_uri, base_uri).replace("\\", "/")
    if uri.lower().startswith("file:"):
        try:
            parts = urlsplit(uri)
        except ValueError as exc:
            raise SarifParseError(f"Invalid file URI {raw_uri!r}") from exc
        uri = parts.path
        if parts.netloc and parts.netloc.lower() != "localhost":
            uri = f"/{parts.netloc}{uri}"

    path = _CURRENT_DIRECTORY.sub("", unquote(uri).replace("\\", "/"))
    path = _WINDOWS_DRIVE.sub("", path)
    root = "/" if path.startswith("/") else ""
    path = root + "/".join(segment for segment in path.split("/") if segment not in ("", "."))
    path = _SRCROOT.sub("", path) if _SRCROOT.match(path) else _CI_WORKSPACE.sub("", path)
    # One leading slash anchors normpath even when the input contains excess ".." segments.
    normalized = posixpath.normpath("/" + path.lstrip("/")).lstrip("/")
    if normalized == ".":
        return ""
    if repo_root is not None and normalized:
        for prefix in _repo_root_prefixes(repo_root):
            if normalized == prefix:
                return ""
            if normalized.startswith(f"{prefix}/"):
                return normalized[len(prefix) + 1 :]
    return normalized


def _object(value: object, context: str) -> dict[str, object]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise SarifParseError(f"{context} must be an object")
    return cast(dict[str, object], value)


def _array(value: object, context: str) -> list[object]:
    if not isinstance(value, list):
        raise SarifParseError(f"{context} must be an array")
    return cast(list[object], value)


def _string(data: dict[str, object], key: str, default: str = "") -> str:
    value = data.get(key, default)
    if not isinstance(value, str):
        raise SarifParseError(f"{key} must be a string")
    return value


def _line(region: dict[str, object], key: str, default: int = 0) -> int:
    value = region.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise SarifParseError(f"{key} must be a non-negative integer")
    return value


def _read_uri_bases(run: dict[str, object]) -> dict[str, str]:
    bases = _object(run.get("originalUriBaseIds", {}), "originalUriBaseIds")
    locations = {
        base_id: _object(value, f"originalUriBaseIds[{base_id!r}]")
        for base_id, value in bases.items()
    }
    resolved: dict[str, str] = {}
    for base_id in locations:
        chain: dict[str, str] = {}
        current = base_id
        while current in locations and current not in resolved:
            if current in chain:
                raise SarifParseError(f"Circular originalUriBaseIds reference at {current!r}")
            location = locations[current]
            chain[current] = _string(location, "uri")
            current = _string(location, "uriBaseId")
        base_uri = resolved.get(current, "")
        for current in reversed(chain):
            base_uri = _resolve_uri(chain[current], base_uri)
            resolved[current] = base_uri
    return resolved


def _texts(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in cast(list[object], value):
            yield from _texts(item)
    elif isinstance(value, dict):
        for item in cast(dict[str, object], value).values():
            yield from _texts(item)


def _identifiers(*sources: object) -> tuple[tuple[str, ...], tuple[str, ...]]:
    ids = {
        match.group().upper()
        for source in sources
        for fragment in _texts(source)
        for match in _IDENTIFIER.finditer(fragment)
    }
    return (
        tuple(sorted(identifier for identifier in ids if identifier.startswith("CWE-"))),
        tuple(sorted(identifier for identifier in ids if identifier.startswith("CVE-"))),
    )


def _security_severity(value: object) -> Severity | None:
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    try:
        score = float(value)
    except (ValueError, OverflowError):
        return None
    if not math.isfinite(score):
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return None


def _severity(
    level: str, result_properties: dict[str, object], rule_properties: dict[str, object]
) -> Severity:
    for properties in (result_properties, rule_properties):
        severity = _security_severity(properties.get("security-severity"))
        if severity is not None:
            return severity
    for properties in (result_properties, rule_properties):
        explicit = properties.get("severity")
        if isinstance(explicit, str):
            severity = _SEVERITY_NAMES.get(explicit.strip().upper())
            if severity is not None:
                return severity
    return _LEVEL_SEVERITY.get(level.lower(), "INFO")


def _parse_result(
    tool_name: str,
    rule_id: str,
    result: dict[str, object],
    rule: dict[str, object],
    uri_bases: dict[str, str],
) -> RawFinding:
    locations = _array(result.get("locations", []), "result.locations")
    location = _object(locations[0], "result.locations[0]") if locations else {}
    physical = _object(location.get("physicalLocation", {}), "physicalLocation")
    artifact = _object(physical.get("artifactLocation", {}), "artifactLocation")
    region = _object(physical.get("region", {}), "region")
    uri_base_id = _string(artifact, "uriBaseId") or None
    base_uri = uri_bases.get(uri_base_id, "") if uri_base_id else ""
    # Keep the resolved URI with the finding after its run's base mappings go out of scope.
    raw_uri = _resolve_uri(_string(artifact, "uri"), base_uri)
    start_line = _line(region, "startLine")

    message = _object(result.get("message"), "result.message")
    help_message = _object(rule.get("help", {}), "rule.help")
    result_properties = _object(result.get("properties", {}), "result.properties")
    rule_properties = _object(rule.get("properties", {}), "rule.properties")
    default_config = _object(rule.get("defaultConfiguration", {}), "rule.defaultConfiguration")
    level = _string(result, "level", _string(default_config, "level", "warning"))
    message_text = _string(message, "text")
    message_markdown = _string(message, "markdown")
    help_text = _string(help_message, "text")
    help_markdown = _string(help_message, "markdown")
    cwe_ids, cve_ids = _identifiers(
        rule_id,
        result_properties.get("tags"),
        rule_properties.get("tags"),
        result.get("taxa"),
        rule.get("taxa"),
        message_text,
        message_markdown,
        help_text,
        help_markdown,
    )

    return RawFinding(
        tool_name=tool_name,
        rule_id=rule_id,
        message=message_text or message_markdown,
        raw_uri=raw_uri,
        uri_base_id=uri_base_id,
        start_line=start_line,
        end_line=_line(region, "endLine", start_line),
        level=level,
        severity=_severity(level, result_properties, rule_properties),
        cwe_ids=cwe_ids,
        cve_ids=cve_ids,
        help_text=help_text or help_markdown,
        raw_result=result,
    )


def parse_sarif_document(doc: dict[str, object]) -> list[RawFinding]:
    """Extract findings from all runs in a SARIF 2.1.0 document."""
    document = _object(doc, "SARIF document")
    if _string(document, "version", "2.1.0") != "2.1.0":
        raise SarifParseError("SARIF version must be 2.1.0")
    findings: list[RawFinding] = []
    for run_value in _array(document.get("runs"), "runs"):
        run = _object(run_value, "run")
        tool = _object(run.get("tool"), "run.tool")
        driver = _object(tool.get("driver"), "run.tool.driver")
        tool_name = _string(driver, "name")
        if not tool_name:
            raise SarifParseError("run.tool.driver.name is required")
        rules: dict[str, dict[str, object]] = {}
        for rule_value in _array(driver.get("rules", []), "driver.rules"):
            rule = _object(rule_value, "rule")
            rule_id = _string(rule, "id")
            if not rule_id:
                raise SarifParseError("rule.id is required")
            rules[rule_id] = rule
        uri_bases = _read_uri_bases(run)
        for result_value in _array(run.get("results", []), "run.results"):
            result = _object(result_value, "result")
            rule_id = _string(result, "ruleId")
            findings.append(
                _parse_result(tool_name, rule_id, result, rules.get(rule_id, {}), uri_bases)
            )
    return findings


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"{value} is outside the JSON number format")


def load_sarif_file(path: Path) -> list[RawFinding]:
    """Load a UTF-8 SARIF document from a file and extract its findings."""
    try:
        doc: object = json.loads(
            path.read_text(encoding="utf-8-sig"), parse_constant=_reject_json_constant
        )
    except (ValueError, RecursionError) as exc:
        raise SarifParseError(f"Invalid SARIF JSON in {path}") from exc
    return parse_sarif_document(_object(doc, "SARIF document"))
