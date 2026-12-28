"""Filter findings against a baseline and an expiring ignore policy."""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import UTC, datetime
from fnmatch import fnmatch
from pathlib import Path

import yaml
from yaml.nodes import Node, ScalarNode

from sariftrim.models import DeduplicatedFinding, IgnoreRule

_ISO_EXPIRATION = re.compile(r"[0-9W-]+(?:[Tt ][0-9:.,+-]+Z?)?")


class IgnoreConfigError(ValueError):
    """The ignore policy could not be read or contains an invalid rule."""


class _IgnoreLoader(yaml.SafeLoader):
    """Keep YAML timestamps as written for ISO-8601 validation."""


def _construct_timestamp(loader: _IgnoreLoader, node: Node) -> str:
    if not isinstance(node, ScalarNode):
        raise IgnoreConfigError("YAML timestamps must be scalar values")
    return loader.construct_scalar(node)


_IgnoreLoader.add_constructor("tag:yaml.org,2002:timestamp", _construct_timestamp)


def filter_baseline(
    findings: Sequence[DeduplicatedFinding],
    baseline_findings: Sequence[DeduplicatedFinding],
) -> tuple[list[DeduplicatedFinding], int]:
    """Keep findings whose fingerprints are absent from the baseline."""
    baseline = {finding.fingerprint for finding in baseline_findings}
    remaining = [finding for finding in findings if finding.fingerprint not in baseline]
    return remaining, len(findings) - len(remaining)


def _as_utc(value: datetime) -> datetime:
    if value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _expiration(value: str, context: str) -> datetime:
    message = f"{context} expires_at must be an ISO-8601 date or datetime"
    try:
        if _ISO_EXPIRATION.fullmatch(value):
            return _as_utc(datetime.fromisoformat(value))
    except (ValueError, OverflowError) as exc:
        raise IgnoreConfigError(message) from exc
    raise IgnoreConfigError(message)


def _matcher(value: object, key: str, context: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise IgnoreConfigError(f"{context} {key} must be a non-empty string")
    return value


def load_ignore_rules(path: Path) -> list[IgnoreRule]:
    """Read and validate the ignore policy before any findings can be suppressed."""
    try:
        document: object = yaml.load(path.read_text(encoding="utf-8"), Loader=_IgnoreLoader)
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise IgnoreConfigError(f"Unable to read ignore policy {path}: {exc}") from exc

    if not isinstance(document, dict):
        raise IgnoreConfigError("Ignore policy must contain an ignores list")
    entries: object = document.get("ignores")
    if not isinstance(entries, list):
        raise IgnoreConfigError("Ignore policy must contain an ignores list")

    rules: list[IgnoreRule] = []
    for index, entry in enumerate(entries, start=1):
        context = f"Ignore rule {index}"
        if not isinstance(entry, dict):
            raise IgnoreConfigError(f"{context} must be a mapping")
        reason: object = entry.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise IgnoreConfigError(f"{context} reason must be a non-empty string")
        expires_at: object = entry.get("expires_at")
        if not isinstance(expires_at, str):
            raise IgnoreConfigError(f"{context} expires_at must be an ISO-8601 date or datetime")
        expires_at = expires_at.strip()
        _expiration(expires_at, context)

        fingerprint = _matcher(entry.get("fingerprint"), "fingerprint", context)
        rule_id = _matcher(entry.get("rule_id"), "rule_id", context)
        path_glob = _matcher(entry.get("path_glob"), "path_glob", context)
        if fingerprint is None and rule_id is None and path_glob is None:
            raise IgnoreConfigError(f"{context} must specify a fingerprint, rule_id, or path_glob")
        rules.append(IgnoreRule(fingerprint, rule_id, path_glob, reason.strip(), expires_at))
    return rules


def _matches(finding: DeduplicatedFinding, rule: IgnoreRule) -> bool:
    return (
        any((rule.fingerprint, rule.rule_id, rule.path_glob))
        and (rule.fingerprint is None or rule.fingerprint == finding.fingerprint)
        and (rule.rule_id is None or rule.rule_id in finding.rule_ids)
        and (rule.path_glob is None or fnmatch(finding.norm_path, rule.path_glob))
    )


def apply_ignore_rules(
    findings: Sequence[DeduplicatedFinding],
    rules: Sequence[IgnoreRule],
    *,
    now: datetime | None = None,
) -> tuple[list[DeduplicatedFinding], list[DeduplicatedFinding], list[IgnoreRule]]:
    """Separate ignored findings and report rules whose UTC expiration has passed."""
    current_time = datetime.now(UTC) if now is None else _as_utc(now)
    active: list[IgnoreRule] = []
    expired: list[IgnoreRule] = []
    for index, rule in enumerate(rules, start=1):
        expiration = _expiration(rule.expires_at, f"Ignore rule {index}")
        (expired if expiration <= current_time else active).append(rule)

    remaining: list[DeduplicatedFinding] = []
    ignored: list[DeduplicatedFinding] = []
    for finding in findings:
        destination = ignored if any(_matches(finding, rule) for rule in active) else remaining
        destination.append(finding)
    return remaining, ignored, expired
