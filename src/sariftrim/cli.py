"""CLI entry point for SarifTrim."""

from __future__ import annotations

import json
import os
from collections.abc import Sequence
from dataclasses import asdict
from enum import StrEnum
from pathlib import Path
from typing import Annotated, cast

import typer

from sariftrim import __version__
from sariftrim.baseline import apply_ignore_rules, filter_baseline, load_ignore_rules
from sariftrim.dedup import deduplicate_findings
from sariftrim.enrich import enrich_and_prioritize, load_epss_cache, load_kev_cache
from sariftrim.exporters import (
    build_clean_sarif,
    build_jira_tickets,
    build_linear_issues,
    render_pr_markdown,
    write_json_safe,
    write_text_safe,
)
from sariftrim.license import verify_offline_license
from sariftrim.models import (
    EXIT_CONFIG_ERROR,
    EXIT_FINDINGS,
    SEVERITY_RANK,
    DeduplicatedFinding,
    IgnoreRule,
    MergeStats,
    Severity,
)
from sariftrim.parser import load_sarif_file

app = typer.Typer(
    name="sariftrim",
    help="Local-first SARIF 2.1.0 aggregator, deduplicator, and contextual PR/Jira gate.",
    add_completion=False,
)


class _MinimumSeverity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class _FailOn(StrEnum):
    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class _Format(StrEnum):
    TEXT = "text"
    JSON = "json"
    SARIF = "sarif"


@app.callback()
def _root() -> None:
    """SarifTrim CLI."""


@app.command()
def version() -> None:
    """Print SarifTrim version."""
    typer.echo(f"sariftrim {__version__}")


def _report_expired(rules: Sequence[IgnoreRule]) -> None:
    for rule in rules:
        selectors = ", ".join(
            f"{name}={value}"
            for name, value in (
                ("fingerprint", rule.fingerprint),
                ("rule_id", rule.rule_id),
                ("path_glob", rule.path_glob),
            )
            if value is not None
        )
        typer.echo(
            f"Expired ignore rule ({selectors}, expired {rule.expires_at}): {rule.reason}",
            err=True,
        )


def _print_text(findings: Sequence[DeduplicatedFinding], stats: MergeStats) -> None:
    typer.echo(
        f"{stats.final_count} remaining findings from {stats.total_input} inputs "
        f"({stats.noise_filtered} below minimum severity, {stats.duplicates_collapsed} duplicates, "
        f"{stats.baseline_filtered} in baseline, {stats.ignored_active} ignored)"
    )
    for finding in findings:
        location = f"{finding.norm_path}:{finding.start_line}" if finding.norm_path else ""
        typer.echo(f"{finding.severity} {finding.primary_id} {location}".rstrip())


@app.command()
def merge(
    sarif_files: Annotated[list[Path], typer.Argument(help="Input SARIF 2.1.0 files.")],
    baseline: Annotated[Path | None, typer.Option(help="Previous SARIF snapshot.")] = None,
    ignore_file: Annotated[Path | None, typer.Option(help="Ignore policy YAML.")] = None,
    repo_root: Annotated[
        Path, typer.Option(exists=True, file_okay=False, help="Repository for source snippets.")
    ] = Path("."),
    kev_cache: Annotated[Path | None, typer.Option(help="Local CISA KEV JSON.")] = None,
    epss_cache: Annotated[Path | None, typer.Option(help="Local EPSS JSON or CSV.")] = None,
    min_severity: Annotated[
        _MinimumSeverity, typer.Option(case_sensitive=False)
    ] = _MinimumSeverity.LOW,
    line_window: Annotated[int, typer.Option(min=1)] = 3,
    out: Annotated[Path | None, typer.Option(help="Destination for clean SARIF.")] = None,
    jira_json: Annotated[Path | None, typer.Option(help="Destination for Jira tickets.")] = None,
    linear_json: Annotated[Path | None, typer.Option(help="Destination for Linear issues.")] = None,
    pr_md: Annotated[Path | None, typer.Option(help="Destination for PR Markdown.")] = None,
    jira_project: Annotated[str, typer.Option(help="Jira project key.")] = "SEC",
    output_format: Annotated[
        _Format, typer.Option("--format", case_sensitive=False, help="Standard output format.")
    ] = _Format.TEXT,
    fail_on: Annotated[_FailOn, typer.Option(case_sensitive=False)] = _FailOn.HIGH,
    license_key: Annotated[str | None, typer.Option(help="Offline Pro license token.")] = None,
) -> None:
    """Merge scanner results, publish reports, and gate on remaining findings."""
    try:
        public_key = os.environ.get("SARIFTRIM_LICENSE_PUBLIC_KEY")
        if license_key is not None and public_key is not None:
            verify_offline_license(license_key, public_key)

        raw_findings = [finding for path in sarif_files for finding in load_sarif_file(path)]
        severity: Severity = min_severity.value
        findings, noise, duplicates = deduplicate_findings(
            raw_findings, min_severity=severity, line_window=line_window, repo_root=repo_root
        )
        baseline_filtered = 0
        if baseline is not None:
            previous, _, _ = deduplicate_findings(
                load_sarif_file(baseline),
                min_severity=severity,
                line_window=line_window,
                repo_root=repo_root,
            )
            findings, baseline_filtered = filter_baseline(findings, previous)
        rules = load_ignore_rules(ignore_file) if ignore_file is not None else []
        findings, ignored, expired = apply_ignore_rules(findings, rules)
        findings = enrich_and_prioritize(
            findings,
            repo_root=repo_root,
            kev_map=load_kev_cache(kev_cache) if kev_cache is not None else None,
            epss_map=load_epss_cache(epss_cache) if epss_cache is not None else None,
        )
        stats = MergeStats(
            total_input=len(raw_findings),
            noise_filtered=noise,
            duplicates_collapsed=duplicates,
            baseline_filtered=baseline_filtered,
            ignored_active=len(ignored),
            ignored_expired=len(expired),
            final_count=len(findings),
        )
        sarif = (
            build_clean_sarif(findings, stats, repo_root=repo_root)
            if out is not None or output_format == _Format.SARIF
            else {}
        )
        if out is not None:
            write_json_safe(out, sarif)
        if jira_json is not None:
            write_json_safe(jira_json, build_jira_tickets(findings, project_key=jira_project))
        if linear_json is not None:
            write_json_safe(linear_json, build_linear_issues(findings))
        if pr_md is not None:
            write_text_safe(pr_md, render_pr_markdown(findings, stats, expired_ignores=expired))

        if output_format == _Format.JSON:
            report = {"stats": asdict(stats), "findings": [asdict(item) for item in findings]}
            typer.echo(json.dumps(report, ensure_ascii=False, allow_nan=False))
        elif output_format == _Format.SARIF:
            typer.echo(json.dumps(sarif, ensure_ascii=False, allow_nan=False))
        else:
            _print_text(findings, stats)
    except (OSError, ValueError, OverflowError, RecursionError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(EXIT_CONFIG_ERROR) from exc

    if expired:
        _report_expired(expired)
        raise typer.Exit(EXIT_CONFIG_ERROR)
    if fail_on != _FailOn.NONE:
        threshold = SEVERITY_RANK[cast(Severity, fail_on.value)]
        if any(SEVERITY_RANK[finding.severity] >= threshold for finding in findings):
            raise typer.Exit(EXIT_FINDINGS)


@app.command("validate-ignore")
def validate_ignore(path: Annotated[Path, typer.Argument(help="Ignore policy YAML.")]) -> None:
    """Validate an ignore policy and flag rules that have expired."""
    try:
        rules = load_ignore_rules(path)
        _, _, expired = apply_ignore_rules((), rules)
    except (ValueError, RecursionError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(EXIT_CONFIG_ERROR) from exc
    if expired:
        _report_expired(expired)
        raise typer.Exit(EXIT_CONFIG_ERROR)
    typer.echo(f"{len(rules)} valid ignore rules")


def main() -> None:
    app()
