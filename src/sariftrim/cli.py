"""CLI entry point for SarifTrim."""

from __future__ import annotations

import typer

from . import __version__

app = typer.Typer(
    name="sariftrim",
    help="Local-first SARIF 2.1.0 aggregator, deduplicator, and contextual PR/Jira gate.",
    add_completion=False,
)


@app.callback()
def _root() -> None:
    """SarifTrim CLI."""


@app.command()
def version() -> None:
    """Print SarifTrim version."""
    typer.echo(f"sariftrim {__version__}")


def main() -> None:
    app()
