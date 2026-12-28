"""Smoke tests for SarifTrim scaffold and offline Ed25519 license verifier."""

from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from typer.testing import CliRunner

from sariftrim import __version__
from sariftrim.cli import app
from sariftrim.license import LicenseError, verify_offline_license


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def test_version_cli() -> None:
    runner = CliRunner()
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


def test_offline_ed25519_license_valid_and_tampered() -> None:
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    payload = json.dumps(
        {"email": "sec@example.com", "tier": "pro", "issued_at": "2026-12-28T00:00:00Z"}
    ).encode("utf-8")
    sig = priv.sign(payload)
    token = f"{_b64url(payload)}.{_b64url(sig)}"

    claims = verify_offline_license(token, _b64url(pub_raw))
    assert claims.email == "sec@example.com"
    assert claims.tier == "pro"

    tampered = f"{_b64url(payload + b' ')}.{_b64url(sig)}"
    with pytest.raises(LicenseError):
        verify_offline_license(tampered, _b64url(pub_raw))
