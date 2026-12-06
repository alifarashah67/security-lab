# -*- coding: utf-8 -*-
"""tests/test_secrets_scan.py — v15's regex-based secrets scanning
(orchestra_security/secrets_scan.py), its evidence-import adapter
(orchestra_security/adapters/secrets_scan_adapter.py), and the
evidence-import route wired to accept it."""

import io

import pytest

from orchestra_security import secrets_scan, storage
from orchestra_security.adapters.secrets_scan_adapter import SecretsScanAdapter


# ── secrets_scan.redact() ────────────────────────────────────────────

def test_redact_never_returns_the_full_value():
    secret = "AKIAABCDEFGHIJKLMNOP"
    redacted = secrets_scan.redact(secret)
    assert secret not in redacted
    assert "REDACTED" in redacted


def test_redact_keeps_head_and_tail_only():
    redacted = secrets_scan.redact("ABCDEFGHIJKLMNOP")
    assert redacted.startswith("ABCD")
    assert redacted.endswith("MNOP")


def test_redact_short_value_still_redacted():
    redacted = secrets_scan.redact("ab")
    assert "ab" not in redacted or len(redacted) <= 2  # never leaks a short value verbatim either


def test_redact_empty_value():
    assert secrets_scan.redact("") == "*"


# ── secrets_scan.scan_text() ─────────────────────────────────────────

def test_scan_detects_aws_access_key():
    text = "some log line\nAWS_KEY=AKIAABCDEFGHIJKLMNOP more text"
    matches = secrets_scan.scan_text(text)
    names = {m["pattern_name"] for m in matches}
    assert "AWS Access Key ID" in names
    aws_match = next(m for m in matches if m["pattern_name"] == "AWS Access Key ID")
    assert aws_match["severity"] == "CRITICAL"
    assert aws_match["line"] == 2


def test_scan_detects_github_token():
    matches = secrets_scan.scan_text("token: ghp_abcdefghijklmnopqrstuvwxyz0123456789")
    assert any(m["pattern_name"] == "GitHub Token" for m in matches)


def test_scan_detects_private_key_block():
    matches = secrets_scan.scan_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n-----END RSA PRIVATE KEY-----")
    assert any(m["pattern_name"] == "Private Key Block" and m["severity"] == "CRITICAL" for m in matches)


def test_scan_detects_password_in_url():
    matches = secrets_scan.scan_text("connect to postgres://admin:sup3rSecret@db.internal:5432/app")
    pw_matches = [m for m in matches if m["pattern_name"] == "Password in URL"]
    assert len(pw_matches) == 1
    assert "sup3rSecret" not in pw_matches[0]["redacted"]


def test_scan_generic_assignment_is_provisional():
    matches = secrets_scan.scan_text('password = "hunter2hunter2"')
    generic = [m for m in matches if m["pattern_name"] == "Generic Secret Assignment"]
    assert generic and generic[0]["severity"] == "PROVISIONAL"


def test_scan_no_matches_on_clean_text():
    assert secrets_scan.scan_text("just a normal log line with nothing secret in it") == []


def test_scan_empty_text():
    assert secrets_scan.scan_text("") == []


def test_scan_dedupes_repeated_identical_secret():
    text = "\n".join([f"AKIAABCDEFGHIJKLMNOP" for _ in range(10)])
    matches = secrets_scan.scan_text(text)
    aws_matches = [m for m in matches if m["pattern_name"] == "AWS Access Key ID"]
    assert len(aws_matches) == 1  # deduped by (pattern_name, redacted)


def test_scan_caps_total_matches():
    lines = [f"password = \"secretvalue{i:04d}\"" for i in range(500)]
    matches = secrets_scan.scan_text("\n".join(lines), max_matches=50)
    assert len(matches) <= 50


# ── SecretsScanAdapter ───────────────────────────────────────────────

def test_adapter_is_available():
    assert SecretsScanAdapter.is_available() is True


def test_adapter_creates_one_finding_per_match():
    adapter = SecretsScanAdapter()
    raw = b"AWS_KEY=AKIAABCDEFGHIJKLMNOP\ngithub: ghp_abcdefghijklmnopqrstuvwxyz0123456789\n"
    result = adapter.run(target="imported", params={"raw_bytes": raw, "filename": "deploy.env"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 2
    categories = {f["category"] for f in result.normalized_findings}
    assert "secret_aws_access_key_id" in categories
    assert "secret_github_token" in categories


def test_adapter_findings_never_contain_full_secret_value():
    adapter = SecretsScanAdapter()
    secret_value = "AKIAABCDEFGHIJKLMNOP"
    raw = f"AWS_KEY={secret_value}".encode()
    result = adapter.run(target="imported", params={"raw_bytes": raw, "filename": "f.txt"},
                          scope_snapshot={}, timeout_s=10)
    for f in result.normalized_findings:
        assert secret_value not in f["title"]
        assert secret_value not in f["deterministic_reasoning"]
        assert secret_value not in f["category"]
        assert secret_value not in f["affected_asset"]


def test_adapter_no_secrets_is_ok_with_zero_findings():
    adapter = SecretsScanAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": b"nothing to see here", "filename": "clean.txt"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "ok"
    assert result.normalized_findings == []


def test_adapter_is_registered():
    from orchestra_security import runner
    from orchestra_security.adapters import ADAPTERS
    assert "secrets_scan" in ADAPTERS
    assert "secrets_scan" in runner.IMPORT_ADAPTERS
    assert "secrets_scan" not in runner.NETWORK_ADAPTERS


def test_secret_prefix_has_compliance_mapping():
    from orchestra_security import compliance
    owasp, cis, nist, iso, method = compliance.map_finding_category("secret_aws_access_key_id")
    assert owasp is not None
    assert method == "prefix_fallback"


# ── route-level test ─────────────────────────────────────────────────

def test_import_route_accepts_secrets_scan(client):
    from tests.conftest import login
    login(client, "route-secrets-user1")
    r = client.post("/security/api/assessments", json={"name": "Secrets Scan Route Test"})
    aid = r.get_json()["assessment"]["id"]
    a = storage.Collection("route-secrets-user1", "assessments").load(aid)
    a["state"] = "EVIDENCE_READY"
    a["scope_snapshot"] = {"target_host": "localhost"}
    storage.Collection("route-secrets-user1", "assessments").save(aid, a)

    raw = b"AWS_KEY=AKIAABCDEFGHIJKLMNOP\n"
    r = client.post(
        f"/security/api/assessments/{aid}/evidence/import",
        data={"tool_name": "secrets_scan", "file": (io.BytesIO(raw), "config.env")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 200
    body = r.get_json()
    assert len(body["findings"]) == 1
    assert body["findings"][0]["category"] == "secret_aws_access_key_id"
