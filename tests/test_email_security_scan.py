# -*- coding: utf-8 -*-
"""tests/test_email_security_scan.py — v28's email security posture
check (orchestra_security/adapters/email_security_scan.py): MX
presence, real DKIM selector lookup (skip-when-no-selector behavior),
typosquat candidate generation + registered-lookup flagging, its
runner.py NETWORK_ADAPTERS wiring, and the /defaults route listing it.
dns_lite.query() is always monkeypatched, never a real network call."""

import pytest

from orchestra_security import policy, runner
from orchestra_security.adapters import ADAPTERS
from orchestra_security.adapters.email_security_scan import (
    EmailSecurityScanAdapter, _typosquat_candidates,
)
from orchestra_security import dns_lite

LAB_SCOPE = {
    "target_host": "example.com", "allowed_ports": [], "allowed_protocols": ["http", "https"],
    "allowed_paths": [], "excluded_targets": [], "max_request_rate_per_min": 30,
    "start_time": 0, "end_time": 0, "mode": "passive", "ownership_confirmation": True,
    "scope_note": "email security scan test", "user_confirmed": True, "allow_private_ips": True,
    "resolved_ips": [],
}


def _fake_query(responses):
    """responses: dict of (name, rtype) -> list of records"""
    def fake(name, rtype, **kwargs):
        return responses.get((name, rtype), [])
    return fake


# ── policy / runner wiring ───────────────────────────────────────────

def test_registered_in_adapters():
    assert "email_security_scan" in ADAPTERS
    assert ADAPTERS["email_security_scan"].category == "passive_recon"


def test_is_a_network_adapter():
    assert "email_security_scan" in runner.NETWORK_ADAPTERS


def test_without_approval_rejected():
    assessment = {"id": "asm_1", "state": "RECON_RUNNING", "scope_snapshot": LAB_SCOPE, "demo_mode": False}
    with pytest.raises(runner.ActionNotAllowed):
        runner.execute_action("u1", assessment, actor_user_id="u1", tool_name="email_security_scan",
                               target="example.com", params={}, approval_id=None)


# ── MX check ─────────────────────────────────────────────────────────

def test_no_mx_records_flagged(monkeypatch):
    monkeypatch.setattr(dns_lite, "query", _fake_query({}))
    adapter = EmailSecurityScanAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "ok"
    categories = {f["category"] for f in result.normalized_findings}
    assert "email_no_mx_records" in categories


def test_mx_records_present_no_finding(monkeypatch):
    monkeypatch.setattr(dns_lite, "query", _fake_query({
        ("example.com", dns_lite.TYPE_MX): ["10 mail.example.com"],
    }))
    adapter = EmailSecurityScanAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    categories = {f["category"] for f in result.normalized_findings}
    assert "email_no_mx_records" not in categories


# ── DKIM check ───────────────────────────────────────────────────────

def test_dkim_check_skipped_without_selector(monkeypatch):
    monkeypatch.setattr(dns_lite, "query", _fake_query({
        ("example.com", dns_lite.TYPE_MX): ["10 mail.example.com"],
    }))
    adapter = EmailSecurityScanAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    categories = {f["category"] for f in result.normalized_findings}
    assert "email_missing_dkim" not in categories
    assert b"DKIM check skipped" in result.raw_stdout


def test_dkim_missing_flagged_when_selector_given(monkeypatch):
    monkeypatch.setattr(dns_lite, "query", _fake_query({
        ("example.com", dns_lite.TYPE_MX): ["10 mail.example.com"],
    }))
    adapter = EmailSecurityScanAdapter()
    result = adapter.run(target="example.com", params={"dkim_selector": "selector1"},
                          scope_snapshot=LAB_SCOPE, timeout_s=5)
    categories = {f["category"] for f in result.normalized_findings}
    assert "email_missing_dkim" in categories
    dkim_finding = next(f for f in result.normalized_findings if f["category"] == "email_missing_dkim")
    assert dkim_finding["endpoint"] == "selector1._domainkey.example.com"


def test_dkim_present_no_finding(monkeypatch):
    monkeypatch.setattr(dns_lite, "query", _fake_query({
        ("example.com", dns_lite.TYPE_MX): ["10 mail.example.com"],
        ("selector1._domainkey.example.com", dns_lite.TYPE_TXT): ["v=DKIM1; k=rsa; p=ABC123"],
    }))
    adapter = EmailSecurityScanAdapter()
    result = adapter.run(target="example.com", params={"dkim_selector": "selector1"},
                          scope_snapshot=LAB_SCOPE, timeout_s=5)
    categories = {f["category"] for f in result.normalized_findings}
    assert "email_missing_dkim" not in categories


# ── typosquat candidate generation ──────────────────────────────────

def test_typosquat_candidates_excludes_original_domain():
    candidates = _typosquat_candidates("example.com")
    assert "example.com" not in candidates


def test_typosquat_candidates_include_omission_and_tld_swap():
    candidates = _typosquat_candidates("example.com")
    assert "exampl.com" in candidates  # last-char omission
    assert any(c.endswith(".net") for c in candidates)  # TLD swap


def test_typosquat_candidates_capped():
    candidates = _typosquat_candidates("example.com")
    assert len(candidates) <= 15


def test_typosquat_candidates_empty_for_malformed_domain():
    assert _typosquat_candidates("localhost") == []


def test_typosquat_registered_lookalike_flagged(monkeypatch):
    candidates = _typosquat_candidates("example.com")
    registered_one = candidates[0]

    def fake(name, rtype, **kwargs):
        if rtype == dns_lite.TYPE_A and name == registered_one:
            return ["93.184.216.34"]
        return []

    monkeypatch.setattr(dns_lite, "query", fake)
    adapter = EmailSecurityScanAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    typosquat_findings = [f for f in result.normalized_findings if f["category"] == "email_typosquat_domain_registered"]
    assert len(typosquat_findings) == 1
    assert typosquat_findings[0]["affected_asset"] == registered_one


def test_no_registered_lookalikes_no_findings(monkeypatch):
    monkeypatch.setattr(dns_lite, "query", _fake_query({}))
    adapter = EmailSecurityScanAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    typosquat_findings = [f for f in result.normalized_findings if f["category"] == "email_typosquat_domain_registered"]
    assert typosquat_findings == []


# ── scope / error handling ──────────────────────────────────────────

def test_run_blocks_out_of_scope_target(monkeypatch):
    monkeypatch.setattr(dns_lite, "query", _fake_query({}))
    adapter = EmailSecurityScanAdapter()
    result = adapter.run(target="not-in-scope.net", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "blocked"


def test_run_handles_dns_error(monkeypatch):
    def boom(name, rtype, **kwargs):
        raise dns_lite.DnsQueryError("resolver unreachable")

    monkeypatch.setattr(dns_lite, "query", boom)
    adapter = EmailSecurityScanAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "error"


# ── /defaults route ───────────────────────────────────────────────────

def test_defaults_route_lists_email_security_scan(client):
    from tests.conftest import login
    login(client, "email-sec-defaults-user")
    r = client.get("/security/api/defaults")
    assert r.status_code == 200
    tools = {t["id"]: t for t in r.get_json()["defaults"]["tools"]}
    assert "email_security_scan" in tools
    assert tools["email_security_scan"]["category"] == "passive_recon"
    assert tools["email_security_scan"]["available"] is True
