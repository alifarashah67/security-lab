# -*- coding: utf-8 -*-
"""tests/test_dns_security_check.py — v18's DNS security posture check
(orchestra_security/adapters/dns_security_check.py), its runner.py
NETWORK_ADAPTERS wiring, and the /defaults route listing it.
dns_lite.query() is monkeypatched, never a real network call."""

import pytest

from orchestra_security import policy, runner
from orchestra_security.adapters import ADAPTERS
from orchestra_security.adapters.dns_security_check import DnsSecurityCheckAdapter


LAB_SCOPE = {
    "target_host": "example.com",
    "allowed_ports": [],
    "allowed_protocols": ["http", "https"],
    "allowed_paths": [],
    "excluded_targets": [],
    "max_request_rate_per_min": 30,
    "start_time": 0,
    "end_time": 0,
    "mode": "passive",
    "ownership_confirmation": True,
    "scope_note": "dns check test",
    "user_confirmed": True,
    "allow_private_ips": True,
    "resolved_ips": [],
}


def _fake_query(responses):
    """responses: dict of (name, rtype) -> list of records"""
    def fake(name, rtype, **kwargs):
        return responses.get((name, rtype), [])
    return fake


# ── policy / runner wiring ───────────────────────────────────────────

def test_dns_security_check_registered_in_adapters():
    assert "dns_security_check" in ADAPTERS
    assert ADAPTERS["dns_security_check"].category == "passive_recon"


def test_dns_security_check_is_a_network_adapter():
    assert "dns_security_check" in runner.NETWORK_ADAPTERS


def test_dns_security_check_without_approval_rejected():
    assessment = {"id": "asm_1", "state": "RECON_RUNNING", "scope_snapshot": LAB_SCOPE, "demo_mode": False}
    with pytest.raises(runner.ActionNotAllowed):
        runner.execute_action("u1", assessment, actor_user_id="u1", tool_name="dns_security_check",
                               target="example.com", params={}, approval_id=None)


# ── adapter.run() ─────────────────────────────────────────────────────

def test_reports_missing_spf_dmarc_caa(monkeypatch):
    import orchestra_security.adapters.dns_security_check as mod
    monkeypatch.setattr(mod.dns_lite, "query", _fake_query({}))  # nothing published anywhere
    adapter = DnsSecurityCheckAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "ok"
    categories = {f["category"] for f in result.normalized_findings}
    assert categories == {"dns_missing_spf", "dns_missing_dmarc", "dns_missing_caa"}


def test_good_configuration_produces_no_findings(monkeypatch):
    import orchestra_security.adapters.dns_security_check as mod
    responses = {
        ("example.com", mod.dns_lite.TYPE_TXT): ["v=spf1 include:_spf.example.com -all"],
        ("_dmarc.example.com", mod.dns_lite.TYPE_TXT): ["v=DMARC1; p=reject;"],
        ("example.com", mod.dns_lite.TYPE_CAA): ["0 issue \"letsencrypt.org\""],
    }
    monkeypatch.setattr(mod.dns_lite, "query", _fake_query(responses))
    adapter = DnsSecurityCheckAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "ok"
    assert result.normalized_findings == []


def test_permissive_spf_flagged(monkeypatch):
    import orchestra_security.adapters.dns_security_check as mod
    responses = {
        ("example.com", mod.dns_lite.TYPE_TXT): ["v=spf1 +all"],
        ("_dmarc.example.com", mod.dns_lite.TYPE_TXT): ["v=DMARC1; p=reject;"],
        ("example.com", mod.dns_lite.TYPE_CAA): ["0 issue \"letsencrypt.org\""],
    }
    monkeypatch.setattr(mod.dns_lite, "query", _fake_query(responses))
    adapter = DnsSecurityCheckAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    categories = {f["category"] for f in result.normalized_findings}
    assert categories == {"dns_permissive_spf"}


def test_weak_dmarc_policy_flagged(monkeypatch):
    import orchestra_security.adapters.dns_security_check as mod
    responses = {
        ("example.com", mod.dns_lite.TYPE_TXT): ["v=spf1 -all"],
        ("_dmarc.example.com", mod.dns_lite.TYPE_TXT): ["v=DMARC1; p=none;"],
        ("example.com", mod.dns_lite.TYPE_CAA): ["0 issue \"letsencrypt.org\""],
    }
    monkeypatch.setattr(mod.dns_lite, "query", _fake_query(responses))
    adapter = DnsSecurityCheckAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    categories = {f["category"] for f in result.normalized_findings}
    assert categories == {"dns_weak_dmarc_policy"}


def test_run_blocks_out_of_scope_target(monkeypatch):
    import orchestra_security.adapters.dns_security_check as mod
    monkeypatch.setattr(mod.dns_lite, "query", _fake_query({}))
    adapter = DnsSecurityCheckAdapter()
    result = adapter.run(target="not-in-scope.net", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "blocked"


def test_run_handles_dns_query_error(monkeypatch):
    import orchestra_security.adapters.dns_security_check as mod

    def boom(*a, **k):
        raise mod.dns_lite.DnsQueryError("resolver unreachable")
    monkeypatch.setattr(mod.dns_lite, "query", boom)
    adapter = DnsSecurityCheckAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "error"


# ── /defaults route ───────────────────────────────────────────────────

def test_defaults_route_lists_dns_security_check(client):
    from tests.conftest import login
    login(client, "dns-check-defaults-user")
    r = client.get("/security/api/defaults")
    assert r.status_code == 200
    tools = {t["id"]: t for t in r.get_json()["defaults"]["tools"]}
    assert "dns_security_check" in tools
    assert tools["dns_security_check"]["category"] == "passive_recon"
    assert tools["dns_security_check"]["available"] is True
