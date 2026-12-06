# -*- coding: utf-8 -*-
"""tests/test_subdomain_takeover.py — v23's passive subdomain takeover
risk detection (orchestra_security/adapters/subdomain_takeover.py), its
runner.py NETWORK_ADAPTERS wiring, and the /defaults route listing it.
dns_lite.query() is monkeypatched, never a real network call. Same
scope-fixture convention as test_dns_security_check.py."""

import pytest

from orchestra_security import runner
from orchestra_security.adapters import ADAPTERS
from orchestra_security.adapters.subdomain_takeover import (
    SubdomainTakeoverAdapter, classify_cname,
)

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
    "scope_note": "takeover check test",
    "user_confirmed": True,
    "allow_private_ips": True,
    "resolved_ips": [],
}


def _fake_query(responses):
    def fake(name, rtype, **kwargs):
        return responses.get((name, rtype), [])
    return fake


# ── classify_cname() ──────────────────────────────────────────────────

def test_classify_cname_matches_known_service():
    assert classify_cname("myapp.herokuapp.com.") == "Heroku"
    assert classify_cname("someuser.github.io") == "GitHub Pages"
    assert classify_cname("legacy.blob.core.windows.net") == "Azure Blob Storage"


def test_classify_cname_no_match_returns_none():
    assert classify_cname("www.internal-corp-server.local") is None


def test_classify_cname_case_insensitive():
    assert classify_cname("MYAPP.HEROKUAPP.COM") == "Heroku"


# ── policy / runner wiring ───────────────────────────────────────────

def test_subdomain_takeover_registered_in_adapters():
    assert "subdomain_takeover_scan" in ADAPTERS
    assert ADAPTERS["subdomain_takeover_scan"].category == "passive_recon"


def test_subdomain_takeover_is_a_network_adapter():
    assert "subdomain_takeover_scan" in runner.NETWORK_ADAPTERS


def test_without_approval_rejected():
    assessment = {"id": "asm_1", "state": "RECON_RUNNING", "scope_snapshot": LAB_SCOPE, "demo_mode": False}
    with pytest.raises(runner.ActionNotAllowed):
        runner.execute_action("u1", assessment, actor_user_id="u1", tool_name="subdomain_takeover_scan",
                               target="old.example.com", params={}, approval_id=None)


# ── adapter.run() ─────────────────────────────────────────────────────

def test_flags_dangling_heroku_cname(monkeypatch):
    import orchestra_security.adapters.subdomain_takeover as mod
    responses = {("old.example.com", mod.dns_lite.TYPE_CNAME): ["retired-app.herokuapp.com."]}
    monkeypatch.setattr(mod.dns_lite, "query", _fake_query(responses))
    adapter = SubdomainTakeoverAdapter()
    result = adapter.run(target="old.example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 1
    f = result.normalized_findings[0]
    assert f["category"] == "subdomain_takeover_risk"
    assert f["severity_hint"] == "HIGH"
    assert "Heroku" in f["title"]
    assert "NOT independently confirmed" in f["deterministic_reasoning"]


def test_no_cname_produces_no_findings(monkeypatch):
    import orchestra_security.adapters.subdomain_takeover as mod
    monkeypatch.setattr(mod.dns_lite, "query", _fake_query({}))
    adapter = SubdomainTakeoverAdapter()
    result = adapter.run(target="www.example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "ok"
    assert result.normalized_findings == []


def test_cname_to_unrecognized_service_produces_no_findings(monkeypatch):
    import orchestra_security.adapters.subdomain_takeover as mod
    responses = {("api.example.com", mod.dns_lite.TYPE_CNAME): ["internal-lb.example-corp.net."]}
    monkeypatch.setattr(mod.dns_lite, "query", _fake_query(responses))
    adapter = SubdomainTakeoverAdapter()
    result = adapter.run(target="api.example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.normalized_findings == []


def test_run_blocks_out_of_scope_target(monkeypatch):
    import orchestra_security.adapters.subdomain_takeover as mod
    monkeypatch.setattr(mod.dns_lite, "query", _fake_query({}))
    adapter = SubdomainTakeoverAdapter()
    result = adapter.run(target="not-in-scope.net", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "blocked"


def test_subdomain_of_target_host_is_in_scope(monkeypatch):
    """A discovered subdomain like old.example.com must be accepted as
    in-scope of a target_host=example.com assessment (v17's ct_recon
    findings are always subdomains of the confirmed scope)."""
    import orchestra_security.adapters.subdomain_takeover as mod
    responses = {("old.example.com", mod.dns_lite.TYPE_CNAME): ["someuser.github.io."]}
    monkeypatch.setattr(mod.dns_lite, "query", _fake_query(responses))
    adapter = SubdomainTakeoverAdapter()
    result = adapter.run(target="old.example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 1


def test_run_handles_dns_query_error(monkeypatch):
    import orchestra_security.adapters.subdomain_takeover as mod

    def boom(*a, **k):
        raise mod.dns_lite.DnsQueryError("resolver unreachable")
    monkeypatch.setattr(mod.dns_lite, "query", boom)
    adapter = SubdomainTakeoverAdapter()
    result = adapter.run(target="old.example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "error"


# ── /defaults route ───────────────────────────────────────────────────

def test_defaults_route_lists_subdomain_takeover(client):
    from tests.conftest import login
    login(client, "takeover-defaults-user")
    r = client.get("/security/api/defaults")
    assert r.status_code == 200
    tools = {t["id"]: t for t in r.get_json()["defaults"]["tools"]}
    assert "subdomain_takeover_scan" in tools
    assert tools["subdomain_takeover_scan"]["category"] == "passive_recon"
    assert tools["subdomain_takeover_scan"]["available"] is True
