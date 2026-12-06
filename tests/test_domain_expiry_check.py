# -*- coding: utf-8 -*-
"""tests/test_domain_expiry_check.py — v26's live domain expiry
monitoring via RDAP (orchestra_security/adapters/domain_expiry_check.py),
its runner.py NETWORK_ADAPTERS/policy wiring, and the /defaults route
listing it. The outbound HTTPS call to rdap.org is monkeypatched, never
a real network call, same convention as ct_recon's crt.sh test."""

import datetime
import json

import pytest

from orchestra_security import policy, runner
from orchestra_security.adapters import ADAPTERS
from orchestra_security.adapters.domain_expiry_check import (
    DomainExpiryCheckAdapter, _build_findings, _extract_expiration, _parse_iso_date,
)

LAB_SCOPE = {
    "target_host": "example.com",
    "allowed_ports": [], "allowed_protocols": ["http", "https"], "allowed_paths": [],
    "excluded_targets": [], "max_request_rate_per_min": 30, "start_time": 0, "end_time": 0,
    "mode": "passive", "ownership_confirmation": True, "scope_note": "domain expiry test",
    "user_confirmed": True, "allow_private_ips": True, "resolved_ips": [],
}


class _FakeResp:
    def __init__(self, status, body, headers=None):
        self.status = status
        self._body = body
        self._headers = headers or {}

    def read(self):
        return self._body

    def getheader(self, name):
        return self._headers.get(name)


def _fake_conn(status, body, headers=None):
    class FakeConn:
        def __init__(self, *a, **k):
            pass

        def request(self, method, path, headers=None):
            pass

        def getresponse(self):
            return _FakeResp(status, body, headers)

        def close(self):
            pass

    return FakeConn


def _future_date_str(days):
    dt = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _rdap_body(expiry_iso):
    return json.dumps({
        "objectClassName": "domain", "handle": "EXAMPLE-COM",
        "events": [
            {"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": expiry_iso},
        ],
    }).encode()


# ── policy / runner wiring ───────────────────────────────────────────

def test_domain_expiry_check_registered_in_adapters():
    assert "domain_expiry_check" in ADAPTERS
    assert ADAPTERS["domain_expiry_check"].category == "passive_recon"


def test_domain_expiry_check_is_a_network_adapter():
    """Same reasoning as ct_recon/dns_security_check -- the actual call
    goes to a third-party RDAP resolver, not the target itself, but the
    QUERY is still the target domain, so this must go through the full
    admission-control chokepoint."""
    assert "domain_expiry_check" in runner.NETWORK_ADAPTERS


def test_domain_expiry_check_without_approval_rejected():
    assessment = {"id": "asm_1", "state": "RECON_RUNNING", "scope_snapshot": LAB_SCOPE, "demo_mode": False}
    with pytest.raises(runner.ActionNotAllowed):
        runner.execute_action("u1", assessment, actor_user_id="u1", tool_name="domain_expiry_check",
                               target="example.com", params={}, approval_id=None)


# ── _extract_expiration() / _parse_iso_date() ───────────────────────

def test_extract_expiration_finds_expiration_event():
    doc = json.loads(_rdap_body("2030-06-15T00:00:00Z"))
    assert _extract_expiration(doc) == "2030-06-15T00:00:00Z"


def test_extract_expiration_returns_none_when_absent():
    doc = {"events": [{"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"}]}
    assert _extract_expiration(doc) is None


def test_extract_expiration_returns_none_for_no_events_key():
    assert _extract_expiration({}) is None


def test_parse_iso_date_handles_z_suffix():
    dt = _parse_iso_date("2030-06-15T00:00:00Z")
    assert dt.tzinfo is not None
    assert dt.year == 2030


# ── _build_findings() severity tiers ────────────────────────────────

def test_build_findings_already_expired():
    past = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    findings = _build_findings("example.com", past, warning_window_days=30, critical_window_days=7)
    assert len(findings) == 1
    assert findings[0]["category"] == "domain_expired"
    assert findings[0]["severity_hint"] == "CRITICAL"


def test_build_findings_critical_window():
    soon = _future_date_str(3)
    findings = _build_findings("example.com", soon, warning_window_days=30, critical_window_days=7)
    assert len(findings) == 1
    assert findings[0]["category"] == "domain_expiry_warning"
    assert findings[0]["severity_hint"] == "HIGH"


def test_build_findings_warning_window():
    soon = _future_date_str(20)
    findings = _build_findings("example.com", soon, warning_window_days=30, critical_window_days=7)
    assert len(findings) == 1
    assert findings[0]["category"] == "domain_expiry_warning"
    assert findings[0]["severity_hint"] == "MEDIUM"


def test_build_findings_outside_all_windows_no_finding():
    far = _future_date_str(365)
    findings = _build_findings("example.com", far, warning_window_days=30, critical_window_days=7)
    assert findings == []


def test_build_findings_unparseable_date_produces_no_finding():
    findings = _build_findings("example.com", "not-a-date", warning_window_days=30, critical_window_days=7)
    assert findings == []


# ── adapter.run() ─────────────────────────────────────────────────────

def test_run_creates_warning_finding(monkeypatch):
    body = _rdap_body(_future_date_str(20))
    monkeypatch.setattr(
        "orchestra_security.adapters.domain_expiry_check.http.client.HTTPSConnection",
        _fake_conn(200, body),
    )
    adapter = DomainExpiryCheckAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 1
    assert result.normalized_findings[0]["category"] == "domain_expiry_warning"


def test_run_follows_one_redirect(monkeypatch):
    """rdap.org itself commonly redirects to the domain's authoritative
    RDAP server -- this must be followed exactly once."""
    body = _rdap_body(_future_date_str(20))
    calls = {"n": 0}

    class RedirectThenOkConn:
        def __init__(self, *a, **k):
            pass

        def request(self, method, path, headers=None):
            pass

        def getresponse(self):
            calls["n"] += 1
            if calls["n"] == 1:
                return _FakeResp(302, b"", headers={"Location": "https://rdap.verisign.com/com/v1/domain/example.com"})
            return _FakeResp(200, body)

        def close(self):
            pass

    monkeypatch.setattr(
        "orchestra_security.adapters.domain_expiry_check.http.client.HTTPSConnection",
        RedirectThenOkConn,
    )
    adapter = DomainExpiryCheckAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "ok"
    assert calls["n"] == 2


def test_run_no_expiration_event_is_ok_with_no_findings(monkeypatch):
    body = json.dumps({"events": [{"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"}]}).encode()
    monkeypatch.setattr(
        "orchestra_security.adapters.domain_expiry_check.http.client.HTTPSConnection",
        _fake_conn(200, body),
    )
    adapter = DomainExpiryCheckAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "ok"
    assert result.normalized_findings == []


def test_run_blocks_out_of_scope_target(monkeypatch):
    monkeypatch.setattr(
        "orchestra_security.adapters.domain_expiry_check.http.client.HTTPSConnection",
        _fake_conn(200, _rdap_body(_future_date_str(20))),
    )
    adapter = DomainExpiryCheckAdapter()
    result = adapter.run(target="not-in-scope.net", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "blocked"


def test_run_handles_rdap_error(monkeypatch):
    monkeypatch.setattr(
        "orchestra_security.adapters.domain_expiry_check.http.client.HTTPSConnection",
        _fake_conn(500, b"error"),
    )
    adapter = DomainExpiryCheckAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "error"


def test_run_handles_unparseable_json(monkeypatch):
    monkeypatch.setattr(
        "orchestra_security.adapters.domain_expiry_check.http.client.HTTPSConnection",
        _fake_conn(200, b"not json"),
    )
    adapter = DomainExpiryCheckAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "error"


def test_run_respects_custom_window_params(monkeypatch):
    body = _rdap_body(_future_date_str(5))
    monkeypatch.setattr(
        "orchestra_security.adapters.domain_expiry_check.http.client.HTTPSConnection",
        _fake_conn(200, body),
    )
    adapter = DomainExpiryCheckAdapter()
    result = adapter.run(target="example.com", params={"critical_window_days": 3, "warning_window_days": 10},
                          scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "ok"
    # 5 days out with critical_window_days=3 -> not critical, but within warning_window_days=10
    assert result.normalized_findings[0]["severity_hint"] == "MEDIUM"


# ── /defaults route ───────────────────────────────────────────────────

def test_defaults_route_lists_domain_expiry_check(client):
    from tests.conftest import login
    login(client, "domexp-defaults-user")
    r = client.get("/security/api/defaults")
    assert r.status_code == 200
    tools = {t["id"]: t for t in r.get_json()["defaults"]["tools"]}
    assert "domain_expiry_check" in tools
    assert tools["domain_expiry_check"]["category"] == "passive_recon"
    assert tools["domain_expiry_check"]["available"] is True
