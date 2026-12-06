# -*- coding: utf-8 -*-
"""tests/test_attack_surface_scan.py — v27's live internet
attack-surface scanning via Shodan/Censys
(orchestra_security/attack_surface_scan.py): settings, IP resolution
from scope_snapshot['resolved_ips'], both providers' response parsing
(including the Shodan-paid-plan 'vulns' -> CVE-finding path), and
route-level scope enforcement + the honest bypass-of-runner.py
approval gate documented in the module's own docstring. HTTP is always
monkeypatched via a FakeConn, never a real network call."""

import json

import pytest

from orchestra_security import attack_surface_scan, storage


def _mark_recon_running(user_id, aid, scope_snapshot=None):
    # create_assessment() only ever reads body["scope"] (and even that
    # just seeds the pre-confirm working `scope`, not `scope_snapshot`
    # -- see models.py's Assessment docstring comments); scope_snapshot
    # is populated ONLY by POST .../confirm-scope. Bypassing straight to
    # RECON_RUNNING (same shortcut every other route test in this suite
    # takes) means scope_snapshot stays {} unless a caller here supplies
    # one directly, so a route that goes on to call
    # scope_mod.validate_target() has something real to validate against.
    coll = storage.Collection(user_id, "assessments")
    a = coll.load(aid)
    a["state"] = "RECON_RUNNING"
    if scope_snapshot is not None:
        a["scope_snapshot"] = scope_snapshot
    coll.save(aid, a)


SCOPE_WITH_IP = {
    "target_host": "example.com", "allowed_ports": [], "allowed_protocols": ["http", "https"],
    "allowed_paths": [], "excluded_targets": [], "max_request_rate_per_min": 30,
    "start_time": 0, "end_time": 0, "mode": "passive", "ownership_confirmation": True,
    "scope_note": "attack surface scan test", "user_confirmed": True, "allow_private_ips": True,
    "resolved_ips": ["93.184.216.34"],
}
SCOPE_NO_IP = dict(SCOPE_WITH_IP, resolved_ips=[])


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn(status, body, capture=None):
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, headers=None):
            if capture is not None:
                capture["path"] = path
                capture["headers"] = headers
                capture["host"] = self._host

        def getresponse(self):
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


_SHODAN_BODY_WITH_VULN = {
    "data": [
        {"port": 443, "transport": "tcp", "product": "nginx", "version": "1.18.0",
         "timestamp": "2026-01-01", "vulns": {"CVE-2021-23017": {}}},
        {"port": 22, "transport": "tcp", "product": "OpenSSH", "version": "8.2", "timestamp": "2026-01-01"},
    ]
}

_CENSYS_BODY = {"result": {"services": [{"port": 443, "service_name": "HTTP"}, {"port": 22, "service_name": "SSH"}]}}


# ── settings ─────────────────────────────────────────────────────────

def test_default_settings():
    s = attack_surface_scan.get_settings("assc-user1")
    assert s == {"shodan_key_configured": False, "censys_api_id": "", "censys_secret_configured": False}


def test_set_settings_hides_secrets_but_shows_censys_id():
    s = attack_surface_scan.set_settings("assc-user2", shodan_api_key="shhh", censys_api_id="my-id",
                                          censys_api_secret="secretsauce")
    assert s == {"shodan_key_configured": True, "censys_api_id": "my-id", "censys_secret_configured": True}


# ── IP resolution ────────────────────────────────────────────────────

def test_resolve_literal_ip_passthrough():
    assert attack_surface_scan._resolve_ip("93.184.216.34", SCOPE_WITH_IP) == "93.184.216.34"


def test_resolve_domain_uses_scope_resolved_ips():
    assert attack_surface_scan._resolve_ip("example.com", SCOPE_WITH_IP) == "93.184.216.34"


def test_resolve_domain_without_resolved_ips_raises():
    with pytest.raises(attack_surface_scan.AttackSurfaceScanError, match="resolved_ips"):
        attack_surface_scan._resolve_ip("example.com", SCOPE_NO_IP)


# ── Shodan ───────────────────────────────────────────────────────────

def test_shodan_no_key_configured_raises():
    with pytest.raises(attack_surface_scan.AttackSurfaceScanError, match="no Shodan API key"):
        attack_surface_scan.scan_findings("assc-user3-nokey", "example.com", "shodan", SCOPE_WITH_IP)


def test_shodan_scan_creates_vuln_and_exposed_findings(monkeypatch):
    attack_surface_scan.set_settings("assc-user4", shodan_api_key="key123")
    monkeypatch.setattr(attack_surface_scan.http.client, "HTTPSConnection",
                         _fake_conn(200, _SHODAN_BODY_WITH_VULN))
    findings = attack_surface_scan.scan_findings("assc-user4", "example.com", "shodan", SCOPE_WITH_IP)
    assert len(findings) == 2
    vuln = next(f for f in findings if f["category"] == "shodan_known_vuln")
    assert vuln["cve_id"] == "CVE-2021-23017"
    assert vuln["severity_hint"] == "HIGH"
    exposed = next(f for f in findings if f["category"] == "shodan_exposed_service")
    assert exposed["severity_hint"] == "PROVISIONAL"


def test_shodan_404_returns_empty_not_error(monkeypatch):
    attack_surface_scan.set_settings("assc-user5", shodan_api_key="key123")
    monkeypatch.setattr(attack_surface_scan.http.client, "HTTPSConnection", _fake_conn(404, b"{}"))
    findings = attack_surface_scan.scan_findings("assc-user5", "example.com", "shodan", SCOPE_WITH_IP)
    assert findings == []


def test_shodan_non_200_non_404_raises(monkeypatch):
    attack_surface_scan.set_settings("assc-user6", shodan_api_key="key123")
    monkeypatch.setattr(attack_surface_scan.http.client, "HTTPSConnection", _fake_conn(401, b"unauthorized"))
    with pytest.raises(attack_surface_scan.AttackSurfaceScanError, match="HTTP 401"):
        attack_surface_scan.scan_findings("assc-user6", "example.com", "shodan", SCOPE_WITH_IP)


# ── Censys ───────────────────────────────────────────────────────────

def test_censys_missing_creds_raises():
    with pytest.raises(attack_surface_scan.AttackSurfaceScanError, match="no Censys API credentials"):
        attack_surface_scan.scan_findings("assc-user7-nocreds", "example.com", "censys", SCOPE_WITH_IP)


def test_censys_scan_creates_findings(monkeypatch):
    attack_surface_scan.set_settings("assc-user8", censys_api_id="id1", censys_api_secret="secret1")
    capture = {}
    monkeypatch.setattr(attack_surface_scan.http.client, "HTTPSConnection",
                         _fake_conn(200, _CENSYS_BODY, capture=capture))
    findings = attack_surface_scan.scan_findings("assc-user8", "example.com", "censys", SCOPE_WITH_IP)
    assert len(findings) == 2
    assert all(f["category"] == "censys_exposed_service" for f in findings)
    assert "Authorization" in capture["headers"]
    assert capture["headers"]["Authorization"].startswith("Basic ")


def test_unknown_provider_raises():
    with pytest.raises(attack_surface_scan.AttackSurfaceScanError, match="unknown provider"):
        attack_surface_scan.scan_findings("assc-user9", "example.com", "bing", SCOPE_WITH_IP)


# ── route-level tests ───────────────────────────────────────────────────

def test_settings_route(client):
    from tests.conftest import login
    login(client, "assc-route-user1")
    r = client.get("/security/api/settings/attack-surface-scan")
    assert r.status_code == 200
    assert r.get_json()["settings"]["shodan_key_configured"] is False


def test_run_route_rejects_out_of_scope_target(client, monkeypatch):
    from tests.conftest import login
    login(client, "assc-route-user2")
    attack_surface_scan.set_settings("assc-route-user2", shodan_api_key="key123")
    r = client.post("/security/api/assessments", json={"name": "Attack Surface Route Test",
                                                          "target_host": "example.com"})
    aid = r.get_json()["assessment"]["id"]
    _mark_recon_running("assc-route-user2", aid)
    r = client.post(f"/security/api/assessments/{aid}/attack-surface-scan/shodan/run",
                     json={"target": "totally-not-in-scope.net"})
    assert r.status_code == 403


def test_run_route_uses_assessment_target_by_default(client, monkeypatch):
    from tests.conftest import login
    login(client, "assc-route-user3")
    attack_surface_scan.set_settings("assc-route-user3", shodan_api_key="key123")
    r = client.post("/security/api/assessments", json={"name": "Attack Surface Route Default Target",
                                                          "target_host": "127.0.0.1"})
    aid = r.get_json()["assessment"]["id"]
    _mark_recon_running("assc-route-user3", aid,
                         scope_snapshot=dict(SCOPE_WITH_IP, target_host="127.0.0.1",
                                              resolved_ips=["127.0.0.1"]))
    monkeypatch.setattr(attack_surface_scan.http.client, "HTTPSConnection", _fake_conn(200, {"data": []}))
    r = client.post(f"/security/api/assessments/{aid}/attack-surface-scan/shodan/run", json={})
    assert r.status_code == 200
    assert r.get_json()["findings"] == []


def test_run_route_bad_provider(client):
    from tests.conftest import login
    login(client, "assc-route-user4")
    r = client.post("/security/api/assessments", json={"name": "Bad Provider Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/attack-surface-scan/bing/run", json={})
    assert r.status_code == 400
