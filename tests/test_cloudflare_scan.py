# -*- coding: utf-8 -*-
"""tests/test_cloudflare_scan.py — v27's live Cloudflare security
configuration scanning (orchestra_security/cloudflare_scan.py):
settings, zone listing, the three checks (SSL mode / security level /
DNSSEC), and route-level behavior. HTTP is always monkeypatched via a
FakeConn, never a real network call."""

import json

import pytest

from orchestra_security import cloudflare_scan, storage


def _mark_evidence_ready(user_id, aid):
    coll = storage.Collection(user_id, "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _cf_ok(result):
    return {"success": True, "errors": [], "result": result}


def _cf_router(zones_result, settings_by_path):
    """settings_by_path: {path_suffix: value_doc} keyed by a substring
    of the request path (e.g. 'settings/ssl', 'settings/security_level',
    'dnssec')."""
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, headers=None):
            self._path = path

        def getresponse(self):
            if self._path.startswith("/client/v4/zones?"):
                return _FakeResp(200, _cf_ok(zones_result))
            for suffix, doc in settings_by_path.items():
                if self._path.endswith(suffix):
                    return _FakeResp(200, _cf_ok(doc))
            return _FakeResp(500, b'{"success":false,"errors":["unexpected path"]}')

        def close(self):
            pass

    return FakeConn


_ONE_ZONE = [{"id": "zone123", "name": "example.com"}]


def _set_token(user_id):
    cloudflare_scan.set_settings(user_id, api_token="cf-token-123")


# ── settings ─────────────────────────────────────────────────────────

def test_default_settings():
    assert cloudflare_scan.get_settings("cf-user1") == {"api_token_configured": False}


def test_set_settings():
    s = cloudflare_scan.set_settings("cf-user2", api_token="tok")
    assert s == {"api_token_configured": True}


def test_no_token_raises():
    with pytest.raises(cloudflare_scan.CloudflareScanError, match="no Cloudflare API token"):
        cloudflare_scan.list_zones("cf-user3-notoken")


# ── list_zones / API error handling ─────────────────────────────────

def test_list_zones(monkeypatch):
    _set_token("cf-user4")
    monkeypatch.setattr(cloudflare_scan.http.client, "HTTPSConnection",
                         _cf_router(_ONE_ZONE, {}))
    zones = cloudflare_scan.list_zones("cf-user4")
    assert zones == [{"id": "zone123", "name": "example.com"}]


def test_api_failure_flag_raises(monkeypatch):
    _set_token("cf-user5")

    class FakeConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, headers=None):
            pass

        def getresponse(self):
            return _FakeResp(200, {"success": False, "errors": [{"message": "invalid token"}]})

        def close(self):
            pass

    monkeypatch.setattr(cloudflare_scan.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(cloudflare_scan.CloudflareScanError, match="reported failure"):
        cloudflare_scan.list_zones("cf-user5")


def test_non_200_raises(monkeypatch):
    _set_token("cf-user6")

    class FakeConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, headers=None):
            pass

        def getresponse(self):
            return _FakeResp(403, b"forbidden")

        def close(self):
            pass

    monkeypatch.setattr(cloudflare_scan.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(cloudflare_scan.CloudflareScanError, match="HTTP 403"):
        cloudflare_scan.list_zones("cf-user6")


# ── findings ─────────────────────────────────────────────────────────

def test_scan_flags_flexible_ssl_off_security_and_disabled_dnssec(monkeypatch):
    _set_token("cf-user7")
    settings_by_path = {
        "settings/ssl": {"value": "flexible"},
        "settings/security_level": {"value": "off"},
        "dnssec": {"status": "disabled"},
    }
    monkeypatch.setattr(cloudflare_scan.http.client, "HTTPSConnection",
                         _cf_router(_ONE_ZONE, settings_by_path))
    findings = cloudflare_scan.scan_findings("cf-user7")
    categories = {f["category"] for f in findings}
    assert categories == {"cloudflare_weak_ssl_mode", "cloudflare_security_level_off", "cloudflare_dnssec_disabled"}
    ssl_finding = next(f for f in findings if f["category"] == "cloudflare_weak_ssl_mode")
    assert ssl_finding["severity_hint"] == "HIGH"


def test_scan_no_findings_for_strict_ssl_and_active_dnssec(monkeypatch):
    _set_token("cf-user8")
    settings_by_path = {
        "settings/ssl": {"value": "strict"},
        "settings/security_level": {"value": "medium"},
        "dnssec": {"status": "active"},
    }
    monkeypatch.setattr(cloudflare_scan.http.client, "HTTPSConnection",
                         _cf_router(_ONE_ZONE, settings_by_path))
    findings = cloudflare_scan.scan_findings("cf-user8")
    assert findings == []


def test_off_ssl_mode_is_critical(monkeypatch):
    _set_token("cf-user9")
    settings_by_path = {
        "settings/ssl": {"value": "off"},
        "settings/security_level": {"value": "medium"},
        "dnssec": {"status": "active"},
    }
    monkeypatch.setattr(cloudflare_scan.http.client, "HTTPSConnection",
                         _cf_router(_ONE_ZONE, settings_by_path))
    findings = cloudflare_scan.scan_findings("cf-user9")
    assert len(findings) == 1
    assert findings[0]["severity_hint"] == "CRITICAL"


# ── route-level tests ───────────────────────────────────────────────────

def test_settings_route(client):
    from tests.conftest import login
    login(client, "cf-route-user1")
    r = client.get("/security/api/settings/cloudflare-scan")
    assert r.status_code == 200
    assert r.get_json()["settings"]["api_token_configured"] is False


def test_run_route_surfaces_credential_error(client):
    from tests.conftest import login
    login(client, "cf-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Cloudflare Route Creds Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("cf-route-user2", aid)
    r = client.post(f"/security/api/assessments/{aid}/cloudflare-scan/run", json={})
    assert r.status_code == 400
    assert "Cloudflare API token" in r.get_json()["error"]


def test_run_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "cf-route-user3")
    cloudflare_scan.set_settings("cf-route-user3", api_token="cf-token-xyz")
    r = client.post("/security/api/assessments", json={"name": "Cloudflare Route Findings Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("cf-route-user3", aid)
    settings_by_path = {
        "settings/ssl": {"value": "off"},
        "settings/security_level": {"value": "medium"},
        "dnssec": {"status": "active"},
    }
    monkeypatch.setattr(cloudflare_scan.http.client, "HTTPSConnection",
                         _cf_router(_ONE_ZONE, settings_by_path))
    r = client.post(f"/security/api/assessments/{aid}/cloudflare-scan/run", json={})
    assert r.status_code == 200
    findings = r.get_json()["findings"]
    assert len(findings) == 1
    assert findings[0]["category"] == "cloudflare_weak_ssl_mode"
