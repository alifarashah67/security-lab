# -*- coding: utf-8 -*-
"""tests/test_vuln_platform_import.py — v24's live Tenable.io/Qualys
API connection (orchestra_security/vuln_platform_import.py): settings
for both providers, the Tenable X-ApiKeys GET, the Qualys Basic-Auth
GET+XML parse, and scan_findings()'s provider dispatch. Same
FakeConn-monkeypatching convention as test_aws_scan.py/etc -- never a
real network call."""

import base64
import json

import pytest

from orchestra_security import storage, vuln_platform_import as vpi

_TENABLE_RESPONSE = (200, {"vulnerabilities": [
    {"plugin_id": 12345, "plugin_name": "Outdated OpenSSL", "severity": 3, "count": 4},
    {"plugin_id": 99999, "plugin_name": "Informational Banner Grab", "severity": 0, "count": 10},
]})

_QUALYS_XML = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST>'
    b'<HOST><IP>10.0.0.9</IP>'
    b'<VULN_INFO><QID>86000</QID><TITLE>SSL Certificate Expired</TITLE>'
    b'<SEVERITY>4</SEVERITY><PORT>443</PORT>'
    b'<DIAGNOSIS>The cert has expired.</DIAGNOSIS><SOLUTION>Renew it.</SOLUTION></VULN_INFO>'
    b'</HOST></HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>'
)


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn(responses_by_host):
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            self._headers = headers or {}

        def getresponse(self):
            status, body = responses_by_host[self._host]
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


# ── Tenable settings ─────────────────────────────────────────────────────

def test_tenable_default_settings():
    s = vpi.get_tenable_settings("vpi-user1")
    assert s == {"access_key": "", "secret_configured": False}


def test_tenable_settings_never_echo_secret():
    vpi.set_tenable_settings("vpi-user2", access_key="ak1", secret_key="sk-shh")
    s = vpi.get_tenable_settings("vpi-user2")
    assert s["access_key"] == "ak1"
    assert s["secret_configured"] is True
    assert "sk-shh" not in json.dumps(s)


def test_tenable_requires_credentials():
    with pytest.raises(vpi.VulnPlatformError, match="missing Tenable.io settings"):
        vpi.fetch_tenable_vulnerabilities("vpi-user3")


# ── Qualys settings ──────────────────────────────────────────────────────

def test_qualys_default_settings():
    s = vpi.get_qualys_settings("vpi-user4")
    assert s == {"username": "", "password_configured": False}


def test_qualys_settings_never_echo_password():
    vpi.set_qualys_settings("vpi-user5", username="quser", password="qpass-shh")
    s = vpi.get_qualys_settings("vpi-user5")
    assert s["username"] == "quser"
    assert s["password_configured"] is True
    assert "qpass-shh" not in json.dumps(s)


def test_qualys_requires_credentials():
    with pytest.raises(vpi.VulnPlatformError, match="missing Qualys settings"):
        vpi.fetch_qualys_detections("vpi-user6")


# ── Tenable live pull ────────────────────────────────────────────────────

def test_fetch_tenable_vulnerabilities(monkeypatch):
    vpi.set_tenable_settings("vpi-user7", access_key="ak1", secret_key="sk1")
    FakeConn = _fake_conn({"cloud.tenable.io": _TENABLE_RESPONSE})
    monkeypatch.setattr(vpi.http.client, "HTTPSConnection", FakeConn)
    rows = vpi.fetch_tenable_vulnerabilities("vpi-user7")
    assert len(rows) == 2
    assert rows[0]["plugin_id"] == 12345


def test_tenable_scan_findings_maps_severity_and_category(monkeypatch):
    vpi.set_tenable_settings("vpi-user8", access_key="ak1", secret_key="sk1")
    FakeConn = _fake_conn({"cloud.tenable.io": _TENABLE_RESPONSE})
    monkeypatch.setattr(vpi.http.client, "HTTPSConnection", FakeConn)
    findings = vpi.scan_findings("vpi-user8", "tenable")
    assert len(findings) == 2
    high = next(f for f in findings if f["category"] == "tenable_12345")
    assert high["severity_hint"] == "HIGH"
    assert high["affected_asset"] == "4 asset(s)"
    info = next(f for f in findings if f["category"] == "tenable_99999")
    assert info["severity_hint"] == "INFO"


def test_tenable_auth_header_shape(monkeypatch):
    vpi.set_tenable_settings("vpi-user9", access_key="myaccesskey", secret_key="mysecretkey")
    captured = {}

    class FakeConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, body=None, headers=None):
            captured["headers"] = headers

        def getresponse(self):
            return _FakeResp(*_TENABLE_RESPONSE)

        def close(self):
            pass

    monkeypatch.setattr(vpi.http.client, "HTTPSConnection", FakeConn)
    vpi.fetch_tenable_vulnerabilities("vpi-user9")
    assert captured["headers"]["X-ApiKeys"] == "accessKey=myaccesskey;secretKey=mysecretkey"


# ── Qualys live pull ─────────────────────────────────────────────────────

def test_fetch_qualys_detections_and_parse(monkeypatch):
    vpi.set_qualys_settings("vpi-user10", username="quser", password="qpass")
    FakeConn = _fake_conn({"qualysapi.qualys.com": (200, _QUALYS_XML)})
    monkeypatch.setattr(vpi.http.client, "HTTPSConnection", FakeConn)
    findings = vpi.scan_findings("vpi-user10", "qualys")
    assert len(findings) == 1
    f = findings[0]
    assert f["category"] == "qualys_86000"
    assert f["severity_hint"] == "HIGH"
    assert f["affected_asset"] == "10.0.0.9"
    assert f["endpoint"] == "10.0.0.9:443"


def test_qualys_basic_auth_header_shape(monkeypatch):
    vpi.set_qualys_settings("vpi-user11", username="quser", password="qpass")
    captured = {}

    class FakeConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, body=None, headers=None):
            captured["headers"] = headers

        def getresponse(self):
            return _FakeResp(200, _QUALYS_XML)

        def close(self):
            pass

    monkeypatch.setattr(vpi.http.client, "HTTPSConnection", FakeConn)
    vpi.fetch_qualys_detections("vpi-user11")
    expected = "Basic " + base64.b64encode(b"quser:qpass").decode("ascii")
    assert captured["headers"]["Authorization"] == expected


# ── dispatch ──────────────────────────────────────────────────────────────

def test_scan_findings_rejects_unknown_provider():
    with pytest.raises(vpi.VulnPlatformError, match="unknown provider"):
        vpi.scan_findings("vpi-user12", "nessus")


# ── route-level tests ───────────────────────────────────────────────────

def test_tenable_settings_route(client):
    from tests.conftest import login
    login(client, "vpi-route-user1")
    r = client.get("/security/api/settings/tenable-scan")
    assert r.status_code == 200
    r = client.post("/security/api/settings/tenable-scan", json={"access_key": "ak1", "secret_key": "sk1"})
    assert r.status_code == 200
    assert r.get_json()["settings"]["access_key"] == "ak1"


def test_qualys_settings_route(client):
    from tests.conftest import login
    login(client, "vpi-route-user2")
    r = client.get("/security/api/settings/qualys-live-scan")
    assert r.status_code == 200
    r = client.post("/security/api/settings/qualys-live-scan", json={"username": "u1", "password": "p1"})
    assert r.status_code == 200
    assert r.get_json()["settings"]["username"] == "u1"


def test_run_route_rejects_unknown_provider(client):
    from tests.conftest import login
    login(client, "vpi-route-user3")
    r = client.post("/security/api/assessments", json={"name": "Vuln Platform Route Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/vuln-platform/nessus/run", json={})
    assert r.status_code == 400


def test_run_route_tenable_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "vpi-route-user4")
    client.post("/security/api/settings/tenable-scan", json={"access_key": "ak1", "secret_key": "sk1"})

    r = client.post("/security/api/assessments", json={"name": "Vuln Platform Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("vpi-route-user4", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)

    FakeConn = _fake_conn({"cloud.tenable.io": _TENABLE_RESPONSE})
    monkeypatch.setattr(vpi.http.client, "HTTPSConnection", FakeConn)

    r = client.post(f"/security/api/assessments/{aid}/vuln-platform/tenable/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    findings = r.get_json()["findings"]
    assert len(findings) == 2
    assert all(f["evidence_ids"] for f in findings)


def test_run_route_fails_without_credentials(client):
    from tests.conftest import login
    login(client, "vpi-route-user5")
    r = client.post("/security/api/assessments", json={"name": "Vuln Platform Route Test 3"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("vpi-route-user5", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)
    r = client.post(f"/security/api/assessments/{aid}/vuln-platform/tenable/run", json={})
    assert r.status_code == 400
