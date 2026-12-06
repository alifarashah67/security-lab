# -*- coding: utf-8 -*-
"""tests/test_vuln_feed_import.py — v31's unified vulnerability feed
ingestion (orchestra_security/vuln_feed_import.py): the new Snyk v1
Aggregated Issues pull, and the 'dependabot' provider's pass-through to
v23's EXISTING, unmodified dependabot_import.py. Same FakeConn-
monkeypatching convention as test_vuln_platform_import.py -- never a
real network call."""

import json

import pytest

from orchestra_security import (
    dependabot_import, github_code_scanning, storage, vuln_feed_import as vfi,
)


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

        def request(self, method, path, body=None, headers=None):
            if capture is not None:
                capture["method"] = method
                capture["path"] = path
                capture["headers"] = headers

        def getresponse(self):
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


_SNYK_ISSUES = {"issues": [
    {"id": "issue-1", "pkgName": "lodash", "pkgVersions": ["4.17.15"],
     "issueData": {"id": "SNYK-JS-LODASH-1", "title": "Prototype Pollution", "severity": "high",
                   "isUpgradable": True, "identifiers": {"CVE": ["CVE-2020-8203"]}},
     "isPatched": False},
    {"id": "issue-2", "pkgName": "left-pad", "pkgVersions": ["1.0.0"],
     "issueData": {"id": "SNYK-JS-LEFTPAD-2", "title": "Weird bug", "severity": "low",
                   "isUpgradable": False, "identifiers": {}},
     "isPatched": False},
]}


# ── Snyk settings ────────────────────────────────────────────────────

def test_snyk_default_settings():
    s = vfi.get_snyk_settings("vfi-user1")
    assert s == {"org_id": "", "project_id": "", "token_configured": False}


def test_snyk_settings_never_echo_token():
    vfi.set_snyk_settings("vfi-user2", org_id="org1", project_id="proj1", api_token="shh-token")
    s = vfi.get_snyk_settings("vfi-user2")
    assert s["org_id"] == "org1"
    assert s["project_id"] == "proj1"
    assert s["token_configured"] is True
    assert "shh-token" not in json.dumps(s)


def test_snyk_requires_credentials():
    with pytest.raises(vfi.VulnFeedImportError, match="missing Snyk settings"):
        vfi.fetch_snyk_issues("vfi-user3")


# ── Snyk live pull ───────────────────────────────────────────────────

def test_fetch_snyk_issues(monkeypatch):
    vfi.set_snyk_settings("vfi-user4", org_id="org1", project_id="proj1", api_token="tok")
    monkeypatch.setattr(vfi.http.client, "HTTPSConnection", _fake_conn(200, _SNYK_ISSUES))
    issues = vfi.fetch_snyk_issues("vfi-user4")
    assert len(issues) == 2


def test_snyk_scan_findings_shaping(monkeypatch):
    vfi.set_snyk_settings("vfi-user5", org_id="org1", project_id="proj1", api_token="tok")
    monkeypatch.setattr(vfi.http.client, "HTTPSConnection", _fake_conn(200, _SNYK_ISSUES))
    raw = vfi.scan_findings("vfi-user5", "snyk")
    assert len(raw) == 2
    high = next(f for f in raw if "lodash" in f["title"])
    assert high["category"] == "snyk_vulnerability"
    assert high["severity_hint"] == "HIGH"
    assert high["cve_id"] == "CVE-2020-8203"
    assert "Upgrade lodash" in high["remediation_recommendation"]
    low = next(f for f in raw if "left-pad" in f["title"])
    assert low["cve_id"] is None
    assert "No upgrade path" in low["remediation_recommendation"]


def test_snyk_auth_header_shape(monkeypatch):
    vfi.set_snyk_settings("vfi-user6", org_id="org1", project_id="proj1", api_token="mytoken")
    captured = {}
    monkeypatch.setattr(vfi.http.client, "HTTPSConnection", _fake_conn(200, _SNYK_ISSUES, capture=captured))
    vfi.fetch_snyk_issues("vfi-user6")
    assert captured["headers"]["Authorization"] == "token mytoken"
    assert "org1" in captured["path"] and "proj1" in captured["path"]


def test_snyk_error_on_non_200(monkeypatch):
    vfi.set_snyk_settings("vfi-user7", org_id="org1", project_id="proj1", api_token="tok")
    monkeypatch.setattr(vfi.http.client, "HTTPSConnection", _fake_conn(401, b"unauthorized"))
    with pytest.raises(vfi.VulnFeedImportError):
        vfi.fetch_snyk_issues("vfi-user7")


# ── dependabot pass-through (delegates to EXISTING dependabot_import.py) ──

def test_dependabot_provider_delegates_unmodified(monkeypatch):
    github_code_scanning.set_settings("vfi-user8", repo="acme/webapp", token="ghp_abc")
    alert = {
        "number": 1, "state": "open",
        "dependency": {"package": {"ecosystem": "pip", "name": "django"}, "manifest_path": "requirements.txt"},
        "security_advisory": {"ghsa_id": "GHSA-xxxx", "cve_id": "CVE-2024-1", "summary": "SQLi", "severity": "high"},
        "security_vulnerability": {"severity": "high", "first_patched_version": {"identifier": "4.2.1"}},
        "html_url": "https://github.com/acme/webapp/security/dependabot/1",
    }
    monkeypatch.setattr(dependabot_import.http.client, "HTTPSConnection", _fake_conn(200, [alert]))
    raw = vfi.scan_findings("vfi-user8", "dependabot")
    assert len(raw) == 1
    assert raw[0]["category"] == "dependabot_alert"


def test_dependabot_provider_propagates_its_own_error():
    with pytest.raises(dependabot_import.DependabotImportError):
        vfi.scan_findings("vfi-user9", "dependabot")


# ── dispatch ─────────────────────────────────────────────────────────

def test_scan_findings_rejects_unknown_provider():
    with pytest.raises(vfi.VulnFeedImportError, match="unknown provider"):
        vfi.scan_findings("vfi-user10", "whitesource")


# ── route-level tests ────────────────────────────────────────────────

def test_snyk_settings_route(client):
    from tests.conftest import login
    login(client, "vfi-route-user1")
    r = client.get("/security/api/settings/snyk-import")
    assert r.status_code == 200
    r = client.post("/security/api/settings/snyk-import",
                     json={"org_id": "org1", "project_id": "proj1", "api_token": "tok"})
    assert r.status_code == 200
    settings = r.get_json()["settings"]
    assert settings["org_id"] == "org1"
    assert settings["token_configured"] is True


def test_run_route_rejects_unknown_provider(client):
    from tests.conftest import login
    login(client, "vfi-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Vuln Feed Route Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/vuln-feed/whitesource/run", json={})
    assert r.status_code == 400


def test_run_route_snyk_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "vfi-route-user3")
    client.post("/security/api/settings/snyk-import",
                json={"org_id": "org1", "project_id": "proj1", "api_token": "tok"})
    r = client.post("/security/api/assessments", json={"name": "Vuln Feed Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("vfi-route-user3", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)

    monkeypatch.setattr(vfi.http.client, "HTTPSConnection", _fake_conn(200, _SNYK_ISSUES))
    r = client.post(f"/security/api/assessments/{aid}/vuln-feed/snyk/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    findings = r.get_json()["findings"]
    assert len(findings) == 2
    assert all(f["evidence_ids"] for f in findings)


def test_run_route_fails_without_credentials(client):
    from tests.conftest import login
    login(client, "vfi-route-user4")
    r = client.post("/security/api/assessments", json={"name": "Vuln Feed Route Test 3"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("vfi-route-user4", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)
    r = client.post(f"/security/api/assessments/{aid}/vuln-feed/snyk/run", json={})
    assert r.status_code == 400
