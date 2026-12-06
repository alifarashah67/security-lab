# -*- coding: utf-8 -*-
"""tests/test_dependabot_import.py — v23's read-only GitHub Dependabot
alerts import (orchestra_security/dependabot_import.py), its reuse of
v21's github_code_scanning settings, and its route. Same convention as
test_github_code_scanning.py: the outbound HTTP call is monkeypatched,
never a real network call."""

import json

import pytest

from orchestra_security import (
    dependabot_import, findings as findings_mod, github_code_scanning, storage,
)


def _alert(number=1, package="django", ecosystem="pip", severity="high",
           cve_id="CVE-2024-12345", ghsa_id="GHSA-xxxx-yyyy-zzzz",
           summary="SQL injection in django", manifest_path="requirements.txt",
           patched="4.2.1", state="open"):
    return {
        "number": number,
        "state": state,
        "dependency": {"package": {"ecosystem": ecosystem, "name": package},
                       "manifest_path": manifest_path},
        "security_advisory": {"ghsa_id": ghsa_id, "cve_id": cve_id, "summary": summary,
                               "severity": severity},
        "security_vulnerability": {"severity": severity,
                                    "first_patched_version": {"identifier": patched} if patched else None},
        "html_url": f"https://github.com/acme/webapp/security/dependabot/{number}",
    }


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    def read(self):
        return self._body


def _fake_conn_factory(status, body, capture=None):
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


# ── fetch_alerts() ────────────────────────────────────────────────────

def test_fetch_alerts_requires_repo():
    with pytest.raises(dependabot_import.DependabotImportError, match="repository"):
        dependabot_import.fetch_alerts("ddb-user1")


def test_fetch_alerts_requires_token():
    github_code_scanning.set_settings("ddb-user2", repo="acme/webapp")
    with pytest.raises(dependabot_import.DependabotImportError, match="token"):
        dependabot_import.fetch_alerts("ddb-user2")


def test_fetch_alerts_success(monkeypatch):
    github_code_scanning.set_settings("ddb-user3", repo="acme/webapp", token="ghp_tok")
    capture = {}
    FakeConn = _fake_conn_factory(200, json.dumps([_alert()]).encode(), capture)
    monkeypatch.setattr(dependabot_import.http.client, "HTTPSConnection", FakeConn)
    alerts = dependabot_import.fetch_alerts("ddb-user3")
    assert len(alerts) == 1
    assert capture["method"] == "GET"
    assert capture["path"] == "/repos/acme/webapp/dependabot/alerts?state=open&per_page=100"
    assert capture["headers"]["Authorization"] == "Bearer ghp_tok"


def test_fetch_alerts_raises_on_non_200(monkeypatch):
    github_code_scanning.set_settings("ddb-user4", repo="acme/webapp", token="ghp_tok")
    FakeConn = _fake_conn_factory(403, b'{"message": "Resource not accessible"}')
    monkeypatch.setattr(dependabot_import.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(dependabot_import.DependabotImportError):
        dependabot_import.fetch_alerts("ddb-user4")


def test_fetch_alerts_raises_on_unreachable(monkeypatch):
    github_code_scanning.set_settings("ddb-user5", repo="acme/webapp", token="ghp_tok")

    class BoomConn:
        def __init__(self, *a, **k):
            pass

        def request(self, *a, **k):
            raise OSError("no route to host")

        def close(self):
            pass

    monkeypatch.setattr(dependabot_import.http.client, "HTTPSConnection", BoomConn)
    with pytest.raises(dependabot_import.DependabotImportError):
        dependabot_import.fetch_alerts("ddb-user5")


# ── parse_alerts() ────────────────────────────────────────────────────

def test_parse_alerts_maps_severity():
    findings = dependabot_import.parse_alerts([_alert(severity="critical")])
    assert findings[0]["severity_hint"] == "CRITICAL"


def test_parse_alerts_includes_cve_id_for_auto_link():
    findings = dependabot_import.parse_alerts([_alert(cve_id="CVE-2024-99999")])
    assert findings[0]["cve_id"] == "CVE-2024-99999"


def test_parse_alerts_affected_asset_includes_ecosystem():
    findings = dependabot_import.parse_alerts([_alert(package="lodash", ecosystem="npm")])
    assert findings[0]["affected_asset"] == "npm:lodash"


def test_parse_alerts_no_patched_version_says_so():
    findings = dependabot_import.parse_alerts([_alert(patched=None)])
    assert "No patched version" in findings[0]["remediation_recommendation"]


def test_parse_alerts_unrecognized_severity_defaults_to_medium():
    findings = dependabot_import.parse_alerts([_alert(severity="unknown-thing")])
    assert findings[0]["severity_hint"] == "MEDIUM"


def test_parse_alerts_category_is_dependabot_alert():
    findings = dependabot_import.parse_alerts([_alert()])
    assert findings[0]["category"] == "dependabot_alert"


# ── route-level tests ──────────────────────────────────────────────────

def test_route_success(client, monkeypatch):
    from tests.conftest import login
    login(client, "ddb-route-user1")
    client.post("/security/api/settings/github-code-scanning",
                json={"repo": "acme/webapp", "token": "ghp_x"})
    r = client.post("/security/api/assessments", json={"name": "Dependabot Route Test"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("ddb-route-user1", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)

    FakeConn = _fake_conn_factory(200, json.dumps([_alert(number=1), _alert(number=2, package="requests")]).encode())
    monkeypatch.setattr(dependabot_import.http.client, "HTTPSConnection", FakeConn)

    r = client.post(f"/security/api/assessments/{aid}/dependabot-import/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    findings = r.get_json()["findings"]
    assert len(findings) == 2
    assert all(f["category"] == "dependabot_alert" for f in findings)
    assert all(f["evidence_ids"] for f in findings)
    # CVE auto-link should have run for at least one finding
    assert any(f.get("cve_id") for f in findings)


def test_route_fails_without_settings(client):
    from tests.conftest import login
    login(client, "ddb-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Dependabot Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("ddb-route-user2", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)
    r = client.post(f"/security/api/assessments/{aid}/dependabot-import/run", json={})
    assert r.status_code == 400
