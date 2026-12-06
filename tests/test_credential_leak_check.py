# -*- coding: utf-8 -*-
"""tests/test_credential_leak_check.py — v27's live employee
credential-leak monitoring via HaveIBeenPwned
(orchestra_security/credential_leak_check.py): settings, the 404-is-
clean / 429-is-rate-limited / 200-is-breached response handling,
severity classification (Passwords data class -> HIGH), and route-level
behavior. HTTP is always monkeypatched via a FakeConn, never a real
network call. time.sleep() between lookups is also monkeypatched to a
no-op so these tests run instantly rather than respecting the real
rate-limit delay."""

import json

import pytest

from orchestra_security import credential_leak_check, storage


def _mark_evidence_ready(user_id, aid):
    coll = storage.Collection(user_id, "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)


@pytest.fixture(autouse=True)
def _no_real_sleep(monkeypatch):
    monkeypatch.setattr(credential_leak_check.time, "sleep", lambda *_a, **_k: None)


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn_by_email(responses_by_email):
    """responses_by_email: {email: (status, body)} -- routes based on
    the email in the request path."""
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, headers=None):
            self._path = path
            self._headers = headers or {}

        def getresponse(self):
            for email, (status, body) in responses_by_email.items():
                if email in self._path:
                    return _FakeResp(status, body)
            return _FakeResp(500, b"unexpected email in request")

        def close(self):
            pass

    return FakeConn


_BREACH_WITH_PASSWORD = [{"Name": "AdobeBreach", "BreachDate": "2013-10-04",
                           "DataClasses": ["Email addresses", "Passwords"]}]
_BREACH_NO_PASSWORD = [{"Name": "NewsletterLeak", "BreachDate": "2020-01-01",
                         "DataClasses": ["Email addresses"]}]


def _set_creds(user_id, emails):
    credential_leak_check.set_settings(user_id, api_key="hibp-key-123", employee_emails=emails)


# ── settings ─────────────────────────────────────────────────────────

def test_default_settings():
    assert credential_leak_check.get_settings("hibp-user1") == {
        "api_key_configured": False, "employee_emails": [],
    }


def test_set_settings_dedupes_and_lowercases_emails():
    s = credential_leak_check.set_settings("hibp-user2", api_key="k",
                                            employee_emails=["Alice@Example.com", "bob@example.com", "alice@example.com"])
    assert s["employee_emails"] == ["alice@example.com", "bob@example.com"]


def test_missing_api_key_raises():
    credential_leak_check.set_settings("hibp-user3", employee_emails=["a@example.com"])
    with pytest.raises(credential_leak_check.CredentialLeakCheckError, match="no HaveIBeenPwned API key"):
        credential_leak_check.scan_findings("hibp-user3")


def test_missing_emails_raises():
    credential_leak_check.set_settings("hibp-user4", api_key="k")
    with pytest.raises(credential_leak_check.CredentialLeakCheckError, match="no employee_emails"):
        credential_leak_check.scan_findings("hibp-user4")


# ── scan_findings() ──────────────────────────────────────────────────

def test_404_is_clean_no_finding(monkeypatch):
    _set_creds("hibp-user5", ["clean@example.com"])
    monkeypatch.setattr(credential_leak_check.http.client, "HTTPSConnection",
                         _fake_conn_by_email({"clean%40example.com": (404, b"")}))
    findings = credential_leak_check.scan_findings("hibp-user5")
    assert findings == []


def test_breach_with_passwords_is_high_severity(monkeypatch):
    _set_creds("hibp-user6", ["breached@example.com"])
    monkeypatch.setattr(credential_leak_check.http.client, "HTTPSConnection",
                         _fake_conn_by_email({"breached%40example.com": (200, _BREACH_WITH_PASSWORD)}))
    findings = credential_leak_check.scan_findings("hibp-user6")
    assert len(findings) == 1
    assert findings[0]["severity_hint"] == "HIGH"
    assert findings[0]["category"] == "hibp_breached_credential"
    assert "AdobeBreach" in findings[0]["title"]


def test_breach_without_passwords_is_medium_severity(monkeypatch):
    _set_creds("hibp-user7", ["nopass@example.com"])
    monkeypatch.setattr(credential_leak_check.http.client, "HTTPSConnection",
                         _fake_conn_by_email({"nopass%40example.com": (200, _BREACH_NO_PASSWORD)}))
    findings = credential_leak_check.scan_findings("hibp-user7")
    assert findings[0]["severity_hint"] == "MEDIUM"


def test_429_raises_rate_limit_error(monkeypatch):
    _set_creds("hibp-user8", ["throttled@example.com"])
    monkeypatch.setattr(credential_leak_check.http.client, "HTTPSConnection",
                         _fake_conn_by_email({"throttled%40example.com": (429, b"")}))
    with pytest.raises(credential_leak_check.CredentialLeakCheckError, match="rate-limited"):
        credential_leak_check.scan_findings("hibp-user8")


def test_multiple_emails_mixed_results(monkeypatch):
    _set_creds("hibp-user9", ["clean@example.com", "breached@example.com"])
    monkeypatch.setattr(credential_leak_check.http.client, "HTTPSConnection",
                         _fake_conn_by_email({
                             "clean%40example.com": (404, b""),
                             "breached%40example.com": (200, _BREACH_WITH_PASSWORD),
                         }))
    findings = credential_leak_check.scan_findings("hibp-user9")
    assert len(findings) == 1
    assert findings[0]["affected_asset"] == "breached@example.com"


def test_user_agent_header_sent(monkeypatch):
    _set_creds("hibp-user10", ["x@example.com"])
    captured = {}

    class FakeConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, headers=None):
            captured["headers"] = headers

        def getresponse(self):
            return _FakeResp(404, b"")

        def close(self):
            pass

    monkeypatch.setattr(credential_leak_check.http.client, "HTTPSConnection", FakeConn)
    credential_leak_check.scan_findings("hibp-user10")
    assert "User-Agent" in captured["headers"]
    assert "hibp-api-key" in captured["headers"]


# ── route-level tests ───────────────────────────────────────────────────

def test_settings_route(client):
    from tests.conftest import login
    login(client, "hibp-route-user1")
    r = client.get("/security/api/settings/credential-leak-check")
    assert r.status_code == 200
    assert r.get_json()["settings"]["employee_emails"] == []


def test_run_route_surfaces_credential_error(client):
    from tests.conftest import login
    login(client, "hibp-route-user2")
    r = client.post("/security/api/assessments", json={"name": "HIBP Route Creds Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("hibp-route-user2", aid)
    r = client.post(f"/security/api/assessments/{aid}/credential-leak-check/run", json={})
    assert r.status_code == 400


def test_run_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "hibp-route-user3")
    _set_creds("hibp-route-user3", ["breached@example.com"])
    r = client.post("/security/api/assessments", json={"name": "HIBP Route Findings Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("hibp-route-user3", aid)
    monkeypatch.setattr(credential_leak_check.http.client, "HTTPSConnection",
                         _fake_conn_by_email({"breached%40example.com": (200, _BREACH_WITH_PASSWORD)}))
    r = client.post(f"/security/api/assessments/{aid}/credential-leak-check/run", json={})
    assert r.status_code == 200
    findings = r.get_json()["findings"]
    assert len(findings) == 1
    assert findings[0]["category"] == "hibp_breached_credential"
