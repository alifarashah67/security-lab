# -*- coding: utf-8 -*-
"""tests/test_identity_provider_scan.py — v30's live, read-only Google
Workspace / Microsoft 365 identity security posture scan
(orchestra_security/identity_provider_scan.py). HTTP is always
monkeypatched via a FakeConn keyed by host, never a real network call.
JWT signing for the Google path is skipped in most tests by
monkeypatching _google_get_access_token directly -- only the
credential/settings/dispatch logic is exercised at that layer; a
dedicated test confirms the JWT includes the domain-wide-delegation
`sub` claim when cryptography is available."""

import base64
import json

import pytest

from orchestra_security import identity_provider_scan as idp
from orchestra_security import storage


def _mark_evidence_ready(user_id, aid):
    coll = storage.Collection(user_id, "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)

cryptography = pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def _fake_service_account_json():
    """Requires `cryptography` (same convention as test_gcp_scan.py --
    a real throwaway RSA key pair, since load_pem_private_key() must
    parse it for real even though it never actually gets network-
    verified in these mocked tests)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return json.dumps({
        "client_email": "svc@my-project.iam.gserviceaccount.com",
        "private_key": pem,
        "token_uri": "https://oauth2.googleapis.com/token",
    })


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn_router(responses_by_host):
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            self._path = path

        def getresponse(self):
            status, body = responses_by_host[self._host]
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


# ── settings ─────────────────────────────────────────────────────────

def test_default_settings_not_configured():
    s = idp.get_settings("idp-user1")
    assert s["google_configured"] is False
    assert s["m365_configured"] is False


def test_set_google_settings_marks_configured():
    s = idp.set_settings("idp-user2", google_service_account_json_text=_fake_service_account_json(),
                          google_admin_email="admin@example.com")
    assert s["google_configured"] is True
    assert s["google_admin_email"] == "admin@example.com"


def test_set_google_settings_rejects_invalid_json():
    with pytest.raises(idp.IdentityProviderScanError, match="not valid JSON"):
        idp.set_settings("idp-user3", google_service_account_json_text="not json")


def test_set_google_settings_rejects_missing_fields():
    with pytest.raises(idp.IdentityProviderScanError, match="missing required field"):
        idp.set_settings("idp-user4", google_service_account_json_text=json.dumps({"client_email": "x"}))


def test_set_m365_settings_marks_configured():
    s = idp.set_settings("idp-user5", m365_tenant_id="t1", m365_client_id="c1", m365_client_secret="shh")
    assert s["m365_configured"] is True
    assert s["m365_tenant_id"] == "t1"
    assert s["m365_client_id"] == "c1"


def test_m365_client_secret_never_echoed():
    idp.set_settings("idp-user6", m365_tenant_id="t1", m365_client_id="c1", m365_client_secret="shh")
    s = idp.get_settings("idp-user6")
    assert "m365_client_secret" not in s
    assert "shh" not in str(s)


# ── credential errors ────────────────────────────────────────────────

def test_google_scan_raises_when_not_configured():
    with pytest.raises(idp.IdentityProviderScanError, match="no Google Workspace settings"):
        idp.scan_findings("idp-user7-noconfig", "google", "mfa")


def test_m365_scan_raises_when_not_configured():
    with pytest.raises(idp.IdentityProviderScanError, match="no Microsoft 365 settings"):
        idp.scan_findings("idp-user8-noconfig", "m365", "mfa")


def test_unknown_provider_raises():
    idp.set_settings("idp-user9", m365_tenant_id="t", m365_client_id="c", m365_client_secret="s")
    with pytest.raises(idp.IdentityProviderScanError, match="unknown provider"):
        idp.scan_findings("idp-user9", "okta", "mfa")


# ── Google Workspace JWT (domain-wide delegation `sub` claim) ────────

def test_google_jwt_includes_sub_claim_for_domain_wide_delegation(monkeypatch):
    sa = json.loads(_fake_service_account_json())
    captured = {}

    def fake_conn(host, *a, **k):
        class C:
            def request(self, method, path, body=None, headers=None):
                # decode the assertion's claims segment to inspect the sub claim
                form = body.decode("ascii")
                assertion = dict(p.split("=", 1) for p in form.split("&"))["assertion"]
                claims_b64 = assertion.split(".")[1]
                claims_b64 += "=" * (-len(claims_b64) % 4)
                captured["claims"] = json.loads(base64.urlsafe_b64decode(claims_b64))

            def getresponse(self):
                return _FakeResp(200, {"access_token": "tok"})

            def close(self):
                pass
        return C()

    monkeypatch.setattr(idp.http.client, "HTTPSConnection", fake_conn)
    idp._google_get_access_token(sa, "admin@example.com")
    assert captured["claims"]["sub"] == "admin@example.com"
    assert captured["claims"]["scope"] == idp._GOOGLE_DIRECTORY_SCOPE


def test_google_get_access_token_raises_without_cryptography(monkeypatch):
    monkeypatch.setattr(idp, "HAVE_CRYPTOGRAPHY", False)
    sa = json.loads(_fake_service_account_json())
    with pytest.raises(idp.IdentityProviderScanError, match="cryptography"):
        idp._google_get_access_token(sa, "admin@example.com")


# ── Google Workspace findings (token exchange monkeypatched directly) ──

def test_google_2sv_flags_only_unenrolled_admins(monkeypatch):
    idp.set_settings("idp-user10", google_service_account_json_text=_fake_service_account_json(),
                      google_admin_email="admin@example.com")
    monkeypatch.setattr(idp, "_google_get_access_token", lambda sa, email, **kw: "tok")
    users_doc = {"users": [
        {"primaryEmail": "admin1@x.com", "isAdmin": True, "isEnrolledIn2Sv": False},
        {"primaryEmail": "admin2@x.com", "isAdmin": True, "isEnrolledIn2Sv": True},
        {"primaryEmail": "user1@x.com", "isAdmin": False, "isEnrolledIn2Sv": False},
    ]}
    FakeConn = _fake_conn_router({"admin.googleapis.com": (200, users_doc)})
    monkeypatch.setattr(idp.http.client, "HTTPSConnection", FakeConn)
    findings = idp.scan_findings("idp-user10", "google", "mfa")
    assert len(findings) == 1
    assert findings[0]["affected_asset"] == "admin1@x.com"
    assert findings[0]["severity_hint"] == "HIGH"


def test_google_oauth_grants_flags_broad_scope(monkeypatch):
    idp.set_settings("idp-user11", google_service_account_json_text=_fake_service_account_json(),
                      google_admin_email="admin@example.com")
    monkeypatch.setattr(idp, "_google_get_access_token", lambda sa, email, **kw: "tok")

    call_state = {"n": 0}

    class FakeConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, body=None, headers=None):
            self._path = path

        def getresponse(self):
            call_state["n"] += 1
            if call_state["n"] == 1:
                return _FakeResp(200, {"users": [{"primaryEmail": "admin1@x.com", "isAdmin": True,
                                                    "isEnrolledIn2Sv": True}]})
            return _FakeResp(200, {"items": [
                {"clientId": "123", "displayText": "Sketchy App",
                 "scopes": ["https://www.googleapis.com/auth/admin.directory.user"]},
                {"clientId": "456", "displayText": "Narrow App", "scopes": ["email"]},
            ]})

        def close(self):
            pass

    monkeypatch.setattr(idp.http.client, "HTTPSConnection", FakeConn)
    findings = idp.scan_findings("idp-user11", "google", "oauth_grants")
    assert len(findings) == 1
    assert findings[0]["affected_asset"] == "Sketchy App"


def test_google_unknown_check_raises(monkeypatch):
    idp.set_settings("idp-user12", google_service_account_json_text=_fake_service_account_json(),
                      google_admin_email="admin@example.com")
    monkeypatch.setattr(idp, "_google_get_access_token", lambda sa, email, **kw: "tok")
    FakeConn = _fake_conn_router({"admin.googleapis.com": (200, {"users": []})})
    monkeypatch.setattr(idp.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(idp.IdentityProviderScanError, match="unknown check"):
        idp.scan_findings("idp-user12", "google", "not_a_real_check")


# ── Microsoft 365 findings ───────────────────────────────────────────

def test_m365_mfa_flags_unregistered_users_with_correct_severity(monkeypatch):
    idp.set_settings("idp-user13", m365_tenant_id="t", m365_client_id="c", m365_client_secret="s")
    monkeypatch.setattr(idp, "_m365_get_access_token", lambda t, c, s: "tok")
    doc = {"value": [
        {"userPrincipalName": "admin@x.com", "isAdmin": True, "isMfaRegistered": False},
        {"userPrincipalName": "user@x.com", "isAdmin": False, "isMfaRegistered": False},
        {"userPrincipalName": "safe@x.com", "isAdmin": True, "isMfaRegistered": True},
    ]}
    FakeConn = _fake_conn_router({"graph.microsoft.com": (200, doc)})
    monkeypatch.setattr(idp.http.client, "HTTPSConnection", FakeConn)
    findings = idp.scan_findings("idp-user13", "m365", "mfa")
    assert len(findings) == 2
    admin_finding = next(f for f in findings if f["affected_asset"] == "admin@x.com")
    assert admin_finding["severity_hint"] == "HIGH"
    assert admin_finding["category"] == "m365_admin_mfa_not_registered"
    user_finding = next(f for f in findings if f["affected_asset"] == "user@x.com")
    assert user_finding["severity_hint"] == "MEDIUM"
    assert user_finding["category"] == "m365_user_mfa_not_registered"


def test_m365_conditional_access_flags_missing_mfa_policy(monkeypatch):
    idp.set_settings("idp-user14", m365_tenant_id="t", m365_client_id="c", m365_client_secret="s")
    monkeypatch.setattr(idp, "_m365_get_access_token", lambda t, c, s: "tok")
    doc = {"value": [
        {"state": "enabled", "grantControls": {"builtInControls": ["block"]}},
        {"state": "disabled", "grantControls": {"builtInControls": ["mfa"]}},  # disabled -- doesn't count
    ]}
    FakeConn = _fake_conn_router({"graph.microsoft.com": (200, doc)})
    monkeypatch.setattr(idp.http.client, "HTTPSConnection", FakeConn)
    findings = idp.scan_findings("idp-user14", "m365", "conditional_access")
    assert len(findings) == 1
    assert findings[0]["category"] == "m365_no_baseline_mfa_conditional_access_policy"


def test_m365_conditional_access_clean_when_enabled_mfa_policy_exists(monkeypatch):
    idp.set_settings("idp-user15", m365_tenant_id="t", m365_client_id="c", m365_client_secret="s")
    monkeypatch.setattr(idp, "_m365_get_access_token", lambda t, c, s: "tok")
    doc = {"value": [{"state": "enabled", "grantControls": {"builtInControls": ["mfa"]}}]}
    FakeConn = _fake_conn_router({"graph.microsoft.com": (200, doc)})
    monkeypatch.setattr(idp.http.client, "HTTPSConnection", FakeConn)
    findings = idp.scan_findings("idp-user15", "m365", "conditional_access")
    assert findings == []


def test_m365_unknown_check_raises(monkeypatch):
    idp.set_settings("idp-user16", m365_tenant_id="t", m365_client_id="c", m365_client_secret="s")
    monkeypatch.setattr(idp, "_m365_get_access_token", lambda t, c, s: "tok")
    with pytest.raises(idp.IdentityProviderScanError, match="unknown check"):
        idp.scan_findings("idp-user16", "m365", "not_a_real_check")


def test_m365_token_exchange_error_propagates(monkeypatch):
    idp.set_settings("idp-user17", m365_tenant_id="t", m365_client_id="c", m365_client_secret="bad")
    FakeConn = _fake_conn_router({"login.microsoftonline.com": (401, {"error": "invalid_client"})})
    monkeypatch.setattr(idp.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(idp.IdentityProviderScanError, match="401"):
        idp.scan_findings("idp-user17", "m365", "mfa")


# ── route-level tests ───────────────────────────────────────────────

def test_settings_route(client):
    from tests.conftest import login
    login(client, "idp-route-user1")
    r = client.get("/security/api/settings/identity-provider-scan")
    assert r.status_code == 200
    assert r.get_json()["settings"]["google_configured"] is False


def test_run_route_bad_provider(client):
    from tests.conftest import login
    login(client, "idp-route-user2")
    r = client.post("/security/api/assessments", json={"name": "IDP Route Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("idp-route-user2", aid)
    r = client.post(f"/security/api/assessments/{aid}/identity-provider-scan/okta/mfa/run", json={})
    assert r.status_code == 400


def test_run_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "idp-route-user3")
    client.post("/security/api/settings/identity-provider-scan",
                json={"m365_tenant_id": "t", "m365_client_id": "c", "m365_client_secret": "s"})
    r = client.post("/security/api/assessments", json={"name": "IDP Route Findings Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("idp-route-user3", aid)
    monkeypatch.setattr(idp, "_m365_get_access_token", lambda t, c, s: "tok")
    doc = {"value": [{"state": "enabled", "grantControls": {"builtInControls": ["block"]}}]}
    FakeConn = _fake_conn_router({"graph.microsoft.com": (200, doc)})
    monkeypatch.setattr(idp.http.client, "HTTPSConnection", FakeConn)
    r = client.post(f"/security/api/assessments/{aid}/identity-provider-scan/m365/conditional_access/run", json={})
    assert r.status_code == 200
    findings = r.get_json()["findings"]
    assert len(findings) == 1
    assert findings[0]["category"] == "m365_no_baseline_mfa_conditional_access_policy"
