# -*- coding: utf-8 -*-
"""tests/test_thirdparty_app_audit.py — v37's third-party OAuth app audit
(orchestra_security/thirdparty_app_audit.py), plus the v30 fix it came with
(identity_provider_scan's OAuth check no longer returns a false clean result
when no grants are readable). Google/Graph are faked -- never a real call."""

import pytest

from orchestra_security import compliance, identity_provider_scan as idp, storage, thirdparty_app_audit as tpa

GMAIL_FULL = "https://mail.google.com/"
DRIVE_RO = "https://www.googleapis.com/auth/drive.readonly"
ADMIN_SDK = "https://www.googleapis.com/auth/admin.directory.user"
PROFILE = "https://www.googleapis.com/auth/userinfo.email"


def _users():
    return [{"primaryEmail": "boss@acme.com", "isAdmin": True}, {"primaryEmail": "a@acme.com"},
            {"primaryEmail": "b@acme.com"}]


def test_scope_scoring():
    assert tpa.score_scopes([PROFILE], tpa._GOOGLE_RISK) == (None, [])
    assert tpa.score_scopes([DRIVE_RO], tpa._GOOGLE_RISK)[0] == 0
    assert tpa.score_scopes([DRIVE_RO, GMAIL_FULL], tpa._GOOGLE_RISK)[0] == 1
    assert tpa.score_scopes(["Directory.ReadWrite.All"], tpa._M365_RISK)[0] == 2
    assert tpa.score_scopes(["Mail.Read"], tpa._M365_RISK)[0] == 0


def test_google_aggregates_per_app_across_all_users_and_bumps_for_admins():
    tokens = {
        "a@acme.com": [{"clientId": "c1", "displayText": "MailHelper", "scopes": [GMAIL_FULL]},
                       {"clientId": "c2", "displayText": "Calendly", "scopes": [PROFILE]}],
        "b@acme.com": [{"clientId": "c1", "displayText": "MailHelper", "scopes": [GMAIL_FULL]}],
        "boss@acme.com": [{"clientId": "c3", "displayText": "DriveSync", "scopes": [DRIVE_RO]}],
    }
    findings, inventory = tpa.audit_google(_users(), tokens, trusted=[])
    by = {f["affected_asset"]: f for f in findings}
    assert set(by) == {"MailHelper", "DriveSync"}                         # profile-only app: inventory only
    assert by["MailHelper"]["severity_hint"] == "HIGH" and "2 user(s)" in by["MailHelper"]["deterministic_reasoning"]
    assert by["DriveSync"]["severity_hint"] == "HIGH"                       # MEDIUM tier + granted by an admin
    assert {i["app"]: i["users"] for i in inventory} == {"MailHelper": 2, "Calendly": 1, "DriveSync": 1}


def test_google_trusted_app_gets_no_finding():
    tokens = {"a@acme.com": [{"clientId": "c1", "displayText": "MailHelper", "scopes": [GMAIL_FULL]}]}
    findings, inventory = tpa.audit_google(_users(), tokens, trusted=["mailhelper"])
    assert findings == [] and inventory[0]["trusted"] is True


def test_google_scan_uses_security_scope_and_errors_when_nothing_readable(monkeypatch):
    monkeypatch.setattr(idp, "_google_credentials", lambda uid: ({"client_email": "x"}, "admin@acme.com"))
    scopes = []
    monkeypatch.setattr(idp, "_google_get_access_token", lambda sa, email, scope=None: scopes.append(scope) or "tok")
    monkeypatch.setattr(idp, "_google_list_users", lambda tok: _users())
    def get(path, tok):
        raise idp.IdentityProviderScanError("Google Admin SDK returned HTTP 403 from tokens")
    monkeypatch.setattr(idp, "_google_get", get)
    with pytest.raises(tpa.ThirdPartyAppAuditError, match="admin.directory.user.security"):
        tpa.scan_findings("tpa-g1", "google")
    assert "admin.directory.user.security" in scopes[0]


def test_google_scan_end_to_end(monkeypatch):
    monkeypatch.setattr(idp, "_google_credentials", lambda uid: ({"client_email": "x"}, "admin@acme.com"))
    monkeypatch.setattr(idp, "_google_get_access_token", lambda sa, email, scope=None: "tok")
    monkeypatch.setattr(idp, "_google_list_users", lambda tok: _users())
    monkeypatch.setattr(idp, "_google_get", lambda path, tok: {"items": [
        {"clientId": "c9", "displayText": "AdminTool", "scopes": [ADMIN_SDK]}] if "boss" in path else []})
    findings, summary = tpa.scan_findings("tpa-g2", "google")
    assert [(f["affected_asset"], f["severity_hint"]) for f in findings] == [("AdminTool", "CRITICAL")]
    assert summary["users_checked"] == 3


# ── Microsoft 365 ────────────────────────────────────────────────────────

TENANT = "11111111-1111-1111-1111-111111111111"
ROLES = {"r-mailrw": "Mail.ReadWrite", "r-dirrw": "Directory.ReadWrite.All"}


def _sps():
    return {
        "sp-thirdparty": {"appId": "app-1", "displayName": "MailOps", "appOwnerOrganizationId": "99999999-0000-0000-0000-000000000000",
                          "verifiedPublisher": {"displayName": "MailOps Inc"}},
        "sp-unverified": {"appId": "app-2", "displayName": "FreeConverter", "appOwnerOrganizationId": "88888888-0000-0000-0000-000000000000",
                          "verifiedPublisher": {}, "publisherName": "someone"},
        "sp-own": {"appId": "app-3", "displayName": "Our Internal App", "appOwnerOrganizationId": TENANT},
        "sp-ms": {"appId": "app-4", "displayName": "Microsoft Teams", "appOwnerOrganizationId": tpa.MICROSOFT_TENANT},
    }


def test_m365_tenant_wide_and_application_permissions():
    grants = [{"clientId": "sp-thirdparty", "consentType": "AllPrincipals", "scope": "Mail.ReadWrite offline_access"},
              {"clientId": "sp-own", "consentType": "AllPrincipals", "scope": "Directory.ReadWrite.All"},
              {"clientId": "sp-ms", "consentType": "AllPrincipals", "scope": "Mail.ReadWrite"}]
    assignments = [{"principalId": "sp-unverified", "appRoleId": "r-dirrw"}]
    findings, inventory = tpa.audit_m365(TENANT, grants, _sps(), assignments, ROLES, trusted=[])
    by = {f["affected_asset"]: f for f in findings}
    assert set(by) == {"MailOps", "FreeConverter"}            # own and Microsoft apps never "third-party"
    assert by["MailOps"]["category"] == "thirdparty_app_tenant_wide_consent" and by["MailOps"]["severity_hint"] == "HIGH"
    assert by["FreeConverter"]["severity_hint"] == "CRITICAL" and "NOT verified" in by["FreeConverter"]["deterministic_reasoning"]
    assert "APPLICATION permissions Directory.ReadWrite.All" in by["FreeConverter"]["deterministic_reasoning"]


def test_m365_individual_consent_unverified_bumped():
    grants = [{"clientId": "sp-unverified", "consentType": "Principal", "principalId": f"u{i}", "scope": "Mail.Read"}
              for i in range(3)]
    findings, _ = tpa.audit_m365(TENANT, grants, _sps(), [], ROLES, trusted=[])
    assert [(f["category"], f["severity_hint"]) for f in findings] == [("thirdparty_app_risky_access", "HIGH")]
    assert "by 3 user(s)" in findings[0]["deterministic_reasoning"]


def test_m365_scan_pages_and_never_leaves_graph(monkeypatch):
    monkeypatch.setattr(idp, "_m365_credentials", lambda uid: (TENANT, "c", "s"))
    monkeypatch.setattr(idp, "_m365_get_access_token", lambda *a: "tok")
    calls = []
    def get(path, tok):
        calls.append(path)
        if path.startswith("/v1.0/oauth2PermissionGrants"):
            return {"value": [{"clientId": "sp-thirdparty", "consentType": "AllPrincipals", "scope": "Mail.Send"}],
                    "@odata.nextLink": "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$skiptoken=2"} \
                if "skiptoken" not in path else {"value": [], "@odata.nextLink": "https://evil.example/next"}
        if "appId=" in path:
            return {"id": "graph-sp", "appRoles": [{"id": "r-mailrw", "value": "Mail.ReadWrite"}]}
        if path.startswith("/v1.0/servicePrincipals/graph-sp/appRoleAssignedTo"):
            return {"value": []}
        if path.startswith("/v1.0/servicePrincipals/sp-thirdparty"):
            return _sps()["sp-thirdparty"]
        raise AssertionError(path)
    monkeypatch.setattr(idp, "_m365_get", get)
    findings, summary = tpa.scan_findings("tpa-m1", "m365")
    assert [f["affected_asset"] for f in findings] == ["MailOps"]
    assert not any("evil" in c for c in calls) and summary["grants"] == 1


# ── v30 fix: no false clean result ───────────────────────────────────────

def test_v30_oauth_check_no_longer_silently_clean(monkeypatch):
    monkeypatch.setattr(idp, "_google_credentials", lambda uid: ({"client_email": "x"}, "admin@acme.com"))
    seen = []
    monkeypatch.setattr(idp, "_google_get_access_token", lambda sa, email, scope=None: seen.append(scope) or "tok")
    monkeypatch.setattr(idp, "_google_list_users", lambda tok: _users())
    def get(path, tok):
        raise idp.IdentityProviderScanError("HTTP 403 insufficient scopes")
    monkeypatch.setattr(idp, "_google_get", get)
    with pytest.raises(idp.IdentityProviderScanError, match="admin.directory.user.security"):
        idp._google_findings("idp-fix", "oauth_grants")
    assert "admin.directory.user.security" in (seen[0] or "")
    mfa = idp._google_findings("idp-fix", "mfa")
    assert seen[-1] is None                      # the MFA check's token scope is unchanged
    assert [f["affected_asset"] for f in mfa] == ["boss@acme.com"]   # and it still works (admin without 2SV)


@pytest.mark.parametrize("cat", ["thirdparty_app_risky_access", "thirdparty_app_tenant_wide_consent"])
def test_categories_mapped(cat):
    assert compliance.map_finding_category(cat) == ("A01", "CIS-4", "AC-3", "A.5.15", "prefix_fallback")


def test_settings_and_route(client, monkeypatch):
    from tests.conftest import login
    login(client, "tpa-route")
    r = client.post("/security/api/settings/thirdparty-apps", json={"trusted_apps": "Slack, Zoom"})
    assert r.get_json()["settings"]["trusted_apps"] == ["Slack", "Zoom"]
    aid = client.post("/security/api/assessments", json={"name": "Apps"}).get_json()["assessment"]["id"]
    coll = storage.Collection("tpa-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    assert client.post(f"/security/api/assessments/{aid}/thirdparty-apps/m365/run", json={}).status_code == 400  # not configured
    monkeypatch.setattr(tpa, "scan_findings", lambda uid, p: ([{"title": "t", "category": "thirdparty_app_risky_access",
        "severity_hint": "HIGH", "affected_asset": "X", "endpoint": "e", "deterministic_reasoning": "r"}], {}))
    r = client.post(f"/security/api/assessments/{aid}/thirdparty-apps/google/run", json={})
    assert r.status_code == 200 and len(r.get_json()["findings"]) == 1
