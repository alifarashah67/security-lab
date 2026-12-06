# -*- coding: utf-8 -*-
"""tests/test_mail_forwarding_audit.py — v39's mailbox forwarding-rule abuse
detection. Google (Admin SDK + Gmail API) and Microsoft Graph are faked at
identity_provider_scan's helpers / the module's Gmail GET -- never a real call."""

import pytest

from orchestra_security import compliance, identity_provider_scan as idp, mail_forwarding_audit as mfa, storage

INTERNAL = ["corp.com"]


def test_settings_validation():
    assert mfa.get_settings("mfa-s") == {"allowed_forward_domains": []}
    assert mfa.set_settings("mfa-s", allowed_forward_domains="@Partner.com, sub.vendor.io")["allowed_forward_domains"] == \
        ["partner.com", "sub.vendor.io"]
    with pytest.raises(mfa.MailForwardingAuditError):
        mfa.set_settings("mfa-s", allowed_forward_domains="not a domain!")


def test_internal_matching_includes_subdomains():
    assert mfa._is_internal("a@corp.com", INTERNAL) and mfa._is_internal("a@eu.corp.com", INTERNAL)
    assert not mfa._is_internal("a@corp.com.evil.io", INTERNAL) and not mfa._is_internal("a@notcorp.com", INTERNAL)


@pytest.mark.parametrize("disp,sev", [("leaveInInbox", "HIGH"), ("trash", "CRITICAL"), ("markRead", "CRITICAL")])
def test_gmail_external_auto_forward(disp, sev):
    f = mfa.evaluate_gmail("u@corp.com", {"enabled": True, "emailAddress": "drop@gmail.com", "disposition": disp}, [], INTERNAL)
    assert [(x["category"], x["severity_hint"]) for x in f] == [("mailfwd_external_auto_forward", sev)]


def test_gmail_internal_or_disabled_forward_is_fine():
    assert mfa.evaluate_gmail("u@corp.com", {"enabled": True, "emailAddress": "boss@corp.com"}, [], INTERNAL) == []
    assert mfa.evaluate_gmail("u@corp.com", {"enabled": False, "emailAddress": "x@gmail.com"}, [], INTERNAL) == []


def test_gmail_filters_forward_and_hide():
    filters = [{"id": "f1", "criteria": {"subject": "invoice"}, "action": {"forward": "acct@proton.me"}},
               {"id": "f2", "criteria": {"query": "password reset OR security alert"}, "action": {"removeLabelIds": ["INBOX", "UNREAD"]}},
               {"id": "f3", "criteria": {"from": "newsletter@shop.com"}, "action": {"removeLabelIds": ["INBOX"]}},
               {"id": "f4", "criteria": {"from": "x@corp.com"}, "action": {"forward": "team@corp.com"}}]
    f = mfa.evaluate_gmail("u@corp.com", {"enabled": False}, filters, INTERNAL)
    assert sorted((x["category"], x["endpoint"]) for x in f) == [("mailfwd_external_forward_rule", "acct@proton.me"),
                                                                 ("mailfwd_hiding_rule", "f2")]


def _r(name, conditions=None, **actions):
    return {"id": name, "displayName": name, "isEnabled": True, "conditions": conditions or {}, "actions": actions}


def _to(*addrs):
    return [{"emailAddress": {"address": a}} for a in addrs]


def test_outlook_rules():
    rules = [_r("fwd all", forwardTo=_to("me@gmail.com"), delete=True),
             _r("redir", {"subjectContains": ["Payment"]}, redirectTo=_to("x@corp.com", "y@evil.io")),
             _r("hide", {"bodyOrSubjectContains": ["wire transfer", "bank details"]}, moveToFolder="AAMk", markAsRead=True),
             _r("tidy", {"senderContains": ["newsletter"]}, delete=True),
             _r("internal", forwardAsAttachmentTo=_to("boss@corp.com")),
             {**_r("off", forwardTo=_to("z@gmail.com")), "isEnabled": False}]
    f = mfa.evaluate_outlook("u@corp.com", rules, INTERNAL)
    got = sorted((x["category"], x["title"].split("'")[1]) for x in f)
    assert got == [("mailfwd_external_forward_rule", "fwd all"), ("mailfwd_external_forward_rule", "redir"),
                   ("mailfwd_hiding_rule", "hide")]
    fwd = next(x for x in f if "fwd all" in x["title"])
    assert "then deletes it" in fwd["deterministic_reasoning"]
    assert "x@corp.com" not in next(x for x in f if "redir" in x["title"])["endpoint"]


def test_google_run_impersonates_each_user_and_uses_gmail_scope(monkeypatch):
    monkeypatch.setattr(idp, "_google_credentials", lambda u: ({"client_email": "sa"}, "admin@corp.com"))
    tokens = []
    monkeypatch.setattr(idp, "_google_get_access_token", lambda sa, sub, scope=None: tokens.append((sub, scope)) or f"tok:{sub}")
    monkeypatch.setattr(idp, "_google_list_users", lambda t: [{"primaryEmail": "a@corp.com"}, {"primaryEmail": "b@corp.com"},
                                                            {"primaryEmail": "gone@corp.com", "suspended": True}])

    def gmail(path, tok):
        if tok == "tok:b@corp.com":
            raise mfa.MailForwardingAuditError("Gmail API returned HTTP 403")
        return {"enabled": True, "emailAddress": "out@gmail.com"} if path.endswith("autoForwarding") else {"filter": []}
    monkeypatch.setattr(mfa, "_gmail_get", gmail)
    f, s = mfa.scan_findings("mfa-g", "google")
    assert tokens[0] == ("admin@corp.com", None) and ("a@corp.com", mfa.GMAIL_SCOPE) in tokens
    assert [x["affected_asset"] for x in f] == ["mailbox:a@corp.com"]
    assert s["mailboxes"] == 2 and s["mailboxes_read"] == 1 and len(s["errors"]) == 1


def test_google_no_mailbox_readable_is_an_error_not_clean(monkeypatch):
    monkeypatch.setattr(idp, "_google_credentials", lambda u: ({"client_email": "sa"}, "admin@corp.com"))
    monkeypatch.setattr(idp, "_google_get_access_token", lambda sa, sub, scope=None: "tok")
    monkeypatch.setattr(idp, "_google_list_users", lambda t: [{"primaryEmail": "a@corp.com"}])

    def denied(path, tok):
        raise mfa.MailForwardingAuditError("HTTP 403")
    monkeypatch.setattr(mfa, "_gmail_get", denied)
    with pytest.raises(mfa.MailForwardingAuditError, match="gmail.settings.basic"):
        mfa.scan_findings("mfa-g2", "google")


def _fake_graph(monkeypatch, rules_by_user, domains=("corp.com",), fail=None):
    monkeypatch.setattr(idp, "_m365_credentials", lambda u: ("t", "c", "s"))
    monkeypatch.setattr(idp, "_m365_get_access_token", lambda *a: "tok")
    calls = []

    def get(path, token):
        calls.append(path)
        if path == "/v1.0/domains":
            return {"value": [{"id": d, "isVerified": True} for d in domains]}
        if path.startswith("/v1.0/users?"):
            return {"value": [{"id": u, "userPrincipalName": f"{u}@corp.com"} for u in rules_by_user]
                    + [{"id": "disabled", "userPrincipalName": "d@corp.com", "accountEnabled": False}],
                    "@odata.nextLink": "https://evil.example/next"}
        uid = path.split("/")[3]
        if fail and uid in fail:
            raise idp.IdentityProviderScanError(f"Microsoft Graph returned HTTP {fail[uid]} from {path}")
        return {"value": rules_by_user[uid]}
    monkeypatch.setattr(idp, "_m365_get", get)
    return calls


def test_m365_run(monkeypatch):
    calls = _fake_graph(monkeypatch, {"u1": [_r("x", forwardTo=_to("p@partner.com"))], "u2": [_r("y", forwardTo=_to("q@gmail.com"))],
                                      "nomailbox": []}, fail={"nomailbox": 404})
    mfa.set_settings("mfa-m", allowed_forward_domains="partner.com")
    f, s = mfa.scan_findings("mfa-m", "m365")
    assert [x["affected_asset"] for x in f] == ["mailbox:u2@corp.com"]
    assert s["mailboxes"] == 3 and s["mailboxes_read"] == 2 and s["errors"] == []
    assert not any("evil.example" in c for c in calls) and s["internal_domains"] == ["corp.com", "partner.com"]


def test_m365_missing_permission_is_an_error(monkeypatch):
    _fake_graph(monkeypatch, {"u1": []}, fail={"u1": 403})
    with pytest.raises(mfa.MailForwardingAuditError, match="MailboxSettings.Read"):
        mfa.scan_findings("mfa-m2", "m365")


@pytest.mark.parametrize("cat", ["mailfwd_external_auto_forward", "mailfwd_external_forward_rule", "mailfwd_hiding_rule"])
def test_categories_map(cat):
    assert compliance.map_finding_category(cat) == ("A01", "CIS-3", "AC-4", "A.5.14", "prefix_fallback")


def test_route(client, monkeypatch):
    from tests.conftest import login
    login(client, "mfa-route")
    assert client.post("/security/api/settings/mail-forwarding", json={"allowed_forward_domains": "x y!"}).status_code == 400
    aid = client.post("/security/api/assessments", json={"name": "Mail"}).get_json()["assessment"]["id"]
    coll = storage.Collection("mfa-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    assert client.post(f"/security/api/assessments/{aid}/mail-forwarding/yahoo/run", json={}).status_code == 400
    assert client.post(f"/security/api/assessments/{aid}/mail-forwarding/google/run", json={}).status_code == 400  # no creds
    _fake_graph(monkeypatch, {"u1": [_r("y", forwardTo=_to("q@gmail.com"))]})
    r = client.post(f"/security/api/assessments/{aid}/mail-forwarding/m365/run", json={})
    assert r.status_code == 200 and [f["category"] for f in r.get_json()["findings"]] == ["mailfwd_external_forward_rule"]
