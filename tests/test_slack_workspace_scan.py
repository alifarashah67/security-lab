# -*- coding: utf-8 -*-
"""tests/test_slack_workspace_scan.py — v29's live, read-only Slack
workspace security scan (orchestra_security/slack_workspace_scan.py):
settings, externally-shared channel detection, broad-OAuth-scope app
detection (including its honest silent-skip behavior when the bot
token lacks Enterprise Grid admin scope). HTTP is always monkeypatched
via a FakeConn, never a real network call."""

import json

import pytest

from orchestra_security import slack_workspace_scan, storage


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


def _fake_conn_factory(body, status=200):
    class FakeConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, body=None, headers=None):
            self._path = path
            self._headers = headers

        def getresponse(self):
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


def _set_token(user_id):
    slack_workspace_scan.set_settings(user_id, bot_token="xoxb-fake-token")


# ── settings ─────────────────────────────────────────────────────────

def test_default_settings_not_configured():
    assert slack_workspace_scan.get_settings("slackws-user1") == {"bot_token_configured": False}


def test_set_settings_marks_configured_and_never_echoes_token():
    s = slack_workspace_scan.set_settings("slackws-user2", bot_token="xoxb-secret")
    assert s == {"bot_token_configured": True}


def test_scan_without_token_raises():
    with pytest.raises(slack_workspace_scan.SlackWorkspaceScanError, match="missing Slack settings"):
        slack_workspace_scan.scan_findings("slackws-user3-notoken", "external_sharing")


# ── Check 1: externally-shared channels ─────────────────────────────

def test_external_sharing_flags_ext_shared_channel(monkeypatch):
    _set_token("slackws-user4")
    doc = {"ok": True, "channels": [
        {"id": "C1", "name": "general", "is_ext_shared": False},
        {"id": "C2", "name": "partner-sync", "is_ext_shared": True},
    ], "response_metadata": {"next_cursor": ""}}
    monkeypatch.setattr(slack_workspace_scan.http.client, "HTTPSConnection", _fake_conn_factory(doc))
    findings = slack_workspace_scan.scan_findings("slackws-user4", "external_sharing")
    assert len(findings) == 1
    assert findings[0]["category"] == "slack_channel_externally_shared"
    assert "partner-sync" in findings[0]["title"]


def test_external_sharing_no_findings_when_none_shared(monkeypatch):
    _set_token("slackws-user5")
    doc = {"ok": True, "channels": [{"id": "C1", "name": "general", "is_ext_shared": False}],
           "response_metadata": {"next_cursor": ""}}
    monkeypatch.setattr(slack_workspace_scan.http.client, "HTTPSConnection", _fake_conn_factory(doc))
    findings = slack_workspace_scan.scan_findings("slackws-user5", "external_sharing")
    assert findings == []


def test_external_sharing_paginates_via_cursor(monkeypatch):
    _set_token("slackws-user6")
    call_state = {"n": 0}

    class FakeConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, body=None, headers=None):
            pass

        def getresponse(self):
            call_state["n"] += 1
            if call_state["n"] == 1:
                return _FakeResp(200, {"ok": True, "channels": [{"id": "C1", "name": "a", "is_ext_shared": False}],
                                        "response_metadata": {"next_cursor": "page2"}})
            return _FakeResp(200, {"ok": True, "channels": [{"id": "C2", "name": "b", "is_ext_shared": True}],
                                    "response_metadata": {"next_cursor": ""}})

        def close(self):
            pass

    monkeypatch.setattr(slack_workspace_scan.http.client, "HTTPSConnection", FakeConn)
    findings = slack_workspace_scan.scan_findings("slackws-user6", "external_sharing")
    assert len(findings) == 1
    assert call_state["n"] == 2


def test_external_sharing_raises_on_slack_error(monkeypatch):
    _set_token("slackws-user7")
    doc = {"ok": False, "error": "invalid_auth"}
    monkeypatch.setattr(slack_workspace_scan.http.client, "HTTPSConnection", _fake_conn_factory(doc))
    with pytest.raises(slack_workspace_scan.SlackWorkspaceScanError, match="invalid_auth"):
        slack_workspace_scan.scan_findings("slackws-user7", "external_sharing")


# ── Check 2: broad OAuth scope apps (and the honest silent-skip) ────

def test_broad_scope_apps_flags_matching_scope(monkeypatch):
    _set_token("slackws-user8")
    doc = {"ok": True, "approved_apps": [
        {"app": {"id": "A1", "name": "Innocuous Bot"}, "scopes": {"bot": ["chat:write"]}},
        {"app": {"id": "A2", "name": "Risky App"}, "scopes": {"bot": ["users:read.email", "chat:write"]}},
    ]}
    monkeypatch.setattr(slack_workspace_scan.http.client, "HTTPSConnection", _fake_conn_factory(doc))
    findings = slack_workspace_scan.scan_findings("slackws-user8", "broad_scope_apps")
    assert len(findings) == 1
    assert findings[0]["category"] == "slack_app_broad_oauth_scope"
    assert "Risky App" in findings[0]["title"]
    assert "users:read.email" in findings[0]["title"]


def test_broad_scope_apps_silently_skips_on_missing_scope(monkeypatch):
    """See module docstring -- an ordinary (non-Enterprise-Grid-admin)
    bot token is EXPECTED to get missing_scope here; this must return
    an empty list, not raise."""
    _set_token("slackws-user9")
    doc = {"ok": False, "error": "missing_scope"}
    monkeypatch.setattr(slack_workspace_scan.http.client, "HTTPSConnection", _fake_conn_factory(doc))
    findings = slack_workspace_scan.scan_findings("slackws-user9", "broad_scope_apps")
    assert findings == []


def test_broad_scope_apps_silently_skips_on_not_allowed_token_type(monkeypatch):
    _set_token("slackws-user10")
    doc = {"ok": False, "error": "not_allowed_token_type"}
    monkeypatch.setattr(slack_workspace_scan.http.client, "HTTPSConnection", _fake_conn_factory(doc))
    findings = slack_workspace_scan.scan_findings("slackws-user10", "broad_scope_apps")
    assert findings == []


def test_broad_scope_apps_raises_on_other_errors(monkeypatch):
    _set_token("slackws-user11")
    doc = {"ok": False, "error": "invalid_auth"}
    monkeypatch.setattr(slack_workspace_scan.http.client, "HTTPSConnection", _fake_conn_factory(doc))
    with pytest.raises(slack_workspace_scan.SlackWorkspaceScanError, match="invalid_auth"):
        slack_workspace_scan.scan_findings("slackws-user11", "broad_scope_apps")


def test_broad_scope_apps_ignores_narrow_scopes(monkeypatch):
    _set_token("slackws-user12")
    doc = {"ok": True, "approved_apps": [
        {"app": {"id": "A1", "name": "Narrow App"}, "scopes": {"bot": ["chat:write", "channels:history"]}},
    ]}
    monkeypatch.setattr(slack_workspace_scan.http.client, "HTTPSConnection", _fake_conn_factory(doc))
    findings = slack_workspace_scan.scan_findings("slackws-user12", "broad_scope_apps")
    assert findings == []


# ── dispatch ─────────────────────────────────────────────────────────

def test_unknown_check_raises():
    _set_token("slackws-user13")
    with pytest.raises(slack_workspace_scan.SlackWorkspaceScanError, match="unknown check"):
        slack_workspace_scan.scan_findings("slackws-user13", "not_a_real_check")


# ── route-level tests ───────────────────────────────────────────────

def test_settings_route(client):
    from tests.conftest import login
    login(client, "slackws-route-user1")
    r = client.get("/security/api/settings/slack-workspace-scan")
    assert r.status_code == 200
    assert r.get_json()["settings"]["bot_token_configured"] is False


def test_run_route_bad_check(client):
    from tests.conftest import login
    login(client, "slackws-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Slack Route Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/slack-workspace-scan/not-a-check/run", json={})
    assert r.status_code == 400


def test_run_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "slackws-route-user3")
    client.post("/security/api/settings/slack-workspace-scan", json={"bot_token": "xoxb-fake"})
    r = client.post("/security/api/assessments", json={"name": "Slack Route Findings Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("slackws-route-user3", aid)
    doc = {"ok": True, "channels": [{"id": "C1", "name": "partner-sync", "is_ext_shared": True}],
           "response_metadata": {"next_cursor": ""}}
    monkeypatch.setattr(slack_workspace_scan.http.client, "HTTPSConnection", _fake_conn_factory(doc))
    r = client.post(f"/security/api/assessments/{aid}/slack-workspace-scan/external_sharing/run", json={})
    assert r.status_code == 200
    findings = r.get_json()["findings"]
    assert len(findings) == 1
    assert findings[0]["category"] == "slack_channel_externally_shared"
