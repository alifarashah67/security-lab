# -*- coding: utf-8 -*-
"""tests/test_ticket_status_sync.py — v11's read-only ticket status
sync-back (ticketing._github_get_issue/_jira_get_issue/get_ticket_status,
findings.record_ticket_status(), and the two refresh routes).

Same convention as test_ticketing.py: the actual outbound HTTP calls
are monkeypatched, never real network calls."""

import pytest

from orchestra_security import findings as findings_mod, storage, ticketing


def _make_assessment(user_id, aid, name="Ticket Sync Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


def _make(user_id, aid, title="Some finding"):
    return findings_mod.create_finding(
        user_id, aid, title=title, category="http_misconfiguration", severity="HIGH",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason",
    )


# ── findings.record_ticket_status() ─────────────────────────────────

def test_record_ticket_status_sets_fields():
    _make_assessment("sync-user1", "a1")
    f = _make("sync-user1", "a1")
    updated = findings_mod.record_ticket_status("sync-user1", f["id"], status="closed", resolved=True)
    assert updated["ticket_status"] == "closed"
    assert updated["ticket_resolved"] is True
    assert updated["ticket_last_checked_at"] > 0


def test_record_ticket_status_never_touches_status_or_confidence():
    _make_assessment("sync-user2", "a1")
    f = _make("sync-user2", "a1")
    updated = findings_mod.record_ticket_status("sync-user2", f["id"], status="closed", resolved=True)
    assert updated["status"] == f["status"]
    assert updated["confidence"] == f["confidence"]


def test_record_ticket_status_raises_for_unknown_finding():
    with pytest.raises(KeyError):
        findings_mod.record_ticket_status("sync-user3", "does-not-exist", status="open", resolved=False)


# ── ticketing._github_get_issue() ────────────────────────────────────

def test_github_get_issue_requires_repo_and_token():
    with pytest.raises(ticketing.NotConfigured):
        ticketing._github_get_issue("", "", "1")


def test_github_get_issue_open_state(monkeypatch):
    class FakeResp:
        status = 200
        def read(self):
            import json
            return json.dumps({"state": "open"}).encode()

    class FakeConn:
        def __init__(self, *a, **k): pass
        def request(self, *a, **k): pass
        def getresponse(self): return FakeResp()
        def close(self): pass

    monkeypatch.setattr(ticketing.http.client, "HTTPSConnection", FakeConn)
    result = ticketing._github_get_issue("me/repo", "t", "5")
    assert result == {"status": "open", "resolved": False}


def test_github_get_issue_closed_state(monkeypatch):
    class FakeResp:
        status = 200
        def read(self):
            import json
            return json.dumps({"state": "closed"}).encode()

    class FakeConn:
        def __init__(self, *a, **k): pass
        def request(self, *a, **k): pass
        def getresponse(self): return FakeResp()
        def close(self): pass

    monkeypatch.setattr(ticketing.http.client, "HTTPSConnection", FakeConn)
    result = ticketing._github_get_issue("me/repo", "t", "5")
    assert result == {"status": "closed", "resolved": True}


def test_github_get_issue_raises_on_non_200(monkeypatch):
    class FakeResp:
        status = 404
        def read(self): return b"not found"

    class FakeConn:
        def __init__(self, *a, **k): pass
        def request(self, *a, **k): pass
        def getresponse(self): return FakeResp()
        def close(self): pass

    monkeypatch.setattr(ticketing.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(ticketing.TicketingError):
        ticketing._github_get_issue("me/repo", "t", "5")


# ── ticketing._jira_get_issue() ──────────────────────────────────────

def test_jira_get_issue_requires_all_fields():
    with pytest.raises(ticketing.NotConfigured):
        ticketing._jira_get_issue("", "a@b.com", "t", "SEC-1")


def test_jira_get_issue_rejects_invalid_base_url():
    with pytest.raises(ticketing.TicketingError):
        ticketing._jira_get_issue("not-a-url", "a@b.com", "t", "SEC-1")


def test_jira_get_issue_reads_status_category(monkeypatch):
    class FakeResp:
        status = 200
        def read(self):
            import json
            return json.dumps({
                "fields": {"status": {"name": "Done", "statusCategory": {"key": "done"}}}
            }).encode()

    class FakeConn:
        def __init__(self, *a, **k): pass
        def request(self, *a, **k): pass
        def getresponse(self): return FakeResp()
        def close(self): pass

    monkeypatch.setattr(ticketing.http.client, "HTTPSConnection", FakeConn)
    result = ticketing._jira_get_issue("https://x.atlassian.net", "a@b.com", "t", "SEC-1")
    assert result == {"status": "Done", "resolved": True}


def test_jira_get_issue_not_done_is_unresolved(monkeypatch):
    class FakeResp:
        status = 200
        def read(self):
            import json
            return json.dumps({
                "fields": {"status": {"name": "In Progress", "statusCategory": {"key": "indeterminate"}}}
            }).encode()

    class FakeConn:
        def __init__(self, *a, **k): pass
        def request(self, *a, **k): pass
        def getresponse(self): return FakeResp()
        def close(self): pass

    monkeypatch.setattr(ticketing.http.client, "HTTPSConnection", FakeConn)
    result = ticketing._jira_get_issue("https://x.atlassian.net", "a@b.com", "t", "SEC-1")
    assert result["resolved"] is False


# ── ticketing.get_ticket_status() ────────────────────────────────────

def test_get_ticket_status_raises_when_no_linked_ticket():
    _make_assessment("sync-user4", "a1")
    f = _make("sync-user4", "a1")
    with pytest.raises(ticketing.NotConfigured):
        ticketing.get_ticket_status("sync-user4", f)


def test_get_ticket_status_raises_when_provider_mismatch(monkeypatch):
    _make_assessment("sync-user5", "a1")
    f = _make("sync-user5", "a1")
    f = findings_mod.attach_ticket("sync-user5", f["id"], provider="github",
                                    ticket_id="1", ticket_url="https://github.com/x/y/issues/1")
    ticketing.set_config("sync-user5", "jira", jira_base_url="https://x.atlassian.net",
                          jira_project_key="SEC", jira_email="a@b.com", jira_api_token="t")
    with pytest.raises(ticketing.NotConfigured):
        ticketing.get_ticket_status("sync-user5", f)


def test_get_ticket_status_dispatches_to_github(monkeypatch):
    _make_assessment("sync-user6", "a1")
    f = _make("sync-user6", "a1")
    f = findings_mod.attach_ticket("sync-user6", f["id"], provider="github",
                                    ticket_id="7", ticket_url="https://github.com/x/y/issues/7")
    ticketing.set_config("sync-user6", "github", github_repo="x/y", github_token="t")

    monkeypatch.setattr(ticketing, "_github_get_issue",
                         lambda repo, token, num: {"status": "closed", "resolved": True})
    result = ticketing.get_ticket_status("sync-user6", f)
    assert result == {"status": "closed", "resolved": True}


def test_get_ticket_status_dispatches_to_jira(monkeypatch):
    _make_assessment("sync-user7", "a1")
    f = _make("sync-user7", "a1")
    f = findings_mod.attach_ticket("sync-user7", f["id"], provider="jira",
                                    ticket_id="SEC-3", ticket_url="https://x.atlassian.net/browse/SEC-3")
    ticketing.set_config("sync-user7", "jira", jira_base_url="https://x.atlassian.net",
                          jira_project_key="SEC", jira_email="a@b.com", jira_api_token="t")

    monkeypatch.setattr(ticketing, "_jira_get_issue",
                         lambda base_url, email, token, key: {"status": "Done", "resolved": True})
    result = ticketing.get_ticket_status("sync-user7", f)
    assert result == {"status": "Done", "resolved": True}


# ── route-level tests ────────────────────────────────────────────────

def test_refresh_status_route_round_trip(client, monkeypatch):
    from tests.conftest import login
    login(client, "route-sync-user1")
    client.post("/security/api/settings/ticketing",
                json={"provider": "github", "github_repo": "me/repo", "github_token": "t"})
    r = client.post("/security/api/assessments", json={"name": "Refresh Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("route-sync-user1", aid)
    findings_mod.attach_ticket("route-sync-user1", f["id"], provider="github",
                                ticket_id="4", ticket_url="https://github.com/me/repo/issues/4")

    monkeypatch.setattr(ticketing, "_github_get_issue",
                         lambda repo, token, num: {"status": "closed", "resolved": True})

    r = client.post(f"/security/api/findings/{f['id']}/ticket/refresh-status", json={})
    assert r.status_code == 200
    body = r.get_json()
    assert body["ticket_status"]["resolved"] is True
    assert body["finding"]["ticket_status"] == "closed"


def test_refresh_status_route_409_when_no_linked_ticket(client):
    from tests.conftest import login
    login(client, "route-sync-user2")
    r = client.post("/security/api/assessments", json={"name": "Refresh Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("route-sync-user2", aid)

    r = client.post(f"/security/api/findings/{f['id']}/ticket/refresh-status", json={})
    assert r.status_code == 409


def test_refresh_status_route_404_for_unknown_finding(client):
    from tests.conftest import login
    login(client, "route-sync-user3")
    r = client.post("/security/api/findings/does-not-exist/ticket/refresh-status", json={})
    assert r.status_code == 404


def test_refresh_due_route_batches_all_linked_tickets(client, monkeypatch):
    from tests.conftest import login
    login(client, "route-sync-user4")
    client.post("/security/api/settings/ticketing",
                json={"provider": "github", "github_repo": "me/repo", "github_token": "t"})
    r = client.post("/security/api/assessments", json={"name": "Refresh Due Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f1 = _make("route-sync-user4", aid)
    f2 = _make("route-sync-user4", aid, title="second finding")
    findings_mod.attach_ticket("route-sync-user4", f1["id"], provider="github",
                                ticket_id="1", ticket_url="https://github.com/me/repo/issues/1")
    findings_mod.attach_ticket("route-sync-user4", f2["id"], provider="github",
                                ticket_id="2", ticket_url="https://github.com/me/repo/issues/2")

    monkeypatch.setattr(ticketing, "_github_get_issue",
                         lambda repo, token, num: {"status": "open", "resolved": False})

    r = client.post("/security/api/tickets/refresh-due", json={})
    assert r.status_code == 200
    body = r.get_json()
    assert len(body["checked"]) == 2
    assert body["errors"] == []


def test_refresh_due_route_skips_findings_without_tickets(client):
    from tests.conftest import login
    login(client, "route-sync-user5")
    r = client.post("/security/api/assessments", json={"name": "Refresh Due Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    _make("route-sync-user5", aid)  # no ticket attached

    r = client.post("/security/api/tickets/refresh-due", json={})
    assert r.status_code == 200
    assert r.get_json()["checked"] == []


def test_refresh_status_route_requires_csrf(raw_client):
    from tests.conftest import login
    login(raw_client, "route-sync-user6")
    r = raw_client.post("/security/api/findings/anything/ticket/refresh-status", json={})
    assert r.status_code == 403
