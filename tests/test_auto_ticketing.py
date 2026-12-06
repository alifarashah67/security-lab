# -*- coding: utf-8 -*-
"""tests/test_auto_ticketing.py — v29's opt-in AUTOMATIC ticket
creation for new CRITICAL/HIGH findings (orchestra_security/auto_ticketing.py),
built on top of the existing (v8) ticketing.py.

Since maybe_create_ticket() fires a background thread (fire-and-forget,
same posture as incident_alerting.py/slack_teams_alerts.py), tests that
need to observe its effect either (a) call _create_and_attach() directly
(bypassing the threading, to test the synchronous logic deterministically)
or (b) monkeypatch threading.Thread to run synchronously in-line."""

import time

import pytest

from orchestra_security import auto_ticketing, findings as findings_mod, storage, ticketing


def _make_assessment(user_id, aid, name="Auto Ticket Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


class _SyncThread:
    """Runs target(*args, **kwargs) immediately instead of on a real
    thread -- makes the fire-and-forget path deterministic to test."""
    def __init__(self, target=None, args=(), kwargs=None, daemon=None):
        self._target = target
        self._args = args
        self._kwargs = kwargs or {}

    def start(self):
        self._target(*self._args, **self._kwargs)


# ── settings ─────────────────────────────────────────────────────────

def test_default_settings_disabled():
    s = auto_ticketing.get_settings("atck-user1")
    assert s["enabled"] is False
    assert s["trigger_severities"] == ["CRITICAL", "HIGH"]


def test_set_settings_round_trip():
    s = auto_ticketing.set_settings("atck-user2", enabled=True, trigger_severities=["critical"])
    assert s["enabled"] is True
    assert s["trigger_severities"] == ["CRITICAL"]  # normalized to uppercase


def test_set_settings_rejects_unknown_severity():
    with pytest.raises(auto_ticketing.AutoTicketingError, match="unknown severities"):
        auto_ticketing.set_settings("atck-user3", trigger_severities=["SUPER_BAD"])


def test_set_settings_partial_update_preserves_other_field():
    auto_ticketing.set_settings("atck-user4", enabled=True, trigger_severities=["CRITICAL"])
    s = auto_ticketing.set_settings("atck-user4", trigger_severities=["CRITICAL", "HIGH", "MEDIUM"])
    assert s["enabled"] is True  # untouched by this call
    assert s["trigger_severities"] == ["CRITICAL", "HIGH", "MEDIUM"]


# ── maybe_create_ticket() trigger logic ─────────────────────────────

class _SyncThreadNoop:
    def start(self):
        pass


def test_maybe_create_ticket_noop_when_disabled(monkeypatch):
    fired = {"n": 0}

    def fake_thread(target=None, args=(), kwargs=None, daemon=None):
        fired["n"] += 1
        return _SyncThreadNoop()

    monkeypatch.setattr(auto_ticketing.threading, "Thread", fake_thread)
    auto_ticketing.set_settings("atck-user5", enabled=False)
    auto_ticketing.maybe_create_ticket("atck-user5", {"id": "a1"}, {"id": "f1", "severity": "CRITICAL"})
    assert fired["n"] == 0


def test_maybe_create_ticket_noop_when_severity_not_in_trigger_list(monkeypatch):
    fired = {"n": 0}

    def fake_thread(target=None, args=(), kwargs=None, daemon=None):
        fired["n"] += 1
        return _SyncThreadNoop()

    monkeypatch.setattr(auto_ticketing.threading, "Thread", fake_thread)
    auto_ticketing.set_settings("atck-user6", enabled=True, trigger_severities=["CRITICAL"])
    auto_ticketing.maybe_create_ticket("atck-user6", {"id": "a1"}, {"id": "f1", "severity": "MEDIUM"})
    assert fired["n"] == 0


def test_maybe_create_ticket_fires_thread_when_enabled_and_severity_matches(monkeypatch):
    fired = {"n": 0}

    def fake_thread(target=None, args=(), kwargs=None, daemon=None):
        fired["n"] += 1
        return _SyncThreadNoop()

    monkeypatch.setattr(auto_ticketing.threading, "Thread", fake_thread)
    auto_ticketing.set_settings("atck-user7", enabled=True, trigger_severities=["CRITICAL", "HIGH"])
    auto_ticketing.maybe_create_ticket("atck-user7", {"id": "a1"}, {"id": "f1", "severity": "HIGH"})
    assert fired["n"] == 1


# ── _create_and_attach() (the actual background-thread body, tested
#    directly/synchronously) ─────────────────────────────────────────

def test_create_and_attach_success_writes_ticket_onto_finding(monkeypatch):
    user_id = "atck-user8"
    aid = "a1"
    assessment = _make_assessment(user_id, aid)
    ticketing.set_config(user_id, "github", github_repo="me/repo", github_token="t")
    finding = findings_mod.create_finding(
        user_id, aid, title="Some finding", category="http_misconfiguration", severity="HIGH",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason text",
    )

    def fake_github(repo, token, title, body):
        return {"id": "77", "url": "https://github.com/me/repo/issues/77"}

    monkeypatch.setattr(ticketing, "_github_create_issue", fake_github)
    auto_ticketing._create_and_attach(user_id, finding["id"], finding, assessment)

    updated = findings_mod.get_finding(user_id, finding["id"])
    assert updated["ticket_provider"] == "github"
    assert updated["ticket_id"] == "77"
    assert updated["ticket_url"] == "https://github.com/me/repo/issues/77"


def test_create_and_attach_swallows_ticketing_error(monkeypatch):
    """A broken/unconfigured tracker must never raise out of the
    background-thread body -- see module docstring's fire-and-forget
    posture."""
    user_id = "atck-user9"
    aid = "a1"
    assessment = _make_assessment(user_id, aid)
    # deliberately NOT configuring a ticket tracker -> NotConfigured
    finding = findings_mod.create_finding(
        user_id, aid, title="Some finding", category="http_misconfiguration", severity="HIGH",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason text",
    )
    auto_ticketing._create_and_attach(user_id, finding["id"], finding, assessment)  # must not raise
    updated = findings_mod.get_finding(user_id, finding["id"])
    assert "ticket_id" not in updated or not updated.get("ticket_id")


def test_create_and_attach_never_overwrites_existing_ticket(monkeypatch):
    user_id = "atck-user10"
    aid = "a1"
    assessment = _make_assessment(user_id, aid)
    ticketing.set_config(user_id, "github", github_repo="me/repo", github_token="t")
    finding = findings_mod.create_finding(
        user_id, aid, title="Some finding", category="http_misconfiguration", severity="HIGH",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason text",
    )
    # a human already manually attached a ticket before the background thread ran
    findings_mod.attach_ticket(user_id, finding["id"], provider="jira", ticket_id="SEC-1",
                                ticket_url="https://x.atlassian.net/browse/SEC-1")

    def fake_github_should_not_be_called(repo, token, title, body):
        raise AssertionError("must not create a second ticket when one already exists")

    monkeypatch.setattr(ticketing, "_github_create_issue", fake_github_should_not_be_called)
    auto_ticketing._create_and_attach(user_id, finding["id"], finding, assessment)

    updated = findings_mod.get_finding(user_id, finding["id"])
    assert updated["ticket_provider"] == "jira"  # unchanged
    assert updated["ticket_id"] == "SEC-1"


# ── integration: findings.create_finding() actually invokes the hook ──

def test_create_finding_triggers_auto_ticketing_when_enabled(monkeypatch):
    user_id = "atck-user11"
    aid = "a1"
    _make_assessment(user_id, aid)
    ticketing.set_config(user_id, "github", github_repo="me/repo", github_token="t")
    auto_ticketing.set_settings(user_id, enabled=True, trigger_severities=["CRITICAL", "HIGH"])

    def fake_github(repo, token, title, body):
        return {"id": "99", "url": "https://github.com/me/repo/issues/99"}

    monkeypatch.setattr(ticketing, "_github_create_issue", fake_github)
    monkeypatch.setattr(auto_ticketing.threading, "Thread", _SyncThread)

    finding = findings_mod.create_finding(
        user_id, aid, title="Critical finding", category="http_misconfiguration", severity="CRITICAL",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason text",
    )
    # _SyncThread runs the background body immediately, so the write
    # should already be visible by the time create_finding() returns.
    updated = findings_mod.get_finding(user_id, finding["id"])
    assert updated["ticket_id"] == "99"


def test_create_finding_does_not_trigger_when_disabled(monkeypatch):
    user_id = "atck-user12"
    aid = "a1"
    _make_assessment(user_id, aid)
    ticketing.set_config(user_id, "github", github_repo="me/repo", github_token="t")
    auto_ticketing.set_settings(user_id, enabled=False)

    def fake_github_should_not_be_called(repo, token, title, body):
        raise AssertionError("must not fire when disabled")

    monkeypatch.setattr(ticketing, "_github_create_issue", fake_github_should_not_be_called)
    monkeypatch.setattr(auto_ticketing.threading, "Thread", _SyncThread)

    finding = findings_mod.create_finding(
        user_id, aid, title="Critical finding", category="http_misconfiguration", severity="CRITICAL",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason text",
    )
    updated = findings_mod.get_finding(user_id, finding["id"])
    assert not updated.get("ticket_id")


def test_create_finding_does_not_trigger_for_non_matching_severity(monkeypatch):
    user_id = "atck-user13"
    aid = "a1"
    _make_assessment(user_id, aid)
    ticketing.set_config(user_id, "github", github_repo="me/repo", github_token="t")
    auto_ticketing.set_settings(user_id, enabled=True, trigger_severities=["CRITICAL"])

    def fake_github_should_not_be_called(repo, token, title, body):
        raise AssertionError("must not fire for a MEDIUM finding when only CRITICAL is configured")

    monkeypatch.setattr(ticketing, "_github_create_issue", fake_github_should_not_be_called)
    monkeypatch.setattr(auto_ticketing.threading, "Thread", _SyncThread)

    finding = findings_mod.create_finding(
        user_id, aid, title="Medium finding", category="http_misconfiguration", severity="MEDIUM",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason text",
    )
    updated = findings_mod.get_finding(user_id, finding["id"])
    assert not updated.get("ticket_id")


# ── route-level tests ───────────────────────────────────────────────

def test_settings_route_default(client):
    from tests.conftest import login
    login(client, "route-atck-user1")
    r = client.get("/security/api/settings/auto-ticketing")
    assert r.status_code == 200
    assert r.get_json()["settings"]["enabled"] is False


def test_settings_route_round_trip(client):
    from tests.conftest import login
    login(client, "route-atck-user2")
    r = client.post("/security/api/settings/auto-ticketing",
                     json={"enabled": True, "trigger_severities": ["CRITICAL", "HIGH"]})
    assert r.status_code == 200
    body = r.get_json()["settings"]
    assert body["enabled"] is True
    assert body["trigger_severities"] == ["CRITICAL", "HIGH"]


def test_settings_route_rejects_bad_severity(client):
    from tests.conftest import login
    login(client, "route-atck-user3")
    r = client.post("/security/api/settings/auto-ticketing", json={"trigger_severities": ["NOT_REAL"]})
    assert r.status_code == 400
