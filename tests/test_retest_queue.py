# -*- coding: utf-8 -*-
"""tests/test_retest_queue.py — v9's automatic retest scheduling
(orchestra_security/retest.py, its hook into findings.review_finding()/
findings.record_retest(), and the /security/api/retests routes)."""

import pytest

from orchestra_security import findings as findings_mod, notifications, retest
from orchestra_security.models import FindingStatus as FS


def _make(user="rt-user1", assessment_id="asm_1", status=FS.OBSERVED):
    return findings_mod.create_finding(
        user, assessment_id, title="Outdated TLS version", category="tls_misconfiguration",
        severity="HIGH", affected_asset="example.com", endpoint="example.com:443",
        evidence_ids=["ev_1"], generated_by_tool="tls_inspector",
        deterministic_reasoning="TLS 1.0 accepted", initial_status=status,
    )


def _verify(user, finding_id):
    return findings_mod.review_finding(user, finding_id, new_status=FS.VERIFIED, actor="human",
                                        actor_user_id=user)


def _remediate(user, finding_id):
    return findings_mod.review_finding(user, finding_id, new_status=FS.REMEDIATED, actor="human",
                                        actor_user_id=user)


# ── automatic scheduling on REMEDIATED ──────────────────────────────

def test_marking_remediated_automatically_schedules_a_retest():
    f = _make(user="rt-user1")
    _verify("rt-user1", f["id"])
    _remediate("rt-user1", f["id"])
    entry = retest.get_entry("rt-user1", f["id"])
    assert entry is not None
    assert entry["status"] == retest.STATUS_DUE
    assert entry["assessment_id"] == "asm_1"
    assert entry["due_at"] > entry["created_at"]


def test_due_at_defaults_to_fourteen_days_out():
    f = _make(user="rt-user2")
    _verify("rt-user2", f["id"])
    now = 1_000_000.0
    _remediate("rt-user2", f["id"])
    entry = retest.get_entry("rt-user2", f["id"])
    assert abs((entry["due_at"] - entry["created_at"]) - retest.DEFAULT_DUE_DAYS * 86400) < 5


def test_marking_a_different_status_does_not_schedule_a_retest():
    f = _make(user="rt-user3")
    findings_mod.review_finding("rt-user3", f["id"], new_status=FS.SUSPECTED, actor="human",
                                 actor_user_id="rt-user3")
    assert retest.get_entry("rt-user3", f["id"]) is None


# ── automatic completion on an actual retest ────────────────────────

def test_record_retest_fixed_completes_the_queue_entry():
    f = _make(user="rt-user4")
    _verify("rt-user4", f["id"])
    _remediate("rt-user4", f["id"])
    assert retest.get_entry("rt-user4", f["id"])["status"] == retest.STATUS_DUE

    findings_mod.record_retest("rt-user4", f["id"], actor_user_id="rt-user4", outcome="fixed")
    assert retest.get_entry("rt-user4", f["id"])["status"] == retest.STATUS_COMPLETED


def test_record_retest_still_present_also_completes_the_queue_entry():
    f = _make(user="rt-user5")
    _verify("rt-user5", f["id"])
    _remediate("rt-user5", f["id"])
    findings_mod.record_retest("rt-user5", f["id"], actor_user_id="rt-user5", outcome="still_present")
    assert retest.get_entry("rt-user5", f["id"])["status"] == retest.STATUS_COMPLETED


def test_re_remediation_after_a_completed_retest_schedules_a_fresh_entry():
    f = _make(user="rt-user6")
    _verify("rt-user6", f["id"])
    _remediate("rt-user6", f["id"])
    findings_mod.record_retest("rt-user6", f["id"], actor_user_id="rt-user6", outcome="still_present")
    # still_present -> VERIFIED again; a second remediation claim should
    # schedule a brand-new 'due' entry, not resurrect the completed one.
    _remediate("rt-user6", f["id"])
    entry = retest.get_entry("rt-user6", f["id"])
    assert entry["status"] == retest.STATUS_DUE


# ── list_all / list_due ──────────────────────────────────────────────

def test_list_all_only_returns_due_status_entries():
    f1 = _make(user="rt-user7", assessment_id="a1")
    f2 = _make(user="rt-user7", assessment_id="a2")
    _verify("rt-user7", f1["id"]); _remediate("rt-user7", f1["id"])
    _verify("rt-user7", f2["id"]); _remediate("rt-user7", f2["id"])
    findings_mod.record_retest("rt-user7", f1["id"], actor_user_id="rt-user7", outcome="fixed")

    items = retest.list_all("rt-user7")
    ids = [e["finding_id"] for e in items]
    assert f2["id"] in ids
    assert f1["id"] not in ids


def test_list_due_filters_by_due_at():
    f = _make(user="rt-user8")
    _verify("rt-user8", f["id"])
    retest.schedule_retest("rt-user8", f["id"], "asm_1", due_days=0, now=1000.0)
    assert retest.list_due("rt-user8", now=2000.0) != []
    assert retest.list_due("rt-user8", now=500.0) == []


def test_list_all_sorted_soonest_first():
    findings_mod.create_finding(
        "rt-user9", "a1", title="f1", category="c", severity="LOW", affected_asset="x", endpoint="y",
        evidence_ids=[], generated_by_tool="t", deterministic_reasoning="r",
    )
    retest.schedule_retest("rt-user9", "fnd_a", "a1", due_days=5, now=1000.0)
    retest.schedule_retest("rt-user9", "fnd_b", "a1", due_days=1, now=1000.0)
    items = retest.list_all("rt-user9")
    assert [e["finding_id"] for e in items] == ["fnd_b", "fnd_a"]


# ── reminders ─────────────────────────────────────────────────────────

def test_send_reminders_if_due_noop_without_preference_or_webhook():
    retest.schedule_retest("rt-user10", "fnd_x", "a1", due_days=0, now=1000.0)
    reminded = retest.send_reminders_if_due("rt-user10", now=2000.0)
    assert reminded == []


def test_send_reminders_if_due_sends_when_configured(monkeypatch):
    notifications.set_webhook_url("rt-user11", "https://hooks.example.com/x")
    notifications.set_notification_preferences("rt-user11", notify_retest_due=True)
    retest.schedule_retest("rt-user11", "fnd_y", "a1", due_days=0, now=1000.0)

    sent_urls = []
    monkeypatch.setattr(notifications, "_post_webhook", lambda url, payload, secret=None: sent_urls.append(url))
    reminded = retest.send_reminders_if_due("rt-user11", now=2000.0)
    assert reminded == ["fnd_y"]
    assert sent_urls == ["https://hooks.example.com/x"]


def test_send_reminders_if_due_skips_recently_reminded_entry(monkeypatch):
    notifications.set_webhook_url("rt-user12", "https://hooks.example.com/x")
    notifications.set_notification_preferences("rt-user12", notify_retest_due=True)
    retest.schedule_retest("rt-user12", "fnd_z", "a1", due_days=0, now=1000.0)

    monkeypatch.setattr(notifications, "_post_webhook", lambda *a, **k: None)
    first = retest.send_reminders_if_due("rt-user12", now=2000.0)
    assert first == ["fnd_z"]
    # Called again a moment later (well within 24h) -- should be skipped.
    second = retest.send_reminders_if_due("rt-user12", now=2100.0)
    assert second == []


# ── route-level tests ─────────────────────────────────────────────────

def test_retest_queue_route_lists_due_findings(client):
    from tests.conftest import login
    login(client, "route-rt-user1")
    r = client.post("/security/api/assessments", json={"name": "Retest Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make(user="route-rt-user1", assessment_id=aid)
    _verify("route-rt-user1", f["id"])
    _remediate("route-rt-user1", f["id"])

    r = client.get("/security/api/retests")
    assert r.status_code == 200
    ids = [e["finding_id"] for e in r.get_json()["retests"]]
    assert f["id"] in ids


def test_run_due_retests_route_requires_csrf(raw_client):
    from tests.conftest import login
    login(raw_client, "route-rt-user2")
    r = raw_client.post("/security/api/retests/run-due", json={})
    assert r.status_code == 403


def test_run_due_retests_route_returns_reminded_ids(client, monkeypatch):
    from tests.conftest import login
    login(client, "route-rt-user3")
    client.post("/security/api/settings/webhook", json={"webhook_url": "https://hooks.example.com/x"})
    client.post("/security/api/settings/notifications", json={"notify_retest_due": True})

    r = client.post("/security/api/assessments", json={"name": "Retest Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    f = _make(user="route-rt-user3", assessment_id=aid)
    _verify("route-rt-user3", f["id"])
    _remediate("route-rt-user3", f["id"])
    # force it into the past so it's due
    entry = retest.get_entry("route-rt-user3", f["id"])
    entry["due_at"] = 1.0
    retest._queue("route-rt-user3").save(f["id"], entry)

    monkeypatch.setattr(notifications, "_post_webhook", lambda *a, **k: None)
    r = client.post("/security/api/retests/run-due", json={})
    assert r.status_code == 200
    assert f["id"] in r.get_json()["reminded_finding_ids"]
