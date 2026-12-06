# -*- coding: utf-8 -*-
"""tests/test_notification_extensions.py — v7's extensions to
notifications.py: state-change notifications and the weekly digest
(both opt-in, off by default, same fire-and-forget/never-raise posture
as v5's CRITICAL-finding webhook)."""

import time

from orchestra_security import notifications


def test_notification_preferences_default_off():
    prefs = notifications.get_notification_preferences("notif-user1")
    assert prefs["notify_on_state_change"] is False
    assert prefs["notify_weekly_digest"] is False


def test_set_notification_preferences_partial_update_does_not_clobber_other_fields():
    notifications.set_webhook_url("notif-user2", "https://hooks.example.com/x")
    notifications.set_notification_preferences("notif-user2", notify_on_state_change=True)
    # webhook_url must still be there -- this was the whole point of
    # switching set_webhook_url/set_notification_preferences to merge
    # instead of overwrite the settings record.
    assert notifications.get_webhook_url("notif-user2") == "https://hooks.example.com/x"
    prefs = notifications.get_notification_preferences("notif-user2")
    assert prefs["notify_on_state_change"] is True
    assert prefs["notify_weekly_digest"] is False

    notifications.set_notification_preferences("notif-user2", notify_weekly_digest=True)
    prefs = notifications.get_notification_preferences("notif-user2")
    assert prefs["notify_on_state_change"] is True  # still true, not clobbered
    assert prefs["notify_weekly_digest"] is True


def test_set_webhook_url_does_not_clobber_notification_preferences():
    notifications.set_notification_preferences("notif-user3", notify_on_state_change=True)
    notifications.set_webhook_url("notif-user3", "https://hooks.example.com/y")
    prefs = notifications.get_notification_preferences("notif-user3")
    assert prefs["notify_on_state_change"] is True


def test_notify_state_change_noop_when_disabled():
    # disabled by default, and no webhook configured -- must not raise
    # and must not touch the stats counters.
    before = notifications.get_stats()
    notifications.notify_state_change("notif-user4", {"id": "a1", "name": "X"}, "DRAFT", "SCOPE_CONFIRMED")
    time.sleep(0.05)
    after = notifications.get_stats()
    assert after == before


def test_notify_state_change_noop_when_enabled_but_no_webhook():
    notifications.set_notification_preferences("notif-user5", notify_on_state_change=True)
    before = notifications.get_stats()
    notifications.notify_state_change("notif-user5", {"id": "a1", "name": "X"}, "DRAFT", "SCOPE_CONFIRMED")
    time.sleep(0.05)
    after = notifications.get_stats()
    assert after == before


# ── weekly digest content (pure function, no I/O) ───────────────────

def test_build_weekly_digest_text_empty():
    text = notifications.build_weekly_digest_text("notif-user6", [])
    assert "no assessments yet" in text


def test_build_weekly_digest_text_summarizes_rows():
    rows = [
        {"assessment_id": "a1", "name": "Run 1", "state": "REPORT_READY", "total_findings": 3,
         "by_severity": {"CRITICAL": 1, "LOW": 2}, "verified_high_risk_count": 1},
        {"assessment_id": "a2", "name": "Run 2", "state": "DRAFT", "total_findings": 0,
         "by_severity": {}, "verified_high_risk_count": 0},
    ]
    text = notifications.build_weekly_digest_text("notif-user7", rows)
    assert "2 assessment(s)" in text
    assert "3 finding(s) total" in text
    assert "1 CRITICAL/HIGH" in text
    assert "Run 1" in text
    assert "Run 2" in text


def test_build_weekly_digest_text_caps_at_ten_most_recent():
    rows = [
        {"assessment_id": f"a{i}", "name": f"Run {i}", "state": "DRAFT", "total_findings": 0,
         "by_severity": {}, "verified_high_risk_count": 0}
        for i in range(15)
    ]
    text = notifications.build_weekly_digest_text("notif-user8", rows)
    assert "Run 0" not in text  # oldest, trimmed
    assert "Run 14" in text    # most recent, kept


# ── send_weekly_digest_if_due() ──────────────────────────────────────

def test_send_weekly_digest_noop_when_disabled():
    sent = notifications.send_weekly_digest_if_due("notif-user9", [], now=1000)
    assert sent is False


def test_send_weekly_digest_noop_when_no_webhook():
    notifications.set_notification_preferences("notif-user10", notify_weekly_digest=True)
    sent = notifications.send_weekly_digest_if_due("notif-user10", [], now=1000)
    assert sent is False


def test_send_weekly_digest_sends_once_then_is_a_noop_until_interval_passes():
    notifications.set_webhook_url("notif-user11", "https://hooks.example.com/z")
    notifications.set_notification_preferences("notif-user11", notify_weekly_digest=True)

    sent1 = notifications.send_weekly_digest_if_due("notif-user11", [], now=1000)
    assert sent1 is True

    # calling again immediately (same `now`) must be a no-op
    sent2 = notifications.send_weekly_digest_if_due("notif-user11", [], now=1000)
    assert sent2 is False

    # even a few days later, still within the 7-day interval
    sent3 = notifications.send_weekly_digest_if_due("notif-user11", [], now=1000 + 3 * 24 * 60 * 60)
    assert sent3 is False

    # a full interval later, it's due again
    sent4 = notifications.send_weekly_digest_if_due("notif-user11", [], now=1000 + 7 * 24 * 60 * 60 + 1)
    assert sent4 is True


# ── route-level tests ─────────────────────────────────────────────────

def test_notification_settings_route_round_trip(client):
    from tests.conftest import login
    login(client, "route-notif-user1")
    r = client.get("/security/api/settings/notifications")
    assert r.status_code == 200
    assert r.get_json()["preferences"]["notify_on_state_change"] is False

    r = client.post("/security/api/settings/notifications",
                     json={"notify_on_state_change": True, "notify_weekly_digest": True})
    assert r.status_code == 200
    assert r.get_json()["preferences"]["notify_on_state_change"] is True
    assert r.get_json()["preferences"]["notify_weekly_digest"] is True


def test_digest_send_if_due_route(client):
    from tests.conftest import login
    login(client, "route-notif-user2")
    r = client.post("/security/api/notifications/digest/send-if-due", json={})
    assert r.status_code == 200
    assert r.get_json()["sent"] is False  # not enabled, so definitely not sent


def test_state_transition_route_does_not_error_with_state_change_notifications_enabled(client):
    from tests.conftest import login
    login(client, "route-notif-user3")
    client.post("/security/api/settings/notifications", json={"notify_on_state_change": True})
    client.post("/security/api/settings/webhook", json={"webhook_url": "https://hooks.example.com/w"})

    r = client.post("/security/api/assessments", json={"name": "Notif Test"})
    aid = r.get_json()["assessment"]["id"]
    scope = dict(
        target_host="127.0.0.1", mode="passive", allowed_ports=[80, 443],
        allowed_protocols=["http", "https"], allowed_paths=[], excluded_targets=[],
        max_request_rate_per_min=30, allow_private_ips=True,
        start_time=time.time() - 10, end_time=time.time() + 86400,
        scope_note="authorized local lab test", ownership_confirmation=True, user_confirmed=True,
    )
    r = client.post(f"/security/api/assessments/{aid}/confirm-scope", json=scope)
    assert r.status_code == 200  # the transition/notify call must not raise or break the response
