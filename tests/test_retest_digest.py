# -*- coding: utf-8 -*-
"""tests/test_retest_digest.py — v19's retest reminder digest: a
single summary message bundling ALL currently-due retests, additive
alongside v9's existing per-finding send_reminders_if_due()."""

import time

from orchestra_security import notifications, retest


def _schedule(user_id, finding_id, assessment_id, due_in_days, now):
    return retest.schedule_retest(user_id, finding_id, assessment_id, due_days=due_in_days, now=now)


# ── build_retest_digest() ────────────────────────────────────────────

def test_digest_empty_when_nothing_due():
    user_id = "rqd-user1"
    now = time.time()
    _schedule(user_id, "f1", "a1", due_in_days=5, now=now)  # not due yet
    digest = retest.build_retest_digest(user_id, now=now)
    assert digest["due_count"] == 0
    assert digest["entries"] == []


def test_digest_counts_only_due_entries():
    user_id = "rqd-user2"
    now = time.time()
    _schedule(user_id, "f1", "a1", due_in_days=-2, now=now)  # overdue
    _schedule(user_id, "f2", "a1", due_in_days=-1, now=now)  # overdue
    _schedule(user_id, "f3", "a1", due_in_days=10, now=now)  # not due
    digest = retest.build_retest_digest(user_id, now=now)
    assert digest["due_count"] == 2
    ids = {e["finding_id"] for e in digest["entries"]}
    assert ids == {"f1", "f2"}


def test_digest_entries_sorted_most_overdue_first():
    user_id = "rqd-user3"
    now = time.time()
    _schedule(user_id, "f_recent", "a1", due_in_days=-1, now=now)
    _schedule(user_id, "f_stale", "a1", due_in_days=-10, now=now)
    digest = retest.build_retest_digest(user_id, now=now)
    assert digest["entries"][0]["finding_id"] == "f_stale"
    assert digest["entries"][0]["days_overdue"] > digest["entries"][1]["days_overdue"]


def test_digest_completed_entries_excluded():
    user_id = "rqd-user4"
    now = time.time()
    _schedule(user_id, "f1", "a1", due_in_days=-1, now=now)
    retest.complete_retest(user_id, "f1", now=now)
    digest = retest.build_retest_digest(user_id, now=now)
    assert digest["due_count"] == 0


# ── build_retest_digest_text() ───────────────────────────────────────

def test_digest_text_when_empty():
    digest = {"due_count": 0, "entries": []}
    text = retest.build_retest_digest_text(digest)
    assert "No retests are currently due" in text


def test_digest_text_lists_entries():
    digest = {
        "due_count": 2,
        "entries": [
            {"finding_id": "f1", "assessment_id": "a1", "due_at": 0, "days_overdue": 5.0},
            {"finding_id": "f2", "assessment_id": "a1", "due_at": 0, "days_overdue": 1.0},
        ],
    }
    text = retest.build_retest_digest_text(digest)
    assert "f1" in text and "f2" in text
    assert "2 retest(s) due" in text


def test_digest_text_truncates_long_lists():
    entries = [{"finding_id": f"f{i}", "assessment_id": "a1", "due_at": 0, "days_overdue": float(i)}
               for i in range(30)]
    digest = {"due_count": 30, "entries": entries}
    text = retest.build_retest_digest_text(digest)
    assert "and 5 more" in text


# ── settings ──────────────────────────────────────────────────────────

def test_default_digest_settings_disabled():
    user_id = "rqd-user5"
    settings = retest.get_retest_digest_settings(user_id)
    assert settings["enabled"] is False
    assert settings["interval_days"] == retest._DIGEST_DEFAULT_INTERVAL_DAYS


def test_set_digest_settings_updates_and_persists():
    user_id = "rqd-user6"
    retest.set_retest_digest_settings(user_id, enabled=True, interval_days=3)
    settings = retest.get_retest_digest_settings(user_id)
    assert settings["enabled"] is True
    assert settings["interval_days"] == 3


def test_set_digest_settings_rejects_bad_interval():
    user_id = "rqd-user7"
    try:
        retest.set_retest_digest_settings(user_id, interval_days=-1)
        assert False, "expected RetestDigestError"
    except retest.RetestDigestError:
        pass
    try:
        retest.set_retest_digest_settings(user_id, interval_days="abc")
        assert False, "expected RetestDigestError"
    except retest.RetestDigestError:
        pass


def test_set_digest_settings_partial_update_preserves_other_field():
    user_id = "rqd-user8"
    retest.set_retest_digest_settings(user_id, enabled=True, interval_days=14)
    retest.set_retest_digest_settings(user_id, enabled=False)
    settings = retest.get_retest_digest_settings(user_id)
    assert settings["enabled"] is False
    assert settings["interval_days"] == 14


# ── send_retest_digest_now() / send_retest_digest_if_due() ───────────

def test_send_now_bypasses_disabled_state(monkeypatch):
    user_id = "rqd-user9"
    sent_calls = []
    monkeypatch.setattr(notifications, "send_arbitrary_notification",
                         lambda uid, subject, text: sent_calls.append((uid, subject, text)) or True)
    now = time.time()
    _schedule(user_id, "f1", "a1", due_in_days=-1, now=now)
    result = retest.send_retest_digest_now(user_id, now=now)
    assert result["sent"] is True
    assert result["digest"]["due_count"] == 1
    assert len(sent_calls) == 1
    assert sent_calls[0][1] == "Retest digest"


def test_send_now_updates_last_sent_at(monkeypatch):
    user_id = "rqd-user10"
    monkeypatch.setattr(notifications, "send_arbitrary_notification", lambda uid, subject, text: True)
    now = time.time()
    retest.send_retest_digest_now(user_id, now=now)
    settings = retest.get_retest_digest_settings(user_id)
    assert settings["last_sent_at"] == now


def test_if_due_noop_when_disabled(monkeypatch):
    user_id = "rqd-user11"
    calls = []
    monkeypatch.setattr(notifications, "send_arbitrary_notification", lambda uid, subject, text: calls.append(1) or True)
    result = retest.send_retest_digest_if_due(user_id)
    assert result["sent"] is False
    assert result["reason"] == "disabled"
    assert calls == []


def test_if_due_sends_when_enabled_and_interval_elapsed(monkeypatch):
    user_id = "rqd-user12"
    monkeypatch.setattr(notifications, "send_arbitrary_notification", lambda uid, subject, text: True)
    now = time.time()
    retest.set_retest_digest_settings(user_id, enabled=True, interval_days=1)
    result = retest.send_retest_digest_if_due(user_id, now=now)
    assert result["sent"] is True
    assert result["reason"] == "sent"


def test_if_due_noop_when_interval_not_elapsed(monkeypatch):
    user_id = "rqd-user13"
    monkeypatch.setattr(notifications, "send_arbitrary_notification", lambda uid, subject, text: True)
    now = time.time()
    retest.set_retest_digest_settings(user_id, enabled=True, interval_days=7)
    retest.send_retest_digest_now(user_id, now=now)
    result = retest.send_retest_digest_if_due(user_id, now=now + 3600)  # 1h later, interval is 7d
    assert result["sent"] is False
    assert result["reason"] == "not_due"


def test_if_due_sends_again_after_interval_elapses(monkeypatch):
    user_id = "rqd-user14"
    monkeypatch.setattr(notifications, "send_arbitrary_notification", lambda uid, subject, text: True)
    now = time.time()
    retest.set_retest_digest_settings(user_id, enabled=True, interval_days=1)
    retest.send_retest_digest_now(user_id, now=now)
    result = retest.send_retest_digest_if_due(user_id, now=now + 2 * 86400)
    assert result["sent"] is True


def test_send_now_does_not_disable_per_finding_reminders(monkeypatch):
    """The v19 digest and v9's per-finding reminders are independent --
    sending a digest must not mark queue entries as reminded (that
    bookkeeping belongs solely to send_reminders_if_due())."""
    user_id = "rqd-user15"
    monkeypatch.setattr(notifications, "send_arbitrary_notification", lambda uid, subject, text: True)
    now = time.time()
    entry = _schedule(user_id, "f1", "a1", due_in_days=-1, now=now)
    retest.send_retest_digest_now(user_id, now=now)
    reloaded = retest.get_entry(user_id, "f1")
    assert reloaded.get("last_reminded_at", 0.0) == 0.0
    assert reloaded.get("reminder_count", 0) == 0


# ── route-level tests ─────────────────────────────────────────────────

def test_retest_digest_settings_route_get_default(client):
    from tests.conftest import login
    login(client, "rqd-route-user1")
    r = client.get("/security/api/settings/retest-digest")
    assert r.status_code == 200
    assert r.get_json()["settings"]["enabled"] is False


def test_retest_digest_settings_route_post(client):
    from tests.conftest import login
    login(client, "rqd-route-user2")
    r = client.post("/security/api/settings/retest-digest", json={"enabled": True, "interval_days": 4})
    assert r.status_code == 200
    assert r.get_json()["settings"]["interval_days"] == 4


def test_retest_digest_send_route(client, monkeypatch):
    from tests.conftest import login
    monkeypatch.setattr(notifications, "send_arbitrary_notification", lambda uid, subject, text: True)
    login(client, "rqd-route-user3")
    r = client.post("/security/api/retest-digest/send", json={})
    assert r.status_code == 200
    body = r.get_json()
    assert "digest" in body
    assert body["digest"]["due_count"] == 0


def test_retest_digest_send_if_due_route(client, monkeypatch):
    from tests.conftest import login
    monkeypatch.setattr(notifications, "send_arbitrary_notification", lambda uid, subject, text: True)
    login(client, "rqd-route-user4")
    r = client.post("/security/api/retest-digest/send-if-due", json={})
    assert r.status_code == 200
    body = r.get_json()
    assert body["sent"] is False
    assert body["reason"] == "disabled"
