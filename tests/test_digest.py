# -*- coding: utf-8 -*-
"""tests/test_digest.py — v15's scheduled executive digest
(orchestra_security/digest.py), notifications.send_arbitrary_notification(),
and the settings/send/send-if-due routes."""

import time

import pytest

from orchestra_security import digest, findings as findings_mod, notifications, storage


def _make_assessment(user_id, aid="a-digest-1"):
    a = {"id": aid, "owner_user_id": user_id, "name": "Digest Test", "state": "REPORT_READY",
         "scope_snapshot": {}, "demo_mode": True}
    storage.Collection(user_id, "assessments").save(aid, a)
    return a


# ── digest settings ──────────────────────────────────────────────────

def test_digest_settings_default_disabled():
    s = digest.get_digest_settings("digest-user1")
    assert s["enabled"] is False
    assert s["interval_days"] == digest.DEFAULT_INTERVAL_DAYS


def test_digest_settings_round_trip():
    digest.set_digest_settings("digest-user2", enabled=True, interval_days=3)
    s = digest.get_digest_settings("digest-user2")
    assert s["enabled"] is True
    assert s["interval_days"] == 3


def test_digest_settings_rejects_zero_interval():
    with pytest.raises(digest.DigestError):
        digest.set_digest_settings("digest-user3", interval_days=0)


def test_digest_settings_rejects_non_integer_interval():
    with pytest.raises(digest.DigestError):
        digest.set_digest_settings("digest-user4", interval_days="soon")


# ── build_executive_digest() / build_executive_digest_text() ───────────

def test_build_digest_empty_workspace():
    d = digest.build_executive_digest("digest-user5")
    assert d["total_findings"] == 0
    assert d["open_count"] == 0
    text = digest.build_executive_digest_text(d)
    assert "Executive Security Digest" in text


def test_build_digest_includes_severity_counts_and_top_open():
    user_id = "digest-user6"
    _make_assessment(user_id)
    findings_mod.create_finding(
        user_id, "a-digest-1", title="Critical thing", category="http_misconfiguration",
        severity="CRITICAL", affected_asset="10.0.0.1", endpoint="10.0.0.1:80",
        evidence_ids=[], generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    d = digest.build_executive_digest(user_id, assessment_id="a-digest-1")
    assert d["by_severity"].get("CRITICAL") == 1
    assert d["open_count"] == 1
    assert len(d["top_open"]) == 1
    text = digest.build_executive_digest_text(d)
    assert "Critical thing" in text
    assert "CRITICAL" in text


# ── send_executive_digest_now() / send_executive_digest_if_due() ──────

def test_send_now_no_channels_configured_returns_false():
    sent = digest.send_executive_digest_now("digest-user7")
    assert sent is False


def test_send_now_with_webhook_configured(monkeypatch):
    calls = []
    monkeypatch.setattr(notifications, "_post_webhook", lambda url, payload, secret=None: calls.append((url, payload)))
    notifications.set_webhook_url("digest-user8", "https://hooks.example.com/x")
    sent = digest.send_executive_digest_now("digest-user8")
    assert sent is True
    time.sleep(0.05)  # webhook post happens in a daemon thread
    assert len(calls) == 1
    assert "Executive Security Digest" in calls[0][1]["text"]


def test_send_if_due_disabled_by_default():
    assert digest.send_executive_digest_if_due("digest-user9") is False


def test_send_if_due_respects_interval(monkeypatch):
    monkeypatch.setattr(notifications, "_post_webhook", lambda *a, **k: None)
    notifications.set_webhook_url("digest-user10", "https://hooks.example.com/x")
    digest.set_digest_settings("digest-user10", enabled=True, interval_days=7)
    now = time.time()
    assert digest.send_executive_digest_if_due("digest-user10", now=now) is True
    # Immediately calling again should be a no-op -- not due yet.
    assert digest.send_executive_digest_if_due("digest-user10", now=now + 10) is False
    # After the full interval has passed, it's due again.
    assert digest.send_executive_digest_if_due("digest-user10", now=now + 8 * 86400) is True


# ── route-level tests ─────────────────────────────────────────────────

def test_digest_settings_route_round_trip(client):
    from tests.conftest import login
    login(client, "route-digest-user1")
    r = client.get("/security/api/settings/digest")
    assert r.status_code == 200
    assert r.get_json()["settings"]["enabled"] is False

    r = client.post("/security/api/settings/digest", json={"enabled": True, "interval_days": 5})
    assert r.status_code == 200
    assert r.get_json()["settings"]["interval_days"] == 5


def test_digest_send_now_route(client):
    from tests.conftest import login
    login(client, "route-digest-user2")
    r = client.post("/security/api/digest/send", json={})
    assert r.status_code == 200
    assert r.get_json()["sent"] is False  # no webhook/email configured


def test_digest_send_if_due_route(client):
    from tests.conftest import login
    login(client, "route-digest-user3")
    r = client.post("/security/api/digest/send-if-due", json={})
    assert r.status_code == 200
    assert r.get_json()["sent"] is False
