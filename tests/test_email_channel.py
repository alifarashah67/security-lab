# -*- coding: utf-8 -*-
"""tests/test_email_channel.py — v11's SMTP email notification channel
(orchestra_security/notifications.py's get_email_config/set_email_config/
get_email_stats/_send_email_sync/_send_email, the restructured
notify_*() gates, and the /security/api/settings/email* routes).

The actual SMTP connection (smtplib.SMTP) is monkeypatched/faked in
every test that exercises a real send -- this suite never opens a real
network connection, matching test_ticketing.py's and the webhook
tests' existing convention."""

import threading
import time

import pytest

from orchestra_security import findings as findings_mod, notifications, storage


def _make_assessment(user_id, aid, name="Email Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


# ── get_email_config() / set_email_config() ─────────────────────────

def test_get_email_config_defaults():
    cfg = notifications.get_email_config("email-user1")
    assert cfg["enabled"] is False
    assert cfg["configured"] is False
    assert cfg["smtp_port"] == 587
    assert cfg["use_tls"] is True


def test_set_email_config_never_echoes_password_back():
    notifications.set_email_config("email-user2", enabled=True, smtp_host="smtp.example.com",
                                    smtp_username="u", smtp_password="super-secret",
                                    to_addr="you@example.com")
    cfg = notifications.get_email_config("email-user2")
    assert "smtp_password" not in cfg
    assert "super-secret" not in str(cfg)
    assert cfg["configured"] is True


def test_set_email_config_partial_update_preserves_password(monkeypatch):
    notifications.set_email_config("email-user3", smtp_host="smtp.example.com",
                                    smtp_username="u", smtp_password="orig-pass",
                                    to_addr="you@example.com", enabled=True)
    # Omitting smtp_password entirely should leave the stored one intact.
    notifications.set_email_config("email-user3", smtp_host="smtp2.example.com")

    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            sent["host"] = host
        def starttls(self): pass
        def login(self, user, password):
            sent["password"] = password
        def sendmail(self, from_addr, to_addrs, msg): pass
        def quit(self): pass

    monkeypatch.setattr(notifications.smtplib, "SMTP", FakeSMTP)
    config = notifications._load_full_email_config("email-user3")
    notifications._send_email_sync(config, "subj", "body")
    assert sent["password"] == "orig-pass"
    assert sent["host"] == "smtp2.example.com"


def test_set_email_config_updates_password_when_provided():
    notifications.set_email_config("email-user4", smtp_password="first")
    notifications.set_email_config("email-user4", smtp_password="second")
    config = notifications._load_full_email_config("email-user4")
    assert config["smtp_password"] == "second"


def test_email_config_configured_requires_host_and_to_addr():
    notifications.set_email_config("email-user5", smtp_host="smtp.example.com")
    assert notifications.get_email_config("email-user5")["configured"] is False
    notifications.set_email_config("email-user5", to_addr="you@example.com")
    assert notifications.get_email_config("email-user5")["configured"] is True


# ── _send_email_sync() / _send_email() ───────────────────────────────

def test_send_email_sync_builds_message_correctly(monkeypatch):
    captured = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            captured["host"] = host
            captured["port"] = port
        def starttls(self): captured["tls"] = True
        def login(self, user, password): captured["login"] = (user, password)
        def sendmail(self, from_addr, to_addrs, msg):
            captured["from_addr"] = from_addr
            captured["to_addrs"] = to_addrs
            captured["msg"] = msg
        def quit(self): captured["quit"] = True

    monkeypatch.setattr(notifications.smtplib, "SMTP", FakeSMTP)
    config = {"smtp_host": "smtp.example.com", "smtp_port": 587, "to_addr": "you@example.com",
              "from_addr": "sender@example.com", "smtp_username": "u", "smtp_password": "p",
              "use_tls": True}
    notifications._send_email_sync(config, "Test subject", "Test body")
    assert captured["host"] == "smtp.example.com"
    assert captured["tls"] is True
    assert captured["login"] == ("u", "p")
    assert captured["to_addrs"] == ["you@example.com"]
    assert "Test subject" in captured["msg"]


def test_send_email_is_noop_when_not_enabled(monkeypatch):
    called = {"n": 0}
    monkeypatch.setattr(notifications, "_send_email_sync", lambda *a, **k: called.__setitem__("n", called["n"]+1))
    notifications.set_email_config("email-user6", enabled=False, smtp_host="h", to_addr="t@example.com")
    notifications._send_email("email-user6", "s", "b")
    time.sleep(0.05)
    assert called["n"] == 0


def test_send_email_is_noop_when_not_fully_configured(monkeypatch):
    called = {"n": 0}
    monkeypatch.setattr(notifications, "_send_email_sync", lambda *a, **k: called.__setitem__("n", called["n"]+1))
    notifications.set_email_config("email-user7", enabled=True)  # no host/to_addr
    notifications._send_email("email-user7", "s", "b")
    time.sleep(0.05)
    assert called["n"] == 0


def test_send_email_increments_stats_on_success(monkeypatch):
    before = notifications.get_email_stats()["sent"]
    monkeypatch.setattr(notifications, "_send_email_sync", lambda *a, **k: None)
    notifications.set_email_config("email-user8", enabled=True, smtp_host="h", to_addr="t@example.com")
    notifications._send_email("email-user8", "s", "b")
    time.sleep(0.1)
    assert notifications.get_email_stats()["sent"] == before + 1


def test_send_email_increments_failed_stats_and_never_raises(monkeypatch):
    before = notifications.get_email_stats()["failed"]

    def boom(*a, **k):
        raise RuntimeError("smtp connection refused")

    monkeypatch.setattr(notifications, "_send_email_sync", boom)
    notifications.set_email_config("email-user9", enabled=True, smtp_host="h", to_addr="t@example.com")
    notifications._send_email("email-user9", "s", "b")  # must not raise
    time.sleep(0.1)
    assert notifications.get_email_stats()["failed"] == before + 1


# ── independent-channel gating on the four notify functions ─────────

def test_notify_critical_finding_fires_email_when_only_email_configured(monkeypatch):
    called = []
    monkeypatch.setattr(notifications, "_send_email", lambda uid, subj, body: called.append((subj, body)))
    monkeypatch.setattr(notifications, "_post_webhook", lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("webhook should not have been called")))
    notifications.set_email_config("email-user10", enabled=True, smtp_host="h", to_addr="t@example.com")
    # no webhook url configured for this user
    finding = {"id": "f1", "title": "Bad thing", "severity": "CRITICAL", "category": "x",
               "affected_asset": "10.0.0.1", "endpoint": "10.0.0.1:80"}
    assessment = {"id": "a1", "name": "Assess"}
    notifications.notify_critical_finding("email-user10", assessment, finding)
    assert len(called) == 1


def test_notify_critical_finding_noop_when_neither_channel_configured(monkeypatch):
    called = {"email": 0, "webhook": 0}
    monkeypatch.setattr(notifications, "_send_email", lambda *a, **k: called.__setitem__("email", called["email"]+1))
    monkeypatch.setattr(notifications, "_post_webhook", lambda *a, **k: called.__setitem__("webhook", called["webhook"]+1))
    finding = {"id": "f1", "title": "Bad thing", "severity": "CRITICAL", "category": "x",
               "affected_asset": "10.0.0.1", "endpoint": "10.0.0.1:80"}
    assessment = {"id": "a1", "name": "Assess"}
    notifications.notify_critical_finding("email-user11-fresh", assessment, finding)
    assert called == {"email": 0, "webhook": 0}


def test_notify_critical_finding_fires_both_channels_when_both_configured(monkeypatch):
    called = {"email": 0, "webhook": 0}
    monkeypatch.setattr(notifications, "_send_email", lambda *a, **k: called.__setitem__("email", called["email"]+1))
    monkeypatch.setattr(notifications, "_post_webhook", lambda *a, **k: called.__setitem__("webhook", called["webhook"]+1))
    notifications.set_webhook_url("email-user12", "https://example.com/hook")
    notifications.set_email_config("email-user12", enabled=True, smtp_host="h", to_addr="t@example.com")
    finding = {"id": "f1", "title": "Bad thing", "severity": "CRITICAL", "category": "x",
               "affected_asset": "10.0.0.1", "endpoint": "10.0.0.1:80"}
    assessment = {"id": "a1", "name": "Assess"}
    notifications.notify_critical_finding("email-user12", assessment, finding)
    assert called == {"email": 1, "webhook": 1}


# ── route-level tests ────────────────────────────────────────────────

def test_email_settings_route_round_trip(client):
    from tests.conftest import login
    login(client, "route-email-user1")
    r = client.get("/security/api/settings/email")
    assert r.status_code == 200
    assert r.get_json()["config"]["configured"] is False

    r = client.post("/security/api/settings/email", json={
        "enabled": True, "smtp_host": "smtp.example.com", "smtp_port": 587,
        "smtp_username": "u", "smtp_password": "secret", "use_tls": True,
        "from_addr": "from@example.com", "to_addr": "to@example.com",
    })
    assert r.status_code == 200
    body = r.get_json()["config"]
    assert body["configured"] is True
    assert "smtp_password" not in body


def test_email_settings_route_requires_csrf(raw_client):
    from tests.conftest import login
    login(raw_client, "route-email-user2")
    r = raw_client.post("/security/api/settings/email", json={"enabled": True})
    assert r.status_code == 403


def test_email_stats_route(client):
    from tests.conftest import login
    login(client, "route-email-user3")
    r = client.get("/security/api/settings/email/stats")
    assert r.status_code == 200
    stats = r.get_json()["stats"]
    assert "sent" in stats and "failed" in stats
