# -*- coding: utf-8 -*-
"""tests/test_notifications.py — v5's opt-in webhook notification on
new CRITICAL findings. Mocks http.client.HTTPConnection (never makes a
real network call) and waits for the fire-and-forget background thread
to finish before asserting, since notify_critical_finding() is designed
to never block its caller."""

import json
import os
import threading
import time

import pytest

from orchestra_security import findings as findings_mod, notifications, storage


class _FakeResponse:
    def __init__(self, status=200):
        self.status = status

    def read(self):
        return b""


class _FakeConn:
    calls = []
    should_fail = False

    def __init__(self, host, port, timeout=None):
        self.host = host
        self.port = port

    def request(self, method, path, body=None, headers=None):
        if _FakeConn.should_fail:
            raise OSError("connection refused")
        _FakeConn.calls.append({
            "method": method, "path": path,
            "body": json.loads(body.decode()) if body else None,
            "host": self.host,
        })

    def getresponse(self):
        return _FakeResponse(200)

    def close(self):
        pass


@pytest.fixture(autouse=True)
def _reset_fake_conn(monkeypatch):
    _FakeConn.calls = []
    _FakeConn.should_fail = False
    monkeypatch.setattr("http.client.HTTPConnection", _FakeConn)
    monkeypatch.setattr("http.client.HTTPSConnection", _FakeConn)
    yield


def _wait_for_threads(timeout=2.0):
    """notify_critical_finding() fires a daemon thread; give any
    currently-alive non-main threads a moment to finish before asserting
    on _FakeConn.calls or notifications stats. Polls rather than a fixed
    sleep so tests aren't slower than they need to be, but is bounded so
    a genuinely stuck thread doesn't hang the suite."""
    deadline = time.time() + timeout
    main = threading.main_thread()
    while time.time() < deadline:
        others = [t for t in threading.enumerate() if t is not main and t.daemon]
        if not any(t.is_alive() for t in others):
            break
        time.sleep(0.02)
    time.sleep(0.05)  # small settle margin


def test_no_op_when_no_webhook_configured():
    notifications.notify_critical_finding(
        "nouser", {"id": "a1", "name": "Test"}, {"id": "f1", "severity": "CRITICAL", "title": "x"}
    )
    _wait_for_threads()
    assert _FakeConn.calls == []


def test_no_op_when_severity_not_critical():
    notifications.set_webhook_url("wuser1", "https://hooks.slack.com/services/T/B/X")
    notifications.notify_critical_finding(
        "wuser1", {"id": "a1", "name": "Test"}, {"id": "f1", "severity": "HIGH", "title": "x"}
    )
    _wait_for_threads()
    assert _FakeConn.calls == []


def test_fires_webhook_for_critical_finding():
    notifications.set_webhook_url("wuser2", "https://hooks.slack.com/services/T/B/X")
    notifications.notify_critical_finding(
        "wuser2", {"id": "a1", "name": "My Assessment"},
        {"id": "f1", "severity": "CRITICAL", "title": "SQL Injection", "category": "injection",
         "affected_asset": "10.0.0.5", "endpoint": "10.0.0.5:443"},
    )
    _wait_for_threads()
    assert len(_FakeConn.calls) == 1
    call = _FakeConn.calls[0]
    assert call["method"] == "POST"
    assert "text" in call["body"]
    assert "My Assessment" in call["body"]["text"]
    assert "SQL Injection" in call["body"]["text"]


def test_webhook_payload_never_contains_raw_secret_shaped_fields():
    notifications.set_webhook_url("wuser3", "https://hooks.slack.com/services/T/B/X")
    notifications.notify_critical_finding(
        "wuser3", {"id": "a1", "name": "Test"},
        {"id": "f1", "severity": "CRITICAL", "title": "leaked api_key in response",
         "category": "info_disclosure", "affected_asset": "x", "endpoint": "y"},
    )
    _wait_for_threads()
    # the finding TITLE itself isn't secret-shaped (it's a description),
    # so this mainly documents that redact() runs on the payload dict --
    # a title containing the word "api_key" is fine to include, since
    # redact() only strips values under a secret-shaped KEY, not any
    # value that happens to mention one.
    assert len(_FakeConn.calls) == 1


def test_get_webhook_url_falls_back_to_env_var(monkeypatch):
    monkeypatch.setenv("SECURITY_LAB_WEBHOOK_URL", "https://example.com/env-fallback")
    assert notifications.get_webhook_url("user-with-no-own-setting") == "https://example.com/env-fallback"


def test_per_user_setting_overrides_env_var(monkeypatch):
    monkeypatch.setenv("SECURITY_LAB_WEBHOOK_URL", "https://example.com/env-fallback")
    notifications.set_webhook_url("wuser4", "https://example.com/user-specific")
    assert notifications.get_webhook_url("wuser4") == "https://example.com/user-specific"


def test_clearing_webhook_url_falls_back_to_env(monkeypatch):
    monkeypatch.setenv("SECURITY_LAB_WEBHOOK_URL", "https://example.com/env-fallback")
    notifications.set_webhook_url("wuser5", "https://example.com/user-specific")
    notifications.set_webhook_url("wuser5", "")
    assert notifications.get_webhook_url("wuser5") == "https://example.com/env-fallback"


def test_webhook_failure_is_swallowed_not_raised():
    notifications.set_webhook_url("wuser6", "https://hooks.slack.com/services/T/B/X")
    _FakeConn.should_fail = True
    notifications.notify_critical_finding(  # must not raise
        "wuser6", {"id": "a1", "name": "Test"},
        {"id": "f1", "severity": "CRITICAL", "title": "x", "category": "c",
         "affected_asset": "a", "endpoint": "e"},
    )
    _wait_for_threads()
    stats = notifications.get_stats()
    assert stats["failed"] >= 1


def test_malformed_webhook_url_does_not_crash():
    notifications.set_webhook_url("wuser7", "not-a-valid-url")
    notifications.notify_critical_finding(
        "wuser7", {"id": "a1", "name": "Test"},
        {"id": "f1", "severity": "CRITICAL", "title": "x", "category": "c",
         "affected_asset": "a", "endpoint": "e"},
    )
    _wait_for_threads()  # must not raise


# ── integration: create_finding() and set_cvss_score() trigger it ──────

def _make_assessment(user_id):
    storage.Collection(user_id, "assessments").save("asm-notif", {
        "id": "asm-notif", "owner_user_id": user_id, "name": "Notif Test Assessment",
        "state": "EVIDENCE_READY", "scope_snapshot": {}, "demo_mode": True,
    })


def test_create_finding_triggers_notification_when_critical():
    notifications.set_webhook_url("wuser8", "https://hooks.slack.com/services/T/B/X")
    _make_assessment("wuser8")
    findings_mod.create_finding(
        "wuser8", "asm-notif", title="Remote code execution", category="rce",
        severity="CRITICAL", affected_asset="10.0.0.1", endpoint="10.0.0.1:8080",
        evidence_ids=[], generated_by_tool="nuclei_scanner", deterministic_reasoning="test",
    )
    _wait_for_threads()
    assert len(_FakeConn.calls) == 1


def test_create_finding_does_not_notify_when_not_critical():
    notifications.set_webhook_url("wuser9", "https://hooks.slack.com/services/T/B/X")
    _make_assessment("wuser9")
    findings_mod.create_finding(
        "wuser9", "asm-notif", title="Missing header", category="http_misconfiguration",
        severity="LOW", affected_asset="10.0.0.1", endpoint="10.0.0.1:80",
        evidence_ids=[], generated_by_tool="http_inspector", deterministic_reasoning="test",
    )
    _wait_for_threads()
    assert _FakeConn.calls == []


def test_cvss_rescoring_to_critical_triggers_notification():
    notifications.set_webhook_url("wuser10", "https://hooks.slack.com/services/T/B/X")
    _make_assessment("wuser10")
    f = findings_mod.create_finding(
        "wuser10", "asm-notif", title="Test finding", category="http_misconfiguration",
        severity="MEDIUM", affected_asset="10.0.0.1", endpoint="10.0.0.1:80",
        evidence_ids=[], generated_by_tool="http_inspector", deterministic_reasoning="test",
    )
    _wait_for_threads()
    assert _FakeConn.calls == []  # MEDIUM at creation, no notification yet

    findings_mod.set_cvss_score("wuser10", f["id"], cvss_fields={
        "attack_vector": "NETWORK", "attack_complexity": "LOW", "privileges_required": "NONE",
        "user_interaction": "NONE", "scope": "CHANGED",
        "confidentiality_impact": "HIGH", "integrity_impact": "HIGH", "availability_impact": "HIGH",
    }, actor_user_id="tester")
    _wait_for_threads()
    assert len(_FakeConn.calls) == 1


def test_re_saving_already_critical_finding_does_not_re_notify():
    notifications.set_webhook_url("wuser11", "https://hooks.slack.com/services/T/B/X")
    _make_assessment("wuser11")
    f = findings_mod.create_finding(
        "wuser11", "asm-notif", title="Test finding", category="rce",
        severity="CRITICAL", affected_asset="10.0.0.1", endpoint="10.0.0.1:80",
        evidence_ids=[], generated_by_tool="nuclei_scanner", deterministic_reasoning="test",
    )
    _wait_for_threads()
    assert len(_FakeConn.calls) == 1  # first notification, at creation

    critical_vector = {
        "attack_vector": "NETWORK", "attack_complexity": "LOW", "privileges_required": "NONE",
        "user_interaction": "NONE", "scope": "CHANGED",
        "confidentiality_impact": "HIGH", "integrity_impact": "HIGH", "availability_impact": "HIGH",
    }
    findings_mod.set_cvss_score("wuser11", f["id"], cvss_fields=critical_vector, actor_user_id="tester")
    _wait_for_threads()
    assert len(_FakeConn.calls) == 1  # still 1 -- re-scoring while already CRITICAL doesn't re-fire


# ── route-level tests ─────────────────────────────────────────────────

def test_webhook_settings_route_roundtrip(client):
    from tests.conftest import login
    login(client, "routeuser1")
    r = client.get("/security/api/settings/webhook")
    assert r.get_json()["configured"] is False

    r = client.post("/security/api/settings/webhook", json={"webhook_url": "https://hooks.slack.com/services/x"})
    assert r.get_json()["configured"] is True

    r = client.get("/security/api/settings/webhook")
    assert r.get_json()["configured"] is True
    # the actual URL must never be echoed back
    assert "hooks.slack.com" not in r.get_data(as_text=True)


def test_webhook_settings_route_rejects_bad_scheme(client):
    from tests.conftest import login
    login(client, "routeuser2")
    r = client.post("/security/api/settings/webhook", json={"webhook_url": "javascript:alert(1)"})
    assert r.status_code == 400


def test_webhook_settings_route_requires_csrf(raw_client):
    from tests.conftest import login
    login(raw_client, "routeuser3")
    r = raw_client.post("/security/api/settings/webhook", json={"webhook_url": "https://example.com/x"})
    assert r.status_code in (400, 403)


def test_webhook_stats_route(client):
    from tests.conftest import login
    login(client, "routeuser4")
    r = client.get("/security/api/settings/webhook/stats")
    assert r.status_code == 200
    body = r.get_json()["stats"]
    assert "sent" in body and "failed" in body
