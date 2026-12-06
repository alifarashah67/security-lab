# -*- coding: utf-8 -*-
"""tests/test_webhook_signing.py — v9's optional HMAC-SHA256 signing
of outbound webhook payloads (orchestra_security/notifications.py)."""

import hashlib
import hmac
import json

from orchestra_security import notifications


# ── secret management ────────────────────────────────────────────────

def test_no_secret_by_default():
    status = notifications.get_signing_status("sig-user1")
    assert status["signing_enabled"] is False


def test_generate_webhook_secret_enables_signing():
    secret = notifications.generate_webhook_secret("sig-user2")
    assert len(secret) >= 32
    assert notifications.get_signing_status("sig-user2")["signing_enabled"] is True


def test_generate_webhook_secret_never_echoed_back_by_status():
    notifications.generate_webhook_secret("sig-user3")
    status = notifications.get_signing_status("sig-user3")
    assert "secret" not in status
    assert set(status.keys()) == {"signing_enabled"}


def test_regenerating_secret_produces_a_new_value():
    s1 = notifications.generate_webhook_secret("sig-user4")
    s2 = notifications.generate_webhook_secret("sig-user4")
    assert s1 != s2


def test_clear_webhook_secret_disables_signing():
    notifications.generate_webhook_secret("sig-user5")
    notifications.clear_webhook_secret("sig-user5")
    assert notifications.get_signing_status("sig-user5")["signing_enabled"] is False


# ── sign_payload() (pure function) ──────────────────────────────────

def test_sign_payload_matches_manual_hmac():
    body = json.dumps({"text": "hello"}).encode("utf-8")
    expected = hmac.new(b"my-secret", body, hashlib.sha256).hexdigest()
    assert notifications.sign_payload("my-secret", body) == expected


def test_sign_payload_different_secrets_produce_different_signatures():
    body = b'{"text":"x"}'
    assert notifications.sign_payload("secret-a", body) != notifications.sign_payload("secret-b", body)


# ── _post_webhook() actually attaches the signature header ─────────

def test_post_webhook_attaches_signature_header_when_secret_given(monkeypatch):
    captured = {}

    class FakeResponse:
        status = 200
        def read(self): return b""

    class FakeConn:
        def __init__(self, *a, **k): pass
        def request(self, method, path, body=None, headers=None):
            captured["headers"] = headers
            captured["body"] = body
        def getresponse(self): return FakeResponse()
        def close(self): pass

    monkeypatch.setattr("http.client.HTTPSConnection", FakeConn)
    notifications._post_webhook("https://example.com/hook", {"text": "hi"}, secret="s3cr3t")

    assert "X-Security-Lab-Signature" in captured["headers"]
    assert captured["headers"]["X-Security-Lab-Signature"].startswith("sha256=")
    expected = "sha256=" + hmac.new(b"s3cr3t", captured["body"], hashlib.sha256).hexdigest()
    assert captured["headers"]["X-Security-Lab-Signature"] == expected
    assert "X-Security-Lab-Signature-Timestamp" in captured["headers"]


def test_post_webhook_no_signature_header_without_secret(monkeypatch):
    captured = {}

    class FakeResponse:
        status = 200
        def read(self): return b""

    class FakeConn:
        def __init__(self, *a, **k): pass
        def request(self, method, path, body=None, headers=None):
            captured["headers"] = headers
        def getresponse(self): return FakeResponse()
        def close(self): pass

    monkeypatch.setattr(notifications.http.client, "HTTPSConnection", FakeConn)
    notifications._post_webhook("https://example.com/hook", {"text": "hi"}, secret=None)
    assert "X-Security-Lab-Signature" not in captured["headers"]


# ── notify_* functions pass the user's own secret through ──────────

def test_notify_critical_finding_signs_when_secret_configured(monkeypatch):
    notifications.set_webhook_url("sig-user6", "https://hooks.example.com/x")
    notifications.generate_webhook_secret("sig-user6")

    captured = {}
    def fake_post(url, payload, secret=None):
        captured["secret"] = secret
    monkeypatch.setattr(notifications, "_post_webhook", fake_post)

    notifications.notify_critical_finding(
        "sig-user6", {"id": "asm_1", "name": "n"},
        {"id": "fnd_1", "title": "t", "category": "c", "affected_asset": "a", "endpoint": "e", "severity": "CRITICAL"},
    )
    import time as _t; _t.sleep(0.05)  # let the daemon thread run
    assert captured.get("secret")


def test_notify_critical_finding_no_secret_when_not_configured(monkeypatch):
    notifications.set_webhook_url("sig-user7", "https://hooks.example.com/x")

    captured = {}
    def fake_post(url, payload, secret=None):
        captured["secret"] = secret
    monkeypatch.setattr(notifications, "_post_webhook", fake_post)

    notifications.notify_critical_finding(
        "sig-user7", {"id": "asm_1", "name": "n"},
        {"id": "fnd_1", "title": "t", "category": "c", "affected_asset": "a", "endpoint": "e", "severity": "CRITICAL"},
    )
    import time as _t; _t.sleep(0.05)
    assert captured.get("secret") is None


# ── route-level tests ─────────────────────────────────────────────────

def test_signing_settings_route_round_trip(client):
    from tests.conftest import login
    login(client, "route-sig-user1")
    r = client.get("/security/api/settings/webhook/signing")
    assert r.status_code == 200
    assert r.get_json()["signing_enabled"] is False

    r = client.post("/security/api/settings/webhook/signing/generate", json={})
    assert r.status_code == 200
    assert len(r.get_json()["secret"]) >= 32

    r = client.get("/security/api/settings/webhook/signing")
    assert r.get_json()["signing_enabled"] is True

    r = client.post("/security/api/settings/webhook/signing/revoke", json={})
    assert r.status_code == 200
    assert r.get_json()["signing_enabled"] is False


def test_signing_generate_route_requires_csrf(raw_client):
    from tests.conftest import login
    login(raw_client, "route-sig-user2")
    r = raw_client.post("/security/api/settings/webhook/signing/generate", json={})
    assert r.status_code == 403
