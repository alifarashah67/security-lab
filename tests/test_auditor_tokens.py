# -*- coding: utf-8 -*-
"""tests/test_auditor_tokens.py — v15's token expiry + external
auditor token role (orchestra_security/api_tokens.py's expires_at/kind
extensions and create_auditor_token()), plus the new
/security/api/auditor-tokens route."""

import time

import pytest

from orchestra_security import api_tokens, permissions


# ── token expiry (generic, applies to any token) ────────────────────

def test_token_with_no_expiry_authenticates_forever_like_before_v15():
    result = api_tokens.create_token("tok-user1", "no-expiry")
    user_id = api_tokens.authenticate(result["token"])
    assert user_id == "tok-user1"
    assert result["expires_at"] == 0.0


def test_token_with_future_expiry_authenticates():
    result = api_tokens.create_token("tok-user2", "future", expires_in_days=30)
    assert result["expires_at"] > time.time()
    assert api_tokens.authenticate(result["token"]) == "tok-user2"


def test_expired_token_fails_to_authenticate():
    result = api_tokens.create_token("tok-user3", "short-lived", expires_in_days=1)
    # Simulate time passing past expiry by checking directly against a
    # future `now` rather than sleeping in the test suite.
    record = api_tokens._resolve_active_record(result["token"], now=time.time() + 2 * 86400)
    assert record is None


def test_expired_token_still_listed_until_revoked():
    result = api_tokens.create_token("tok-user4", "short-lived", expires_in_days=1)
    tokens = api_tokens.list_tokens("tok-user4")
    assert any(t["id"] == result["id"] for t in tokens)


def test_create_token_rejects_negative_expiry():
    with pytest.raises(api_tokens.InvalidIPAllowlist):
        api_tokens.create_token("tok-user5", "bad", expires_in_days=-5)


def test_create_token_rejects_zero_expiry():
    with pytest.raises(api_tokens.InvalidIPAllowlist):
        api_tokens.create_token("tok-user6", "bad", expires_in_days=0)


def test_create_token_default_kind_is_standard():
    result = api_tokens.create_token("tok-user7", "plain")
    assert result["kind"] == "standard"


# ── create_auditor_token() ───────────────────────────────────────────

def test_create_auditor_token_is_viewer_role_with_expiry():
    result = api_tokens.create_auditor_token("aud-user1", "external audit Q3")
    assert result["role"] == permissions.VIEWER
    assert result["kind"] == "auditor"
    assert result["expires_at"] > time.time()


def test_create_auditor_token_default_expiry_is_14_days():
    before = time.time()
    result = api_tokens.create_auditor_token("aud-user2", "auditor")
    expected = before + api_tokens.DEFAULT_AUDITOR_EXPIRES_IN_DAYS * 86400
    assert abs(result["expires_at"] - expected) < 5  # within a few seconds of test execution


def test_create_auditor_token_custom_expiry():
    result = api_tokens.create_auditor_token("aud-user3", "auditor", expires_in_days=3)
    expected = time.time() + 3 * 86400
    assert abs(result["expires_at"] - expected) < 5


def test_auditor_token_authenticates_and_resolves_viewer_role():
    result = api_tokens.create_auditor_token("aud-user4", "auditor")
    assert api_tokens.authenticate(result["token"]) == "aud-user4"
    assert api_tokens.get_role(result["token"]) == permissions.VIEWER


def test_auditor_token_expires_like_any_other_token():
    result = api_tokens.create_auditor_token("aud-user5", "auditor", expires_in_days=1)
    record = api_tokens._resolve_active_record(result["token"], now=time.time() + 5 * 86400)
    assert record is None


def test_auditor_token_revocable_through_generic_revoke():
    result = api_tokens.create_auditor_token("aud-user6", "auditor")
    revoked = api_tokens.revoke_token("aud-user6", result["id"])
    assert revoked["active"] is False
    assert api_tokens.authenticate(result["token"]) is None


# ── route-level tests ─────────────────────────────────────────────────

def test_auditor_token_route_creates_viewer_token(client):
    from tests.conftest import login
    login(client, "route-aud-user1")
    r = client.post("/security/api/auditor-tokens", json={"name": "External auditor", "expires_in_days": 10})
    assert r.status_code == 200
    body = r.get_json()["token"]
    assert body["role"] == "viewer"
    assert body["kind"] == "auditor"
    assert "token" in body


def test_auditor_token_route_appears_in_token_list(client):
    from tests.conftest import login
    login(client, "route-aud-user2")
    client.post("/security/api/auditor-tokens", json={"name": "External auditor"})
    r = client.get("/security/api/tokens")
    tokens = r.get_json()["tokens"]
    assert any(t["kind"] == "auditor" for t in tokens)


def test_auditor_token_used_as_bearer_grants_viewer_access(client):
    from tests.conftest import login
    login(client, "route-aud-user3")
    r = client.post("/security/api/auditor-tokens", json={"name": "External auditor"})
    raw_token = r.get_json()["token"]["token"]

    # A viewer-role token can read (GET routes carry no @require_role,
    # so any authenticated caller including a viewer token can read).
    r2 = client.get("/security/api/assessments", headers={"Authorization": f"Bearer {raw_token}"})
    assert r2.status_code == 200

    # But it cannot create an assessment (ADMIN-only route).
    r3 = client.post("/security/api/assessments", json={"name": "should be blocked"},
                      headers={"Authorization": f"Bearer {raw_token}"})
    assert r3.status_code == 403
