# -*- coding: utf-8 -*-
"""tests/test_api_tokens.py — v7's API key / token-based access for
external automation (orchestra_security/api_tokens.py, the CSRF bypass
in csrf.py, current_user_id()'s bearer-token resolution, and the
POST/GET/revoke token routes)."""

from orchestra_security import api_tokens


def test_create_token_returns_raw_token_once():
    result = api_tokens.create_token("tok-user1", "my token")
    assert result["token"].startswith(api_tokens.TOKEN_PREFIX)
    assert result["name"] == "my token"
    assert result["active"] is True
    assert "token_hash" not in result


def test_create_token_defaults_name_when_blank():
    result = api_tokens.create_token("tok-user2", "  ")
    assert result["name"] == "unnamed token"


def test_authenticate_resolves_owning_user():
    result = api_tokens.create_token("tok-user3", "t1")
    assert api_tokens.authenticate(result["token"]) == "tok-user3"


def test_authenticate_rejects_garbage_token():
    assert api_tokens.authenticate("sl_not_a_real_token") is None
    assert api_tokens.authenticate("") is None
    assert api_tokens.authenticate(None) is None
    assert api_tokens.authenticate("no-prefix-at-all") is None


def test_authenticate_updates_last_used_at():
    result = api_tokens.create_token("tok-user4", "t1")
    before = api_tokens.list_tokens("tok-user4")[0]["last_used_at"]
    assert before == 0.0
    api_tokens.authenticate(result["token"])
    after = api_tokens.list_tokens("tok-user4")[0]["last_used_at"]
    assert after > before


def test_list_tokens_never_exposes_hash_or_raw_token():
    api_tokens.create_token("tok-user5", "t1")
    for t in api_tokens.list_tokens("tok-user5"):
        assert "token_hash" not in t
        assert "token" not in t


def test_list_tokens_isolated_per_user():
    api_tokens.create_token("tok-user6", "mine")
    assert api_tokens.list_tokens("tok-user7") == []


def test_revoke_token_deactivates_and_stops_authentication():
    result = api_tokens.create_token("tok-user8", "t1")
    revoked = api_tokens.revoke_token("tok-user8", result["id"])
    assert revoked["active"] is False
    assert api_tokens.authenticate(result["token"]) is None


def test_revoke_token_returns_none_for_unknown_token():
    assert api_tokens.revoke_token("tok-user9", "does-not-exist") is None


def test_revoke_token_returns_none_for_wrong_owner():
    result = api_tokens.create_token("tok-user10", "t1")
    assert api_tokens.revoke_token("tok-user11", result["id"]) is None
    # still valid, since the "revoke" attempt from the wrong owner didn't apply
    assert api_tokens.authenticate(result["token"]) == "tok-user10"


# ── route-level tests ─────────────────────────────────────────────────

def test_create_and_list_token_routes(client):
    from tests.conftest import login
    login(client, "route-tok-user1")
    r = client.post("/security/api/tokens", json={"name": "nightly cron"})
    assert r.status_code == 200
    raw = r.get_json()["token"]["token"]
    assert raw.startswith("sl_")

    r = client.get("/security/api/tokens")
    assert r.status_code == 200
    assert len(r.get_json()["tokens"]) == 1
    assert "token" not in r.get_json()["tokens"][0]


def test_bearer_token_authenticates_and_bypasses_csrf(raw_client):
    from tests.conftest import login
    login(raw_client, "route-tok-user2")
    token_defaults = raw_client.get("/security/api/defaults").get_json()["defaults"]["csrf_token"]
    r = raw_client.post("/security/api/tokens", json={"name": "t1"},
                         headers={"X-CSRF-Token": token_defaults})
    raw = r.get_json()["token"]["token"]

    # a fresh client with NO session and NO CSRF header, only the bearer token
    fresh = raw_client.application.test_client()
    r = fresh.post("/security/api/assessments", json={"name": "Via token"},
                    headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 200
    assert r.get_json()["assessment"]["owner_user_id"] == "route-tok-user2"


def test_invalid_bearer_token_falls_back_to_normal_csrf_check(raw_client):
    fresh = raw_client.application.test_client()
    r = fresh.post("/security/api/assessments", json={"name": "X"},
                    headers={"Authorization": "Bearer sl_totally_invalid"})
    assert r.status_code == 403


def test_revoked_token_route_stops_authenticating(client):
    from tests.conftest import login
    login(client, "route-tok-user3")
    r = client.post("/security/api/tokens", json={"name": "t1"})
    token_id = r.get_json()["token"]["id"]
    raw = r.get_json()["token"]["token"]

    r = client.post(f"/security/api/tokens/{token_id}/revoke", json={})
    assert r.status_code == 200
    assert r.get_json()["token"]["active"] is False

    fresh = client.application.test_client()
    r = fresh.post("/security/api/assessments", json={"name": "After revoke"},
                    headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 403


def test_revoke_route_404_for_unknown_token(client):
    from tests.conftest import login
    login(client, "route-tok-user4")
    r = client.post("/security/api/tokens/does-not-exist/revoke", json={})
    assert r.status_code == 404
