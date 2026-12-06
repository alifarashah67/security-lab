# -*- coding: utf-8 -*-
from tests.conftest import login


def test_missing_csrf_token_rejected(raw_client):
    login(raw_client)
    r = raw_client.post("/security/api/assessments", json={"name": "no-token"})
    assert r.status_code == 403
    assert r.get_json()["ok"] is False


def test_invalid_csrf_token_rejected(raw_client):
    login(raw_client)
    raw_client.get("/security/api/defaults")  # establishes a real token in session, we won't use it
    r = raw_client.post("/security/api/assessments", json={"name": "bad-token"},
                         headers={"X-CSRF-Token": "totally-made-up-value"})
    assert r.status_code == 403


def test_valid_csrf_token_accepted(raw_client):
    login(raw_client)
    d = raw_client.get("/security/api/defaults").get_json()
    token = d["defaults"]["csrf_token"]
    r = raw_client.post("/security/api/assessments", json={"name": "good-token"},
                         headers={"X-CSRF-Token": token})
    assert r.status_code == 200
    assert r.get_json()["ok"] is True


def test_token_from_different_session_rejected(raw_client, app):
    login(raw_client)
    d = raw_client.get("/security/api/defaults").get_json()
    my_token = d["defaults"]["csrf_token"]

    other_client = app.test_client()
    login(other_client, "someone-else")
    other_client.get("/security/api/defaults")  # gives THEM their own different token

    # attacker forging a request with the victim's token but their OWN
    # session cookie should not be accepted -- the token must match the
    # requesting session's own stored value, not just be "a" valid token
    r = other_client.post("/security/api/assessments", json={"name": "cross-session"},
                           headers={"X-CSRF-Token": my_token})
    assert r.status_code == 403


def test_get_routes_do_not_require_csrf(raw_client):
    login(raw_client)
    r = raw_client.get("/security/api/assessments")
    assert r.status_code == 200


def test_client_fixture_auto_attaches_valid_token(client):
    """Sanity check on the test infrastructure itself: the shared
    `client` fixture used by every other route test should just work
    without each test having to think about CSRF."""
    login(client)
    r = client.post("/security/api/assessments", json={"name": "auto-csrf-works"})
    assert r.status_code == 200
