# -*- coding: utf-8 -*-
"""tests/test_role_based_access.py — v7's role-based access
(orchestra_security/permissions.py + role-scoped API tokens + the
@require_role gate applied to mutating routes).

HONEST SCOPE: this codebase has one data owner per user_id; a role
scopes what a given TOKEN can do against that owner's own data, not a
second human's separate access level. A logged-in session is always
"admin" -- see permissions.py's module docstring. These tests confirm:
(1) the pure role-comparison logic in permissions.py, (2) that a
session-authenticated request is unaffected by any of this (still full
access, matching pre-v7 behavior), and (3) that a viewer/reviewer-role
token is actually blocked from routes above its role, while an
admin-role token (or no token / session-only) is not."""

from orchestra_security import permissions


# ── permissions.meets_minimum() ─────────────────────────────────────

def test_admin_meets_every_minimum():
    assert permissions.meets_minimum("admin", "viewer")
    assert permissions.meets_minimum("admin", "reviewer")
    assert permissions.meets_minimum("admin", "admin")


def test_viewer_does_not_meet_reviewer_or_admin_minimum():
    assert permissions.meets_minimum("viewer", "viewer")
    assert not permissions.meets_minimum("viewer", "reviewer")
    assert not permissions.meets_minimum("viewer", "admin")


def test_reviewer_meets_viewer_and_reviewer_not_admin():
    assert permissions.meets_minimum("reviewer", "viewer")
    assert permissions.meets_minimum("reviewer", "reviewer")
    assert not permissions.meets_minimum("reviewer", "admin")


def test_unrecognized_role_fails_closed():
    assert not permissions.meets_minimum("bogus-role", "viewer")


def test_is_valid_role():
    assert permissions.is_valid_role("viewer")
    assert permissions.is_valid_role("reviewer")
    assert permissions.is_valid_role("admin")
    assert not permissions.is_valid_role("superadmin")
    assert not permissions.is_valid_role("")
    assert not permissions.is_valid_role(None)


# ── route-level: session-only requests are unaffected (still "admin") ──

def test_session_only_request_has_full_access(client):
    from tests.conftest import login
    login(client, "role-route-user1")
    # create_assessment requires ADMIN -- a plain logged-in session
    # (no bearer token at all) must still be able to do this, exactly
    # like every pre-v7 test in this suite already assumes.
    r = client.post("/security/api/assessments", json={"name": "Session Test"})
    assert r.status_code == 200


# ── route-level: token role actually gates access ───────────────────

def _mint_token(client, name, role):
    r = client.post("/security/api/tokens", json={"name": name, "role": role})
    assert r.status_code == 200, r.get_json()
    return r.get_json()["token"]["token"]


def test_viewer_token_can_read_but_not_create_assessment(client):
    from tests.conftest import login
    login(client, "role-route-user2")
    raw = _mint_token(client, "viewer tok", "viewer")

    fresh = client.application.test_client()
    # read-only route: no @require_role gate at all (GET routes stay ungated)
    r = fresh.get("/security/api/defaults", headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 200

    # ADMIN-gated route: must be rejected for a viewer-role token
    r = fresh.post("/security/api/assessments", json={"name": "Should fail"},
                    headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 403
    assert "role" in r.get_json()["error"]


def test_reviewer_token_can_review_but_not_create_assessment(client):
    from tests.conftest import login
    login(client, "role-route-user3")
    # create an assessment as the real admin session first
    r = client.post("/security/api/assessments", json={"name": "Base"})
    aid = r.get_json()["assessment"]["id"]

    raw = _mint_token(client, "reviewer tok", "reviewer")
    fresh = client.application.test_client()

    # REVIEWER-gated route should succeed for a reviewer-role token
    r = fresh.post(f"/security/api/assessments/{aid}/ai/narrative", json={},
                    headers={"Authorization": f"Bearer {raw}"})
    # 503 is expected (no router configured in tests) -- the point is
    # it's NOT 403, i.e. the role check itself passed.
    assert r.status_code != 403

    # ADMIN-gated route should still be rejected for a reviewer-role token
    r = fresh.post("/security/api/assessments", json={"name": "Should fail"},
                    headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 403


def test_admin_token_has_full_access(client):
    from tests.conftest import login
    login(client, "role-route-user4")
    raw = _mint_token(client, "admin tok", "admin")
    fresh = client.application.test_client()
    r = fresh.post("/security/api/assessments", json={"name": "Via admin token"},
                    headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 200


def test_create_token_route_rejects_invalid_role(client):
    from tests.conftest import login
    login(client, "role-route-user5")
    r = client.post("/security/api/tokens", json={"name": "bad", "role": "superuser"})
    assert r.status_code == 400


def test_create_token_defaults_to_admin_role_when_omitted(client):
    from tests.conftest import login
    login(client, "role-route-user6")
    r = client.post("/security/api/tokens", json={"name": "no role specified"})
    assert r.status_code == 200
    assert r.get_json()["token"]["role"] == "admin"


def test_only_admin_can_mint_a_new_token(client):
    from tests.conftest import login
    login(client, "role-route-user7")
    raw = _mint_token(client, "viewer tok", "viewer")
    fresh = client.application.test_client()
    r = fresh.post("/security/api/tokens", json={"name": "escalation attempt", "role": "admin"},
                    headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 403
