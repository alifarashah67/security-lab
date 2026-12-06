# -*- coding: utf-8 -*-
"""tests/test_public_links.py — v10's time-limited public report links
(orchestra_security/public_links.py and the owner-side management +
no-login viewing routes in security_lab.py).

Note: Flask's test client bypasses the HOST app's own login gate
entirely (that gate lives in a different file, app.py, never loaded by
this test suite) -- see public_links.py's module docstring for the
honest caveat about what this means for the REAL production
deployment vs. what these tests can verify (the route's own logic)."""

import pytest

from orchestra_security import findings as findings_mod, public_links, storage


def _make_assessment(user_id, aid, name="Public Link Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {"target_host": "127.0.0.1"}, "demo_mode": True, "created_at": 1000,
    })


# ── public_links.py unit tests ──────────────────────────────────────

def test_create_link_returns_raw_token_once():
    _make_assessment("pl-owner1", "a1")
    record = public_links.create_link("pl-owner1", "a1")
    assert record["url_token"].startswith(public_links.TOKEN_PREFIX)
    assert "token_hash" not in record


def test_list_links_never_includes_token_or_hash():
    _make_assessment("pl-owner2", "a1")
    public_links.create_link("pl-owner2", "a1")
    links = public_links.list_links("pl-owner2", "a1")
    assert len(links) == 1
    assert "url_token" not in links[0]
    assert "token_hash" not in links[0]


def test_create_link_rejects_invalid_report_type():
    with pytest.raises(public_links.InvalidPublicLink):
        public_links.create_link("pl-owner3", "a1", report_type="raw_dump")


def test_create_link_rejects_non_positive_expiry():
    with pytest.raises(public_links.InvalidPublicLink):
        public_links.create_link("pl-owner4", "a1", expires_in_days=0)
    with pytest.raises(public_links.InvalidPublicLink):
        public_links.create_link("pl-owner4", "a1", expires_in_days=-1)


def test_resolve_link_returns_record_for_valid_token():
    _make_assessment("pl-owner5", "a1")
    record = public_links.create_link("pl-owner5", "a1")
    resolved = public_links.resolve_link(record["url_token"])
    assert resolved is not None
    assert resolved["owner_user_id"] == "pl-owner5"
    assert resolved["assessment_id"] == "a1"


def test_resolve_link_returns_none_for_garbage_token():
    assert public_links.resolve_link("not-a-real-token") is None
    assert public_links.resolve_link("") is None
    assert public_links.resolve_link(None) is None


def test_resolve_link_returns_none_after_expiry():
    _make_assessment("pl-owner6", "a1")
    record = public_links.create_link("pl-owner6", "a1", expires_in_days=1)
    assert public_links.resolve_link(record["url_token"], now=record["created_at"] + 1) is not None
    assert public_links.resolve_link(record["url_token"], now=record["expires_at"] + 1) is None


def test_revoke_link_disables_it():
    _make_assessment("pl-owner7", "a1")
    record = public_links.create_link("pl-owner7", "a1")
    public_links.revoke_link("pl-owner7", record["id"])
    assert public_links.resolve_link(record["url_token"]) is None


def test_revoke_link_mismatched_owner_does_nothing():
    _make_assessment("pl-owner8", "a1")
    record = public_links.create_link("pl-owner8", "a1")
    assert public_links.revoke_link("pl-someone-else", record["id"]) is None
    assert public_links.resolve_link(record["url_token"]) is not None


# ── owner-side route tests ───────────────────────────────────────────

def test_owner_can_create_list_and_revoke_a_public_link(client):
    from tests.conftest import login
    login(client, "route-pl-owner1")
    r = client.post("/security/api/assessments", json={"name": "Route Public Link Test"})
    aid = r.get_json()["assessment"]["id"]

    r = client.post(f"/security/api/assessments/{aid}/public-links", json={"report_type": "executive"})
    assert r.status_code == 200
    link_id = r.get_json()["link"]["id"]
    token = r.get_json()["link"]["url_token"]

    r = client.get(f"/security/api/assessments/{aid}/public-links")
    assert len(r.get_json()["links"]) == 1

    r = client.post(f"/security/api/assessments/{aid}/public-links/{link_id}/revoke", json={})
    assert r.status_code == 200

    r = client.get(f"/security/public/{token}")
    assert r.status_code == 404


def test_create_public_link_route_rejects_bad_report_type(client):
    from tests.conftest import login
    login(client, "route-pl-owner2")
    r = client.post("/security/api/assessments", json={"name": "Route Public Link Test 2"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/public-links", json={"report_type": "bogus"})
    assert r.status_code == 400


def test_create_public_link_route_404_for_unknown_assessment(client):
    from tests.conftest import login
    login(client, "route-pl-owner3")
    r = client.post("/security/api/assessments/does-not-exist/public-links", json={})
    assert r.status_code == 404


# ── the actual no-login view route ──────────────────────────────────

def test_public_view_route_returns_executive_summary(client):
    from tests.conftest import login
    login(client, "route-pl-owner4")
    r = client.post("/security/api/assessments", json={"name": "Route Public View Test"})
    aid = r.get_json()["assessment"]["id"]
    findings_mod.create_finding(
        "route-pl-owner4", aid, title="Missing headers", category="http_misconfiguration",
        severity="LOW", affected_asset="x", endpoint="y", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    r = client.post(f"/security/api/assessments/{aid}/public-links", json={"report_type": "executive"})
    token = r.get_json()["link"]["url_token"]

    r = client.get(f"/security/public/{token}")
    assert r.status_code == 200
    body = r.get_json()
    assert body["report_type"] == "executive"
    assert body["report"]["assessment_name"] == "Route Public View Test"
    assert body["report"]["total_findings"] == 1


def test_public_view_route_technical_report(client):
    from tests.conftest import login
    login(client, "route-pl-owner5")
    r = client.post("/security/api/assessments", json={"name": "Route Public View Test 2"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/public-links", json={"report_type": "technical"})
    token = r.get_json()["link"]["url_token"]

    r = client.get(f"/security/public/{token}")
    assert r.status_code == 200
    assert r.get_json()["report_type"] == "technical"
    assert r.get_json()["report"]["assessment"]["name"] == "Route Public View Test 2"


def test_public_view_route_404_for_bad_token(client):
    r = client.get("/security/public/pl_totally_fake_token")
    assert r.status_code == 404


def test_public_view_route_does_not_require_session_or_csrf(app):
    """This route does not call current_user_id() or check CSRF at all
    -- exercised here with a completely fresh client that never logs
    in or fetches a CSRF token, unlike every other test in this suite."""
    from orchestra_security import storage as storage_mod
    _make_assessment_no_client("pl-owner-nosession", "a1")
    record = public_links.create_link("pl-owner-nosession", "a1")

    fresh_client = app.test_client()  # never logged in, no CSRF token fetched
    r = fresh_client.get(f"/security/public/{record['url_token']}")
    assert r.status_code == 200


def _make_assessment_no_client(user_id, aid):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": "No Session Test",
        "state": "DRAFT", "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
