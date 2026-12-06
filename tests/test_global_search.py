# -*- coding: utf-8 -*-
"""tests/test_global_search.py — v6's global search across a user's
assessments (search.search_all + the GET /security/api/search route)."""

from orchestra_security import findings as findings_mod, search as search_mod, storage


def _make_assessment(user_id, aid, name):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True,
    })


def _add_finding(user_id, aid, title, category="http_misconfiguration", asset="10.0.0.1", endpoint="10.0.0.1:80"):
    return findings_mod.create_finding(
        user_id, aid, title=title, category=category, severity="MEDIUM",
        affected_asset=asset, endpoint=endpoint, evidence_ids=[], generated_by_tool="http_inspector",
        deterministic_reasoning="test",
    )


def test_empty_query_returns_no_results():
    _make_assessment("search-user1", "a1", "Whatever")
    assert search_mod.search_all("search-user1", "") == []
    assert search_mod.search_all("search-user1", "   ") == []


def test_matches_finding_title():
    uid = "search-user2"
    _make_assessment(uid, "a1", "Q3 Review")
    _add_finding(uid, "a1", "SQL Injection in login form")
    results = search_mod.search_all(uid, "sql injection")
    assert len(results) == 1
    assert results[0]["assessment_id"] == "a1"
    assert len(results[0]["findings"]) == 1
    assert results[0]["matched_assessment_name"] is False


def test_matches_are_case_insensitive():
    uid = "search-user3"
    _make_assessment(uid, "a1", "Q3 Review")
    _add_finding(uid, "a1", "SQL Injection in login form")
    results = search_mod.search_all(uid, "SQL injection")
    assert len(results) == 1


def test_matches_affected_asset_and_endpoint():
    uid = "search-user4"
    _make_assessment(uid, "a1", "Q3 Review")
    _add_finding(uid, "a1", "Missing header", asset="192.168.1.50", endpoint="192.168.1.50:8080")
    results = search_mod.search_all(uid, "192.168.1.50")
    assert len(results) == 1
    assert results[0]["findings"][0]["affected_asset"] == "192.168.1.50"


def test_matches_assessment_name_with_no_matching_findings():
    uid = "search-user5"
    _make_assessment(uid, "a1", "Production Staging Review")
    _add_finding(uid, "a1", "Unrelated finding")
    results = search_mod.search_all(uid, "staging")
    assert len(results) == 1
    assert results[0]["matched_assessment_name"] is True
    assert results[0]["findings"] == []


def test_no_match_returns_empty_list():
    uid = "search-user6"
    _make_assessment(uid, "a1", "Q3 Review")
    _add_finding(uid, "a1", "Missing header")
    assert search_mod.search_all(uid, "nonexistent-term-xyz") == []


def test_only_returns_assessments_with_a_match():
    uid = "search-user7"
    _make_assessment(uid, "a1", "Match Me")
    _make_assessment(uid, "a2", "No Match Here")
    _add_finding(uid, "a1", "SQL Injection")
    _add_finding(uid, "a2", "Missing header")
    results = search_mod.search_all(uid, "injection")
    assert len(results) == 1
    assert results[0]["assessment_id"] == "a1"


def test_search_is_isolated_per_user():
    _make_assessment("search-user8", "a1", "Secret Project")
    assert search_mod.search_all("search-user9", "secret") == []


def test_multiple_assessments_can_both_match():
    uid = "search-user10"
    _make_assessment(uid, "a1", "Run 1")
    _make_assessment(uid, "a2", "Run 2")
    _add_finding(uid, "a1", "XSS in comment field")
    _add_finding(uid, "a2", "Stored XSS in profile page")
    results = search_mod.search_all(uid, "xss")
    assert len(results) == 2


# ── route-level tests ─────────────────────────────────────────────────

def test_search_route_end_to_end(client):
    from tests.conftest import login
    login(client, "route-search-user")
    token = client.get("/security/api/defaults").get_json()["defaults"]["csrf_token"]
    r = client.post("/security/api/assessments", json={"name": "Route Search Test"},
                     headers={"X-CSRF-Token": token})
    aid = r.get_json()["assessment"]["id"]
    _add_finding("route-search-user", aid, "Command injection via upload")

    r = client.get("/security/api/search?q=command%20injection")
    assert r.status_code == 200
    body = r.get_json()
    assert len(body["results"]) == 1
    assert body["results"][0]["assessment_id"] == aid


def test_search_route_empty_query_returns_empty_results(client):
    from tests.conftest import login
    login(client, "route-search-user2")
    r = client.get("/security/api/search?q=")
    assert r.status_code == 200
    assert r.get_json()["results"] == []


def test_search_route_missing_query_param_is_treated_as_empty(client):
    from tests.conftest import login
    login(client, "route-search-user3")
    r = client.get("/security/api/search")
    assert r.status_code == 200
    assert r.get_json()["results"] == []
