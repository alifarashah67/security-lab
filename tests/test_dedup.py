# -*- coding: utf-8 -*-
"""tests/test_dedup.py — v13's duplicate finding detection
(dedup.py, findings.set_duplicate_of(), and the three dedup routes)."""

import pytest

from orchestra_security import dedup, findings as findings_mod, storage


def _make_assessment(user_id, aid, name="Dedup Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


def _make(user_id, aid, *, title, asset="10.0.0.1", endpoint="10.0.0.1:443", category="tls_issue"):
    return findings_mod.create_finding(
        user_id, aid, title=title, category=category, severity="HIGH",
        affected_asset=asset, endpoint=endpoint, evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason",
    )


# ── find_duplicate_candidates() — same-CVE match ──────────────────────

def test_same_cve_id_is_a_certain_match():
    user_id = "dedup-user1"
    _make_assessment(user_id, "a1")
    f1 = _make(user_id, "a1", title="TLS cert expired", asset="1.1.1.1", endpoint="1.1.1.1:443")
    f2 = _make(user_id, "a1", title="Completely different wording", asset="2.2.2.2", endpoint="2.2.2.2:22")
    findings_mod.set_cve_id(user_id, f1["id"], "CVE-2023-1001", actor_user_id="u")
    findings_mod.set_cve_id(user_id, f2["id"], "CVE-2023-1001", actor_user_id="u")
    candidates = dedup.find_duplicate_candidates(user_id, "a1")
    assert len(candidates) == 1
    assert candidates[0]["score"] == 1.0
    assert candidates[0]["reason"] == "same CVE ID"


def test_different_cve_ids_are_not_matched():
    user_id = "dedup-user2"
    _make_assessment(user_id, "a1")
    f1 = _make(user_id, "a1", title="Issue A")
    f2 = _make(user_id, "a1", title="Issue B", asset="9.9.9.9", endpoint="9.9.9.9:1")
    findings_mod.set_cve_id(user_id, f1["id"], "CVE-2023-1001", actor_user_id="u")
    findings_mod.set_cve_id(user_id, f2["id"], "CVE-2023-1002", actor_user_id="u")
    assert dedup.find_duplicate_candidates(user_id, "a1") == []


# ── find_duplicate_candidates() — same asset/endpoint + similar title ─

def test_similar_title_on_same_asset_endpoint_is_a_match():
    user_id = "dedup-user3"
    _make_assessment(user_id, "a1")
    _make(user_id, "a1", title="TLS Certificate Expired")
    _make(user_id, "a1", title="Expired TLS Certificate")
    candidates = dedup.find_duplicate_candidates(user_id, "a1")
    assert len(candidates) == 1
    assert candidates[0]["reason"] == "similar title on same asset/endpoint"
    assert candidates[0]["score"] >= dedup.TITLE_SIMILARITY_THRESHOLD


def test_dissimilar_title_on_same_asset_endpoint_is_not_a_match():
    user_id = "dedup-user4"
    _make_assessment(user_id, "a1")
    _make(user_id, "a1", title="TLS Certificate Expired")
    _make(user_id, "a1", title="Directory listing enabled")
    assert dedup.find_duplicate_candidates(user_id, "a1") == []


def test_same_title_different_endpoint_is_not_a_match():
    user_id = "dedup-user5"
    _make_assessment(user_id, "a1")
    _make(user_id, "a1", title="TLS Certificate Expired", endpoint="1.1.1.1:443")
    _make(user_id, "a1", title="TLS Certificate Expired", endpoint="1.1.1.1:8443")
    assert dedup.find_duplicate_candidates(user_id, "a1") == []


def test_false_positive_findings_are_excluded_from_candidates():
    user_id = "dedup-user6"
    _make_assessment(user_id, "a1")
    f1 = _make(user_id, "a1", title="TLS Certificate Expired")
    f2 = _make(user_id, "a1", title="Expired TLS Certificate")
    findings_mod.review_finding(user_id, f1["id"], new_status="FALSE_POSITIVE", actor="human",
                                 actor_user_id="u", evidence_ids_to_add=None)
    assert dedup.find_duplicate_candidates(user_id, "a1") == []


def test_no_self_pairing():
    user_id = "dedup-user7"
    _make_assessment(user_id, "a1")
    _make(user_id, "a1", title="Only one finding")
    assert dedup.find_duplicate_candidates(user_id, "a1") == []


def test_already_confirmed_pair_is_not_re_suggested():
    user_id = "dedup-user8"
    _make_assessment(user_id, "a1")
    f1 = _make(user_id, "a1", title="TLS Certificate Expired")
    f2 = _make(user_id, "a1", title="Expired TLS Certificate")
    dedup.confirm_duplicate(user_id, f2["id"], f1["id"], actor_user_id="u")
    assert dedup.find_duplicate_candidates(user_id, "a1") == []


# ── confirm_duplicate() / reject_duplicate() ──────────────────────────

def test_confirm_duplicate_sets_fields():
    user_id = "dedup-user9"
    _make_assessment(user_id, "a1")
    f1 = _make(user_id, "a1", title="A")
    f2 = _make(user_id, "a1", title="B", asset="9.9.9.9", endpoint="9.9.9.9:1")
    updated = dedup.confirm_duplicate(user_id, f2["id"], f1["id"], actor_user_id="reviewer1")
    assert updated["duplicate_of"] == f1["id"]
    assert updated["duplicate_confirmed_by"] == "reviewer1"
    assert updated["duplicate_confirmed_at"] > 0


def test_confirm_duplicate_rejects_self_reference():
    user_id = "dedup-user10"
    _make_assessment(user_id, "a1")
    f1 = _make(user_id, "a1", title="A")
    with pytest.raises(dedup.DedupError):
        dedup.confirm_duplicate(user_id, f1["id"], f1["id"], actor_user_id="u")


def test_confirm_duplicate_raises_for_unknown_target():
    user_id = "dedup-user11"
    _make_assessment(user_id, "a1")
    f1 = _make(user_id, "a1", title="A")
    with pytest.raises(KeyError):
        dedup.confirm_duplicate(user_id, f1["id"], "does-not-exist", actor_user_id="u")


def test_reject_duplicate_clears_fields():
    user_id = "dedup-user12"
    _make_assessment(user_id, "a1")
    f1 = _make(user_id, "a1", title="A")
    f2 = _make(user_id, "a1", title="B", asset="9.9.9.9", endpoint="9.9.9.9:1")
    dedup.confirm_duplicate(user_id, f2["id"], f1["id"], actor_user_id="u")
    updated = dedup.reject_duplicate(user_id, f2["id"], actor_user_id="u")
    assert updated["duplicate_of"] == ""
    assert updated["duplicate_confirmed_at"] == 0.0


def test_list_duplicates_returns_only_flagged():
    user_id = "dedup-user13"
    _make_assessment(user_id, "a1")
    f1 = _make(user_id, "a1", title="A")
    f2 = _make(user_id, "a1", title="B", asset="9.9.9.9", endpoint="9.9.9.9:1")
    dedup.confirm_duplicate(user_id, f2["id"], f1["id"], actor_user_id="u")
    dupes = dedup.list_duplicates(user_id, "a1")
    assert len(dupes) == 1
    assert dupes[0]["id"] == f2["id"]


# ── route-level tests ─────────────────────────────────────────────────

def test_duplicate_routes_round_trip(client):
    from tests.conftest import login
    login(client, "dedup-route-user1")
    r = client.post("/security/api/assessments", json={"name": "Dedup Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f1 = _make("dedup-route-user1", aid, title="TLS Certificate Expired")
    f2 = _make("dedup-route-user1", aid, title="Expired TLS Certificate")

    r = client.get(f"/security/api/assessments/{aid}/duplicates/candidates")
    assert r.status_code == 200
    assert len(r.get_json()["candidates"]) == 1

    r = client.post(f"/security/api/findings/{f2['id']}/duplicate", json={"duplicate_of": f1["id"]})
    assert r.status_code == 200
    assert r.get_json()["finding"]["duplicate_of"] == f1["id"]

    r = client.delete(f"/security/api/findings/{f2['id']}/duplicate",
                       headers={"X-CSRF-Token": client.csrf_token})
    assert r.status_code == 200
    assert r.get_json()["finding"]["duplicate_of"] == ""


def test_confirm_duplicate_route_rejects_self(client):
    from tests.conftest import login
    login(client, "dedup-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Bad Dedup Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f1 = _make("dedup-route-user2", aid, title="A")
    r = client.post(f"/security/api/findings/{f1['id']}/duplicate", json={"duplicate_of": f1["id"]})
    assert r.status_code == 400
