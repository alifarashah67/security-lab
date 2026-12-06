# -*- coding: utf-8 -*-
"""tests/test_regression.py — v16's regression detection
(orchestra_security/regression.py), findings.set_regression_of(), and
the candidates/confirm/reject routes."""

import time

import pytest

from orchestra_security import findings as findings_mod, regression, storage


def _make_assessment(user_id, aid="a-regr-1"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": "Regression Test", "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True,
    })


def _make_finding(user_id, aid, **overrides):
    f = findings_mod.create_finding(
        user_id, aid, title=overrides.pop("title", "finding"), category=overrides.pop("category", "http_misconfiguration"),
        severity="HIGH", affected_asset=overrides.pop("affected_asset", "10.0.0.1"),
        endpoint=overrides.pop("endpoint", "10.0.0.1:80"), evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    if overrides:
        coll = storage.Collection(user_id, "findings")
        f.update(overrides)
        coll.save(f["id"], f)
    return f


def _remediate(user_id, finding_id, at):
    coll = storage.Collection(user_id, "findings")
    f = coll.load(finding_id)
    f["status"] = "REMEDIATED"
    f["status_history"].append({"from": "VERIFIED", "to": "REMEDIATED", "at": at, "by": "human", "reason": "fixed"})
    coll.save(finding_id, f)
    return f


# ── find_regression_candidates() ─────────────────────────────────────

def test_no_candidates_when_nothing_remediated():
    user_id = "regr-user1"
    _make_assessment(user_id)
    _make_finding(user_id, "a-regr-1")
    candidates = regression.find_regression_candidates(user_id, "a-regr-1")
    assert candidates == []


def test_detects_regression_after_remediation():
    user_id = "regr-user2"
    _make_assessment(user_id, aid="a-regr-2a")
    _make_assessment(user_id, aid="a-regr-2b")
    old = _make_finding(user_id, "a-regr-2a", title="old finding", category="tls_misconfiguration",
                         affected_asset="10.0.0.5", endpoint="10.0.0.5:443", created_at=1000)
    _remediate(user_id, old["id"], at=2000)
    new = _make_finding(user_id, "a-regr-2b", title="new finding", category="tls_misconfiguration",
                         affected_asset="10.0.0.5", endpoint="10.0.0.5:443", created_at=3000)
    candidates = regression.find_regression_candidates(user_id, "a-regr-2b")
    assert len(candidates) == 1
    assert candidates[0]["new_finding_id"] == new["id"]
    assert candidates[0]["old_finding_id"] == old["id"]


def test_no_regression_if_new_finding_created_before_remediation():
    user_id = "regr-user3"
    _make_assessment(user_id, aid="a-regr-3a")
    _make_assessment(user_id, aid="a-regr-3b")
    old = _make_finding(user_id, "a-regr-3a", category="tls_misconfiguration",
                         affected_asset="10.0.0.5", endpoint="10.0.0.5:443", created_at=5000)
    _remediate(user_id, old["id"], at=6000)
    _make_finding(user_id, "a-regr-3b", category="tls_misconfiguration",
                   affected_asset="10.0.0.5", endpoint="10.0.0.5:443", created_at=1000)  # created BEFORE remediation
    candidates = regression.find_regression_candidates(user_id, "a-regr-3b")
    assert candidates == []


def test_no_regression_for_different_category_or_asset():
    user_id = "regr-user4"
    _make_assessment(user_id, aid="a-regr-4a")
    _make_assessment(user_id, aid="a-regr-4b")
    old = _make_finding(user_id, "a-regr-4a", category="tls_misconfiguration",
                         affected_asset="10.0.0.5", endpoint="10.0.0.5:443", created_at=1000)
    _remediate(user_id, old["id"], at=2000)
    _make_finding(user_id, "a-regr-4b", category="http_misconfiguration",  # different category
                   affected_asset="10.0.0.5", endpoint="10.0.0.5:443", created_at=3000)
    candidates = regression.find_regression_candidates(user_id, "a-regr-4b")
    assert candidates == []


def test_already_labeled_regression_is_excluded():
    user_id = "regr-user5"
    _make_assessment(user_id, aid="a-regr-5a")
    _make_assessment(user_id, aid="a-regr-5b")
    old = _make_finding(user_id, "a-regr-5a", category="tls_misconfiguration",
                         affected_asset="10.0.0.5", endpoint="10.0.0.5:443", created_at=1000)
    _remediate(user_id, old["id"], at=2000)
    new = _make_finding(user_id, "a-regr-5b", category="tls_misconfiguration",
                         affected_asset="10.0.0.5", endpoint="10.0.0.5:443", created_at=3000,
                         is_regression=True)
    candidates = regression.find_regression_candidates(user_id, "a-regr-5b")
    assert candidates == []


def test_picks_most_recent_remediation_when_multiple_match():
    user_id = "regr-user6"
    _make_assessment(user_id, aid="a-regr-6a")
    _make_assessment(user_id, aid="a-regr-6b")
    _make_assessment(user_id, aid="a-regr-6c")
    old1 = _make_finding(user_id, "a-regr-6a", title="old1", category="tls_misconfiguration",
                          affected_asset="10.0.0.5", endpoint="10.0.0.5:443", created_at=1000)
    _remediate(user_id, old1["id"], at=2000)
    old2 = _make_finding(user_id, "a-regr-6b", title="old2", category="tls_misconfiguration",
                          affected_asset="10.0.0.5", endpoint="10.0.0.5:443", created_at=2500)
    _remediate(user_id, old2["id"], at=4000)
    new = _make_finding(user_id, "a-regr-6c", title="new", category="tls_misconfiguration",
                         affected_asset="10.0.0.5", endpoint="10.0.0.5:443", created_at=5000)
    candidates = regression.find_regression_candidates(user_id, "a-regr-6c")
    assert len(candidates) == 1
    assert candidates[0]["old_finding_id"] == old2["id"]  # the more recently remediated one


# ── confirm_regression() / reject_regression() ──────────────────────

def test_confirm_regression_sets_fields():
    user_id = "regr-user7"
    _make_assessment(user_id, aid="a-regr-7")
    old = _make_finding(user_id, "a-regr-7", title="old")
    new = _make_finding(user_id, "a-regr-7", title="new")
    updated = regression.confirm_regression(user_id, new["id"], old["id"], actor_user_id="reviewer1")
    assert updated["is_regression"] is True
    assert updated["regression_of_finding_id"] == old["id"]
    assert updated["regression_confirmed_by"] == "reviewer1"
    assert updated["regression_confirmed_at"] > 0


def test_confirm_regression_rejects_self_reference():
    user_id = "regr-user8"
    _make_assessment(user_id, aid="a-regr-8")
    f = _make_finding(user_id, "a-regr-8")
    with pytest.raises(regression.RegressionError):
        regression.confirm_regression(user_id, f["id"], f["id"], actor_user_id="reviewer1")


def test_confirm_regression_missing_target_raises_keyerror():
    user_id = "regr-user9"
    _make_assessment(user_id, aid="a-regr-9")
    f = _make_finding(user_id, "a-regr-9")
    with pytest.raises(KeyError):
        regression.confirm_regression(user_id, f["id"], "fnd_does_not_exist", actor_user_id="reviewer1")


def test_reject_regression_clears_fields():
    user_id = "regr-user10"
    _make_assessment(user_id, aid="a-regr-10")
    old = _make_finding(user_id, "a-regr-10", title="old")
    new = _make_finding(user_id, "a-regr-10", title="new")
    regression.confirm_regression(user_id, new["id"], old["id"], actor_user_id="reviewer1")
    cleared = regression.reject_regression(user_id, new["id"], actor_user_id="reviewer1")
    assert cleared["is_regression"] is False
    assert cleared["regression_of_finding_id"] == ""


def test_list_regressions():
    user_id = "regr-user11"
    _make_assessment(user_id, aid="a-regr-11")
    old = _make_finding(user_id, "a-regr-11", title="old")
    new = _make_finding(user_id, "a-regr-11", title="new")
    regression.confirm_regression(user_id, new["id"], old["id"], actor_user_id="reviewer1")
    listed = regression.list_regressions(user_id, "a-regr-11")
    assert len(listed) == 1
    assert listed[0]["id"] == new["id"]


# ── route-level tests ─────────────────────────────────────────────────

def test_regression_candidates_route(client):
    from tests.conftest import login
    login(client, "route-regr-user1")
    r = client.post("/security/api/assessments", json={"name": "Route Regr Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.get(f"/security/api/assessments/{aid}/regressions/candidates")
    assert r.status_code == 200
    assert r.get_json()["candidates"] == []


def test_regression_confirm_and_reject_routes(client):
    from tests.conftest import login
    login(client, "route-regr-user2")
    r = client.post("/security/api/assessments", json={"name": "Route Regr Confirm Test"})
    aid = r.get_json()["assessment"]["id"]
    old = findings_mod.create_finding(
        "route-regr-user2", aid, title="old", category="http_misconfiguration", severity="HIGH",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    new = findings_mod.create_finding(
        "route-regr-user2", aid, title="new", category="http_misconfiguration", severity="HIGH",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    r = client.post(f"/security/api/findings/{new['id']}/regression", json={"regression_of": old["id"]})
    assert r.status_code == 200
    assert r.get_json()["finding"]["is_regression"] is True

    r = client.delete(f"/security/api/findings/{new['id']}/regression",
                       headers={"X-CSRF-Token": client.csrf_token})
    assert r.status_code == 200
    assert r.get_json()["finding"]["is_regression"] is False


def test_regression_candidates_route_404_for_unknown_assessment(client):
    from tests.conftest import login
    login(client, "route-regr-user3")
    r = client.get("/security/api/assessments/does-not-exist/regressions/candidates")
    assert r.status_code == 404
