# -*- coding: utf-8 -*-
"""tests/test_risk_acceptance.py — v14's formal risk acceptance
workflow (risk_acceptance.py, findings.set_risk_acceptance(), and the
three risk-acceptance routes)."""

import time

import pytest

from orchestra_security import findings as findings_mod, risk_acceptance, storage


def _make_assessment(user_id, aid, name="Risk Acceptance Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


def _make(user_id, aid, title="Some finding"):
    return findings_mod.create_finding(
        user_id, aid, title=title, category="http_misconfiguration", severity="HIGH",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason",
    )


# ── accept_risk() ─────────────────────────────────────────────────────

def test_accept_risk_requires_justification():
    user_id = "risk-user1"
    _make_assessment(user_id, "a1")
    f = _make(user_id, "a1")
    with pytest.raises(risk_acceptance.RiskAcceptanceError):
        risk_acceptance.accept_risk(user_id, f["id"], justification="", accepted_by="u")


def test_accept_risk_sets_fields():
    user_id = "risk-user2"
    _make_assessment(user_id, "a1")
    f = _make(user_id, "a1")
    updated = risk_acceptance.accept_risk(user_id, f["id"], justification="compensating control in place",
                                           accepted_by="reviewer1")
    assert updated["risk_accepted"] is True
    assert updated["risk_acceptance_justification"] == "compensating control in place"
    assert updated["risk_accepted_by"] == "reviewer1"
    assert updated["risk_accepted_at"] > 0
    assert updated["risk_acceptance_expires_at"] == 0.0


def test_accept_risk_never_touches_status_or_severity():
    user_id = "risk-user3"
    _make_assessment(user_id, "a1")
    f = _make(user_id, "a1")
    updated = risk_acceptance.accept_risk(user_id, f["id"], justification="j", accepted_by="u")
    assert updated["status"] == f["status"]
    assert updated["severity"] == f["severity"]


def test_accept_risk_with_future_expiry():
    user_id = "risk-user4"
    _make_assessment(user_id, "a1")
    f = _make(user_id, "a1")
    future = time.time() + 100000
    updated = risk_acceptance.accept_risk(user_id, f["id"], justification="j", accepted_by="u", expires_at=future)
    assert updated["risk_acceptance_expires_at"] == future


def test_accept_risk_rejects_past_expiry():
    user_id = "risk-user5"
    _make_assessment(user_id, "a1")
    f = _make(user_id, "a1")
    with pytest.raises(risk_acceptance.RiskAcceptanceError):
        risk_acceptance.accept_risk(user_id, f["id"], justification="j", accepted_by="u",
                                     expires_at=time.time() - 100)


def test_accept_risk_raises_for_unknown_finding():
    with pytest.raises(KeyError):
        risk_acceptance.accept_risk("risk-user6", "does-not-exist", justification="j", accepted_by="u")


# ── revoke_acceptance() ────────────────────────────────────────────────

def test_revoke_acceptance_clears_fields():
    user_id = "risk-user7"
    _make_assessment(user_id, "a1")
    f = _make(user_id, "a1")
    risk_acceptance.accept_risk(user_id, f["id"], justification="j", accepted_by="u")
    updated = risk_acceptance.revoke_acceptance(user_id, f["id"], actor_user_id="u2")
    assert updated["risk_accepted"] is False
    assert updated["risk_acceptance_justification"] == ""
    assert updated["risk_accepted_at"] == 0.0


# ── is_accepted() ────────────────────────────────────────────────────

def test_is_accepted_false_when_never_accepted():
    assert risk_acceptance.is_accepted({"risk_accepted": False}) is False


def test_is_accepted_true_with_no_expiry():
    assert risk_acceptance.is_accepted({"risk_accepted": True, "risk_acceptance_expires_at": 0}) is True


def test_is_accepted_false_once_expired():
    now = 1000000.0
    finding = {"risk_accepted": True, "risk_acceptance_expires_at": now - 10}
    assert risk_acceptance.is_accepted(finding, now=now) is False


def test_is_accepted_true_before_expiry():
    now = 1000000.0
    finding = {"risk_accepted": True, "risk_acceptance_expires_at": now + 10}
    assert risk_acceptance.is_accepted(finding, now=now) is True


# ── list_active_acceptances() / list_expired_acceptances() ────────────

def test_list_active_acceptances_excludes_expired():
    user_id = "risk-user8"
    _make_assessment(user_id, "a1")
    f_active = _make(user_id, "a1", title="active")
    f_expired = _make(user_id, "a1", title="expired")
    risk_acceptance.accept_risk(user_id, f_active["id"], justification="j", accepted_by="u",
                                 expires_at=time.time() + 100000)
    # Force an already-expired acceptance directly (accept_risk() itself
    # refuses a past expires_at, so simulate the passage of time).
    risk_acceptance.accept_risk(user_id, f_expired["id"], justification="j", accepted_by="u",
                                 expires_at=time.time() + 1)
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(f_expired["id"])
    finding["risk_acceptance_expires_at"] = time.time() - 100
    coll.save(f_expired["id"], finding)

    active = risk_acceptance.list_active_acceptances(user_id, "a1")
    assert len(active) == 1
    assert active[0]["id"] == f_active["id"]


def test_list_expired_acceptances_only_shows_expired_with_expiry_set():
    user_id = "risk-user9"
    _make_assessment(user_id, "a1")
    f_no_expiry = _make(user_id, "a1", title="no expiry")
    f_expired = _make(user_id, "a1", title="expired")
    risk_acceptance.accept_risk(user_id, f_no_expiry["id"], justification="j", accepted_by="u")
    risk_acceptance.accept_risk(user_id, f_expired["id"], justification="j", accepted_by="u",
                                 expires_at=time.time() + 1)
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(f_expired["id"])
    finding["risk_acceptance_expires_at"] = time.time() - 100
    coll.save(f_expired["id"], finding)

    expired = risk_acceptance.list_expired_acceptances(user_id, "a1")
    assert len(expired) == 1
    assert expired[0]["id"] == f_expired["id"]


# ── route-level tests ─────────────────────────────────────────────────

def test_risk_acceptance_routes_round_trip(client):
    from tests.conftest import login
    login(client, "risk-route-user1")
    r = client.post("/security/api/assessments", json={"name": "Risk Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("risk-route-user1", aid)

    r = client.post(f"/security/api/findings/{f['id']}/risk-acceptance",
                     json={"justification": "accepted for Q1"})
    assert r.status_code == 200
    assert r.get_json()["finding"]["risk_accepted"] is True

    r = client.delete(f"/security/api/findings/{f['id']}/risk-acceptance",
                       headers={"X-CSRF-Token": client.csrf_token})
    assert r.status_code == 200
    assert r.get_json()["finding"]["risk_accepted"] is False


def test_risk_acceptance_route_rejects_empty_justification(client):
    from tests.conftest import login
    login(client, "risk-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Bad Risk Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("risk-route-user2", aid)
    r = client.post(f"/security/api/findings/{f['id']}/risk-acceptance", json={"justification": ""})
    assert r.status_code == 400


def test_expired_risk_acceptances_route(client):
    from tests.conftest import login
    login(client, "risk-route-user3")
    r = client.post("/security/api/assessments", json={"name": "Expired Risk Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("risk-route-user3", aid)
    risk_acceptance.accept_risk("risk-route-user3", f["id"], justification="j", accepted_by="u",
                                 expires_at=time.time() + 1)
    coll = storage.Collection("risk-route-user3", "findings")
    finding = coll.load(f["id"])
    finding["risk_acceptance_expires_at"] = time.time() - 100
    coll.save(f["id"], finding)
    r = client.get(f"/security/api/risk-acceptance/expired?assessment_id={aid}")
    assert r.status_code == 200
    assert len(r.get_json()["expired"]) == 1
