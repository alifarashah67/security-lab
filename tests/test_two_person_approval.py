# -*- coding: utf-8 -*-
"""tests/test_two_person_approval.py — v5's four-eyes approval
requirement for risk_level="high" actions. Confirms: normal
(risk_level != "high") approvals are unaffected (still single-decision);
a high-risk approval needs two DIFFERENT decided_by identities before
reaching APPROVED; the same identity attempting both is rejected; a
single rejection from anyone kills it outright; and consume_approval()
still only accepts a fully APPROVED approval (AWAITING_SECOND_APPROVAL
must not be runnable)."""

import pytest

from orchestra_security import approvals as approvals_mod
from orchestra_security.models import ApprovalStatus as AS


def _make_approval(user_id="tester", risk_level="low", action_params=None):
    action_params = action_params or {"port": 443}
    return approvals_mod.create_approval_request(
        user_id, "assess-1", action_id="act-1", tool_name="http_inspector", target="127.0.0.1",
        purpose="test", expected_traffic="a few requests", risk_level=risk_level, timeout_s=10,
        rate_limit_per_min=30, data_to_store="headers", action_params=action_params,
        requested_by="alice",
    )


def test_low_risk_approval_needs_only_one_decision():
    a = _make_approval(risk_level="low")
    assert a["required_approvals"] == 1
    decided = approvals_mod.decide_approval("tester", a["id"], approve=True, decided_by="alice")
    assert decided["status"] == AS.APPROVED


def test_high_risk_approval_requires_two_approvals():
    a = _make_approval(risk_level="high")
    assert a["required_approvals"] == 2

    first = approvals_mod.decide_approval("tester", a["id"], approve=True, decided_by="alice")
    assert first["status"] == AS.AWAITING_SECOND_APPROVAL

    second = approvals_mod.decide_approval("tester", a["id"], approve=True, decided_by="bob")
    assert second["status"] == AS.APPROVED
    assert len(second["decisions"]) == 2


def test_high_risk_approval_rejects_same_person_for_both():
    a = _make_approval(risk_level="high")
    approvals_mod.decide_approval("tester", a["id"], approve=True, decided_by="alice")
    with pytest.raises(ValueError, match="two DIFFERENT people"):
        approvals_mod.decide_approval("tester", a["id"], approve=True, decided_by="alice")


def test_high_risk_approval_rejection_from_anyone_kills_it():
    a = _make_approval(risk_level="high")
    approvals_mod.decide_approval("tester", a["id"], approve=True, decided_by="alice")
    rejected = approvals_mod.decide_approval("tester", a["id"], approve=False, decided_by="carol")
    assert rejected["status"] == AS.REJECTED
    # further decisions on a rejected approval must fail
    with pytest.raises(ValueError):
        approvals_mod.decide_approval("tester", a["id"], approve=True, decided_by="bob")


def test_awaiting_second_approval_is_not_consumable():
    a = _make_approval(risk_level="high", action_params={"port": 443})
    approvals_mod.decide_approval("tester", a["id"], approve=True, decided_by="alice")
    with pytest.raises(ValueError, match="not in APPROVED status"):
        approvals_mod.consume_approval("tester", a["id"], tool_name="http_inspector",
                                        target="127.0.0.1", action_params={"port": 443})


def test_fully_approved_high_risk_is_consumable():
    a = _make_approval(risk_level="high", action_params={"port": 443})
    approvals_mod.decide_approval("tester", a["id"], approve=True, decided_by="alice")
    approvals_mod.decide_approval("tester", a["id"], approve=True, decided_by="bob")
    consumed = approvals_mod.consume_approval("tester", a["id"], tool_name="http_inspector",
                                               target="127.0.0.1", action_params={"port": 443})
    assert consumed["status"] == AS.CONSUMED


def test_medium_risk_level_does_not_require_two_approvals():
    a = _make_approval(risk_level="medium")
    assert a["required_approvals"] == 1
    decided = approvals_mod.decide_approval("tester", a["id"], approve=True, decided_by="alice")
    assert decided["status"] == AS.APPROVED


# ── route-level tests ─────────────────────────────────────────────────

def test_decide_route_accepts_approver_name(client):
    from tests.conftest import login
    login(client)
    token = client.get("/security/api/defaults").get_json()["defaults"]["csrf_token"]
    r = client.post("/security/api/assessments", json={"name": "Approval Test"},
                     headers={"X-CSRF-Token": token})
    assessment_id = r.get_json()["assessment"]["id"]

    a = approvals_mod.create_approval_request(
        "tester", assessment_id, action_id="act-x", tool_name="http_inspector", target="127.0.0.1",
        purpose="p", expected_traffic="t", risk_level="high", timeout_s=10,
        rate_limit_per_min=30, data_to_store="d", action_params={"port": 443}, requested_by="alice",
    )

    r1 = client.post(f"/security/api/approvals/{a['id']}/decide",
                      json={"approve": True, "approver_name": "alice"})
    assert r1.get_json()["approval"]["status"] == "AWAITING_SECOND_APPROVAL"

    r2 = client.post(f"/security/api/approvals/{a['id']}/decide",
                      json={"approve": True, "approver_name": "bob"})
    assert r2.get_json()["approval"]["status"] == "APPROVED"


def test_decide_route_falls_back_to_session_user_when_no_name_given(client):
    from tests.conftest import login
    login(client, "sessionuser")
    token = client.get("/security/api/defaults").get_json()["defaults"]["csrf_token"]
    r = client.post("/security/api/assessments", json={"name": "Fallback Test"},
                     headers={"X-CSRF-Token": token})
    assessment_id = r.get_json()["assessment"]["id"]

    a = approvals_mod.create_approval_request(
        "sessionuser", assessment_id, action_id="act-y", tool_name="http_inspector", target="127.0.0.1",
        purpose="p", expected_traffic="t", risk_level="low", timeout_s=10,
        rate_limit_per_min=30, data_to_store="d", action_params={"port": 443}, requested_by="alice",
    )
    r1 = client.post(f"/security/api/approvals/{a['id']}/decide", json={"approve": True})
    body = r1.get_json()["approval"]
    assert body["status"] == "APPROVED"
    assert body["decisions"][0]["decided_by"] == "sessionuser"
