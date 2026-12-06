# -*- coding: utf-8 -*-
"""tests/test_expiring_approvals.py — v17's optional approval expiry
(orchestra_security/approvals.py's expires_in_s/expires_at/is_expired(),
and the create-approval route's expires_in_s passthrough)."""

import pytest

from orchestra_security import approvals as approvals_mod
from orchestra_security.models import ApprovalStatus as AS


def _make_approval(user="u1", target="example.com", params=None, expires_in_s=None):
    params = params or {"port": 443, "protocol": "https"}
    return approvals_mod.create_approval_request(
        user, "asm_1", action_id="act_1", tool_name="http_inspector", target=target,
        purpose="test", expected_traffic="a few requests", risk_level="low",
        timeout_s=10, rate_limit_per_min=30, data_to_store="headers",
        action_params=params, requested_by=user, expires_in_s=expires_in_s,
    )


# ── create_approval_request() ────────────────────────────────────────

def test_no_expiry_by_default():
    a = _make_approval()
    assert a["expires_at"] == 0.0


def test_expiry_set_when_expires_in_s_given():
    a = _make_approval(expires_in_s=60)
    assert a["expires_at"] > 0.0


# ── is_expired() ─────────────────────────────────────────────────────

def test_is_expired_false_when_no_expiry():
    assert approvals_mod.is_expired({"expires_at": 0.0}) is False


def test_is_expired_false_before_expiry():
    now = 1000000.0
    assert approvals_mod.is_expired({"expires_at": now + 10}, now=now) is False


def test_is_expired_true_after_expiry():
    now = 1000000.0
    assert approvals_mod.is_expired({"expires_at": now - 10}, now=now) is True


# ── decide_approval() ─────────────────────────────────────────────────

def test_decide_approval_rejects_already_expired_request(monkeypatch):
    a = _make_approval(expires_in_s=1)
    # Force is_expired() to see it as already past expiry without
    # needing a real sleep -- monkeypatch time.time() as seen by the
    # approvals module.
    monkeypatch.setattr(approvals_mod.time, "time", lambda: a["expires_at"] + 1)
    with pytest.raises(ValueError):
        approvals_mod.decide_approval("u1", a["id"], approve=True, decided_by="u1")
    reloaded = approvals_mod.get_approval("u1", a["id"])
    assert reloaded["status"] == AS.EXPIRED


def test_decide_approval_succeeds_before_expiry():
    a = _make_approval(expires_in_s=3600)
    updated = approvals_mod.decide_approval("u1", a["id"], approve=True, decided_by="u1")
    assert updated["status"] == AS.APPROVED


# ── consume_approval() ───────────────────────────────────────────────

def test_consume_rejects_expired_approval(monkeypatch):
    a = _make_approval(expires_in_s=3600)
    approvals_mod.decide_approval("u1", a["id"], approve=True, decided_by="u1")
    # Approved successfully; now simulate time passing beyond expiry
    # before it's ever consumed.
    monkeypatch.setattr(approvals_mod.time, "time", lambda: a["expires_at"] + 1)
    with pytest.raises(ValueError):
        approvals_mod.consume_approval("u1", a["id"], tool_name="http_inspector", target="example.com",
                                        action_params={"port": 443, "protocol": "https"})
    reloaded = approvals_mod.get_approval("u1", a["id"])
    assert reloaded["status"] == AS.EXPIRED


def test_consume_succeeds_before_expiry():
    a = _make_approval(expires_in_s=3600)
    approvals_mod.decide_approval("u1", a["id"], approve=True, decided_by="u1")
    consumed = approvals_mod.consume_approval("u1", a["id"], tool_name="http_inspector", target="example.com",
                                               action_params={"port": 443, "protocol": "https"})
    assert consumed["status"] == AS.CONSUMED


def test_approval_without_expiry_never_expires(monkeypatch):
    """The pre-v17 default behavior must be completely unaffected: an
    approval created with no expires_in_s stays usable indefinitely."""
    a = _make_approval()  # no expires_in_s
    approvals_mod.decide_approval("u1", a["id"], approve=True, decided_by="u1")
    monkeypatch.setattr(approvals_mod.time, "time", lambda: 99999999999.0)  # far future
    consumed = approvals_mod.consume_approval("u1", a["id"], tool_name="http_inspector", target="example.com",
                                               action_params={"port": 443, "protocol": "https"})
    assert consumed["status"] == AS.CONSUMED


# ── route-level test ─────────────────────────────────────────────────

def test_create_approval_route_passes_through_expires_in_s(client):
    from tests.conftest import login
    login(client, "expapr-route-user1")
    r = client.post("/security/api/assessments", json={"name": "Expiry Route Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/actions", json={
        "tool_name": "http_inspector", "target": "example.com", "params": {"port": 443, "protocol": "https"},
    })
    action_id = r.get_json()["action"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/approvals", json={
        "action_id": action_id, "risk_level": "low", "expires_in_s": 120,
    })
    assert r.status_code == 200
    assert r.get_json()["approval"]["expires_at"] > 0
