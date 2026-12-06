# -*- coding: utf-8 -*-
import pytest

from orchestra_security import approvals as approvals_mod
from orchestra_security.models import ApprovalStatus as AS


def _make_approval(user="u1", target="example.com", params=None):
    params = params or {"port": 443, "protocol": "https"}
    return approvals_mod.create_approval_request(
        user, "asm_1", action_id="act_1", tool_name="http_inspector", target=target,
        purpose="test", expected_traffic="a few requests", risk_level="low",
        timeout_s=10, rate_limit_per_min=30, data_to_store="headers",
        action_params=params, requested_by=user,
    )


def test_approval_starts_pending():
    a = _make_approval()
    assert a["status"] == AS.PENDING


def test_consume_requires_approved_status():
    a = _make_approval()
    with pytest.raises(ValueError):
        approvals_mod.consume_approval("u1", a["id"], tool_name="http_inspector", target="example.com",
                                        action_params={"port": 443, "protocol": "https"})


def test_consume_succeeds_with_matching_params():
    a = _make_approval()
    approvals_mod.decide_approval("u1", a["id"], approve=True, decided_by="u1")
    consumed = approvals_mod.consume_approval("u1", a["id"], tool_name="http_inspector", target="example.com",
                                               action_params={"port": 443, "protocol": "https"})
    assert consumed["status"] == AS.CONSUMED


def test_consume_rejects_changed_parameters():
    """The core anti-replay/anti-CSRF-substitute guarantee: an approval
    is bound to exact parameters, so a client can't approve a low-risk
    request and then silently swap in a different target or port."""
    a = _make_approval(params={"port": 443, "protocol": "https"})
    approvals_mod.decide_approval("u1", a["id"], approve=True, decided_by="u1")
    with pytest.raises(ValueError):
        approvals_mod.consume_approval("u1", a["id"], tool_name="http_inspector", target="example.com",
                                        action_params={"port": 8443, "protocol": "https"})
    # the approval must now be INVALIDATED, not silently still-usable
    reloaded = approvals_mod.get_approval("u1", a["id"])
    assert reloaded["status"] == AS.INVALIDATED


def test_consume_rejects_different_target():
    a = _make_approval(target="example.com")
    approvals_mod.decide_approval("u1", a["id"], approve=True, decided_by="u1")
    with pytest.raises(ValueError):
        approvals_mod.consume_approval("u1", a["id"], tool_name="http_inspector", target="attacker.com",
                                        action_params={"port": 443, "protocol": "https"})


def test_approval_single_use():
    a = _make_approval()
    approvals_mod.decide_approval("u1", a["id"], approve=True, decided_by="u1")
    approvals_mod.consume_approval("u1", a["id"], tool_name="http_inspector", target="example.com",
                                    action_params={"port": 443, "protocol": "https"})
    with pytest.raises(ValueError):
        approvals_mod.consume_approval("u1", a["id"], tool_name="http_inspector", target="example.com",
                                        action_params={"port": 443, "protocol": "https"})


def test_rejected_approval_cannot_be_consumed():
    a = _make_approval()
    approvals_mod.decide_approval("u1", a["id"], approve=False, decided_by="u1")
    with pytest.raises(ValueError):
        approvals_mod.consume_approval("u1", a["id"], tool_name="http_inspector", target="example.com",
                                        action_params={"port": 443, "protocol": "https"})


def test_cannot_decide_twice():
    a = _make_approval()
    approvals_mod.decide_approval("u1", a["id"], approve=True, decided_by="u1")
    with pytest.raises(ValueError):
        approvals_mod.decide_approval("u1", a["id"], approve=True, decided_by="u1")
