# -*- coding: utf-8 -*-
import pytest

from orchestra_security import state_machine
from orchestra_security.models import AssessmentState as AS


def _assessment(state=AS.DRAFT):
    return {"id": "asm_1", "state": state, "state_history": []}


def test_legal_transition_succeeds():
    a = _assessment(AS.DRAFT)
    state_machine.transition(a, AS.SCOPE_CONFIRMED, "user1")
    assert a["state"] == AS.SCOPE_CONFIRMED
    assert len(a["state_history"]) == 1
    assert a["state_history"][0]["from"] == AS.DRAFT
    assert a["state_history"][0]["to"] == AS.SCOPE_CONFIRMED


def test_illegal_transition_rejected():
    a = _assessment(AS.DRAFT)
    with pytest.raises(state_machine.IllegalTransition):
        state_machine.transition(a, AS.REPORT_READY, "user1")
    # state must be unchanged after a rejected transition
    assert a["state"] == AS.DRAFT
    assert a["state_history"] == []


def test_closed_is_terminal():
    a = _assessment(AS.CLOSED)
    for target in AS.ALL:
        if target == AS.CLOSED:
            continue
        with pytest.raises(state_machine.IllegalTransition):
            state_machine.transition(a, target, "user1")


def test_every_non_closed_state_has_an_outbound_edge():
    for s in AS.ALL:
        if s == AS.CLOSED:
            continue
        assert state_machine.ALLOWED_TRANSITIONS.get(s), f"{s} has no legal outbound transition"


def test_full_happy_path_is_reachable():
    a = _assessment(AS.DRAFT)
    path = [AS.SCOPE_CONFIRMED, AS.RECON_APPROVAL_REQUIRED, AS.RECON_RUNNING, AS.EVIDENCE_READY,
            AS.REVIEW_REQUIRED, AS.ACTIVE_TEST_APPROVAL_REQUIRED, AS.VERIFICATION_IN_PROGRESS,
            AS.REPORT_READY, AS.REMEDIATION_RECORDED, AS.RETEST_APPROVAL_REQUIRED, AS.CLOSED]
    for target in path:
        state_machine.transition(a, target, "user1")
    assert a["state"] == AS.CLOSED
    assert len(a["state_history"]) == len(path)
