# -*- coding: utf-8 -*-
"""
orchestra_security/state_machine.py — deterministic assessment lifecycle.

An LLM (via analysis.py / the AI Orchestra router) may RECOMMEND a next
action, but this module is the only thing that decides whether a
transition is legal. No route handler and no adapter should mutate
Assessment.state directly — always go through transition() so history is
recorded and illegal moves are rejected the same way everywhere.
"""

import time

from .models import AssessmentState as S


ALLOWED_TRANSITIONS = {
    S.DRAFT: {S.SCOPE_CONFIRMED},
    S.SCOPE_CONFIRMED: {S.RECON_APPROVAL_REQUIRED, S.DRAFT},
    S.RECON_APPROVAL_REQUIRED: {S.RECON_RUNNING, S.SCOPE_CONFIRMED},
    S.RECON_RUNNING: {S.EVIDENCE_READY, S.RECON_APPROVAL_REQUIRED},
    S.EVIDENCE_READY: {S.REVIEW_REQUIRED},
    S.REVIEW_REQUIRED: {S.ACTIVE_TEST_APPROVAL_REQUIRED, S.REPORT_READY, S.RECON_APPROVAL_REQUIRED},
    S.ACTIVE_TEST_APPROVAL_REQUIRED: {S.VERIFICATION_IN_PROGRESS, S.REVIEW_REQUIRED},
    S.VERIFICATION_IN_PROGRESS: {S.REVIEW_REQUIRED, S.REPORT_READY},
    S.REPORT_READY: {S.REMEDIATION_RECORDED, S.REVIEW_REQUIRED},
    S.REMEDIATION_RECORDED: {S.RETEST_APPROVAL_REQUIRED},
    S.RETEST_APPROVAL_REQUIRED: {S.VERIFICATION_IN_PROGRESS, S.CLOSED},
    S.CLOSED: set(),
}


class IllegalTransition(Exception):
    pass


def can_transition(from_state, to_state):
    return to_state in ALLOWED_TRANSITIONS.get(from_state, set())


def transition(assessment_dict, to_state, by_user, reason=""):
    """Mutates and returns the assessment dict in place. Raises
    IllegalTransition (never silently no-ops) if the move isn't legal
    from the current state — callers must catch this and surface a 409,
    not swallow it."""
    from_state = assessment_dict.get("state")
    if not can_transition(from_state, to_state):
        raise IllegalTransition(f"cannot move from {from_state} to {to_state}")
    now = time.time()
    assessment_dict.setdefault("state_history", []).append({
        "from": from_state, "to": to_state, "at": now, "by": by_user, "reason": reason,
    })
    assessment_dict["state"] = to_state
    assessment_dict["updated_at"] = now
    return assessment_dict


# Convenience: which states permit which broad classes of operation, used
# by runner.py/security_lab.py to give clean 409s instead of relying on
# callers to know the graph.
STATES_ALLOWING_PASSIVE_RECON = {S.RECON_RUNNING}
STATES_ALLOWING_ACTIVE_VERIFICATION = {S.VERIFICATION_IN_PROGRESS}
STATES_ALLOWING_EVIDENCE_IMPORT = {S.RECON_RUNNING, S.EVIDENCE_READY, S.REVIEW_REQUIRED}
STATES_ALLOWING_FINDING_REVIEW = {S.REVIEW_REQUIRED, S.VERIFICATION_IN_PROGRESS, S.REPORT_READY}
