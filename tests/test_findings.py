# -*- coding: utf-8 -*-
import pytest

from orchestra_security import findings as findings_mod
from orchestra_security.models import FindingStatus as FS


def _make(user="u1", assessment_id="asm_1", status=FS.OBSERVED):
    return findings_mod.create_finding(
        user, assessment_id, title="Missing HSTS header", category="missing_security_headers",
        severity="LOW", affected_asset="example.com", endpoint="https://example.com/",
        evidence_ids=["ev_1"], generated_by_tool="http_inspector",
        deterministic_reasoning="header absent in response", initial_status=status,
    )


def test_new_findings_start_observed_or_suspected():
    f = _make()
    assert f["status"] == FS.OBSERVED
    with pytest.raises(findings_mod.IllegalFindingTransition):
        _make(status=FS.VERIFIED)


def test_illegal_transition_rejected():
    f = _make()
    with pytest.raises(findings_mod.IllegalFindingTransition):
        findings_mod.review_finding("u1", f["id"], new_status=FS.REMEDIATED, actor="human",
                                     actor_user_id="u1")


def test_legal_transition_observed_to_suspected():
    f = _make()
    updated = findings_mod.review_finding("u1", f["id"], new_status=FS.SUSPECTED, actor="human",
                                           actor_user_id="u1")
    assert updated["status"] == FS.SUSPECTED
    assert len(updated["status_history"]) == 2


def test_verification_requires_human_actor():
    f = _make()
    with pytest.raises(findings_mod.VerificationRequiresHuman):
        findings_mod.review_finding("u1", f["id"], new_status=FS.VERIFIED, actor="ai", actor_user_id="u1")


def test_verification_requires_evidence():
    f = findings_mod.create_finding(
        "u1", "asm_1", title="x", category="c", severity="LOW", affected_asset="a", endpoint="e",
        evidence_ids=[], generated_by_tool="t", deterministic_reasoning="r",
    )
    with pytest.raises(findings_mod.VerificationRequiresEvidence):
        findings_mod.review_finding("u1", f["id"], new_status=FS.VERIFIED, actor="human", actor_user_id="u1")


def test_verification_succeeds_with_human_and_evidence():
    f = _make()
    updated = findings_mod.review_finding("u1", f["id"], new_status=FS.VERIFIED, actor="human",
                                           actor_user_id="reviewer1", reviewer_notes="confirmed manually")
    assert updated["status"] == FS.VERIFIED
    assert updated["confidence"] == FS.VERIFIED


def test_retest_requires_remediated_first():
    f = _make()
    findings_mod.review_finding("u1", f["id"], new_status=FS.VERIFIED, actor="human", actor_user_id="u1")
    with pytest.raises(findings_mod.IllegalFindingTransition):
        findings_mod.record_retest("u1", f["id"], actor_user_id="u1", outcome="fixed")


def test_retest_fixed_moves_to_retested():
    f = _make()
    findings_mod.review_finding("u1", f["id"], new_status=FS.VERIFIED, actor="human", actor_user_id="u1")
    findings_mod.review_finding("u1", f["id"], new_status=FS.REMEDIATED, actor="human", actor_user_id="owner")
    updated = findings_mod.record_retest("u1", f["id"], actor_user_id="u1", outcome="fixed")
    assert updated["status"] == FS.RETESTED


def test_retest_still_present_returns_to_verified():
    f = _make()
    findings_mod.review_finding("u1", f["id"], new_status=FS.VERIFIED, actor="human", actor_user_id="u1")
    findings_mod.review_finding("u1", f["id"], new_status=FS.REMEDIATED, actor="human", actor_user_id="owner")
    updated = findings_mod.record_retest("u1", f["id"], actor_user_id="u1", outcome="still_present")
    assert updated["status"] == FS.VERIFIED


def test_per_user_isolation():
    f1 = _make(user="alice")
    f2 = _make(user="bob")
    assert findings_mod.get_finding("alice", f2["id"]) is None
    assert findings_mod.get_finding("bob", f1["id"]) is None
    assert findings_mod.get_finding("alice", f1["id"]) is not None
