# -*- coding: utf-8 -*-
import time

import pytest

from orchestra_security import authorization


def _complete_scope(**overrides):
    scope = dict(
        target_host="example.com", allowed_ports=[443], allowed_protocols=["https"],
        allowed_paths=[], excluded_targets=[], max_request_rate_per_min=30,
        start_time=time.time(), end_time=time.time() + 3600, mode="passive",
        ownership_confirmation=True, scope_note="authorized test", user_confirmed=True,
    )
    scope.update(overrides)
    return scope


def test_complete_scope_has_no_missing_fields():
    assert authorization.validate_scope_completeness(_complete_scope()) == []


def test_missing_ownership_confirmation_flagged():
    scope = _complete_scope(ownership_confirmation=False)
    missing = authorization.validate_scope_completeness(scope)
    assert "ownership_confirmation" in missing


def test_missing_user_confirmed_flagged():
    scope = _complete_scope(user_confirmed=False)
    missing = authorization.validate_scope_completeness(scope)
    assert "user_confirmed" in missing


def test_empty_scope_note_flagged():
    scope = _complete_scope(scope_note="   ")
    missing = authorization.validate_scope_completeness(scope)
    assert "scope_note" in missing


def test_start_after_end_flagged():
    scope = _complete_scope(start_time=1000, end_time=500)
    missing = authorization.validate_scope_completeness(scope)
    assert any("start_time" in m for m in missing)


def test_invalid_mode_flagged():
    scope = _complete_scope(mode="aggressive")
    missing = authorization.validate_scope_completeness(scope)
    assert any("mode" in m for m in missing)


def test_confirm_scope_raises_on_incomplete():
    assessment = {"id": "asm_1"}
    with pytest.raises(authorization.ScopeIncomplete):
        authorization.confirm_scope(assessment, _complete_scope(ownership_confirmation=False), ["1.2.3.4"])


def test_confirm_scope_freezes_snapshot():
    assessment = {"id": "asm_1"}
    scope = _complete_scope()
    authorization.confirm_scope(assessment, scope, ["93.184.216.34"])
    assert assessment["scope_snapshot"]["resolved_ips"] == ["93.184.216.34"]
    # mutating the original scope dict afterward must not affect the snapshot
    scope["target_host"] = "attacker.com"
    assert assessment["scope_snapshot"]["target_host"] == "example.com"


def test_assert_owner_rejects_other_user():
    assessment = {"owner_user_id": "alice"}
    with pytest.raises(authorization.NotOwner):
        authorization.assert_owner(assessment, "bob")
    authorization.assert_owner(assessment, "alice")  # should not raise
