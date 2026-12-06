# -*- coding: utf-8 -*-
"""
orchestra_security/authorization.py — per-user ownership checks and the
mandatory scope-confirmation gate.

This module does NOT implement login/session handling — that's the host
app's job (session["user"], the global before_request guard() in
app.py). What lives here is authorization WITHIN the feature: does this
user own this assessment, and has this assessment satisfied every
required field before an assessment is allowed to leave DRAFT.
"""

import copy
import time

REQUIRED_SCOPE_FIELDS = [
    "target_host", "allowed_ports", "allowed_protocols",
    "max_request_rate_per_min", "start_time", "end_time", "mode",
    "ownership_confirmation", "scope_note", "user_confirmed",
]


class AuthorizationError(Exception):
    pass


class NotOwner(AuthorizationError):
    pass


class ScopeIncomplete(AuthorizationError):
    pass


def assert_owner(assessment, user_id):
    if assessment.get("owner_user_id") != user_id:
        raise NotOwner("this assessment belongs to a different user")


def validate_scope_completeness(scope_dict):
    """Every mandatory field from the spec's authorization gate must be
    present and non-empty/non-false before a scope can be confirmed.
    Returns the list of missing/invalid fields (empty list = OK) rather
    than raising, so the API can show the user exactly what's missing."""
    missing = []
    for field_name in REQUIRED_SCOPE_FIELDS:
        val = scope_dict.get(field_name)
        if val in (None, "", [], {}):
            missing.append(field_name)
    if scope_dict.get("ownership_confirmation") is not True:
        if "ownership_confirmation" not in missing:
            missing.append("ownership_confirmation")
    if scope_dict.get("user_confirmed") is not True:
        if "user_confirmed" not in missing:
            missing.append("user_confirmed")
    if not scope_dict.get("scope_note", "").strip():
        if "scope_note" not in missing:
            missing.append("scope_note")
    start, end = scope_dict.get("start_time"), scope_dict.get("end_time")
    if start and end and start >= end:
        missing.append("start_time/end_time (start must be before end)")
    mode = scope_dict.get("mode")
    if mode not in ("passive", "active_approved"):
        missing.append("mode (must be 'passive' or 'active_approved')")
    return missing


def confirm_scope(assessment, scope_dict, resolved_ips):
    """Freezes an immutable scope_snapshot on the assessment. Called only
    after validate_scope_completeness() returns [] AND scope.py has
    successfully resolved the target. The snapshot is what every later
    scope check is validated against — the working `scope` dict on the
    assessment can still be edited for the NEXT assessment revision, but
    scope_snapshot never changes after this point for this assessment."""
    missing = validate_scope_completeness(scope_dict)
    if missing:
        raise ScopeIncomplete(f"scope is missing/invalid fields: {', '.join(missing)}")
    snapshot = copy.deepcopy(scope_dict)
    snapshot["resolved_ips"] = list(resolved_ips)
    snapshot["confirmed_at"] = time.time()
    assessment["scope"] = scope_dict
    assessment["scope_snapshot"] = snapshot
    return assessment
