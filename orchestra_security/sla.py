# -*- coding: utf-8 -*-
"""
orchestra_security/sla.py — per-severity SLA due dates and overdue
escalation (v12).

HONESTY NOTE, same posture as v6's schedules.py, v7's weekly digest,
v9's retest reminders, and v11's ticket-status refresh: this app has no
background worker process. `sla_due_at` is computed automatically the
instant a finding is created (and recomputed on a severity change --
see findings.py), but nothing wakes up on its own to check whether that
date has passed. `send_escalation_if_due()` only sends a notification
when something explicitly calls it -- the dashboard's "Check SLA
breaches now" button, or an external cron / Cowork scheduled task
hitting POST /security/api/sla/escalate-due on its own cadence.

This module never changes a finding's status/severity/confidence --
only findings.review_finding() and findings.set_cvss_score() can do
that, unchanged since v1/v5. A finding sitting past its SLA date is
surfaced as information for a human to act on, exactly the same
"informational, not automatic" posture as v11's ticket status
sync-back.
"""

import time

from . import storage

_SETTINGS_COLLECTION = "settings"
_SLA_POLICY_KEY = "sla_policy"

# Sensible, override-able defaults. A finding with an unrecognized or
# missing severity (should not normally happen, but defensive) falls
# back to the PROVISIONAL day count rather than crashing or being
# silently exempt from SLA tracking altogether.
DEFAULT_SLA_DAYS = {
    "CRITICAL": 7,
    "HIGH": 30,
    "MEDIUM": 90,
    "LOW": 180,
    "INFO": 365,
    "PROVISIONAL": 30,
}

# A finding in one of these statuses is considered resolved for SLA
# purposes -- it can never be "overdue" regardless of its sla_due_at,
# matching the same terminal-state reasoning v9's retest queue and
# v11's asset inventory already apply. OBSERVED/SUSPECTED/VERIFIED are
# all "still open" and can be overdue.
RESOLVED_STATUSES = {"FALSE_POSITIVE", "REMEDIATED", "RETESTED"}

_ESCALATION_MIN_INTERVAL_S = 24 * 60 * 60


def _load_policy_record(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SLA_POLICY_KEY, default={}) or {}


def get_sla_policy(user_id):
    """Merges any per-user override on top of DEFAULT_SLA_DAYS -- a
    user who has never touched this setting gets exactly the defaults,
    an unrecognized severity always falls back to a default rather than
    a KeyError."""
    stored = _load_policy_record(user_id)
    policy = dict(DEFAULT_SLA_DAYS)
    for severity, days in stored.items():
        if severity in DEFAULT_SLA_DAYS:
            policy[severity] = days
    return policy


def set_sla_policy(user_id, **days_by_severity):
    """Only accepts overrides for recognized severities; positive
    integers only (0 or negative would make every new finding
    immediately overdue, which is very unlikely to be the intent -- a
    user who wants to effectively disable SLA tracking for a severity
    should use a very large number instead, an explicit choice rather
    than an easy-to-fumble edge case)."""
    current = dict(_load_policy_record(user_id))
    for severity, value in days_by_severity.items():
        if severity not in DEFAULT_SLA_DAYS or value is None:
            continue
        value = int(value)
        if value <= 0:
            raise ValueError(f"SLA days for {severity!r} must be a positive integer, got {value}")
        current[severity] = value
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SLA_POLICY_KEY, current)
    return get_sla_policy(user_id)


def compute_due_at(created_at, severity, policy=None):
    """Pure function -- created_at + policy[severity] days, in epoch
    seconds. `policy` defaults to DEFAULT_SLA_DAYS if not supplied, so
    this stays independently testable without needing a storage-backed
    user."""
    policy = policy if policy is not None else DEFAULT_SLA_DAYS
    days = policy.get(severity, policy.get("PROVISIONAL", DEFAULT_SLA_DAYS["PROVISIONAL"]))
    return created_at + (days * 24 * 60 * 60)


def is_overdue(finding, now=None):
    now = now if now is not None else time.time()
    if finding.get("status") in RESOLVED_STATUSES:
        return False
    due_at = finding.get("sla_due_at") or 0
    return bool(due_at) and now > due_at


def list_overdue(user_id, now=None):
    """Every currently-overdue finding across every assessment this
    user owns, most-overdue first. Reads directly from the flat
    per-user `findings` collection (every finding already carries its
    own assessment_id) -- same "no need to iterate assessments
    separately" shortcut v11's asset_inventory() uses conceptually,
    just without the per-asset grouping step."""
    now = now if now is not None else time.time()
    items = [f for f in storage.Collection(user_id, "findings").list_all() if is_overdue(f, now=now)]
    items.sort(key=lambda f: f.get("sla_due_at", 0))
    return items


def send_escalation_if_due(user_id, now=None):
    """(v12) Sends ONE digest-style opt-in notification (webhook and/or
    email, per v11's independent-channel gating) summarizing every
    currently-overdue finding that hasn't already been escalated within
    the last 24h. Safe to call as often as liked -- an already-recently-
    escalated finding is skipped, so calling this every few minutes
    doesn't spam a fresh notification each time. Returns the list of
    finding_ids included in the notification actually sent this call
    (empty if nothing was due, nothing newly-overdue, or the preference/
    channel isn't configured)."""
    from . import findings as findings_mod  # local import: findings.py
    from . import notifications  # already imports sla.py's sibling
    # concerns (compute_due_at); keeping both imports local here avoids
    # a module-load-order cycle since findings.py itself imports sla.py
    # at module level to compute sla_due_at on create/rescale.

    now = now if now is not None else time.time()
    to_escalate = [
        f for f in list_overdue(user_id, now=now)
        if not (f.get("sla_last_escalated_at") and (now - f["sla_last_escalated_at"] < _ESCALATION_MIN_INTERVAL_S))
    ]
    if not to_escalate:
        return []

    sent = notifications.notify_sla_breach(user_id, to_escalate)
    if not sent:
        return []
    for f in to_escalate:
        findings_mod.record_sla_escalation(user_id, f["id"], at=now)
    return [f["id"] for f in to_escalate]
