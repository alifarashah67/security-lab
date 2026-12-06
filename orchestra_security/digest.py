# -*- coding: utf-8 -*-
"""
orchestra_security/digest.py — scheduled executive digest (v15).

DIFFERENT FROM v7's `notifications.send_weekly_digest_if_due()`: that
existing digest is a lightweight, workspace-wide "N assessments, M
findings" trend roll-up. This one is deliberately more substantial --
an EXECUTIVE summary built from v13's metrics.py (MTTR by severity, SLA
compliance) plus a live severity breakdown and a short list of the
highest-severity still-open findings, scoped to either one assessment
(if `assessment_id` is given) or the whole workspace. Both digests can
be enabled independently; neither replaces the other.

Same "no background worker" honesty as every other due-check endpoint
in this codebase (SLA escalation, retest reminders, ticket-status
refresh, retention purge, v13's weekly digest, v14's risk-acceptance
expiry list): NOTHING in this process wakes up on a timer.
`send_executive_digest_if_due()` only ever sends something when an
external caller invokes it (the dashboard's "Send digest now" button
bypasses the due-check entirely via `send_executive_digest_now()`; the
due-gated version is meant to be called by cron or a Cowork scheduled
task on its own cadence, hitting
`POST /security/api/digest/send-if-due`). Calling either endpoint more
often than the configured interval is harmless -- the due-gated one is
simply a no-op the rest of the time, matching v7's weekly-digest and
v6's schedule catch-up posture exactly.

Sends over whatever channels are already configured (webhook and/or
email, see notifications.py) via `send_arbitrary_notification()` --
this module never talks to a webhook or SMTP server directly.
"""

import time

from . import storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "executive_digest"
DEFAULT_INTERVAL_DAYS = 7
_TOP_OPEN_LISTED = 10
_SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "PROVISIONAL")


class DigestError(ValueError):
    pass


def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY, default={}) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_digest_settings(user_id):
    s = _load(user_id)
    return {
        "enabled": bool(s.get("enabled", False)),
        "interval_days": int(s.get("interval_days") or DEFAULT_INTERVAL_DAYS),
    }


def set_digest_settings(user_id, enabled=None, interval_days=None):
    s = _load(user_id)
    if enabled is not None:
        s["enabled"] = bool(enabled)
    if interval_days is not None:
        try:
            interval_days = int(interval_days)
        except (TypeError, ValueError):
            raise DigestError("interval_days must be an integer")
        if interval_days < 1:
            raise DigestError("interval_days must be >= 1")
        s["interval_days"] = interval_days
    _save(user_id, s)
    return get_digest_settings(user_id)


def build_executive_digest(user_id, assessment_id=None):
    """Pure, read-only computation -- no I/O beyond reading this user's
    own storage, no sending. Independently testable from the actual
    notification send, same separation as
    notifications.build_weekly_digest_text()."""
    from . import findings as findings_mod, metrics as metrics_mod, sla

    items = findings_mod.list_findings(user_id, assessment_id)
    by_severity = {}
    for f in items:
        by_severity[f.get("severity", "PROVISIONAL")] = by_severity.get(f.get("severity", "PROVISIONAL"), 0) + 1

    open_items = [f for f in items if f.get("status") not in sla.RESOLVED_STATUSES and not f.get("duplicate_of")]
    open_items.sort(key=lambda f: (
        _SEVERITY_ORDER.index(f.get("severity")) if f.get("severity") in _SEVERITY_ORDER else len(_SEVERITY_ORDER),
        -f.get("created_at", 0),
    ))
    top_open = [
        {"id": f.get("id"), "title": f.get("title"), "severity": f.get("severity"), "status": f.get("status")}
        for f in open_items[:_TOP_OPEN_LISTED]
    ]

    return {
        "assessment_id": assessment_id,
        "total_findings": len(items),
        "open_count": len(open_items),
        "by_severity": by_severity,
        "mttr_by_severity": metrics_mod.mttr_by_severity(user_id, assessment_id),
        "sla_compliance": metrics_mod.sla_compliance(user_id, assessment_id),
        "top_open": top_open,
    }


def build_executive_digest_text(digest):
    scope = f"assessment {digest['assessment_id']}" if digest.get("assessment_id") else "workspace-wide"
    lines = [f":clipboard: *Executive Security Digest* ({scope})"]
    lines.append(f"Total findings: {digest['total_findings']}  |  Open: {digest['open_count']}")
    if digest["by_severity"]:
        sev_str = ", ".join(f"{sev}: {digest['by_severity'][sev]}" for sev in _SEVERITY_ORDER if sev in digest["by_severity"])
        lines.append(f"By severity: {sev_str}")
    c = digest["sla_compliance"]
    if c.get("compliance_pct") is not None:
        lines.append(
            f"SLA compliance: {c['compliance_pct']}% "
            f"(resolved on time: {c['resolved_on_time']}, resolved late: {c['resolved_late']}, "
            f"open within SLA: {c['open_within_sla']}, open overdue: {c['open_overdue']})"
        )
    if digest["mttr_by_severity"]:
        mttr_str = ", ".join(
            f"{sev}: {v['mttr_days']}d (n={v['count']})" for sev, v in digest["mttr_by_severity"].items()
        )
        lines.append(f"MTTR: {mttr_str}")
    if digest["top_open"]:
        lines.append("Top open findings:")
        for f in digest["top_open"]:
            lines.append(f"• [{f['severity']}] {f['title']} (finding {f['id']}, status {f['status']})")
    return "\n".join(lines)


def _last_sent_key(assessment_id):
    return f"last_sent_at::{assessment_id or 'workspace'}"


def send_executive_digest_now(user_id, assessment_id=None):
    """Bypasses the due-interval check entirely -- for the dashboard's
    "Send digest now" button, mirroring v13's SIEM "Send to SIEM now"
    and the manual side of every other due-gated feature in this
    codebase. Still records last_sent_at, so a subsequent
    send-if-due call correctly treats the interval as freshly reset."""
    from . import notifications
    digest = build_executive_digest(user_id, assessment_id=assessment_id)
    text = build_executive_digest_text(digest)
    sent = notifications.send_arbitrary_notification(user_id, "[Security Lab] Executive digest", text)
    s = _load(user_id)
    s[_last_sent_key(assessment_id)] = time.time()
    _save(user_id, s)
    return sent


def send_executive_digest_if_due(user_id, assessment_id=None, now=None):
    """No-op (returns False) unless `enabled` is set AND at least
    `interval_days` have passed since the last send for this
    (user, assessment_id or workspace) key -- safe to call as often as
    an external cron/Cowork scheduled task likes."""
    now = now if now is not None else time.time()
    settings = get_digest_settings(user_id)
    if not settings["enabled"]:
        return False
    s = _load(user_id)
    last_sent = s.get(_last_sent_key(assessment_id), 0.0)
    interval_s = settings["interval_days"] * 24 * 60 * 60
    if last_sent and (now - last_sent < interval_s):
        return False
    return send_executive_digest_now(user_id, assessment_id=assessment_id)
