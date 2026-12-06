# -*- coding: utf-8 -*-
"""
orchestra_security/retest.py — automatic retest scheduling for
REMEDIATED findings (v9).

HONESTY NOTE, same posture as v6's schedules.py and v7's weekly
digest: this app has no background worker process. A retest-queue
entry created here does NOT self-trigger a reminder on a timer --
"automatic" means the entry is created automatically the instant a
finding is marked REMEDIATED (see findings.review_finding()'s hook
into schedule_retest() below), and it is automatically resolved
(completed) the instant an actual retest is recorded via
findings.record_retest(). What still requires an external trigger is
the REMINDER side: send_reminders_if_due() only sends anything when
something calls it -- the dashboard's "check due retests" button, or
an external cron / Cowork scheduled task hitting
POST /security/api/retests/run-due on its own cadence -- exactly the
same catch-up posture as schedules.run_due() and
notifications.send_weekly_digest_if_due(). See SECURITY_MODEL.md.

This module never marks a finding VERIFIED or RETESTED itself -- it
only tracks "a retest is due for finding X by date Y" as its own
record; the actual retest outcome still goes exclusively through
findings.record_retest(), which requires a human actor and evidence,
same as ever. Automating the SCHEDULING of a human task is not the
same as automating the human judgment call itself, and this module is
careful not to blur that line.

(v19) DIGEST REMINDERS, separate from the v9 per-finding reminders
above: `send_reminders_if_due()` fires ONE notification PER overdue
finding, which gets noisy fast on a workspace with many overdue
retests. `build_retest_digest()`/`send_retest_digest_now()`/
`send_retest_digest_if_due()` below add a SECOND, opt-in reminder
style -- a single summary message ("N retests are due") -- mirroring
v15's digest.py exactly (same settings shape, same
now/if-due/manual-now split, same
`notifications.send_arbitrary_notification()` send path). Both styles
can be enabled independently and are not mutually exclusive; enabling
the digest does not disable the v9 per-finding reminders or vice
versa. Same "no background worker" honesty as everything else in this
module: `send_retest_digest_if_due()` only ever sends when an external
caller (cron, a Cowork scheduled task, or the dashboard's "Send now"
button bypassing the interval check) invokes it.
"""

import time

from . import storage

_COLLECTION = "retest_queue"
_DIGEST_SETTINGS_COLLECTION = "settings"
_DIGEST_SETTINGS_KEY = "retest_digest"
_DIGEST_DEFAULT_INTERVAL_DAYS = 7

STATUS_DUE = "due"
STATUS_COMPLETED = "completed"
STATUS_CANCELLED = "cancelled"

DEFAULT_DUE_DAYS = 14


class RetestDigestError(ValueError):
    pass


def _queue(user_id):
    return storage.Collection(user_id, _COLLECTION)


def schedule_retest(user_id, finding_id, assessment_id, due_days=None, now=None):
    """Creates (or refreshes, if one already exists for this finding) a
    'due' retest-queue entry. Called automatically by
    findings.review_finding() the moment a finding's status becomes
    REMEDIATED -- never called directly by a route."""
    now = now if now is not None else time.time()
    days = due_days if due_days is not None else DEFAULT_DUE_DAYS
    due_at = now + (days * 24 * 60 * 60)
    entry = {
        "finding_id": finding_id,
        "assessment_id": assessment_id,
        "owner_user_id": user_id,
        "status": STATUS_DUE,
        "due_at": due_at,
        "created_at": now,
        "last_reminded_at": 0.0,
        "reminder_count": 0,
    }
    _queue(user_id).save(finding_id, entry)
    return entry


def get_entry(user_id, finding_id):
    return _queue(user_id).load(finding_id)


def complete_retest(user_id, finding_id, now=None):
    """Called automatically by findings.record_retest() right after an
    actual retest outcome is recorded -- marks the queue entry
    completed so it stops showing up as due/reminded. A no-op (returns
    None) if there was no queue entry, which is expected for any
    finding that reached REMEDIATED before v9 was deployed."""
    entry = get_entry(user_id, finding_id)
    if not entry:
        return None
    entry["status"] = STATUS_COMPLETED
    entry["completed_at"] = now if now is not None else time.time()
    _queue(user_id).save(finding_id, entry)
    return entry


def cancel_retest(user_id, finding_id):
    """Called if a REMEDIATED finding moves somewhere other than
    RETESTED/VERIFIED via record_retest -- currently unused by any
    other status transition (findings.ALLOWED_STATUS_TRANSITIONS only
    allows REMEDIATED -> RETESTED/VERIFIED, both of which go through
    record_retest and call complete_retest instead), kept as an
    explicit escape hatch rather than leaving a stale 'due' entry with
    no legal way to clear it if that transition table is ever
    widened."""
    entry = get_entry(user_id, finding_id)
    if not entry:
        return None
    entry["status"] = STATUS_CANCELLED
    _queue(user_id).save(finding_id, entry)
    return entry


def list_all(user_id):
    """Every non-completed, non-cancelled entry, soonest-due first --
    the dashboard's 'Retest queue' view."""
    items = [e for e in _queue(user_id).list_all() if e.get("status") == STATUS_DUE]
    items.sort(key=lambda e: e.get("due_at", 0))
    return items


def list_due(user_id, now=None):
    now = now if now is not None else time.time()
    return [e for e in list_all(user_id) if e.get("due_at", 0) <= now]


def send_reminders_if_due(user_id, now=None):
    """(v9) For every entry currently due (due_at has passed, status
    still 'due'), fires ONE opt-in webhook reminder per call — reuses
    notifications.py's fire-and-forget, never-raises webhook machinery
    (and, since v9, its HMAC signing if configured) rather than
    duplicating it. Safe to call as often as liked: an entry already
    reminded within the last 24h is skipped so a caller hitting
    run-due every few minutes doesn't spam one reminder per finding
    per call. Returns the list of finding_ids reminded this call."""
    from . import notifications  # local import: avoids a module-level
    # circular import (notifications.py doesn't import retest.py, but
    # keeping the dependency direction one-way and explicit here makes
    # that easy to verify by inspection rather than by accident).

    now = now if now is not None else time.time()
    reminded = []
    for entry in list_due(user_id, now=now):
        last = entry.get("last_reminded_at", 0.0)
        if last and (now - last < 24 * 60 * 60):
            continue
        sent = notifications.notify_retest_due(user_id, entry)
        if sent:
            entry["last_reminded_at"] = now
            entry["reminder_count"] = entry.get("reminder_count", 0) + 1
            _queue(user_id).save(entry["finding_id"], entry)
            reminded.append(entry["finding_id"])
    return reminded


# ── (v19) digest-style reminder: one summary message for ALL due retests ──

def _digest_settings_coll(user_id):
    return storage.Collection(user_id, _DIGEST_SETTINGS_COLLECTION)


def _digest_load(user_id):
    settings = _digest_settings_coll(user_id).load(_DIGEST_SETTINGS_KEY)
    if not settings:
        settings = {
            "enabled": False,
            "interval_days": _DIGEST_DEFAULT_INTERVAL_DAYS,
            "last_sent_at": 0.0,
        }
    return settings


def _digest_save(user_id, settings):
    _digest_settings_coll(user_id).save(_DIGEST_SETTINGS_KEY, settings)


def get_retest_digest_settings(user_id):
    return dict(_digest_load(user_id))


def set_retest_digest_settings(user_id, enabled=None, interval_days=None):
    settings = _digest_load(user_id)
    if enabled is not None:
        settings["enabled"] = bool(enabled)
    if interval_days is not None:
        try:
            days = float(interval_days)
        except (TypeError, ValueError):
            raise RetestDigestError("interval_days must be a number")
        if days <= 0:
            raise RetestDigestError("interval_days must be positive")
        settings["interval_days"] = days
    _digest_save(user_id, settings)
    return dict(settings)


def build_retest_digest(user_id, now=None):
    """Pure, read-only computation -- no send, no I/O beyond reading the
    retest queue -- independently testable from send_retest_digest_now().
    Bundles every currently-due entry (same due_at <= now definition as
    list_due()) into one summary dict."""
    now = now if now is not None else time.time()
    due = list_due(user_id, now=now)
    entries = []
    for e in due:
        days_overdue = max(0.0, (now - e.get("due_at", now)) / 86400.0)
        entries.append({
            "finding_id": e.get("finding_id"),
            "assessment_id": e.get("assessment_id"),
            "due_at": e.get("due_at"),
            "days_overdue": round(days_overdue, 1),
        })
    entries.sort(key=lambda x: x["days_overdue"], reverse=True)
    return {
        "generated_at": now,
        "due_count": len(entries),
        "entries": entries,
    }


def build_retest_digest_text(digest):
    """Formats a build_retest_digest() dict into Slack-style markdown
    text, mirroring digest.py's build_executive_digest_text()."""
    count = digest.get("due_count", 0)
    if count == 0:
        return "*Retest digest*\nNo retests are currently due. :white_check_mark:"
    lines = [f"*Retest digest — {count} retest(s) due*"]
    for e in digest.get("entries", [])[:25]:
        lines.append(
            f"- finding `{e['finding_id']}` (assessment `{e['assessment_id']}`) — "
            f"{e['days_overdue']} day(s) overdue"
        )
    if count > 25:
        lines.append(f"...and {count - 25} more.")
    return "\n".join(lines)


def _digest_last_sent_key():
    # Single scope (per-user, not per-assessment) -- unlike v15's
    # executive digest, a retest digest is inherently workspace-wide
    # (it already lists assessment_id per entry), so there is only one
    # last-sent timestamp per user rather than one per scope.
    return "last_sent_at"


def send_retest_digest_now(user_id, now=None):
    """Builds + sends immediately via
    notifications.send_arbitrary_notification(), bypassing the interval
    check entirely -- same bypass semantics as
    digest.send_executive_digest_now(). Records last_sent_at
    regardless of whether the digest was empty, so a manual 'send now'
    always resets the interval clock."""
    from . import notifications  # local import: same one-way,
    # avoid-circular-import convention as send_reminders_if_due() above.

    now = now if now is not None else time.time()
    digest = build_retest_digest(user_id, now=now)
    text = build_retest_digest_text(digest)
    sent = notifications.send_arbitrary_notification(user_id, "Retest digest", text)
    settings = _digest_load(user_id)
    settings[_digest_last_sent_key()] = now
    _digest_save(user_id, settings)
    return {"digest": digest, "sent": sent}


def send_retest_digest_if_due(user_id, now=None):
    """No-op unless enabled AND interval_days have elapsed since the
    last send. Requires an external caller (cron / Cowork scheduled
    task / dashboard button) to invoke it -- this module has no
    background worker and never self-triggers, same honesty as
    send_reminders_if_due() above and every other *_if_due() function
    in this codebase."""
    now = now if now is not None else time.time()
    settings = _digest_load(user_id)
    if not settings.get("enabled"):
        return {"sent": False, "reason": "disabled"}
    interval_s = float(settings.get("interval_days", _DIGEST_DEFAULT_INTERVAL_DAYS)) * 86400.0
    last_sent = float(settings.get(_digest_last_sent_key(), 0.0))
    if last_sent and (now - last_sent < interval_s):
        return {"sent": False, "reason": "not_due"}
    result = send_retest_digest_now(user_id, now=now)
    result["reason"] = "sent"
    return result
