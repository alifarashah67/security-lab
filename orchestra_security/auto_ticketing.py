# -*- coding: utf-8 -*-
"""
orchestra_security/auto_ticketing.py — v29's opt-in AUTOMATIC ticket
creation for new CRITICAL/HIGH findings, built entirely on top of v8's
existing `ticketing.py` (GitHub/Jira/ServiceNow/(v29)Linear) — this
module adds no new provider, no new API integration of its own, only
an automatic TRIGGER around the SAME `ticketing.create_ticket_for_finding()`
function the existing manual "Create ticket" button already calls.

**Why this needs to be a SEPARATE module from ticketing.py, not just a
call added inline**: `ticketing.py`'s own docstring is explicit that
ticket creation is "a SYNCHRONOUS, user-initiated action... not a
fire-and-forget background post" — that design is correct for a human
clicking a button and waiting to see the resulting ticket URL. Firing
the SAME function automatically, synchronously, inside `create_finding()`
would make finding creation itself block on (and potentially fail
because of) an external ticketing API — completely wrong for an
automatic path. This module preserves `ticketing.py`'s existing
synchronous contract UNCHANGED and wraps it in a background thread
with its OWN opt-in trigger condition and its OWN
"never raises, never blocks" posture — the exact same pattern
`incident_alerting.py`/`slack_teams_alerts.py` already established for
turning a synchronous external-API call into a safe automatic one.

**Fires from the exact same choke point as the other automatic
notification paths** (`findings._maybe_notify_critical()`), but with a
BROADER trigger condition than those (CRITICAL only) — this module is
opt-in per severity, defaulting to `["CRITICAL", "HIGH"]`, configurable
down to just CRITICAL or up to include MEDIUM/LOW if an operator wants
that.

**On success, the created ticket reference IS persisted onto the
finding** (unlike the fire-and-forget webhook/Slack/PagerDuty paths,
which never write back to the finding at all) — via
`findings.attach_ticket()`, the SAME function the existing manual
"Create ticket" route already calls after `ticketing.create_ticket_for_finding()`
succeeds. This happens from the background thread, after the
triggering `create_finding()` call has already returned — a small,
deliberate trade-off: the finding record returned to the ORIGINAL
caller will not yet show the ticket link (it's written moments later),
but the finding creation call itself is never slowed down by an
external API round-trip.

**Never double-creates a ticket**: if a finding already has a
`ticket_id` (e.g. a human already manually created one before this
auto-trigger's background thread got to it, a real if narrow race), the
attach step is skipped -- this module does not overwrite an existing
ticket reference.

**What this does NOT do** (honesty, not a roadmap): does not retry a
failed automatic ticket-creation attempt — a transient Jira/Linear/
GitHub/ServiceNow outage at the moment of finding creation means no
ticket is ever automatically created for THAT finding; a human can
still use the existing manual "Create ticket" button at any time
afterward. Does not create a ticket on a severity RE-SCORE the way
`_maybe_notify_critical()`'s CRITICAL-only alert paths do for CVSS
rescoring into CRITICAL — this trigger only fires at finding CREATION
time (see `findings.create_finding()`), not on every subsequent
severity change, to avoid a finding accumulating multiple tickets
across several rescores.
"""

import threading

from . import storage, ticketing

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "auto_ticketing"
_DEFAULT_TRIGGER_SEVERITIES = ["CRITICAL", "HIGH"]
_VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


class AutoTicketingError(Exception):
    pass


def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    s = _load(user_id)
    return {
        "enabled": s.get("enabled", False),
        "trigger_severities": s.get("trigger_severities", list(_DEFAULT_TRIGGER_SEVERITIES)),
    }


def set_settings(user_id, enabled=None, trigger_severities=None):
    s = _load(user_id)
    if enabled is not None:
        s["enabled"] = bool(enabled)
    if trigger_severities is not None:
        cleaned = [sev.upper() for sev in trigger_severities]
        unknown = [sev for sev in cleaned if sev not in _VALID_SEVERITIES]
        if unknown:
            raise AutoTicketingError(f"unknown severities: {unknown} -- must be from {sorted(_VALID_SEVERITIES)}")
        s["trigger_severities"] = cleaned
    _save(user_id, s)
    return get_settings(user_id)


def _create_and_attach(user_id, finding_id, finding, assessment):
    """Runs in a background thread -- never raises into the caller,
    same posture as notifications._post_webhook()/incident_alerting's
    _post_opsgenie()."""
    from . import findings as findings_mod  # local import: avoids a circular import
    # (findings.py imports this module to call notify_critical -- see
    # findings.py's _maybe_notify_critical(), same reasoning
    # incident_alerting/slack_teams_alerts already follow).
    try:
        current = findings_mod.get_finding(user_id, finding_id)
        if current and current.get("ticket_id"):
            return  # already has a ticket -- see module docstring, never overwrite
        result = ticketing.create_ticket_for_finding(user_id, finding, assessment)
        findings_mod.attach_ticket(
            user_id, finding_id, provider=result["provider"], ticket_id=result["id"], ticket_url=result["url"],
        )
    except (ticketing.TicketingError, KeyError):
        pass  # fire-and-forget -- see module docstring's "no retry" honesty note


def maybe_create_ticket(user_id, assessment, finding):
    """See module docstring -- fires at finding CREATION time only,
    opt-in, never raises, never blocks."""
    settings = get_settings(user_id)
    if not settings["enabled"]:
        return
    if finding.get("severity") not in settings["trigger_severities"]:
        return
    threading.Thread(
        target=_create_and_attach, args=(user_id, finding.get("id"), finding, assessment), daemon=True,
    ).start()
