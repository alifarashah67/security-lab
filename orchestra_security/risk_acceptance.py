# -*- coding: utf-8 -*-
"""
orchestra_security/risk_acceptance.py — formal risk acceptance
workflow (v14).

Distinct from FALSE_POSITIVE (the finding isn't real) and REMEDIATED
(the finding was fixed): a risk ACCEPTANCE is a human, documented
decision that a real, still-present risk will NOT be fixed right now
-- for a known reason (cost, compensating control, accepted business
risk, planned decommission, etc.), and (usually) only for a bounded
time before it must be re-reviewed. This is a standard GRC/vulnerability
-management concept ("risk acceptance" / "risk exception" /
"accepted risk") that this codebase did not have a first-class
representation for before v14 -- previously the only way to "park" a
real finding was to leave it VERIFIED indefinitely with a manual note,
which doesn't force a re-review date or distinguish "nobody's looked at
this in months" from "we deliberately decided to accept this until
March."

Deliberately NOT a new finding status: `accept_risk()`/`revoke_acceptance()`
never touch `status`/`confidence`/`severity` -- those remain exclusively
controlled by findings.review_finding()/set_cvss_score(), unchanged
since v1/v5. A finding can be simultaneously VERIFIED (still an open,
confirmed risk) AND risk-accepted (a human has decided not to act on it
right now) -- these are two independent axes, the same "status and
severity are different axes" design already used throughout this
codebase.

An acceptance with an `expires_at` in the past is NOT automatically
un-accepted or escalated -- this app has no background worker (same
honesty as v6/v7/v9/v11/v12's other due-check features). It IS
surfaced via `list_expired_acceptances()` for a human (or an external
cron/Cowork scheduled task) to act on, exactly like v12's SLA overdue
list.
"""

import time

_SETTINGS_COLLECTION = "settings"  # unused here directly, but kept for parity/documentation


class RiskAcceptanceError(ValueError):
    pass


def accept_risk(user_id, finding_id, *, justification, accepted_by, expires_at=None):
    """Records a formal risk acceptance. `justification` is required
    and non-empty -- an acceptance with no documented reason defeats
    the entire point of this feature (a future reviewer, or an
    auditor, needs to know WHY this risk was accepted, not just THAT
    it was). `expires_at`, if given, must be a future Unix timestamp;
    omitting it means "accepted with no review date" -- allowed, but
    surfaced distinctly (see list_active_acceptances()) since an
    acceptance with no expiry is a materially weaker control than one
    with a firm re-review date."""
    from . import findings as findings_mod
    justification = (justification or "").strip()
    if not justification:
        raise RiskAcceptanceError("a justification is required to accept a risk")
    if expires_at is not None:
        expires_at = float(expires_at)
        if expires_at <= time.time():
            raise RiskAcceptanceError("expires_at must be in the future")
    else:
        expires_at = 0.0
    return findings_mod.set_risk_acceptance(
        user_id, finding_id, accepted=True, justification=justification,
        accepted_by=accepted_by, expires_at=expires_at,
    )


def revoke_acceptance(user_id, finding_id, *, actor_user_id):
    """Clears a previously-recorded acceptance -- a human decided the
    risk should be actively worked again. Does not touch status/
    severity; the finding's actual remediation state is unaffected."""
    from . import findings as findings_mod
    return findings_mod.set_risk_acceptance(
        user_id, finding_id, accepted=False, justification="", accepted_by=actor_user_id, expires_at=0.0,
    )


def is_accepted(finding, now=None):
    """True only while `risk_accepted` is set AND (no expiry, or the
    expiry hasn't passed yet). An EXPIRED acceptance reads as "no
    longer accepted" here -- see list_expired_acceptances() for
    surfacing the (still-flagged-in-storage) expired records for
    someone to explicitly revoke or renew."""
    if not finding.get("risk_accepted"):
        return False
    expires_at = finding.get("risk_acceptance_expires_at") or 0
    if not expires_at:
        return True
    now = now if now is not None else time.time()
    return now < expires_at


def list_active_acceptances(user_id, assessment_id=None, now=None):
    """Every finding currently under an active (non-expired) risk
    acceptance."""
    from . import findings as findings_mod
    now = now if now is not None else time.time()
    items = findings_mod.list_findings(user_id, assessment_id)
    return [f for f in items if is_accepted(f, now=now)]


def list_expired_acceptances(user_id, assessment_id=None, now=None):
    """Every finding whose acceptance record is still set
    (`risk_accepted=True`) but whose `risk_acceptance_expires_at` has
    passed -- these need a human to either revoke (put the risk back
    on the active board) or re-accept with a fresh expiry. Read-only,
    same "informational, not automatic" posture as v12's
    sla.list_overdue()."""
    from . import findings as findings_mod
    now = now if now is not None else time.time()
    items = findings_mod.list_findings(user_id, assessment_id)
    return [
        f for f in items
        if f.get("risk_accepted") and f.get("risk_acceptance_expires_at")
        and now >= f["risk_acceptance_expires_at"]
    ]
