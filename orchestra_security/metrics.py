# -*- coding: utf-8 -*-
"""
orchestra_security/metrics.py — MTTR and SLA-compliance metrics (v13).

Built entirely on data this codebase already has: a finding's own
created_at, status_history (see findings.review_finding()), and
sla_due_at (v12's sla.py) -- no new persisted state, no background
computation. Every function here is read-only and re-derives its
numbers fresh on each call, the same "cheap to call as often as you
like" posture as reporting.trend_data() and sla.list_overdue().
"""

import time

from . import sla


def _first_remediated_at(finding):
    """The first time this finding's status_history recorded a move
    INTO REMEDIATED -- None if it never has. Uses the FIRST such
    transition (not the most recent) so a finding that later
    regressed and was re-remediated still measures its ORIGINAL
    time-to-first-fix, which is what an MTTR number is normally
    expected to represent."""
    for entry in finding.get("status_history", []):
        if entry.get("to") == "REMEDIATED":
            return entry.get("at")
    return None


def mttr_by_severity(user_id, assessment_id=None):
    """Mean time to (first) remediation, in days, grouped by severity
    -- only over findings that have actually reached REMEDIATED at
    least once. A severity with zero such findings is omitted from the
    result entirely (there is nothing honest to average), rather than
    reported as 0."""
    from . import findings as findings_mod
    items = findings_mod.list_findings(user_id, assessment_id)
    buckets = {}
    for f in items:
        remediated_at = _first_remediated_at(f)
        if remediated_at is None:
            continue
        days = (remediated_at - f.get("created_at", remediated_at)) / 86400.0
        buckets.setdefault(f.get("severity", "PROVISIONAL"), []).append(max(days, 0.0))
    return {
        severity: {"count": len(days_list), "mttr_days": round(sum(days_list) / len(days_list), 2)}
        for severity, days_list in buckets.items()
    }


def sla_compliance(user_id, assessment_id=None, now=None):
    """Buckets every finding that has an sla_due_at into exactly one
    of:
      - "resolved_on_time": reached a v12 sla.RESOLVED_STATUSES status
        at or before its own sla_due_at.
      - "resolved_late": reached a resolved status, but after its
        sla_due_at.
      - "open_within_sla": still open, not yet past sla_due_at.
      - "open_overdue": still open AND past sla_due_at -- the same set
        sla.list_overdue() surfaces, recomputed here in one pass
        rather than imported as a list.
    A finding with no sla_due_at at all (should not normally happen --
    every finding gets one at creation, see findings.create_finding())
    is excluded from the denominator rather than guessed at.

    `compliance_pct` is (resolved_on_time + open_within_sla) / total *
    100 -- the percentage of findings that have NOT breached their
    SLA, whether already resolved or still open and on track, which is
    the number a compliance-reporting audience typically wants ("what
    fraction of our vulnerability backlog is within policy right
    now"), not just a purely historical resolved-in-time rate. `None`
    if there are zero findings with an sla_due_at (nothing to report,
    not a 0% claim)."""
    from . import findings as findings_mod
    now = now if now is not None else time.time()
    items = [f for f in findings_mod.list_findings(user_id, assessment_id) if f.get("sla_due_at")]
    buckets = {"resolved_on_time": 0, "resolved_late": 0, "open_within_sla": 0, "open_overdue": 0}
    for f in items:
        due_at = f["sla_due_at"]
        if f.get("status") in sla.RESOLVED_STATUSES:
            resolved_at = _first_remediated_at(f) or f.get("updated_at", now)
            if resolved_at <= due_at:
                buckets["resolved_on_time"] += 1
            else:
                buckets["resolved_late"] += 1
        else:
            if now > due_at:
                buckets["open_overdue"] += 1
            else:
                buckets["open_within_sla"] += 1
    total = sum(buckets.values())
    compliance_pct = (
        round(100.0 * (buckets["resolved_on_time"] + buckets["open_within_sla"]) / total, 1)
        if total else None
    )
    return {"total": total, "compliance_pct": compliance_pct, **buckets}


def monthly_burndown(user_id, assessment_id=None, months=6):
    """One row per calendar month (oldest first, up to `months` back
    from now, UTC calendar months) with: how many findings were newly
    CREATED that month, and how many were first REMEDIATED that month
    -- a simple opened-vs-closed burndown, the same "flat list, let the
    dashboard's own JS chart it" posture as reporting.trend_data()."""
    from . import findings as findings_mod
    items = findings_mod.list_findings(user_id, assessment_id)
    now = time.gmtime()
    month_keys = []
    y, m = now.tm_year, now.tm_mon
    for _ in range(max(1, int(months))):
        month_keys.append(f"{y:04d}-{m:02d}")
        m -= 1
        if m == 0:
            m = 12
            y -= 1
    month_keys.reverse()

    opened = {k: 0 for k in month_keys}
    closed = {k: 0 for k in month_keys}
    for f in items:
        created_key = time.strftime("%Y-%m", time.gmtime(f.get("created_at", 0)))
        if created_key in opened:
            opened[created_key] += 1
        remediated_at = _first_remediated_at(f)
        if remediated_at:
            closed_key = time.strftime("%Y-%m", time.gmtime(remediated_at))
            if closed_key in closed:
                closed[closed_key] += 1
    return [{"month": k, "opened": opened[k], "closed": closed[k]} for k in month_keys]
