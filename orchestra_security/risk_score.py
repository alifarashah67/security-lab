# -*- coding: utf-8 -*-
"""
orchestra_security/risk_score.py — composite 0-100 security score
across a user's entire workspace (v8).

HONEST FRAMING: this is a heuristic composite, not a certified risk
rating (same disclosure convention as risk.py's CVSS approximation and
compliance.py's OWASP/CIS mapping). It combines two axes per finding:
- severity (how bad the finding is), weighted CRITICAL > HIGH > MEDIUM
  > LOW > INFO, with PROVISIONAL findings (unscored, missing CVSS
  fields) penalized between LOW and MEDIUM to reflect "we don't
  actually know how bad this is yet" as its own kind of risk;
- status (how resolved it is), so a VERIFIED finding counts at full
  weight, an OBSERVED/SUSPECTED one (not yet human-reviewed) counts
  at reduced weight since it might turn out to be a false positive,
  a REMEDIATED/RETESTED one counts at a small residual weight (it's
  been addressed, but "retested" is not the same guarantee as "was
  never a problem"), and FALSE_POSITIVE contributes nothing.

Score = 100 minus the sum of (severity penalty × status weight) across
every finding in every one of this user's assessments, floored at 0.
A user with zero findings anywhere scores 100 -- this reflects "no
known issues," not "verified secure infrastructure."
"""

import time

from . import storage

SEVERITY_PENALTY = {
    "CRITICAL": 15.0,
    "HIGH": 8.0,
    "MEDIUM": 3.0,
    "LOW": 1.0,
    "INFO": 0.5,
    "PROVISIONAL": 2.0,  # unscored risk -- deliberately between LOW and MEDIUM
}

STATUS_WEIGHT = {
    "OBSERVED": 0.6,
    "SUSPECTED": 0.8,
    "VERIFIED": 1.0,
    "FALSE_POSITIVE": 0.0,
    "REMEDIATED": 0.1,
    "RETESTED": 0.1,
}

_HISTORY_COLLECTION = "risk_score_history"


def compute_score(all_findings, asset_criticality=None):
    """Pure function -- takes a flat list of finding dicts (across
    however many assessments the caller gathered) and returns the
    score plus a breakdown, with no storage/I-O of its own so it stays
    trivially unit-testable.

    `asset_criticality` (v21, optional, default None) is an
    {affected_asset: tier} dict, typically
    `asset_criticality.list_criticality(user_id)` — when provided,
    each finding's penalty is additionally multiplied by
    `asset_criticality.CRITICALITY_MULTIPLIER[tier]` for that finding's
    `affected_asset` (an asset absent from the dict, or `tier=="unknown"`,
    multiplies by exactly 1.0, i.e. no change). Deliberately optional
    and defaulted to None rather than required: every pre-v21 caller
    that doesn't pass it gets IDENTICAL scoring behavior to before v21
    -- asset criticality is an opt-in refinement, not a silent change
    to what "risk score" has always meant in this codebase."""
    from . import asset_criticality as ac_mod  # local import: avoids a
    # module-level circular dependency (asset_criticality.py only
    # imports storage.py, not this module, so there is no actual cycle
    # either way -- this is a style choice for lazy-loading, same as
    # several other local imports across this codebase).

    total_penalty = 0.0
    by_severity = {}
    for f in all_findings:
        severity = f.get("severity", "INFO")
        status = f.get("status", "OBSERVED")
        penalty = SEVERITY_PENALTY.get(severity, 1.0) * STATUS_WEIGHT.get(status, 1.0)
        if asset_criticality:
            tier = asset_criticality.get(f.get("affected_asset", ""), "unknown")
            penalty *= ac_mod.CRITICALITY_MULTIPLIER.get(tier, 1.0)
        total_penalty += penalty
        by_severity[severity] = by_severity.get(severity, 0) + 1

    score = max(0, min(100, round(100 - total_penalty)))
    return {
        "score": score,
        "total_findings": len(all_findings),
        "total_penalty": round(total_penalty, 2),
        "by_severity": by_severity,
    }


def record_snapshot(user_id, score, now=None):
    """Stores at most one snapshot per calendar day (UTC) -- calling
    this many times in one day (e.g. every dashboard page load) just
    updates that day's entry rather than growing the history
    unboundedly. Keyed by date string so `save()` naturally
    dedups/overwrites."""
    now = now if now is not None else time.time()
    date_key = time.strftime("%Y-%m-%d", time.gmtime(now))
    storage.Collection(user_id, _HISTORY_COLLECTION).save(date_key, {
        "date": date_key, "score": score, "recorded_at": now,
    })


def get_history(user_id, limit=90):
    """Oldest first, capped at `limit` most recent entries -- a
    dashboard trend view has no use for an unbounded history, and this
    keeps the response size bounded regardless of how long the account
    has been in use."""
    items = storage.Collection(user_id, _HISTORY_COLLECTION).list_all()
    items.sort(key=lambda h: h.get("date", ""))
    return items[-limit:]
