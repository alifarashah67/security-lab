# -*- coding: utf-8 -*-
"""
orchestra_security/regression.py — regression detection (v16).

WHAT THIS DOES: this app never mutates a finding's identity across
scans -- each import/scan run creates brand-new finding records (see
runner.py), it never "updates" an existing one. That means when the
SAME underlying issue is fixed, then later comes back (a config
reverted, a redeploy reintroduced an old vulnerable dependency, a
patch got rolled back), the honest signal isn't a changed finding --
it's a NEW finding whose (category, affected_asset, endpoint) exactly
matches an OLDER finding that had already reached REMEDIATED or
RETESTED. This module SURFACES that pattern for a human to confirm or
reject; it never merges, deletes, or auto-labels anything, the same
"informational, not automatic" posture as v13's dedup.py (which this
module deliberately mirrors in structure).

Matching rule: for a candidate NEW finding, look across the user's
WHOLE workspace (not just one assessment -- a regression is often
caught by a LATER assessment/rescan, not the same one) for an OLDER
finding with the identical (category, affected_asset, endpoint) tuple
that reached REMEDIATED or RETESTED strictly BEFORE the new finding
was created. If more than one prior finding qualifies, the MOST
RECENTLY remediated one is used as the suggested match (the most
relevant "this was the fix that apparently didn't stick").

A finding already labeled `is_regression` or already marked as a v13
duplicate of something else is skipped -- it already has an
explanation, adding a second, competing label would be confusing
rather than informative.

HONEST LIMITATION: this is an exact-match heuristic on three fields,
not semantic understanding -- a genuinely-the-same issue reported with
a slightly different `endpoint` string (e.g. `10.0.0.1:443` vs
`10.0.0.1:443/`) will NOT be detected as a regression. Conversely, a
coincidentally identical (category, affected_asset, endpoint) tuple
for two actually-unrelated issues (rare, since all three must match)
could be flagged as a false-positive regression candidate. Every
suggested candidate requires an explicit human confirm_regression()
call before anything is recorded -- find_regression_candidates() ONLY
reads, never writes.
"""

# Deliberately narrower than sla.RESOLVED_STATUSES (which also
# includes FALSE_POSITIVE) -- a finding dismissed as a false positive
# was never actually "fixed," so its reappearance later isn't a
# regression in any meaningful sense, just an unrelated new finding.
REMEDIATED_LIKE_STATUSES = {"REMEDIATED", "RETESTED"}


class RegressionError(ValueError):
    pass


def _first_remediated_at(finding):
    for entry in finding.get("status_history", []):
        if entry.get("to") in REMEDIATED_LIKE_STATUSES:
            return entry.get("at")
    return None


def find_regression_candidates(user_id, assessment_id=None):
    """Every likely-regression suggestion for findings in
    `assessment_id` (or the whole workspace if omitted), one candidate
    per new finding at most (the best/most-recent match), read-only --
    never mutates anything."""
    from . import findings as findings_mod
    scoped_items = findings_mod.list_findings(user_id, assessment_id)
    all_items = findings_mod.list_findings(user_id) if assessment_id else scoped_items

    candidates = []
    for new_f in scoped_items:
        if new_f.get("is_regression") or new_f.get("duplicate_of"):
            continue
        category = new_f.get("category")
        asset = new_f.get("affected_asset")
        endpoint = new_f.get("endpoint")
        if not category or not asset:
            continue
        best = None
        for old_f in all_items:
            if old_f["id"] == new_f["id"]:
                continue
            if old_f.get("category") != category or old_f.get("affected_asset") != asset:
                continue
            if old_f.get("endpoint") != endpoint:
                continue
            remediated_at = _first_remediated_at(old_f)
            if remediated_at is None:
                continue
            if new_f.get("created_at", 0) <= remediated_at:
                continue  # the new finding must have appeared AFTER the fix, not before/during
            if best is None or remediated_at > best[1]:
                best = (old_f, remediated_at)
        if best:
            old_f, remediated_at = best
            candidates.append({
                "new_finding_id": new_f["id"], "new_title": new_f.get("title"),
                "old_finding_id": old_f["id"], "old_title": old_f.get("title"),
                "category": category, "affected_asset": asset,
                "old_remediated_at": remediated_at,
            })
    candidates.sort(key=lambda c: -c["old_remediated_at"])
    return candidates


def confirm_regression(user_id, finding_id, regression_of_finding_id, *, actor_user_id):
    """(v16) Human-confirmed: marks `finding_id` as a regression of
    `regression_of_finding_id`. A LABEL, not a status change -- the new
    finding's own status/severity/confidence are untouched; a reviewer
    still separately decides how to triage and eventually remediate it
    like any other finding."""
    from . import findings as findings_mod
    if finding_id == regression_of_finding_id:
        raise RegressionError("a finding cannot be marked as a regression of itself")
    old = findings_mod.get_finding(user_id, regression_of_finding_id)
    if not old:
        raise KeyError(f"finding {regression_of_finding_id} not found")
    return findings_mod.set_regression_of(user_id, finding_id, regression_of_finding_id, actor_user_id=actor_user_id)


def reject_regression(user_id, finding_id, *, actor_user_id):
    """Clears a previously-set regression label -- a human decided a
    suggestion (or an earlier confirmation) was wrong."""
    from . import findings as findings_mod
    return findings_mod.set_regression_of(user_id, finding_id, "", actor_user_id=actor_user_id)


def list_regressions(user_id, assessment_id=None):
    """Every finding currently labeled as a regression, across the
    given assessment or the whole workspace."""
    from . import findings as findings_mod
    items = findings_mod.list_findings(user_id, assessment_id)
    return [f for f in items if f.get("is_regression")]
