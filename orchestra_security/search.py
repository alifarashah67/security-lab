# -*- coding: utf-8 -*-
"""
orchestra_security/search.py — global search across a user's assessments
(v6).

Straightforward substring matching over already-authorized data, same
model as the v4 findings filter's honesty about scope: this only
searches what `storage.Collection(user_id, ...)` would already return
to this user for each individual assessment/findings call, so it can't
surface anything a per-assessment view wouldn't already show — it's a
convenience for finding it faster across MANY assessments, not a new
data-access surface. No new attack surface, no query language, no
regex (a literal substring match only, case-insensitive).
"""

from . import findings as findings_mod, storage

_FINDING_SEARCH_FIELDS = ("title", "category", "affected_asset", "endpoint")


def search_all(user_id, query):
    """Returns a list of per-assessment result groups (only assessments
    with at least one match — either the assessment's own name, or one
    or more of its findings), each with the matching findings summarized.
    Empty/whitespace-only query returns an empty list rather than
    "everything", so a stray empty search box submit doesn't dump the
    user's entire workspace."""
    q = (query or "").strip().lower()
    if not q:
        return []

    assessments = storage.Collection(user_id, "assessments").list_all()
    results = []
    for a in assessments:
        assessment_id = a.get("id")
        name = a.get("name") or ""
        matched_assessment_name = q in name.lower()

        matched_findings = []
        for f in findings_mod.list_findings(user_id, assessment_id):
            haystack = " ".join(str(f.get(k, "")) for k in _FINDING_SEARCH_FIELDS).lower()
            if q in haystack:
                matched_findings.append({
                    "id": f.get("id"), "title": f.get("title"), "severity": f.get("severity"),
                    "status": f.get("status"), "category": f.get("category"),
                    "affected_asset": f.get("affected_asset"), "endpoint": f.get("endpoint"),
                })

        if matched_assessment_name or matched_findings:
            results.append({
                "assessment_id": assessment_id,
                "assessment_name": name,
                "matched_assessment_name": matched_assessment_name,
                "findings": matched_findings,
            })

    return results
