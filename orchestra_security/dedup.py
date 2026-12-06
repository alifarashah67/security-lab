# -*- coding: utf-8 -*-
"""
orchestra_security/dedup.py — duplicate finding detection (v13).

Different scanners (nmap/nuclei/ZAP/Burp/Nessus/Qualys/http_inspector)
routinely report the SAME real-world issue on the same asset in
different words -- "TLS certificate expired" from one tool and
"Expired SSL Certificate" from another, for instance -- and importing
evidence from several tools into one assessment (v12's Nessus/Qualys
importers make this far more likely than in earlier versions) can
easily produce duplicate findings for a single underlying problem.
This module SURFACES likely duplicate pairs within one assessment for
a human to confirm or reject; it never merges, deletes, or auto-labels
anything.

Matching signal, in order of confidence:
  1. Both findings carry the SAME non-empty `cve_id` (v13's CVE
     enrichment field) -- treated as certain (score 1.0), since a CVE
     ID is a globally unique identifier for the underlying
     vulnerability regardless of which tool reported it.
  2. Same `affected_asset` AND same `endpoint` AND a title-similarity
     ratio (difflib.SequenceMatcher, case-insensitive) at or above
     TITLE_SIMILARITY_THRESHOLD -- a best-effort heuristic, the same
     "honest, not a claim of certainty" posture as
     reporting.compare_assessments()'s own (category, asset, endpoint)
     matching key.

HONEST LIMITATION: this is text similarity, not semantic
understanding -- two differently-worded reports of the truly same
issue can still score below the threshold and go undetected, and (much
more rarely, since asset+endpoint must also match) two coincidentally
similarly-worded but distinct issues on the same endpoint could be
flagged as a false-positive pair. Every suggested pair requires an
explicit human confirm_duplicate() call before anything is recorded --
find_duplicate_candidates() ONLY reads, never writes -- the same
"informational, not automatic" posture this codebase already applies
to v11's ticket status sync-back and v12's SLA overdue list.
"""

import difflib

TITLE_SIMILARITY_THRESHOLD = 0.6

# A finding already dismissed as a false positive isn't worth flagging
# as a live duplicate of anything.
_EXCLUDED_STATUSES = {"FALSE_POSITIVE"}


class DedupError(ValueError):
    pass


def _title_similarity(a, b):
    return difflib.SequenceMatcher(None, (a or "").strip().lower(), (b or "").strip().lower()).ratio()


def _match_reason(f1, f2):
    """Returns (score, reason) if f1/f2 are a likely duplicate pair,
    else None. Pure function, no I/O -- independently testable."""
    if f1["id"] == f2["id"]:
        return None
    if f1.get("status") in _EXCLUDED_STATUSES or f2.get("status") in _EXCLUDED_STATUSES:
        return None
    if f1.get("duplicate_of") == f2["id"] or f2.get("duplicate_of") == f1["id"]:
        return None  # already linked -- don't re-suggest an existing confirmed pair

    cve1, cve2 = f1.get("cve_id"), f2.get("cve_id")
    if cve1 and cve2 and cve1 == cve2:
        return (1.0, "same CVE ID")

    asset1, asset2 = f1.get("affected_asset"), f2.get("affected_asset")
    ep1, ep2 = f1.get("endpoint"), f2.get("endpoint")
    if asset1 and asset1 == asset2 and ep1 and ep1 == ep2:
        ratio = _title_similarity(f1.get("title"), f2.get("title"))
        if ratio >= TITLE_SIMILARITY_THRESHOLD:
            return (round(ratio, 3), "similar title on same asset/endpoint")
    return None


def find_duplicate_candidates(user_id, assessment_id):
    """Every likely-duplicate PAIR within one assessment, each reported
    once (regardless of scan order), sorted highest-confidence first.
    Read-only -- never mutates a finding."""
    from . import findings as findings_mod
    items = findings_mod.list_findings(user_id, assessment_id)
    pairs = []
    seen_keys = set()
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            f1, f2 = items[i], items[j]
            match = _match_reason(f1, f2)
            if not match:
                continue
            score, reason = match
            a_id, b_id = sorted([f1["id"], f2["id"]])
            key = (a_id, b_id)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            title_a = f1["title"] if f1["id"] == a_id else f2["title"]
            title_b = f2["title"] if f1["id"] == a_id else f1["title"]
            pairs.append({
                "finding_id_a": a_id, "finding_id_b": b_id,
                "title_a": title_a, "title_b": title_b,
                "score": score, "reason": reason,
            })
    pairs.sort(key=lambda p: -p["score"])
    return pairs


def confirm_duplicate(user_id, finding_id, duplicate_of_finding_id, *, actor_user_id):
    """(v13) Human-confirmed: marks `finding_id` as a duplicate of
    `duplicate_of_finding_id`. A LABEL, not a delete or merge -- the
    duplicate finding keeps its own full history/evidence/comments, it
    is simply flagged so dashboards and reports can collapse or
    de-emphasize it."""
    from . import findings as findings_mod
    if finding_id == duplicate_of_finding_id:
        raise DedupError("a finding cannot be marked as a duplicate of itself")
    target = findings_mod.get_finding(user_id, duplicate_of_finding_id)
    if not target:
        raise KeyError(f"finding {duplicate_of_finding_id} not found")
    return findings_mod.set_duplicate_of(user_id, finding_id, duplicate_of_finding_id, actor_user_id=actor_user_id)


def reject_duplicate(user_id, finding_id, *, actor_user_id):
    """Clears a previously-set duplicate_of link -- a human decided a
    suggestion (or an earlier confirmation) was wrong."""
    from . import findings as findings_mod
    return findings_mod.set_duplicate_of(user_id, finding_id, "", actor_user_id=actor_user_id)


def list_duplicates(user_id, assessment_id=None):
    """Every finding currently marked as a duplicate of something,
    across the given assessment or the whole workspace."""
    from . import findings as findings_mod
    items = findings_mod.list_findings(user_id, assessment_id)
    return [f for f in items if f.get("duplicate_of")]
