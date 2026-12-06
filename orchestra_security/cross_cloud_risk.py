# -*- coding: utf-8 -*-
"""
orchestra_security/cross_cloud_risk.py — v25's cross-cloud risk score:
aggregates every AWS/GCP/Azure/Kubernetes live-scan finding across ALL
of a user's assessments into ONE combined 0-100 score, with its own
snapshot history so the score's trend over time can be shown.

**Reuses v8's existing `risk_score.compute_score()` scoring function
UNCHANGED** — same severity/status weighting, same asset-criticality
multiplier, same honest "heuristic composite, not a certified rating"
framing (see risk_score.py's own module docstring). This module's only
job is deciding WHICH findings feed into that function: not every
finding in the workspace (that's the existing workspace-wide
`GET /security/api/risk-score`), but specifically the ones whose
`category` identifies them as coming from a live cloud/Kubernetes
scanner.

**What counts as a "cross-cloud" finding, precisely**: any finding
whose category starts with `aws_`, `gcp_`, `azure_`, `k8s_live_`,
`container_ecr_`, or `container_gcr_` — exactly the six category
prefixes v22-v25's live cloud/container-registry scanners produce (see
compliance.py's own `_PREFIX_FALLBACK` entries for these same six,
added by the same versions). Deliberately EXCLUDES `tenable_`/`qualys_`
(live vulnerability-PLATFORM pulls, not this account's own cloud
infrastructure) and the static `container_vuln`/`k8s_cis_` import
categories (manually uploaded reports, not a live scan) — this score is
specifically about live-scanned cloud/cluster posture, matching exactly
the four scanners ("AWS, GCP, Azure, Kubernetes") the user asked this
feature to cover, not every external finding source this codebase has.

**Separate snapshot history from the main workspace risk score** —
stored under its own collection (`cross_cloud_risk_score_history`), at
most one entry per UTC calendar day (same dedup convention
`risk_score.record_snapshot()` already uses, reimplemented here against
this module's own collection rather than sharing risk_score.py's
hardcoded one, since that collection name is a module constant, not a
parameter).
"""

import time

from . import reporting, risk_score, storage

_HISTORY_COLLECTION = "cross_cloud_risk_score_history"

_CLOUD_CATEGORY_PREFIXES = ("aws_", "gcp_", "azure_", "k8s_live_", "container_ecr_", "container_gcr_")


def is_cloud_finding(finding):
    category = finding.get("category", "")
    return any(category.startswith(p) for p in _CLOUD_CATEGORY_PREFIXES)


def gather_cloud_findings(user_id):
    return [f for f in reporting.all_findings_for_user(user_id) if is_cloud_finding(f)]


def record_snapshot(user_id, score, now=None):
    now = now if now is not None else time.time()
    date_key = time.strftime("%Y-%m-%d", time.gmtime(now))
    storage.Collection(user_id, _HISTORY_COLLECTION).save(date_key, {
        "date": date_key, "score": score, "recorded_at": now,
    })


def get_history(user_id, limit=90):
    items = storage.Collection(user_id, _HISTORY_COLLECTION).list_all()
    items.sort(key=lambda h: h.get("date", ""))
    return items[-limit:]


def _provider_for_category(category):
    """Maps a cloud-finding category back to the provider that produced
    it -- used only to build the "providers_with_findings" summary
    below, never for scoring itself."""
    if category.startswith("aws_") or category.startswith("container_ecr_"):
        return "aws"
    if category.startswith("gcp_") or category.startswith("container_gcr_"):
        return "gcp"
    if category.startswith("azure_"):
        return "azure"
    if category.startswith("k8s_live_"):
        return "k8s"
    return "unknown"  # unreachable given is_cloud_finding()'s own prefix check, kept
    # defensive rather than raising -- see this module's "no cross-module coupling" posture


def compute_cross_cloud_score(user_id, asset_criticality=None):
    """Computes fresh (cheap -- just filtering already-fetched
    findings), records at most one snapshot per UTC calendar day, and
    returns the same {"score", "total_findings", "total_penalty",
    "by_severity"} shape risk_score.compute_score() always returns, plus
    "history" and "providers_with_findings" (which of aws/gcp/azure/k8s
    this user has ANY finding for, so a caller can distinguish "score is
    100 because posture is clean" from "score is 100 because nothing has
    been scanned yet")."""
    cloud_findings = gather_cloud_findings(user_id)
    result = risk_score.compute_score(cloud_findings, asset_criticality=asset_criticality)
    record_snapshot(user_id, result["score"])
    result["history"] = get_history(user_id)
    result["providers_with_findings"] = sorted({_provider_for_category(f["category"]) for f in cloud_findings})
    return result
