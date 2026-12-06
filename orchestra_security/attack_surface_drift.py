# -*- coding: utf-8 -*-
"""
orchestra_security/attack_surface_drift.py — attack surface drift
tracking over time (v23).

**What this tracks**: the exact same per-assessment attack-surface view
`security_lab.py`'s existing `attack-surface` route already computes
(one row per distinct `affected_asset` seen across an assessment's
findings, with the set of endpoints and categories observed for it) --
this module adds no new data source, it snapshots that SAME computed
view as a "baseline" a human explicitly saves, then compares later
computations of it against that baseline to surface NEW or DISAPPEARED
assets/endpoints as a deterministic finding.

**Why this is useful and what it is NOT**: an asset/endpoint that
appears in this comparison that wasn't there before is exactly as
reliable as this codebase's own finding data already is -- it reflects
what OTHER tools/imports in this assessment have already recorded, not
an independent live re-scan of the target. This module performs NO
network activity of its own; it is pure computation over already-
stored findings. A "removed" asset/endpoint does not mean it is no
longer live on the actual target -- it only means no CURRENT finding in
this assessment references it anymore (e.g. because a finding was
deleted, or because a re-import of the same evidence produced a
slightly different findings set) -- always treat a "removed" entry as
"this assessment's own records changed," not as an independent
confirmation that the asset went away in reality.

**Baseline lifecycle**: saving a baseline is an explicit, human-
initiated action (or the FIRST automatic drift check for an assessment
that has never had one -- see `check_and_flag_drift()` below, which
establishes a baseline silently on its first run rather than comparing
against nothing and reporting every single asset as "new"). After a
drift finding is created, the baseline is updated to the new current
state, so the SAME drift is never re-flagged on a later check -- only
what changes AFTER that point produces a new finding.

**Scheduler integration (opt-in, same v20 mechanism every other tick
uses)**: `check_all_assessments_if_due()` is registered as a seventh
tick function in `scheduler.py`'s `_default_tick_funcs()` -- when the
v20 internal scheduler is enabled, drift is checked automatically on
its normal tick interval. This function has no separate interval
setting of its own (unlike the digest/reminder mechanisms, which each
gate on their own configured cadence) -- because it is idempotent when
nothing has changed (no new finding, no baseline rewrite), checking it
on every scheduler tick is cheap (pure computation over already-stored
data, no network calls) and produces no extra output when nothing
drifted.
"""

from . import audit, findings as findings_mod, storage

_BASELINE_COLLECTION = "attack_surface_baseline"


def compute_surface(user_id, assessment_id):
    """Builds an {asset: sorted(endpoints)} map from the SAME finding
    data security_lab.py's existing `attack-surface` route reads (that
    route additionally reports categories/evidence counts per asset,
    which drift comparison doesn't need) -- both derive from
    `findings_mod.list_findings()`, never a second/independent data
    source, so the two views can never disagree about what assets
    exist, only about which extra fields each one surfaces."""
    findings = findings_mod.list_findings(user_id, assessment_id)
    assets = {}
    for f in findings:
        asset = f.get("affected_asset") or "unknown"
        entry = assets.setdefault(asset, {"endpoints": set(), "categories": set()})
        if f.get("endpoint"):
            entry["endpoints"].add(f["endpoint"])
        if f.get("category"):
            entry["categories"].add(f["category"])
    return {asset: sorted(v["endpoints"]) for asset, v in assets.items()}


def get_baseline(user_id, assessment_id):
    record = storage.Collection(user_id, _BASELINE_COLLECTION).load(assessment_id)
    return record.get("assets") if record else None


def save_baseline(user_id, assessment_id, surface=None):
    """Explicit (or first-run-automatic) baseline save. `surface`, if
    not given, is computed fresh via compute_surface()."""
    if surface is None:
        surface = compute_surface(user_id, assessment_id)
    storage.Collection(user_id, _BASELINE_COLLECTION).save(assessment_id, {"assets": surface})
    return surface


def compute_drift(baseline, current):
    """Pure function: two {asset: [endpoints]} maps -> a drift report.
    `has_drift` is True iff any asset appeared/disappeared or any
    asset's endpoint set changed."""
    baseline_assets = set(baseline)
    current_assets = set(current)

    new_assets = sorted(current_assets - baseline_assets)
    removed_assets = sorted(baseline_assets - current_assets)

    new_endpoints = {}
    removed_endpoints = {}
    for asset in sorted(baseline_assets & current_assets):
        base_eps = set(baseline[asset])
        cur_eps = set(current[asset])
        added = sorted(cur_eps - base_eps)
        dropped = sorted(base_eps - cur_eps)
        if added:
            new_endpoints[asset] = added
        if dropped:
            removed_endpoints[asset] = dropped

    has_drift = bool(new_assets or removed_assets or new_endpoints or removed_endpoints)
    return {
        "new_assets": new_assets,
        "removed_assets": removed_assets,
        "new_endpoints": new_endpoints,
        "removed_endpoints": removed_endpoints,
        "has_drift": has_drift,
    }


def _summarize_drift(drift):
    parts = []
    if drift["new_assets"]:
        parts.append(f"{len(drift['new_assets'])} new asset(s): {', '.join(drift['new_assets'][:10])}")
    if drift["removed_assets"]:
        parts.append(f"{len(drift['removed_assets'])} asset(s) no longer observed: "
                      f"{', '.join(drift['removed_assets'][:10])}")
    if drift["new_endpoints"]:
        n = sum(len(v) for v in drift["new_endpoints"].values())
        parts.append(f"{n} new endpoint(s) across {len(drift['new_endpoints'])} existing asset(s)")
    if drift["removed_endpoints"]:
        n = sum(len(v) for v in drift["removed_endpoints"].values())
        parts.append(f"{n} endpoint(s) no longer observed across {len(drift['removed_endpoints'])} existing asset(s)")
    return "; ".join(parts)


def check_and_flag_drift(user_id, assessment_id, actor_user_id=None):
    """Returns the created finding dict if drift was detected and
    flagged, or None if there was no baseline yet (one was silently
    established instead) or no drift was found. Always leaves the
    baseline updated to the current state afterward, so the SAME drift
    is never re-flagged on a subsequent call."""
    actor_user_id = actor_user_id or user_id
    baseline = get_baseline(user_id, assessment_id)
    current = compute_surface(user_id, assessment_id)

    if baseline is None:
        save_baseline(user_id, assessment_id, current)
        return None

    drift = compute_drift(baseline, current)
    if not drift["has_drift"]:
        return None

    summary = _summarize_drift(drift)
    representative_asset = (
        drift["new_assets"] or drift["removed_assets"]
        or list(drift["new_endpoints"]) or list(drift["removed_endpoints"])
        or ["multiple assets"]
    )[0]
    finding = findings_mod.create_finding(
        user_id, assessment_id,
        title=f"Attack surface drift detected: {summary}",
        category="attack_surface_drift",
        severity="MEDIUM",
        affected_asset=representative_asset,
        endpoint="",
        evidence_ids=[],
        generated_by_tool="attack_surface_drift",
        deterministic_reasoning=(
            f"Comparing this assessment's current attack surface (derived from its own "
            f"findings) against the previously saved baseline found a change: {summary}. "
            f"This reflects a change in this assessment's OWN recorded findings, not an "
            f"independent live re-scan of the target."
        ),
        remediation_recommendation=(
            "Review the new/changed assets and endpoints to confirm they are expected "
            "(e.g. a deliberate infrastructure change) rather than unauthorized/unexpected "
            "attack surface growth."
        ),
        severity_is_provisional=True,
        severity_missing_fields=["cvss_vector"],
    )
    save_baseline(user_id, assessment_id, current)
    audit.append_event(user_id, assessment_id, action="attack_surface_drift_flagged",
                        target=finding["id"], parameters={"summary": summary}, outcome="ok")
    return finding


def check_all_assessments_if_due(user_id, now=None):
    """Scheduler tick shape: (user_id, now) -> bool. Checks every
    assessment this user owns; returns True if at least one produced a
    new drift finding (used only for the scheduler's own fired-count
    tally, same convention as every other tick function)."""
    fired = False
    for a in storage.Collection(user_id, "assessments").list_all():
        try:
            finding = check_and_flag_drift(user_id, a["id"])
        except Exception:
            continue  # one assessment's drift check failing must not abort the rest
        if finding:
            fired = True
    return fired
