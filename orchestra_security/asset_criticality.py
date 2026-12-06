# -*- coding: utf-8 -*-
"""
orchestra_security/asset_criticality.py — per-asset criticality
tagging (v21), feeding into risk_score.py's workspace composite score.

WHAT THIS IS: a human-set label (`crown_jewel` / `production` /
`staging` / `development` / `unknown`) on an `affected_asset` string,
stored once per user and reused across every assessment that touches
that same asset string (same cross-assessment aggregation scope as
v11's `reporting.asset_inventory()`, which this module is designed to
sit alongside — the asset inventory view is where a human actually
sets these tags from). NOT auto-detected: this codebase has no way to
know that `prod-db-1` matters more than `scratch-vm-7` without a human
saying so, and this module makes no attempt to guess from naming
patterns or any other heuristic.

WHY IT EXISTS: `risk_score.py`'s composite score, until v21, weighted
every finding purely by severity × status, with NO awareness of
whether the affected asset is a crown-jewel production database or a
disposable dev sandbox. Two workspaces with an identical set of
findings but different asset criticality profiles produced identical
scores — which is honest about being asset-blind, but not what most
users actually want from a "how worried should I be" number.
`CRITICALITY_MULTIPLIER` below is the SAME kind of curated, disclosed
heuristic weighting `risk_score.py`'s own `SEVERITY_PENALTY`/
`STATUS_WEIGHT` tables already are — not a new category of judgment
call, just one more axis.

Same "exact-string asset matching, not semantic" limitation
`attack_path.py` already discloses applies here too: `"10.0.0.1"` and
`"10.0.0.1:80"` are different asset keys and get tagged independently.
"""

from . import storage

_COLLECTION = "asset_criticality"

CRITICALITY_TIERS = ["crown_jewel", "production", "staging", "development", "unknown"]

# Same disclosed-heuristic spirit as risk_score.py's own tables --
# a curated multiplier per tier, not a derived/certified value.
CRITICALITY_MULTIPLIER = {
    "crown_jewel": 2.0,
    "production": 1.5,
    "staging": 1.0,
    "development": 0.5,
    "unknown": 1.0,  # the default -- an untagged asset changes nothing
    # relative to pre-v21 scoring, by design (see compute_score()'s
    # backward-compatible default in risk_score.py).
}


class AssetCriticalityError(ValueError):
    pass


def _coll(user_id):
    return storage.Collection(user_id, _COLLECTION)


def set_criticality(user_id, asset, tier):
    """The ONLY function permitted to write an asset's criticality tag
    -- same one-owner-per-field-group discipline as every other
    exclusive-owner setter in this codebase."""
    if not asset or not asset.strip():
        raise AssetCriticalityError("asset must be a non-empty string")
    if tier not in CRITICALITY_TIERS:
        raise AssetCriticalityError(f"tier must be one of {CRITICALITY_TIERS}, got {tier!r}")
    asset = asset.strip()
    _coll(user_id).save(asset, {"asset": asset, "tier": tier})
    return {"asset": asset, "tier": tier}


def get_criticality(user_id, asset):
    """Returns "unknown" (never None) for an asset with no tag set --
    every asset has SOME tier for scoring purposes, even if it's the
    neutral default."""
    record = _coll(user_id).load((asset or "").strip())
    return record["tier"] if record else "unknown"


def list_criticality(user_id):
    """{asset: tier} for every asset that has EVER been explicitly
    tagged -- an asset not in this dict is implicitly "unknown", same
    as get_criticality()'s default."""
    return {r["asset"]: r["tier"] for r in _coll(user_id).list_all()}
