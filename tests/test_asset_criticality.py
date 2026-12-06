# -*- coding: utf-8 -*-
"""tests/test_asset_criticality.py — v21's per-asset criticality
tagging (orchestra_security/asset_criticality.py), its integration
into risk_score.compute_score() and reporting.asset_inventory(), and
the settings routes."""

from orchestra_security import asset_criticality, findings as findings_mod, reporting, risk_score, storage


# ── set/get/list ──────────────────────────────────────────────────────

def test_default_criticality_is_unknown():
    assert asset_criticality.get_criticality("ac-user1", "some-asset") == "unknown"


def test_set_and_get_criticality():
    asset_criticality.set_criticality("ac-user2", "prod-db-1", "crown_jewel")
    assert asset_criticality.get_criticality("ac-user2", "prod-db-1") == "crown_jewel"


def test_set_rejects_invalid_tier():
    try:
        asset_criticality.set_criticality("ac-user3", "asset1", "super-critical")
        assert False, "expected AssetCriticalityError"
    except asset_criticality.AssetCriticalityError:
        pass


def test_set_rejects_empty_asset():
    try:
        asset_criticality.set_criticality("ac-user4", "", "production")
        assert False, "expected AssetCriticalityError"
    except asset_criticality.AssetCriticalityError:
        pass


def test_list_criticality_only_includes_tagged_assets():
    asset_criticality.set_criticality("ac-user5", "asset-a", "production")
    tags = asset_criticality.list_criticality("ac-user5")
    assert tags == {"asset-a": "production"}


def test_set_overwrites_previous_tag():
    asset_criticality.set_criticality("ac-user6", "asset-b", "staging")
    asset_criticality.set_criticality("ac-user6", "asset-b", "crown_jewel")
    assert asset_criticality.get_criticality("ac-user6", "asset-b") == "crown_jewel"


# ── risk_score.compute_score() integration ─────────────────────────────

def _f(severity, status, asset):
    return {"severity": severity, "status": status, "affected_asset": asset}


def test_compute_score_unchanged_without_criticality_param():
    findings = [_f("HIGH", "VERIFIED", "asset-x")]
    a = risk_score.compute_score(findings)
    b = risk_score.compute_score(findings, asset_criticality=None)
    assert a["score"] == b["score"]


def test_compute_score_crown_jewel_multiplies_penalty():
    findings = [_f("HIGH", "VERIFIED", "asset-x")]
    baseline = risk_score.compute_score(findings)
    weighted = risk_score.compute_score(findings, asset_criticality={"asset-x": "crown_jewel"})
    assert weighted["total_penalty"] == baseline["total_penalty"] * 2.0
    assert weighted["score"] <= baseline["score"]


def test_compute_score_development_reduces_penalty():
    findings = [_f("HIGH", "VERIFIED", "asset-x")]
    baseline = risk_score.compute_score(findings)
    weighted = risk_score.compute_score(findings, asset_criticality={"asset-x": "development"})
    assert weighted["total_penalty"] == baseline["total_penalty"] * 0.5
    assert weighted["score"] >= baseline["score"]


def test_compute_score_untagged_asset_in_dict_is_neutral():
    findings = [_f("HIGH", "VERIFIED", "asset-untagged")]
    baseline = risk_score.compute_score(findings)
    weighted = risk_score.compute_score(findings, asset_criticality={"other-asset": "crown_jewel"})
    assert weighted["total_penalty"] == baseline["total_penalty"]


# ── reporting.asset_inventory() integration ────────────────────────────

def _make_assessment(user_id, aid):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": "AC Test", "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })


def test_asset_inventory_includes_criticality_tag():
    user_id = "ac-inv-user1"
    _make_assessment(user_id, "a1")
    findings_mod.create_finding(
        user_id, "a1", title="f", category="http_misconfiguration", severity="MEDIUM",
        affected_asset="tagged-asset", endpoint="tagged-asset:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    asset_criticality.set_criticality(user_id, "tagged-asset", "production")
    inv = reporting.asset_inventory(user_id)
    row = next(r for r in inv if r["asset"] == "tagged-asset")
    assert row["criticality"] == "production"


def test_asset_inventory_defaults_to_unknown_criticality():
    user_id = "ac-inv-user2"
    _make_assessment(user_id, "a1")
    findings_mod.create_finding(
        user_id, "a1", title="f", category="http_misconfiguration", severity="MEDIUM",
        affected_asset="untagged-asset", endpoint="untagged-asset:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    inv = reporting.asset_inventory(user_id)
    row = next(r for r in inv if r["asset"] == "untagged-asset")
    assert row["criticality"] == "unknown"


# ── route-level tests ──────────────────────────────────────────────────

def test_asset_criticality_route_get_default(client):
    from tests.conftest import login
    login(client, "ac-route-user1")
    r = client.get("/security/api/asset-criticality")
    assert r.status_code == 200
    body = r.get_json()
    assert body["tags"] == {}
    assert "crown_jewel" in body["tiers"]


def test_asset_criticality_route_post_and_get(client):
    from tests.conftest import login
    login(client, "ac-route-user2")
    r = client.post("/security/api/asset-criticality", json={"asset": "web-1", "tier": "crown_jewel"})
    assert r.status_code == 200
    r = client.get("/security/api/asset-criticality")
    assert r.get_json()["tags"] == {"web-1": "crown_jewel"}


def test_asset_criticality_route_rejects_bad_tier(client):
    from tests.conftest import login
    login(client, "ac-route-user3")
    r = client.post("/security/api/asset-criticality", json={"asset": "web-1", "tier": "bogus"})
    assert r.status_code == 400 or r.get_json().get("ok") is False


def test_risk_score_route_uses_criticality(client):
    from tests.conftest import login
    login(client, "ac-route-user4")
    r = client.post("/security/api/assessments", json={"name": "AC Risk Test"})
    aid = r.get_json()["assessment"]["id"]
    findings_mod.create_finding(
        "ac-route-user4", aid, title="f", category="http_misconfiguration", severity="HIGH",
        affected_asset="crit-asset", endpoint="crit-asset:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    r_before = client.get("/security/api/risk-score")
    score_before = r_before.get_json()["risk_score"]["score"]

    client.post("/security/api/asset-criticality", json={"asset": "crit-asset", "tier": "crown_jewel"})
    r_after = client.get("/security/api/risk-score")
    score_after = r_after.get_json()["risk_score"]["score"]
    assert score_after <= score_before
