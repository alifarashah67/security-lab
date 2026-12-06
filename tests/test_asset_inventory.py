# -*- coding: utf-8 -*-
"""tests/test_asset_inventory.py — v11's cross-assessment asset/CMDB
inventory view (reporting.asset_inventory() and the
/security/api/asset-inventory route)."""

from orchestra_security import findings as findings_mod, reporting, storage


def _make_assessment(user_id, aid, name="Asset Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


def _make(user_id, aid, asset, severity="MEDIUM", category="http_misconfiguration",
          endpoint=None, status="OBSERVED"):
    f = findings_mod.create_finding(
        user_id, aid, title=f"Finding on {asset}", category=category, severity=severity,
        affected_asset=asset, endpoint=endpoint or f"{asset}:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason",
        initial_status=status if status in ("OBSERVED", "SUSPECTED") else "OBSERVED",
    )
    return f


def test_asset_inventory_groups_by_affected_asset():
    _make_assessment("inv-user1", "a1")
    _make("inv-user1", "a1", "10.0.0.1")
    _make("inv-user1", "a1", "10.0.0.1")
    _make("inv-user1", "a1", "10.0.0.2")

    inv = reporting.asset_inventory("inv-user1")
    by_asset = {row["asset"]: row for row in inv}
    assert by_asset["10.0.0.1"]["finding_count"] == 2
    assert by_asset["10.0.0.2"]["finding_count"] == 1


def test_asset_inventory_aggregates_across_assessments():
    _make_assessment("inv-user2", "a1")
    _make_assessment("inv-user2", "a2")
    _make("inv-user2", "a1", "shared-host")
    _make("inv-user2", "a2", "shared-host")

    inv = reporting.asset_inventory("inv-user2")
    row = next(r for r in inv if r["asset"] == "shared-host")
    assert row["assessment_count"] == 2
    assert row["finding_count"] == 2


def test_asset_inventory_sorted_worst_first():
    _make_assessment("inv-user3", "a1")
    _make("inv-user3", "a1", "low-risk-host", severity="LOW")
    _make("inv-user3", "a1", "high-risk-host", severity="CRITICAL")

    inv = reporting.asset_inventory("inv-user3")
    assets_in_order = [row["asset"] for row in inv]
    assert assets_in_order.index("high-risk-host") < assets_in_order.index("low-risk-host")


def test_asset_inventory_includes_categories_and_endpoints():
    _make_assessment("inv-user4", "a1")
    _make("inv-user4", "a1", "host-x", category="sqli", endpoint="host-x/login")

    inv = reporting.asset_inventory("inv-user4")
    row = next(r for r in inv if r["asset"] == "host-x")
    assert "sqli" in row["categories"]
    assert "host-x/login" in row["endpoints"]


def test_asset_inventory_empty_for_user_with_no_findings():
    assert reporting.asset_inventory("inv-user5-empty") == []


def test_asset_inventory_unknown_asset_bucketed_together():
    _make_assessment("inv-user6", "a1")
    findings_mod.create_finding(
        "inv-user6", "a1", title="No asset set", category="http_misconfiguration",
        severity="LOW", affected_asset="", endpoint="", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    inv = reporting.asset_inventory("inv-user6")
    assert any(r["asset"] == "unknown" for r in inv)


def test_asset_inventory_by_severity_breakdown_present():
    _make_assessment("inv-user7", "a1")
    _make("inv-user7", "a1", "host-y", severity="HIGH")
    inv = reporting.asset_inventory("inv-user7")
    row = next(r for r in inv if r["asset"] == "host-y")
    assert "by_severity" in row
    assert isinstance(row["by_severity"], dict)


# ── route-level tests ────────────────────────────────────────────────

def test_asset_inventory_route_round_trip(client):
    from tests.conftest import login
    login(client, "route-inv-user1")
    r = client.post("/security/api/assessments", json={"name": "Inventory Route Test"})
    aid = r.get_json()["assessment"]["id"]
    _make("route-inv-user1", aid, "10.1.1.1")
    _make("route-inv-user1", aid, "10.1.1.1")

    r = client.get("/security/api/asset-inventory")
    assert r.status_code == 200
    inv = r.get_json()["inventory"]
    assert any(row["asset"] == "10.1.1.1" and row["finding_count"] == 2 for row in inv)


def test_asset_inventory_route_scoped_to_own_user(client):
    from tests.conftest import login
    _make_assessment("other-inv-user", "a1")
    _make("other-inv-user", "a1", "not-mine")

    login(client, "route-inv-user2")
    r = client.get("/security/api/asset-inventory")
    assert r.status_code == 200
    assets = [row["asset"] for row in r.get_json()["inventory"]]
    assert "not-mine" not in assets
