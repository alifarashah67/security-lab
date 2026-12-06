# -*- coding: utf-8 -*-
"""tests/test_trends_compare.py — v6's cross-assessment trend dashboard
(reporting.trend_data) and two-assessment comparison
(reporting.compare_assessments), plus their routes."""

import time

import pytest

from orchestra_security import findings as findings_mod, reporting, storage


def _make_assessment(user_id, aid, name, created_at, target="10.0.0.1"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {"target_host": target}, "demo_mode": True, "created_at": created_at,
    })


def _add_finding(user_id, aid, title, category, severity, asset="10.0.0.1", endpoint="10.0.0.1:80",
                  status="OBSERVED"):
    f = findings_mod.create_finding(
        user_id, aid, title=title, category=category, severity=severity,
        affected_asset=asset, endpoint=endpoint, evidence_ids=["ev1"], generated_by_tool="http_inspector",
        deterministic_reasoning="test",
    )
    if status != "OBSERVED":
        findings_mod.review_finding(user_id, f["id"], new_status=status, actor="human",
                                     actor_user_id=user_id, evidence_ids_to_add=["ev1"])
    return f


# ── reporting.trend_data() ──────────────────────────────────────────

def test_trend_data_empty_for_new_user():
    assert reporting.trend_data("trend-empty-user") == []


def test_trend_data_sorted_oldest_first_with_severity_breakdown():
    uid = "trend-user1"
    _make_assessment(uid, "a-old", "Old Assessment", created_at=100)
    _make_assessment(uid, "a-new", "New Assessment", created_at=200)
    _add_finding(uid, "a-old", "Finding 1", "http_misconfiguration", "LOW")
    _add_finding(uid, "a-new", "Finding 2", "rce", "CRITICAL")
    _add_finding(uid, "a-new", "Finding 3", "rce", "CRITICAL")

    rows = reporting.trend_data(uid)
    assert [r["assessment_id"] for r in rows] == ["a-old", "a-new"]
    assert rows[0]["total_findings"] == 1
    assert rows[0]["by_severity"] == {"LOW": 1}
    assert rows[1]["total_findings"] == 2
    assert rows[1]["by_severity"] == {"CRITICAL": 2}


def test_trend_data_counts_verified_high_risk():
    uid = "trend-user2"
    _make_assessment(uid, "a1", "A1", created_at=100)
    _add_finding(uid, "a1", "Verified critical", "rce", "CRITICAL", status="VERIFIED")
    _add_finding(uid, "a1", "Observed critical", "rce", "CRITICAL", status="OBSERVED")
    rows = reporting.trend_data(uid)
    assert rows[0]["verified_high_risk_count"] == 1


def test_trend_data_isolated_per_user():
    _make_assessment("trend-user3", "a1", "A1", created_at=100)
    assert reporting.trend_data("trend-user4") == []


# ── reporting.compare_assessments() ─────────────────────────────────

def test_compare_raises_for_missing_assessment():
    _make_assessment("cmp-user1", "a1", "A1", created_at=100)
    with pytest.raises(KeyError):
        reporting.compare_assessments("cmp-user1", "a1", "does-not-exist")


def test_compare_identifies_common_and_unique_findings():
    uid = "cmp-user2"
    _make_assessment(uid, "a1", "Run 1", created_at=100)
    _make_assessment(uid, "a2", "Run 2", created_at=200)
    # same finding present in both (same category/asset/endpoint)
    _add_finding(uid, "a1", "Missing CSP", "http_misconfiguration", "LOW", asset="10.0.0.1", endpoint="10.0.0.1:80")
    _add_finding(uid, "a2", "Missing CSP (reworded)", "http_misconfiguration", "LOW",
                 asset="10.0.0.1", endpoint="10.0.0.1:80")
    # unique to a1 (fixed by run 2)
    _add_finding(uid, "a1", "Weak TLS", "tls_misconfiguration", "MEDIUM", asset="10.0.0.1", endpoint="10.0.0.1:443")
    # unique to a2 (newly introduced)
    _add_finding(uid, "a2", "New RCE", "rce", "CRITICAL", asset="10.0.0.1", endpoint="10.0.0.1:8080")

    result = reporting.compare_assessments(uid, "a1", "a2")
    assert result["common_count"] == 1
    assert len(result["only_in_a"]) == 1
    assert result["only_in_a"][0]["title"] == "Weak TLS"
    assert len(result["only_in_b"]) == 1
    assert result["only_in_b"][0]["title"] == "New RCE"


def test_compare_with_no_findings_in_either():
    uid = "cmp-user3"
    _make_assessment(uid, "a1", "Empty 1", created_at=100)
    _make_assessment(uid, "a2", "Empty 2", created_at=200)
    result = reporting.compare_assessments(uid, "a1", "a2")
    assert result["common_count"] == 0
    assert result["only_in_a"] == []
    assert result["only_in_b"] == []


# ── route-level tests ─────────────────────────────────────────────────

def test_trends_route(client):
    from tests.conftest import login
    login(client, "route-trend-user")
    token = client.get("/security/api/defaults").get_json()["defaults"]["csrf_token"]
    client.post("/security/api/assessments", json={"name": "R1"}, headers={"X-CSRF-Token": token})
    r = client.get("/security/api/trends")
    assert r.status_code == 200
    assert len(r.get_json()["trends"]) == 1


def test_compare_route_requires_both_ids(client):
    from tests.conftest import login
    login(client, "route-cmp-user")
    r = client.get("/security/api/compare?a=only-one")
    assert r.status_code == 400


def test_compare_route_404_for_missing_assessment(client):
    from tests.conftest import login
    login(client, "route-cmp-user2")
    token = client.get("/security/api/defaults").get_json()["defaults"]["csrf_token"]
    r1 = client.post("/security/api/assessments", json={"name": "Real One"}, headers={"X-CSRF-Token": token})
    real_id = r1.get_json()["assessment"]["id"]
    r = client.get(f"/security/api/compare?a={real_id}&b=nonexistent")
    assert r.status_code == 404


def test_compare_route_end_to_end(client):
    from tests.conftest import login
    login(client, "route-cmp-user3")
    token = client.get("/security/api/defaults").get_json()["defaults"]["csrf_token"]
    r1 = client.post("/security/api/assessments", json={"name": "First"}, headers={"X-CSRF-Token": token})
    r2 = client.post("/security/api/assessments", json={"name": "Second"}, headers={"X-CSRF-Token": token})
    id1, id2 = r1.get_json()["assessment"]["id"], r2.get_json()["assessment"]["id"]
    r = client.get(f"/security/api/compare?a={id1}&b={id2}")
    assert r.status_code == 200
    body = r.get_json()["comparison"]
    assert body["assessment_a"]["id"] == id1
    assert body["assessment_b"]["id"] == id2
