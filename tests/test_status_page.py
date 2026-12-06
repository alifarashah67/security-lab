# -*- coding: utf-8 -*-
"""tests/test_status_page.py — v19's shareable public status page
(reporting.status_page_summary(), the "status" public_links report
type, and the HTML-rendering public view route)."""

from orchestra_security import findings as findings_mod, public_links, reporting, storage


def _make_assessment(user_id, aid, name="Status Page Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {"target_host": "127.0.0.1"}, "demo_mode": True, "created_at": 1000,
    })


def _make_finding(user_id, aid, **overrides):
    status = overrides.pop("status", None)
    f = findings_mod.create_finding(
        user_id, aid, title=overrides.pop("title", "finding"), category="http_misconfiguration",
        severity=overrides.pop("severity", "HIGH"), affected_asset="10.0.0.1", endpoint="10.0.0.1:80",
        evidence_ids=[], generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    if status:
        coll = storage.Collection(user_id, "findings")
        f["status"] = status
        coll.save(f["id"], f)
    return f


# ── reporting.status_page_summary() ──────────────────────────────────

def test_status_summary_never_includes_finding_titles_or_categories():
    user_id = "status-user1"
    _make_assessment(user_id, "a1")
    _make_finding(user_id, "a1", title="a very specific sensitive title")
    a = storage.Collection(user_id, "assessments").load("a1")
    report = reporting.status_page_summary(user_id, a)
    serialized = str(report)
    assert "very specific sensitive title" not in serialized
    assert "http_misconfiguration" not in serialized
    assert "title" not in report
    assert "findings" not in report
    assert "categories" not in report


def test_status_summary_counts_by_severity():
    user_id = "status-user2"
    _make_assessment(user_id, "a1")
    _make_finding(user_id, "a1", severity="CRITICAL")
    _make_finding(user_id, "a1", severity="CRITICAL")
    _make_finding(user_id, "a1", severity="LOW")
    a = storage.Collection(user_id, "assessments").load("a1")
    report = reporting.status_page_summary(user_id, a)
    assert report["by_severity"]["CRITICAL"] == 2
    assert report["by_severity"]["LOW"] == 1
    assert report["total_findings"] == 3


def test_status_summary_open_vs_resolved():
    user_id = "status-user3"
    _make_assessment(user_id, "a1")
    _make_finding(user_id, "a1", status="VERIFIED")
    _make_finding(user_id, "a1", status="REMEDIATED")
    _make_finding(user_id, "a1", status="FALSE_POSITIVE")
    a = storage.Collection(user_id, "assessments").load("a1")
    report = reporting.status_page_summary(user_id, a)
    assert report["open_count"] == 1
    assert report["resolved_count"] == 2


def test_status_summary_empty_assessment():
    user_id = "status-user4"
    _make_assessment(user_id, "a1")
    a = storage.Collection(user_id, "assessments").load("a1")
    report = reporting.status_page_summary(user_id, a)
    assert report["total_findings"] == 0
    assert report["open_count"] == 0
    assert report["last_updated_at"] == 0


def test_status_summary_last_updated_at_is_most_recent():
    user_id = "status-user5"
    _make_assessment(user_id, "a1")
    f1 = _make_finding(user_id, "a1")
    coll = storage.Collection(user_id, "findings")
    f1["updated_at"] = 5000.0
    coll.save(f1["id"], f1)
    a = storage.Collection(user_id, "assessments").load("a1")
    report = reporting.status_page_summary(user_id, a)
    assert report["last_updated_at"] == 5000.0


# ── public_links "status" report type ────────────────────────────────

def test_status_is_a_valid_public_link_report_type():
    assert "status" in public_links.VALID_REPORT_TYPES


def test_create_status_link():
    _make_assessment("status-user6", "a1")
    record = public_links.create_link("status-user6", "a1", report_type="status")
    assert record["report_type"] == "status"


# ── route-level tests ─────────────────────────────────────────────────

def test_status_link_route_renders_html(client):
    from tests.conftest import login
    login(client, "status-route-user1")
    r = client.post("/security/api/assessments", json={"name": "Status Route Test"})
    aid = r.get_json()["assessment"]["id"]
    _make_finding("status-route-user1", aid, title="secret sauce finding title", severity="CRITICAL")

    r = client.post(f"/security/api/assessments/{aid}/public-links", json={"report_type": "status"})
    assert r.status_code == 200
    token = r.get_json()["link"]["url_token"]

    r = client.get(f"/security/public/{token}")
    assert r.status_code == 200
    assert r.mimetype == "text/html"
    body = r.get_data(as_text=True)
    assert "Status Route Test" in body
    assert "CRITICAL" in body
    # the finding's specific title must never appear on the status page
    assert "secret sauce finding title" not in body


def test_status_link_route_404_for_revoked(client):
    from tests.conftest import login
    login(client, "status-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Status Revoke Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/public-links", json={"report_type": "status"})
    link_id = r.get_json()["link"]["id"]
    token = r.get_json()["link"]["url_token"]
    client.post(f"/security/api/assessments/{aid}/public-links/{link_id}/revoke", json={})
    r = client.get(f"/security/public/{token}")
    assert r.status_code == 404


def test_status_link_route_no_session_or_csrf_required(app):
    _make_assessment("status-nosession-user", "a1")
    record = public_links.create_link("status-nosession-user", "a1", report_type="status")
    fresh_client = app.test_client()
    r = fresh_client.get(f"/security/public/{record['url_token']}")
    assert r.status_code == 200
    assert r.mimetype == "text/html"
