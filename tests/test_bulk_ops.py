# -*- coding: utf-8 -*-
"""tests/test_bulk_ops.py — v11's bulk finding operations
(orchestra_security/bulk_ops.py and the three
/security/api/findings/bulk/* routes).

bulk_ops.py deliberately contains zero new mutation logic of its own --
it is a thin per-item loop over the exact same single-finding functions
(findings.review_finding(), findings.set_tags(),
ticketing.create_ticket_for_finding() + findings.attach_ticket())
already trusted elsewhere, so these tests focus on: (a) the per-item
best-effort behavior (one bad id/transition never aborts the batch),
and (b) that every existing single-finding safety rule still applies
per-item inside a bulk call."""

import pytest

from orchestra_security import bulk_ops, findings as findings_mod, storage, ticketing


def _make_assessment(user_id, aid, name="Bulk Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


def _make(user_id, aid, title="Some finding", severity="MEDIUM"):
    return findings_mod.create_finding(
        user_id, aid, title=title, category="http_misconfiguration", severity=severity,
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=["ev1"],
        generated_by_tool="http_inspector", deterministic_reasoning="reason text",
    )


# ── bulk_set_status() ────────────────────────────────────────────────

def test_bulk_set_status_moves_all_legal_transitions():
    _make_assessment("bulk-user1", "a1")
    f1 = _make("bulk-user1", "a1")
    f2 = _make("bulk-user1", "a1")
    results = bulk_ops.bulk_set_status(
        "bulk-user1", [f1["id"], f2["id"]], new_status="SUSPECTED",
        actor="human", actor_user_id="bulk-user1",
    )
    assert all(r["ok"] for r in results)
    assert findings_mod.get_finding("bulk-user1", f1["id"])["status"] == "SUSPECTED"
    assert findings_mod.get_finding("bulk-user1", f2["id"])["status"] == "SUSPECTED"


def test_bulk_set_status_reports_unknown_finding_without_aborting():
    _make_assessment("bulk-user2", "a1")
    f1 = _make("bulk-user2", "a1")
    results = bulk_ops.bulk_set_status(
        "bulk-user2", [f1["id"], "does-not-exist"], new_status="SUSPECTED",
        actor="human", actor_user_id="bulk-user2",
    )
    ok_ids = {r["finding_id"] for r in results if r["ok"]}
    bad = [r for r in results if not r["ok"]]
    assert f1["id"] in ok_ids
    assert len(bad) == 1
    assert bad[0]["finding_id"] == "does-not-exist"
    assert "not found" in bad[0]["error"]


def test_bulk_set_status_reports_illegal_transition_without_aborting():
    _make_assessment("bulk-user3", "a1")
    f1 = _make("bulk-user3", "a1")  # starts OBSERVED
    f2 = _make("bulk-user3", "a1")
    # Move f1 all the way to REMEDIATED so REMEDIATED -> SUSPECTED is illegal.
    findings_mod.review_finding("bulk-user3", f1["id"], new_status="VERIFIED",
                                 actor="human", actor_user_id="bulk-user3")
    findings_mod.review_finding("bulk-user3", f1["id"], new_status="REMEDIATED",
                                 actor="human", actor_user_id="bulk-user3")
    results = bulk_ops.bulk_set_status(
        "bulk-user3", [f1["id"], f2["id"]], new_status="SUSPECTED",
        actor="human", actor_user_id="bulk-user3",
    )
    by_id = {r["finding_id"]: r for r in results}
    assert by_id[f1["id"]]["ok"] is False
    assert by_id[f2["id"]]["ok"] is True


def test_bulk_set_status_enforces_human_only_verified():
    _make_assessment("bulk-user4", "a1")
    f1 = _make("bulk-user4", "a1")
    results = bulk_ops.bulk_set_status(
        "bulk-user4", [f1["id"]], new_status="VERIFIED",
        actor="ai", actor_user_id="bulk-user4",
    )
    assert results[0]["ok"] is False
    assert findings_mod.get_finding("bulk-user4", f1["id"])["status"] == "OBSERVED"


def test_bulk_set_status_enforces_evidence_requirement_for_verified():
    _make_assessment("bulk-user5", "a1")
    f1 = findings_mod.create_finding(
        "bulk-user5", "a1", title="No evidence yet", category="http_misconfiguration",
        severity="MEDIUM", affected_asset="10.0.0.1", endpoint="10.0.0.1:80",
        evidence_ids=[], generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    results = bulk_ops.bulk_set_status(
        "bulk-user5", [f1["id"]], new_status="VERIFIED",
        actor="human", actor_user_id="bulk-user5",
    )
    assert results[0]["ok"] is False


def test_bulk_set_status_empty_list_returns_empty_results():
    assert bulk_ops.bulk_set_status("bulk-user6", [], new_status="SUSPECTED",
                                     actor="human", actor_user_id="bulk-user6") == []


# ── bulk_set_tags() ──────────────────────────────────────────────────

def test_bulk_set_tags_applies_to_all():
    _make_assessment("bulk-user7", "a1")
    f1 = _make("bulk-user7", "a1")
    f2 = _make("bulk-user7", "a1")
    results = bulk_ops.bulk_set_tags("bulk-user7", [f1["id"], f2["id"]], ["prod", "urgent"])
    assert all(r["ok"] for r in results)
    assert findings_mod.get_finding("bulk-user7", f1["id"])["tags"] == ["prod", "urgent"]
    assert findings_mod.get_finding("bulk-user7", f2["id"])["tags"] == ["prod", "urgent"]


def test_bulk_set_tags_reports_unknown_finding_without_aborting():
    _make_assessment("bulk-user8", "a1")
    f1 = _make("bulk-user8", "a1")
    results = bulk_ops.bulk_set_tags("bulk-user8", [f1["id"], "does-not-exist"], ["x"])
    by_id = {r["finding_id"]: r for r in results}
    assert by_id[f1["id"]]["ok"] is True
    assert by_id["does-not-exist"]["ok"] is False


def test_bulk_set_tags_never_touches_status():
    _make_assessment("bulk-user9", "a1")
    f1 = _make("bulk-user9", "a1")
    before = f1["status"]
    bulk_ops.bulk_set_tags("bulk-user9", [f1["id"]], ["x"])
    assert findings_mod.get_finding("bulk-user9", f1["id"])["status"] == before


# ── bulk_create_tickets() ────────────────────────────────────────────

def test_bulk_create_tickets_success(monkeypatch):
    a = _make_assessment("bulk-user10", "a1")
    f1 = _make("bulk-user10", "a1")
    f2 = _make("bulk-user10", "a1")
    ticketing.set_config("bulk-user10", "github", github_repo="me/repo", github_token="t")

    counter = {"n": 0}

    def fake_github(repo, token, title, body):
        counter["n"] += 1
        return {"id": str(counter["n"]), "url": f"https://github.com/me/repo/issues/{counter['n']}"}

    monkeypatch.setattr(ticketing, "_github_create_issue", fake_github)
    results = bulk_ops.bulk_create_tickets("bulk-user10", [f1["id"], f2["id"]], {a["id"]: a})
    assert all(r["ok"] for r in results)
    assert findings_mod.get_finding("bulk-user10", f1["id"])["ticket_provider"] == "github"
    assert findings_mod.get_finding("bulk-user10", f2["id"])["ticket_provider"] == "github"


def test_bulk_create_tickets_not_configured_reports_per_item():
    a = _make_assessment("bulk-user11", "a1")
    f1 = _make("bulk-user11", "a1")
    results = bulk_ops.bulk_create_tickets("bulk-user11", [f1["id"]], {a["id"]: a})
    assert results[0]["ok"] is False
    assert "not configured" in results[0]["error"] or "no ticket tracker" in results[0]["error"]


def test_bulk_create_tickets_unknown_finding_reports_without_aborting(monkeypatch):
    a = _make_assessment("bulk-user12", "a1")
    f1 = _make("bulk-user12", "a1")
    ticketing.set_config("bulk-user12", "github", github_repo="me/repo", github_token="t")
    monkeypatch.setattr(ticketing, "_github_create_issue",
                         lambda repo, token, title, body: {"id": "1", "url": "https://x/1"})
    results = bulk_ops.bulk_create_tickets("bulk-user12", [f1["id"], "does-not-exist"], {a["id"]: a})
    by_id = {r["finding_id"]: r for r in results}
    assert by_id[f1["id"]]["ok"] is True
    assert by_id["does-not-exist"]["ok"] is False


def test_bulk_create_tickets_missing_assessment_reports_without_aborting():
    a = _make_assessment("bulk-user13", "a1")
    f1 = _make("bulk-user13", "a1")
    ticketing.set_config("bulk-user13", "github", github_repo="me/repo", github_token="t")
    # assessments_by_id deliberately omits a1
    results = bulk_ops.bulk_create_tickets("bulk-user13", [f1["id"]], {})
    assert results[0]["ok"] is False
    assert "assessment" in results[0]["error"]


# ── route-level tests ────────────────────────────────────────────────

def test_bulk_status_route_round_trip(client):
    from tests.conftest import login
    login(client, "route-bulk-user1")
    r = client.post("/security/api/assessments", json={"name": "Bulk Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f1 = _make("route-bulk-user1", aid)
    f2 = _make("route-bulk-user1", aid)

    r = client.post("/security/api/findings/bulk/status",
                     json={"finding_ids": [f1["id"], f2["id"]], "status": "SUSPECTED"})
    assert r.status_code == 200
    results = r.get_json()["results"]
    assert all(x["ok"] for x in results)


def test_bulk_status_route_rejects_empty_list(client):
    from tests.conftest import login
    login(client, "route-bulk-user2")
    r = client.post("/security/api/findings/bulk/status", json={"finding_ids": [], "status": "SUSPECTED"})
    assert r.status_code == 400


def test_bulk_status_route_rejects_over_cap(client):
    from tests.conftest import login
    login(client, "route-bulk-user3")
    r = client.post("/security/api/findings/bulk/status",
                     json={"finding_ids": [f"fnd_{i}" for i in range(201)], "status": "SUSPECTED"})
    assert r.status_code == 400


def test_bulk_tags_route_round_trip(client):
    from tests.conftest import login
    login(client, "route-bulk-user4")
    r = client.post("/security/api/assessments", json={"name": "Bulk Tags Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f1 = _make("route-bulk-user4", aid)

    r = client.post("/security/api/findings/bulk/tags", json={"finding_ids": [f1["id"]], "tags": ["a", "b"]})
    assert r.status_code == 200
    assert r.get_json()["results"][0]["ok"] is True
    assert findings_mod.get_finding("route-bulk-user4", f1["id"])["tags"] == ["a", "b"]


def test_bulk_tickets_route_round_trip(client, monkeypatch):
    from tests.conftest import login
    login(client, "route-bulk-user5")
    client.post("/security/api/settings/ticketing",
                json={"provider": "github", "github_repo": "me/repo", "github_token": "t"})
    r = client.post("/security/api/assessments", json={"name": "Bulk Tickets Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f1 = _make("route-bulk-user5", aid)

    monkeypatch.setattr(ticketing, "_github_create_issue",
                         lambda repo, token, title, body: {"id": "9", "url": "https://github.com/me/repo/issues/9"})

    r = client.post("/security/api/findings/bulk/tickets", json={"finding_ids": [f1["id"]]})
    assert r.status_code == 200
    assert r.get_json()["results"][0]["ok"] is True


def test_bulk_routes_require_csrf(raw_client):
    from tests.conftest import login
    login(raw_client, "route-bulk-user6")
    r = raw_client.post("/security/api/findings/bulk/status", json={"finding_ids": ["x"], "status": "SUSPECTED"})
    assert r.status_code == 403
