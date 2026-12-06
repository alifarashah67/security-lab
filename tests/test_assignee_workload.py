# -*- coding: utf-8 -*-
"""tests/test_assignee_workload.py — v18's finding assignee field
(findings.set_assignee()) and workload aggregation
(findings.workload_by_assignee()), plus their routes."""

import pytest

from orchestra_security import findings as findings_mod, storage


def _make_assessment(user_id, aid="a1", name="Assignee Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True,
    })


def _make_finding(user_id, aid, **overrides):
    status = overrides.pop("status", None)
    f = findings_mod.create_finding(
        user_id, aid, title=overrides.pop("title", "finding"), category="http_misconfiguration",
        severity="HIGH", affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    if status:
        coll = storage.Collection(user_id, "findings")
        f["status"] = status
        coll.save(f["id"], f)
    return f


# ── set_assignee() ───────────────────────────────────────────────────

def test_set_assignee_stores_and_strips():
    _make_assessment("assignee-user1")
    f = _make_finding("assignee-user1", "a1")
    updated = findings_mod.set_assignee("assignee-user1", f["id"], "  alice  ", actor_user_id="u")
    assert updated["assignee"] == "alice"


def test_set_assignee_clears_with_empty_string():
    _make_assessment("assignee-user2")
    f = _make_finding("assignee-user2", "a1")
    findings_mod.set_assignee("assignee-user2", f["id"], "bob", actor_user_id="u")
    updated = findings_mod.set_assignee("assignee-user2", f["id"], "", actor_user_id="u")
    assert updated["assignee"] == ""


def test_set_assignee_truncates_long_input():
    _make_assessment("assignee-user3")
    f = _make_finding("assignee-user3", "a1")
    updated = findings_mod.set_assignee("assignee-user3", f["id"], "x" * 500, actor_user_id="u")
    assert len(updated["assignee"]) == 200


def test_set_assignee_raises_for_unknown_finding():
    with pytest.raises(KeyError):
        findings_mod.set_assignee("assignee-user4", "does-not-exist", "alice", actor_user_id="u")


def test_set_assignee_never_touches_status():
    """Purely organizational -- must not gate or change status."""
    _make_assessment("assignee-user5")
    f = _make_finding("assignee-user5", "a1")
    updated = findings_mod.set_assignee("assignee-user5", f["id"], "alice", actor_user_id="u")
    assert updated["status"] == f["status"]


# ── workload_by_assignee() ───────────────────────────────────────────

def test_workload_groups_and_counts_open_findings():
    user_id = "workload-user1"
    _make_assessment(user_id)
    f1 = _make_finding(user_id, "a1", title="f1")
    f2 = _make_finding(user_id, "a1", title="f2")
    f3 = _make_finding(user_id, "a1", title="f3")
    findings_mod.set_assignee(user_id, f1["id"], "alice", actor_user_id="u")
    findings_mod.set_assignee(user_id, f2["id"], "alice", actor_user_id="u")
    findings_mod.set_assignee(user_id, f3["id"], "bob", actor_user_id="u")
    result = findings_mod.workload_by_assignee(user_id, "a1")
    by_name = {r["assignee"]: r["open_count"] for r in result}
    assert by_name["alice"] == 2
    assert by_name["bob"] == 1


def test_workload_groups_unassigned_under_empty_string():
    user_id = "workload-user2"
    _make_assessment(user_id)
    _make_finding(user_id, "a1")  # never assigned
    result = findings_mod.workload_by_assignee(user_id, "a1")
    assert result == [{"assignee": "", "open_count": 1}]


def test_workload_excludes_resolved_findings():
    user_id = "workload-user3"
    _make_assessment(user_id)
    f1 = _make_finding(user_id, "a1", title="open", status="VERIFIED")
    f2 = _make_finding(user_id, "a1", title="fixed", status="REMEDIATED")
    f3 = _make_finding(user_id, "a1", title="fp", status="FALSE_POSITIVE")
    findings_mod.set_assignee(user_id, f1["id"], "alice", actor_user_id="u")
    findings_mod.set_assignee(user_id, f2["id"], "alice", actor_user_id="u")
    findings_mod.set_assignee(user_id, f3["id"], "alice", actor_user_id="u")
    result = findings_mod.workload_by_assignee(user_id, "a1")
    assert result == [{"assignee": "alice", "open_count": 1}]


def test_workload_across_whole_workspace_when_no_assessment_id():
    user_id = "workload-user4"
    _make_assessment(user_id, aid="a1")
    _make_assessment(user_id, aid="a2")
    f1 = _make_finding(user_id, "a1")
    f2 = _make_finding(user_id, "a2")
    findings_mod.set_assignee(user_id, f1["id"], "alice", actor_user_id="u")
    findings_mod.set_assignee(user_id, f2["id"], "alice", actor_user_id="u")
    result = findings_mod.workload_by_assignee(user_id, None)
    assert result == [{"assignee": "alice", "open_count": 2}]


def test_workload_empty_when_no_findings():
    user_id = "workload-user5"
    _make_assessment(user_id)
    assert findings_mod.workload_by_assignee(user_id, "a1") == []


# ── route-level tests ────────────────────────────────────────────────

def test_set_assignee_route(client):
    from tests.conftest import login
    login(client, "assignee-route-user1")
    r = client.post("/security/api/assessments", json={"name": "Assignee Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make_finding("assignee-route-user1", aid)
    r = client.post(f"/security/api/findings/{f['id']}/assignee", json={"assignee": "carol"})
    assert r.status_code == 200
    assert r.get_json()["finding"]["assignee"] == "carol"


def test_assessment_workload_route(client):
    from tests.conftest import login
    login(client, "workload-route-user1")
    r = client.post("/security/api/assessments", json={"name": "Workload Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make_finding("workload-route-user1", aid)
    client.post(f"/security/api/findings/{f['id']}/assignee", json={"assignee": "dave"})
    r = client.get(f"/security/api/assessments/{aid}/workload")
    assert r.status_code == 200
    assert r.get_json()["workload"] == [{"assignee": "dave", "open_count": 1}]


def test_workspace_workload_route(client):
    from tests.conftest import login
    login(client, "workload-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Workspace Workload Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make_finding("workload-route-user2", aid)
    client.post(f"/security/api/findings/{f['id']}/assignee", json={"assignee": "erin"})
    r = client.get("/security/api/workload")
    assert r.status_code == 200
    assert r.get_json()["workload"] == [{"assignee": "erin", "open_count": 1}]
