# -*- coding: utf-8 -*-
"""tests/test_finding_tags.py — v10's custom finding tags
(findings.set_tags(), the tag filter on findings.list_findings(), and
the /security/api/findings/<id>/tags route)."""

import pytest

from orchestra_security import findings as findings_mod


def _make(user="tag-user1", assessment_id="a1"):
    return findings_mod.create_finding(
        user, assessment_id, title="Open admin panel", category="exposed_panel",
        severity="MEDIUM", affected_asset="10.0.0.1", endpoint="10.0.0.1/admin", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason",
    )


# ── findings.set_tags() ──────────────────────────────────────────────

def test_new_finding_has_no_tags():
    f = _make()
    assert f["tags"] == []


def test_set_tags_stores_normalized_list():
    f = _make(user="tag-user2")
    updated = findings_mod.set_tags("tag-user2", f["id"], ["quarterly-review", "customer-facing"])
    assert updated["tags"] == ["customer-facing", "quarterly-review"]


def test_set_tags_dedupes_and_strips_whitespace():
    f = _make(user="tag-user3")
    updated = findings_mod.set_tags("tag-user3", f["id"], [" a ", "a", "b", "", "  "])
    assert updated["tags"] == ["a", "b"]


def test_set_tags_replaces_not_appends():
    f = _make(user="tag-user4")
    findings_mod.set_tags("tag-user4", f["id"], ["a", "b"])
    updated = findings_mod.set_tags("tag-user4", f["id"], ["c"])
    assert updated["tags"] == ["c"]


def test_set_tags_empty_list_clears_tags():
    f = _make(user="tag-user5")
    findings_mod.set_tags("tag-user5", f["id"], ["a"])
    updated = findings_mod.set_tags("tag-user5", f["id"], [])
    assert updated["tags"] == []


def test_set_tags_never_touches_status_or_severity():
    f = _make(user="tag-user6")
    updated = findings_mod.set_tags("tag-user6", f["id"], ["x"])
    assert updated["status"] == f["status"]
    assert updated["severity"] == f["severity"]


def test_set_tags_raises_for_unknown_finding():
    with pytest.raises(KeyError):
        findings_mod.set_tags("tag-user7", "does-not-exist", ["a"])


# ── list_findings() tag filter ──────────────────────────────────────

def test_list_findings_filters_by_tag():
    f1 = _make(user="tag-user8", assessment_id="a1")
    f2 = _make(user="tag-user8", assessment_id="a1")
    findings_mod.set_tags("tag-user8", f1["id"], ["prod"])
    findings_mod.set_tags("tag-user8", f2["id"], ["staging"])

    prod_only = findings_mod.list_findings("tag-user8", tag="prod")
    assert [f["id"] for f in prod_only] == [f1["id"]]


def test_list_findings_tag_filter_combines_with_assessment_filter():
    f1 = _make(user="tag-user9", assessment_id="a1")
    f2 = _make(user="tag-user9", assessment_id="a2")
    findings_mod.set_tags("tag-user9", f1["id"], ["prod"])
    findings_mod.set_tags("tag-user9", f2["id"], ["prod"])

    results = findings_mod.list_findings("tag-user9", assessment_id="a1", tag="prod")
    assert [f["id"] for f in results] == [f1["id"]]


def test_list_findings_no_tag_arg_is_unaffected():
    _make(user="tag-user10", assessment_id="a1")
    _make(user="tag-user10", assessment_id="a1")
    assert len(findings_mod.list_findings("tag-user10", assessment_id="a1")) == 2


# ── route-level tests ─────────────────────────────────────────────────

def test_set_tags_route_round_trip(client):
    from tests.conftest import login
    login(client, "route-tag-user1")
    r = client.post("/security/api/assessments", json={"name": "Tag Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make(user="route-tag-user1", assessment_id=aid)

    r = client.post(f"/security/api/findings/{f['id']}/tags", json={"tags": ["needs-followup", "vip-client"]})
    assert r.status_code == 200
    assert r.get_json()["finding"]["tags"] == ["needs-followup", "vip-client"]


def test_set_tags_route_404_for_unknown_finding(client):
    from tests.conftest import login
    login(client, "route-tag-user2")
    r = client.post("/security/api/findings/does-not-exist/tags", json={"tags": ["x"]})
    assert r.status_code == 404


def test_set_tags_route_requires_csrf(raw_client):
    from tests.conftest import login
    login(raw_client, "route-tag-user3")
    r = raw_client.post("/security/api/findings/anything/tags", json={"tags": ["x"]})
    assert r.status_code == 403


def test_findings_list_route_filters_by_tag_query_param(client):
    from tests.conftest import login
    login(client, "route-tag-user4")
    r = client.post("/security/api/assessments", json={"name": "Tag Filter Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f1 = _make(user="route-tag-user4", assessment_id=aid)
    f2 = _make(user="route-tag-user4", assessment_id=aid)
    client.post(f"/security/api/findings/{f1['id']}/tags", json={"tags": ["prod"]})

    r = client.get(f"/security/api/assessments/{aid}/findings?tag=prod")
    assert r.status_code == 200
    ids = [f["id"] for f in r.get_json()["findings"]]
    assert ids == [f1["id"]]

    r = client.get(f"/security/api/assessments/{aid}/findings")
    assert len(r.get_json()["findings"]) == 2
