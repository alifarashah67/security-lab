# -*- coding: utf-8 -*-
"""tests/test_vex_export.py — v17's OpenVEX export
(orchestra_security/vex_export.py) and the `?type=vex` report route."""

import json

import pytest

from orchestra_security import findings as findings_mod, storage, vex_export


def _make_assessment(user_id, aid="a-vex-1", name="VEX Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {"target_host": "example.com"}, "demo_mode": True,
    })
    return storage.Collection(user_id, "assessments").load(aid)


def _make_finding(user_id, aid, **overrides):
    status = overrides.pop("status", None)
    f = findings_mod.create_finding(
        user_id, aid, title=overrides.pop("title", "finding"), category="http_misconfiguration",
        severity="HIGH", affected_asset=overrides.pop("affected_asset", "10.0.0.1"),
        endpoint=overrides.pop("endpoint", "10.0.0.1:80"), evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    coll = storage.Collection(user_id, "findings")
    if "cve_id" in overrides:
        f["cve_id"] = overrides.pop("cve_id")
    if status:
        f["status"] = status
    f.update(overrides)
    coll.save(f["id"], f)
    return f


# ── build_vex_document() ─────────────────────────────────────────────

def test_no_statements_when_no_cve_findings():
    user_id = "vex-user1"
    _make_assessment(user_id)
    _make_finding(user_id, "a-vex-1")  # no cve_id
    doc = vex_export.build_vex_document(user_id, _assessment(user_id))
    assert doc["statements"] == []


def _assessment(user_id, aid="a-vex-1"):
    return storage.Collection(user_id, "assessments").load(aid)


def test_document_shape_is_openvex():
    user_id = "vex-user2"
    _make_assessment(user_id)
    doc = vex_export.build_vex_document(user_id, _assessment(user_id))
    assert doc["@context"] == vex_export.OPENVEX_CONTEXT
    assert doc["@id"]
    assert doc["author"] == "AI Orchestra Security Lab"
    assert "timestamp" in doc
    assert doc["version"] == 1
    assert "statements" in doc


@pytest.mark.parametrize("status,expected", [
    ("VERIFIED", "affected"),
    ("OBSERVED", "affected"),
    ("FALSE_POSITIVE", "not_affected"),
    ("REMEDIATED", "fixed"),
    ("RETESTED", "fixed"),
    ("SUSPECTED", "under_investigation"),
])
def test_status_mapping(status, expected):
    user_id = f"vex-status-{status}"
    _make_assessment(user_id)
    _make_finding(user_id, "a-vex-1", cve_id="CVE-2023-1234", status=status)
    doc = vex_export.build_vex_document(user_id, _assessment(user_id))
    assert len(doc["statements"]) == 1
    assert doc["statements"][0]["status"] == expected
    assert doc["statements"][0]["vulnerability"]["name"] == "CVE-2023-1234"


def test_not_affected_gets_justification():
    user_id = "vex-user3"
    _make_assessment(user_id)
    _make_finding(user_id, "a-vex-1", cve_id="CVE-2023-1234", status="FALSE_POSITIVE")
    doc = vex_export.build_vex_document(user_id, _assessment(user_id))
    assert doc["statements"][0]["justification"] == vex_export._DEFAULT_NOT_AFFECTED_JUSTIFICATION


def test_affected_gets_action_statement_from_remediation():
    user_id = "vex-user4"
    _make_assessment(user_id)
    _make_finding(user_id, "a-vex-1", cve_id="CVE-2023-1234", status="VERIFIED",
                  remediation_recommendation="Upgrade to version 2.0.")
    doc = vex_export.build_vex_document(user_id, _assessment(user_id))
    assert "Upgrade to version 2.0." in doc["statements"][0]["action_statement"]


def test_findings_without_cve_are_excluded_but_others_included():
    user_id = "vex-user5"
    _make_assessment(user_id)
    _make_finding(user_id, "a-vex-1", title="no cve")
    _make_finding(user_id, "a-vex-1", title="has cve", cve_id="CVE-2023-5555", status="VERIFIED")
    doc = vex_export.build_vex_document(user_id, _assessment(user_id))
    assert len(doc["statements"]) == 1
    assert doc["statements"][0]["vulnerability"]["name"] == "CVE-2023-5555"


def test_shared_cve_across_findings_picks_dominant_status():
    """Two findings share the same CVE: one still VERIFIED (affected),
    one already REMEDIATED (fixed) on a different endpoint. The more
    urgent status (affected) must win -- see _dominant_status()'s
    docstring for why."""
    user_id = "vex-user6"
    _make_assessment(user_id)
    _make_finding(user_id, "a-vex-1", title="still open", cve_id="CVE-2023-9999",
                  status="VERIFIED", endpoint="10.0.0.1:80")
    _make_finding(user_id, "a-vex-1", title="already fixed", cve_id="CVE-2023-9999",
                  status="REMEDIATED", endpoint="10.0.0.2:80")
    doc = vex_export.build_vex_document(user_id, _assessment(user_id))
    assert len(doc["statements"]) == 1
    assert doc["statements"][0]["status"] == "affected"
    assert len(doc["statements"][0]["products"]) == 2


def test_dominant_status_ranking_order():
    assert vex_export._dominant_status(["fixed", "affected"]) == "affected"
    assert vex_export._dominant_status(["not_affected", "under_investigation"]) == "under_investigation"
    assert vex_export._dominant_status(["fixed", "not_affected"]) == "fixed"


# ── route-level test ─────────────────────────────────────────────────

def test_vex_report_route(client):
    from tests.conftest import login
    login(client, "vex-route-user1")
    r = client.post("/security/api/assessments", json={"name": "VEX Route Test"})
    aid = r.get_json()["assessment"]["id"]
    _make_finding("vex-route-user1", aid, cve_id="CVE-2023-1111", status="VERIFIED")
    r = client.get(f"/security/api/assessments/{aid}/report?type=vex")
    assert r.status_code == 200
    doc = json.loads(r.data)
    assert doc["statements"][0]["vulnerability"]["name"] == "CVE-2023-1111"
    assert doc["statements"][0]["status"] == "affected"
