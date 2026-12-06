# -*- coding: utf-8 -*-
"""tests/test_cvss_scoring.py — v5's human-submitted full CVSS v3.1
scoring: findings.set_cvss_score() and the POST .../findings/<id>/cvss
route. Confirms it computes real (non-provisional) severity when all 8
fields are supplied, stays provisional with a partial submission, never
touches finding status/confidence, and is CSRF-protected like every
other mutating route since v2."""

import pytest

from orchestra_security import findings as findings_mod, storage

FULL_CRITICAL_VECTOR = {
    "attack_vector": "NETWORK", "attack_complexity": "LOW", "privileges_required": "NONE",
    "user_interaction": "NONE", "scope": "CHANGED",
    "confidentiality_impact": "HIGH", "integrity_impact": "HIGH", "availability_impact": "HIGH",
}


def _make_finding(user_id="tester"):
    assessment_id = "assess-cvss-1"
    storage.Collection(user_id, "assessments").save(assessment_id, {
        "id": assessment_id, "owner_user_id": user_id, "name": "CVSS Test Assessment",
        "state": "EVIDENCE_READY", "scope_snapshot": {}, "demo_mode": True,
    })
    return findings_mod.create_finding(
        user_id, assessment_id, title="Test finding", category="http_misconfiguration",
        severity="MEDIUM", affected_asset="127.0.0.1", endpoint="127.0.0.1:80",
        evidence_ids=[], generated_by_tool="http_inspector",
        deterministic_reasoning="test", severity_is_provisional=True,
        severity_missing_fields=["cvss_vector"],
    )


# ── findings.set_cvss_score() unit tests ────────────────────────────

def test_full_vector_produces_non_provisional_critical_severity():
    f = _make_finding()
    updated = findings_mod.set_cvss_score("tester", f["id"], cvss_fields=FULL_CRITICAL_VECTOR,
                                           actor_user_id="tester")
    assert updated["severity"] == "CRITICAL"
    assert updated["severity_is_provisional"] is False
    assert updated["severity_missing_fields"] == []
    assert updated["cvss_score"] is not None
    assert updated["cvss_vector"] == FULL_CRITICAL_VECTOR


def test_partial_vector_stays_provisional_with_missing_fields_listed():
    f = _make_finding()
    partial = dict(FULL_CRITICAL_VECTOR)
    del partial["availability_impact"]
    del partial["scope"]
    updated = findings_mod.set_cvss_score("tester", f["id"], cvss_fields=partial, actor_user_id="tester")
    assert updated["severity_is_provisional"] is True
    assert "availability_impact" in updated["severity_missing_fields"]
    assert "scope" in updated["severity_missing_fields"]
    assert updated["cvss_score"] is None


def test_set_cvss_score_never_touches_status_or_confidence():
    f = _make_finding()
    before_status = f["status"]
    updated = findings_mod.set_cvss_score("tester", f["id"], cvss_fields=FULL_CRITICAL_VECTOR,
                                           actor_user_id="tester")
    assert updated["status"] == before_status
    assert updated["confidence"] == before_status


def test_set_cvss_score_raises_for_unknown_finding():
    with pytest.raises(KeyError):
        findings_mod.set_cvss_score("tester", "does-not-exist", cvss_fields=FULL_CRITICAL_VECTOR,
                                     actor_user_id="tester")


def test_set_cvss_score_records_history():
    f = _make_finding()
    updated = findings_mod.set_cvss_score("tester", f["id"], cvss_fields=FULL_CRITICAL_VECTOR,
                                           actor_user_id="tester")
    assert len(updated["severity_history"]) == 1
    assert updated["severity_history"][0]["severity"] == "CRITICAL"
    assert updated["severity_history"][0]["by"] == "tester"


def test_rescoring_overwrites_previous_score():
    f = _make_finding()
    findings_mod.set_cvss_score("tester", f["id"], cvss_fields=FULL_CRITICAL_VECTOR, actor_user_id="tester")
    low_vector = dict(FULL_CRITICAL_VECTOR, attack_vector="PHYSICAL", attack_complexity="HIGH",
                       privileges_required="HIGH", user_interaction="REQUIRED", scope="UNCHANGED",
                       confidentiality_impact="LOW", integrity_impact="LOW", availability_impact="NONE")
    updated = findings_mod.set_cvss_score("tester", f["id"], cvss_fields=low_vector, actor_user_id="tester")
    assert updated["severity"] != "CRITICAL"
    assert len(updated["severity_history"]) == 2


# ── route-level tests ─────────────────────────────────────────────────

def test_cvss_route_end_to_end(client):
    from tests.conftest import login
    login(client)
    f = _make_finding("tester")
    r = client.post(f"/security/api/findings/{f['id']}/cvss", json=FULL_CRITICAL_VECTOR)
    assert r.status_code == 200
    body = r.get_json()
    assert body["finding"]["severity"] == "CRITICAL"
    assert body["finding"]["severity_is_provisional"] is False


def test_cvss_route_requires_csrf(raw_client):
    from tests.conftest import login
    login(raw_client)
    f = _make_finding("tester")
    r = raw_client.post(f"/security/api/findings/{f['id']}/cvss", json=FULL_CRITICAL_VECTOR)
    assert r.status_code in (400, 403)


def test_cvss_route_lowercases_are_normalized_to_uppercase(client):
    from tests.conftest import login
    login(client)
    f = _make_finding("tester")
    lower_vector = {k: v.lower() for k, v in FULL_CRITICAL_VECTOR.items()}
    r = client.post(f"/security/api/findings/{f['id']}/cvss", json=lower_vector)
    assert r.status_code == 200
    assert r.get_json()["finding"]["severity"] == "CRITICAL"


def test_cvss_route_404_for_missing_finding(client):
    from tests.conftest import login
    login(client)
    r = client.post("/security/api/findings/does-not-exist/cvss", json=FULL_CRITICAL_VECTOR)
    assert r.status_code == 404
