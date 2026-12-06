# -*- coding: utf-8 -*-
"""tests/test_sarif_report.py — v6's SARIF 2.1.0 export
(reporting.technical_report_sarif + GET .../report?type=sarif)."""

import json

import pytest

from orchestra_security import findings as findings_mod, reporting, storage


def _make_assessment(user_id, aid, name="SARIF Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })


def _add_finding(user_id, aid, title, category, severity, tool="http_inspector",
                  asset="10.0.0.1", endpoint="10.0.0.1:80"):
    return findings_mod.create_finding(
        user_id, aid, title=title, category=category, severity=severity,
        affected_asset=asset, endpoint=endpoint, evidence_ids=[], generated_by_tool=tool,
        deterministic_reasoning="test",
    )


def test_sarif_document_has_required_top_level_fields():
    uid = "sarif-user1"
    _make_assessment(uid, "a1")
    doc = reporting.technical_report_sarif(uid, storage.Collection(uid, "assessments").load("a1"))
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith(".json")
    assert len(doc["runs"]) == 1
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "ai-orchestra-security-lab"
    assert "results" in run


def test_sarif_is_valid_json_serializable():
    uid = "sarif-user2"
    _make_assessment(uid, "a1")
    _add_finding(uid, "a1", "SQL Injection", "sqli", "CRITICAL")
    doc = reporting.technical_report_sarif(uid, storage.Collection(uid, "assessments").load("a1"))
    text = json.dumps(doc)
    reparsed = json.loads(text)
    assert reparsed["version"] == "2.1.0"


def test_sarif_results_map_findings_with_valid_rule_references():
    uid = "sarif-user3"
    _make_assessment(uid, "a1")
    _add_finding(uid, "a1", "Missing CSP header", "http_misconfiguration", "LOW")
    _add_finding(uid, "a1", "RCE via upload", "rce", "CRITICAL")
    doc = reporting.technical_report_sarif(uid, storage.Collection(uid, "assessments").load("a1"))
    run = doc["runs"][0]

    rule_ids_declared = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert len(run["results"]) == 2
    for result in run["results"]:
        assert result["ruleId"] in rule_ids_declared
        assert "text" in result["message"]
        assert result["level"] in ("error", "warning", "note")
        assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_sarif_severity_level_mapping():
    uid = "sarif-user4"
    _make_assessment(uid, "a1")
    _add_finding(uid, "a1", "Critical issue", "rce", "CRITICAL")
    _add_finding(uid, "a1", "Medium issue", "http_misconfiguration", "MEDIUM")
    _add_finding(uid, "a1", "Info issue", "info_disclosure", "INFO")
    doc = reporting.technical_report_sarif(uid, storage.Collection(uid, "assessments").load("a1"))
    levels = {r["message"]["text"]: r["level"] for r in doc["runs"][0]["results"]}
    assert levels["Critical issue"] == "error"
    assert levels["Medium issue"] == "warning"
    assert levels["Info issue"] == "note"


def test_sarif_empty_findings_produces_valid_empty_run():
    uid = "sarif-user5"
    _make_assessment(uid, "a1")
    doc = reporting.technical_report_sarif(uid, storage.Collection(uid, "assessments").load("a1"))
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["tool"]["driver"]["rules"] == []


def test_sarif_records_provenance_tool_in_result_properties():
    uid = "sarif-user6"
    _make_assessment(uid, "a1")
    _add_finding(uid, "a1", "Open port", "port_scan", "MEDIUM", tool="nmap_scanner")
    doc = reporting.technical_report_sarif(uid, storage.Collection(uid, "assessments").load("a1"))
    assert doc["runs"][0]["results"][0]["properties"]["generatedByTool"] == "nmap_scanner"


# ── route-level tests ─────────────────────────────────────────────────

def test_sarif_report_route(client):
    from tests.conftest import login
    login(client, "route-sarif-user")
    token = client.get("/security/api/defaults").get_json()["defaults"]["csrf_token"]
    r = client.post("/security/api/assessments", json={"name": "SARIF Route Test"},
                     headers={"X-CSRF-Token": token})
    aid = r.get_json()["assessment"]["id"]
    _add_finding("route-sarif-user", aid, "XSS in comment field", "xss", "HIGH")

    r = client.get(f"/security/api/assessments/{aid}/report?type=sarif")
    assert r.status_code == 200
    assert r.mimetype == "application/sarif+json"
    body = json.loads(r.get_data(as_text=True))
    assert body["version"] == "2.1.0"
    assert len(body["runs"][0]["results"]) == 1


def test_sarif_report_route_404_for_unknown_assessment(client):
    from tests.conftest import login
    login(client, "route-sarif-user2")
    r = client.get("/security/api/assessments/does-not-exist/report?type=sarif")
    assert r.status_code == 404
