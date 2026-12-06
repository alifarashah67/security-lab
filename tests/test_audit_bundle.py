# -*- coding: utf-8 -*-
"""tests/test_audit_bundle.py — v10's full audit bundle export
(reporting.audit_bundle_zip() and the ?type=audit_bundle report
route)."""

import io
import json
import zipfile

from orchestra_security import audit, findings as findings_mod, reporting, storage


def _make_assessment(user_id="ab-user1", aid="a1", name="Bundle Test"):
    assessment = {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {"target_host": "127.0.0.1"}, "demo_mode": True, "created_at": 1000,
    }
    storage.Collection(user_id, "assessments").save(aid, assessment)
    findings_mod.create_finding(
        user_id, aid, title="Missing security headers", category="http_misconfiguration",
        severity="MEDIUM", affected_asset="127.0.0.1", endpoint="127.0.0.1:80",
        evidence_ids=[], generated_by_tool="http_inspector", deterministic_reasoning="reason",
    )
    audit.append_event(user_id, aid, action="test_event", target="x", parameters={}, outcome="ok")
    return assessment


def test_audit_bundle_zip_contains_expected_files():
    assessment = _make_assessment(user_id="ab-user1", aid="a1")
    data = reporting.audit_bundle_zip("ab-user1", assessment)
    zf = zipfile.ZipFile(io.BytesIO(data))
    names = set(zf.namelist())
    assert names == {"report.pdf", "compliance.json", "report.sarif", "audit_log.jsonl", "manifest.json"}


def test_audit_bundle_pdf_entry_is_valid_pdf():
    assessment = _make_assessment(user_id="ab-user2", aid="a2")
    data = reporting.audit_bundle_zip("ab-user2", assessment)
    zf = zipfile.ZipFile(io.BytesIO(data))
    pdf_bytes = zf.read("report.pdf")
    assert pdf_bytes.startswith(b"%PDF-1.4")


def test_audit_bundle_compliance_entry_is_valid_json():
    assessment = _make_assessment(user_id="ab-user3", aid="a3")
    data = reporting.audit_bundle_zip("ab-user3", assessment)
    zf = zipfile.ZipFile(io.BytesIO(data))
    compliance_doc = json.loads(zf.read("compliance.json"))
    assert compliance_doc["report_type"] == "compliance_mapping"


def test_audit_bundle_sarif_entry_is_valid_json():
    assessment = _make_assessment(user_id="ab-user4", aid="a4")
    data = reporting.audit_bundle_zip("ab-user4", assessment)
    zf = zipfile.ZipFile(io.BytesIO(data))
    sarif_doc = json.loads(zf.read("report.sarif"))
    assert sarif_doc["version"] == "2.1.0"


def test_audit_bundle_audit_log_entry_filtered_to_assessment():
    assessment = _make_assessment(user_id="ab-user5", aid="a5")
    # An unrelated event under a DIFFERENT assessment must not leak in.
    audit.append_event("ab-user5", "other-assessment", action="unrelated", target="y",
                        parameters={}, outcome="ok")
    data = reporting.audit_bundle_zip("ab-user5", assessment)
    zf = zipfile.ZipFile(io.BytesIO(data))
    lines = zf.read("audit_log.jsonl").decode("utf-8").splitlines()
    events = [json.loads(l) for l in lines if l.strip()]
    assert all(e["assessment_id"] == "a5" for e in events)
    assert any(e["action"] == "test_event" for e in events)


def test_audit_bundle_manifest_documents_filtered_view_caveat():
    assessment = _make_assessment(user_id="ab-user6", aid="a6")
    data = reporting.audit_bundle_zip("ab-user6", assessment)
    zf = zipfile.ZipFile(io.BytesIO(data))
    manifest = json.loads(zf.read("manifest.json"))
    assert manifest["assessment_id"] == "a6"
    assert "FILTERED VIEW" in manifest["contents"]["audit_log.jsonl"]


def test_audit_bundle_uses_saved_pdf_theme():
    assessment = _make_assessment(user_id="ab-user7", aid="a7")
    reporting.set_report_theme("ab-user7", accent_color="#123456", org_name="Bundle Org")
    data = reporting.audit_bundle_zip("ab-user7", assessment)
    zf = zipfile.ZipFile(io.BytesIO(data))
    pdf_bytes = zf.read("report.pdf")
    assert b"Bundle Org" in pdf_bytes


def test_audit_bundle_handles_zero_findings():
    assessment = {
        "id": "empty-a", "owner_user_id": "ab-user8", "name": "Empty",
        "state": "DRAFT", "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    }
    storage.Collection("ab-user8", "assessments").save("empty-a", assessment)
    data = reporting.audit_bundle_zip("ab-user8", assessment)
    zf = zipfile.ZipFile(io.BytesIO(data))
    assert "report.pdf" in zf.namelist()


# ── route-level test ─────────────────────────────────────────────────

def test_audit_bundle_report_route_returns_zip(client):
    from tests.conftest import login
    login(client, "route-ab-user1")
    r = client.post("/security/api/assessments", json={"name": "Route Bundle Test"})
    aid = r.get_json()["assessment"]["id"]

    r = client.get(f"/security/api/assessments/{aid}/report?type=audit_bundle")
    assert r.status_code == 200
    assert r.mimetype == "application/zip"
    assert "attachment" in r.headers.get("Content-Disposition", "")
    zf = zipfile.ZipFile(io.BytesIO(r.data))
    assert "manifest.json" in zf.namelist()
