# -*- coding: utf-8 -*-
"""tests/test_mobile_scan.py — v21's MobSF mobile app static analysis
import (orchestra_security/mobile_scan.py), its adapter
(adapters/mobile_scan_adapter.py), and the import route."""

import io
import json

from orchestra_security import compliance, mobile_scan, storage
from orchestra_security.adapters.mobile_scan_adapter import MobileScanAdapter


def _doc(**overrides):
    base = {
        "app_name": "TestApp",
        "package_name": "com.example.testapp",
        "manifest_analysis": {"manifest_findings": []},
        "code_analysis": {"findings": {}},
        "permissions": {},
    }
    base.update(overrides)
    return base


# ── manifest findings ────────────────────────────────────────────────

def test_manifest_high_finding_flagged():
    doc = _doc(manifest_analysis={"manifest_findings": [
        {"title": "App is debuggable", "severity": "high", "description": "android:debuggable=true"},
    ]})
    findings = mobile_scan.parse_mobsf(doc)
    assert len(findings) == 1
    assert findings[0]["category"] == "mobile_manifest"
    assert findings[0]["severity_hint"] == "HIGH"
    assert "TestApp" in findings[0]["affected_asset"]


def test_manifest_good_status_skipped():
    doc = _doc(manifest_analysis={"manifest_findings": [
        {"title": "Backup disabled", "severity": "good", "description": "ok"},
    ]})
    findings = mobile_scan.parse_mobsf(doc)
    assert findings == []


def test_manifest_severity_mapping():
    doc = _doc(manifest_analysis={"manifest_findings": [
        {"title": "a", "severity": "high"},
        {"title": "b", "severity": "warning"},
        {"title": "c", "severity": "info"},
    ]})
    findings = mobile_scan.parse_mobsf(doc)
    sevs = sorted(f["severity_hint"] for f in findings)
    assert sevs == ["HIGH", "LOW", "MEDIUM"]


# ── code analysis findings ──────────────────────────────────────────

def test_code_analysis_finding_flagged_with_cwe():
    doc = _doc(code_analysis={"findings": {
        "weak_crypto": {
            "metadata": {"severity": "high", "cwe": "CWE-327", "description": "Weak crypto algorithm used"},
            "files": {"MainActivity.java": {"number_of_matches": 1}},
        }
    }})
    findings = mobile_scan.parse_mobsf(doc)
    assert len(findings) == 1
    assert findings[0]["category"] == "mobile_code"
    assert "CWE-327" in findings[0]["deterministic_reasoning"]
    assert "MainActivity.java" in findings[0]["endpoint"]


def test_code_analysis_skips_info_only_if_unmapped():
    doc = _doc(code_analysis={"findings": {
        "x": {"metadata": {"severity": "unknown_severity", "description": "?"}},
    }})
    findings = mobile_scan.parse_mobsf(doc)
    assert findings == []


# ── dangerous permissions ────────────────────────────────────────────

def test_dangerous_permission_flagged():
    doc = _doc(permissions={
        "android.permission.READ_SMS": {"status": "dangerous", "description": "Read SMS messages"},
        "android.permission.INTERNET": {"status": "normal", "description": "Internet access"},
    })
    findings = mobile_scan.parse_mobsf(doc)
    assert len(findings) == 1
    assert findings[0]["category"] == "mobile_dangerous_permission"
    assert findings[0]["severity_hint"] == "LOW"
    assert "READ_SMS" in findings[0]["title"]


def test_normal_permission_not_flagged():
    doc = _doc(permissions={"android.permission.INTERNET": {"status": "normal"}})
    findings = mobile_scan.parse_mobsf(doc)
    assert findings == []


# ── validation ────────────────────────────────────────────────────────

def test_not_dict_raises():
    try:
        mobile_scan.parse_mobsf(["not", "a", "dict"])
        assert False, "expected MobileScanError"
    except mobile_scan.MobileScanError:
        pass


def test_unrecognized_document_raises():
    try:
        mobile_scan.parse_mobsf({"totally": "unrelated", "json": True})
        assert False, "expected MobileScanError"
    except mobile_scan.MobileScanError:
        pass


def test_combined_report_produces_multiple_finding_categories():
    doc = _doc(
        manifest_analysis={"manifest_findings": [{"title": "Cleartext traffic allowed", "severity": "warning"}]},
        code_analysis={"findings": {"x": {"metadata": {"severity": "high", "description": "SQL injection risk"}}}},
        permissions={"android.permission.CAMERA": {"status": "dangerous"}},
    )
    findings = mobile_scan.parse_mobsf(doc)
    cats = {f["category"] for f in findings}
    assert cats == {"mobile_manifest", "mobile_code", "mobile_dangerous_permission"}


# ── adapter ───────────────────────────────────────────────────────────

def test_adapter_rejects_bad_format():
    adapter = MobileScanAdapter()
    result = adapter.run(target="x", params={"raw_bytes": b"{}", "format": "androguard"},
                          scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "error"


def test_adapter_rejects_bad_json():
    adapter = MobileScanAdapter()
    result = adapter.run(target="x", params={"raw_bytes": b"not json", "format": "mobsf"},
                          scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "error"


def test_adapter_success():
    doc = _doc(permissions={"android.permission.READ_CONTACTS": {"status": "dangerous"}})
    adapter = MobileScanAdapter()
    result = adapter.run(target="x", params={"raw_bytes": json.dumps(doc).encode(), "format": "mobsf"},
                          scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 1


# ── compliance mapping ───────────────────────────────────────────────

def test_mobile_prefix_maps_to_compliance_frameworks():
    owasp, cis, nist, iso, basis = compliance.map_finding_category("mobile_manifest")
    assert owasp and cis and nist and iso
    assert basis == "prefix_fallback"


# ── route-level test ──────────────────────────────────────────────────

def test_mobile_scan_import_route(client):
    from tests.conftest import login
    login(client, "mobile-route-user1")
    r = client.post("/security/api/assessments", json={"name": "Mobile Route Test"})
    aid = r.get_json()["assessment"]["id"]

    coll = storage.Collection("mobile-route-user1", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    a["scope_snapshot"] = {"target_host": "127.0.0.1"}
    coll.save(aid, a)

    doc = _doc(manifest_analysis={"manifest_findings": [
        {"title": "App is debuggable", "severity": "high", "description": "android:debuggable=true"},
    ]})
    data = io.BytesIO(json.dumps(doc).encode())
    r = client.post(f"/security/api/assessments/{aid}/evidence/import",
                     data={"tool_name": "mobile_scan", "file": (data, "mobsf_report.json")},
                     content_type="multipart/form-data")
    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    assert len(body["findings"]) == 1
