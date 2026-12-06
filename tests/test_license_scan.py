# -*- coding: utf-8 -*-
"""tests/test_license_scan.py — v19's open-source license risk
classification (orchestra_security/license_scan.py), its adapter
(adapters/license_scan_adapter.py), and the import route."""

import io
import json

import pytest

from orchestra_security import compliance, license_scan, storage
from orchestra_security.adapters.license_scan_adapter import LicenseScanAdapter


# ── classify_license() ───────────────────────────────────────────────

def test_classify_strong_copyleft():
    assert license_scan.classify_license("GPL-3.0") == license_scan.STRONG_COPYLEFT
    assert license_scan.classify_license("agpl-3.0-only") == license_scan.STRONG_COPYLEFT


def test_classify_weak_copyleft():
    assert license_scan.classify_license("LGPL-2.1") == license_scan.WEAK_COPYLEFT
    assert license_scan.classify_license("MPL-2.0") == license_scan.WEAK_COPYLEFT


def test_classify_permissive():
    assert license_scan.classify_license("MIT") == license_scan.PERMISSIVE
    assert license_scan.classify_license("Apache-2.0") == license_scan.PERMISSIVE


def test_classify_case_insensitive():
    assert license_scan.classify_license("mit") == license_scan.PERMISSIVE
    assert license_scan.classify_license("Gpl-3.0") == license_scan.STRONG_COPYLEFT


def test_classify_unknown_for_unrecognized_or_missing():
    assert license_scan.classify_license("SomeCustomLicense") == license_scan.UNKNOWN
    assert license_scan.classify_license("") == license_scan.UNKNOWN
    assert license_scan.classify_license(None) == license_scan.UNKNOWN


def test_classify_unknown_for_compound_expression():
    """Dual-licensing expressions aren't parsed -- see module docstring."""
    assert license_scan.classify_license("MIT OR GPL-3.0") == license_scan.UNKNOWN


# ── scan_components() ────────────────────────────────────────────────

def _cyclonedx(components):
    return {"bomFormat": "CycloneDX", "components": components}


def test_scan_permissive_license_produces_no_finding():
    doc = _cyclonedx([{"name": "requests", "version": "2.31.0", "licenses": [{"license": {"id": "Apache-2.0"}}]}])
    assert license_scan.scan_components(doc) == []


def test_scan_strong_copyleft_flagged():
    doc = _cyclonedx([{"name": "somelib", "version": "1.0", "licenses": [{"license": {"id": "GPL-3.0"}}]}])
    findings = license_scan.scan_components(doc)
    assert len(findings) == 1
    assert findings[0]["category"] == "license_strong_copyleft"
    assert findings[0]["severity_hint"] == "HIGH"
    assert "somelib@1.0" in findings[0]["affected_asset"]


def test_scan_weak_copyleft_flagged_medium():
    doc = _cyclonedx([{"name": "somelib", "version": "1.0", "licenses": [{"license": {"id": "LGPL-2.1"}}]}])
    findings = license_scan.scan_components(doc)
    assert findings[0]["category"] == "license_weak_copyleft"
    assert findings[0]["severity_hint"] == "MEDIUM"


def test_scan_missing_license_flagged_unknown():
    doc = _cyclonedx([{"name": "mysterylib", "version": "0.1"}])  # no "licenses" key at all
    findings = license_scan.scan_components(doc)
    assert len(findings) == 1
    assert findings[0]["category"] == "license_unknown"
    assert findings[0]["severity_hint"] == "LOW"


def test_scan_handles_expression_shape():
    doc = _cyclonedx([{"name": "duallib", "version": "2.0", "licenses": [{"expression": "MIT OR GPL-3.0"}]}])
    findings = license_scan.scan_components(doc)
    assert len(findings) == 1
    assert findings[0]["category"] == "license_unknown"


def test_scan_no_components_returns_empty():
    assert license_scan.scan_components({"bomFormat": "CycloneDX"}) == []


def test_scan_multiple_components_mixed_risk():
    doc = _cyclonedx([
        {"name": "good", "version": "1.0", "licenses": [{"license": {"id": "MIT"}}]},
        {"name": "bad", "version": "1.0", "licenses": [{"license": {"id": "AGPL-3.0"}}]},
        {"name": "unknown", "version": "1.0"},
    ])
    findings = license_scan.scan_components(doc)
    categories = {f["category"] for f in findings}
    assert categories == {"license_strong_copyleft", "license_unknown"}


# ── LicenseScanAdapter ───────────────────────────────────────────────

def test_adapter_run_ok():
    doc = _cyclonedx([{"name": "somelib", "version": "1.0", "licenses": [{"license": {"id": "GPL-2.0"}}]}])
    raw = json.dumps(doc).encode()
    adapter = LicenseScanAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": raw, "format": "cyclonedx"},
                          scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 1


def test_adapter_rejects_non_cyclonedx_format():
    adapter = LicenseScanAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": b"{}", "format": "spdx"},
                          scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "error"


def test_adapter_handles_malformed_json():
    adapter = LicenseScanAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": b"not json", "format": "cyclonedx"},
                          scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "error"


def test_adapter_registered():
    from orchestra_security.adapters import ADAPTERS
    assert "license_scan" in ADAPTERS
    assert ADAPTERS["license_scan"].category == "evidence_import"


def test_adapter_is_an_import_adapter_in_runner():
    from orchestra_security import runner
    assert "license_scan" in runner.IMPORT_ADAPTERS


# ── compliance mapping ────────────────────────────────────────────────

def test_license_prefix_has_compliance_mapping():
    owasp, cis, nist, iso, basis = compliance.map_finding_category("license_strong_copyleft")
    assert owasp is not None
    assert basis == "prefix_fallback"


# ── route-level test ─────────────────────────────────────────────────

def test_license_scan_import_route(client):
    from tests.conftest import login
    login(client, "license-route-user1")
    r = client.post("/security/api/assessments", json={"name": "License Route Test"})
    aid = r.get_json()["assessment"]["id"]
    a = storage.Collection("license-route-user1", "assessments").load(aid)
    a["state"] = "EVIDENCE_READY"
    a["scope_snapshot"] = {"target_host": "localhost"}
    storage.Collection("license-route-user1", "assessments").save(aid, a)

    doc = _cyclonedx([{"name": "riskylib", "version": "3.0", "licenses": [{"license": {"id": "GPL-3.0"}}]}])
    r = client.post(
        f"/security/api/assessments/{aid}/evidence/import",
        data={"tool_name": "license_scan", "file": (io.BytesIO(json.dumps(doc).encode()), "sbom.json")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert len(body["findings"]) == 1
    assert body["findings"][0]["category"] == "license_strong_copyleft"
