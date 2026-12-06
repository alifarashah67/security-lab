# -*- coding: utf-8 -*-
"""tests/test_container_scan.py — v20's container image vulnerability
scan import (orchestra_security/container_scan.py), its adapter
(adapters/container_scan_adapter.py), the auto-CVE-ID-linking hook in
runner.py, and the import route."""

import io
import json

from orchestra_security import compliance, container_scan, storage
from orchestra_security.adapters.container_scan_adapter import ContainerScanAdapter


def _trivy_doc(vulns, target="alpine:3.18 (alpine 3.18.4)"):
    return {"Results": [{"Target": target, "Vulnerabilities": vulns}]}


def _grype_doc(matches):
    return {"matches": matches}


# ── parse_trivy() ─────────────────────────────────────────────────────

def test_trivy_basic_finding():
    doc = _trivy_doc([{
        "VulnerabilityID": "CVE-2023-1234", "PkgName": "openssl", "InstalledVersion": "1.1.1",
        "FixedVersion": "1.1.2", "Severity": "HIGH", "Title": "Buffer overflow",
        "Description": "A buffer overflow in openssl.",
    }])
    findings = container_scan.parse_trivy(doc)
    assert len(findings) == 1
    f = findings[0]
    assert f["category"] == "container_vuln"
    assert f["severity_hint"] == "HIGH"
    assert f["cve_id"] == "CVE-2023-1234"
    assert f["affected_asset"] == "openssl@1.1.1"
    assert "1.1.2" in f["remediation_recommendation"]


def test_trivy_no_fix_available():
    doc = _trivy_doc([{
        "VulnerabilityID": "CVE-2023-9999", "PkgName": "libfoo", "InstalledVersion": "2.0",
        "Severity": "CRITICAL",
    }])
    findings = container_scan.parse_trivy(doc)
    assert "No fix currently available" in findings[0]["deterministic_reasoning"]


def test_trivy_unrecognized_severity_maps_to_unknown():
    doc = _trivy_doc([{
        "VulnerabilityID": "CVE-2023-0001", "PkgName": "libbar", "InstalledVersion": "1.0",
        "Severity": "WEIRD",
    }])
    findings = container_scan.parse_trivy(doc)
    assert findings[0]["severity_hint"] == "UNKNOWN"


def test_trivy_non_cve_id_not_set_as_cve():
    doc = _trivy_doc([{
        "VulnerabilityID": "GHSA-xxxx-xxxx-xxxx", "PkgName": "libbaz", "InstalledVersion": "1.0",
        "Severity": "MEDIUM",
    }])
    findings = container_scan.parse_trivy(doc)
    assert findings[0]["cve_id"] == ""


def test_trivy_result_with_no_vulnerabilities_key_skipped():
    doc = {"Results": [{"Target": "config-only", "Class": "config"}]}
    findings = container_scan.parse_trivy(doc)
    assert findings == []


def test_trivy_multiple_vulns_multiple_findings():
    doc = _trivy_doc([
        {"VulnerabilityID": "CVE-2023-0001", "PkgName": "a", "InstalledVersion": "1.0", "Severity": "LOW"},
        {"VulnerabilityID": "CVE-2023-0002", "PkgName": "b", "InstalledVersion": "2.0", "Severity": "HIGH"},
    ])
    findings = container_scan.parse_trivy(doc)
    assert len(findings) == 2


def test_trivy_missing_results_raises():
    try:
        container_scan.parse_trivy({"NotResults": True})
        assert False, "expected ContainerScanError"
    except container_scan.ContainerScanError:
        pass


def test_trivy_not_dict_raises():
    try:
        container_scan.parse_trivy(["a", "list"])
        assert False, "expected ContainerScanError"
    except container_scan.ContainerScanError:
        pass


# ── parse_grype() ─────────────────────────────────────────────────────

def test_grype_basic_finding():
    doc = _grype_doc([{
        "vulnerability": {"id": "CVE-2023-5555", "severity": "High", "description": "desc here",
                           "fix": {"versions": ["1.2.3"]}},
        "artifact": {"name": "curl", "version": "7.0"},
    }])
    findings = container_scan.parse_grype(doc)
    assert len(findings) == 1
    f = findings[0]
    assert f["category"] == "container_vuln"
    assert f["severity_hint"] == "HIGH"
    assert f["cve_id"] == "CVE-2023-5555"
    assert f["affected_asset"] == "curl@7.0"
    assert "1.2.3" in f["remediation_recommendation"]


def test_grype_severity_mapping():
    for raw, expected in [("Negligible", "UNKNOWN"), ("Low", "LOW"), ("Medium", "MEDIUM"),
                           ("High", "HIGH"), ("Critical", "CRITICAL")]:
        doc = _grype_doc([{
            "vulnerability": {"id": "CVE-2023-0000", "severity": raw},
            "artifact": {"name": "pkg", "version": "1.0"},
        }])
        findings = container_scan.parse_grype(doc)
        assert findings[0]["severity_hint"] == expected, (raw, expected, findings[0]["severity_hint"])


def test_grype_no_fix_available():
    doc = _grype_doc([{
        "vulnerability": {"id": "CVE-2023-7777", "severity": "Medium"},
        "artifact": {"name": "pkg2", "version": "1.0"},
    }])
    findings = container_scan.parse_grype(doc)
    assert "No fix currently available" in findings[0]["deterministic_reasoning"]


def test_grype_missing_matches_raises():
    try:
        container_scan.parse_grype({"NotMatches": True})
        assert False, "expected ContainerScanError"
    except container_scan.ContainerScanError:
        pass


# ── adapter ───────────────────────────────────────────────────────────

def test_adapter_rejects_bad_format():
    adapter = ContainerScanAdapter()
    result = adapter.run(target="x", params={"raw_bytes": b"{}", "format": "snyk"},
                          scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "error"


def test_adapter_rejects_bad_json():
    adapter = ContainerScanAdapter()
    result = adapter.run(target="x", params={"raw_bytes": b"not json", "format": "trivy"},
                          scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "error"


def test_adapter_trivy_success():
    doc = _trivy_doc([{"VulnerabilityID": "CVE-2023-1111", "PkgName": "p", "InstalledVersion": "1",
                        "Severity": "HIGH"}])
    adapter = ContainerScanAdapter()
    result = adapter.run(target="x", params={"raw_bytes": json.dumps(doc).encode(), "format": "trivy"},
                          scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 1


def test_adapter_grype_success():
    doc = _grype_doc([{"vulnerability": {"id": "CVE-2023-2222", "severity": "Low"},
                        "artifact": {"name": "p", "version": "1"}}])
    adapter = ContainerScanAdapter()
    result = adapter.run(target="x", params={"raw_bytes": json.dumps(doc).encode(), "format": "grype"},
                          scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 1


# ── compliance mapping ───────────────────────────────────────────────

def test_container_vuln_maps_to_compliance_frameworks():
    owasp, cis, nist, iso, basis = compliance.map_finding_category("container_vuln")
    assert owasp and cis and nist and iso
    assert basis == "exact"


# ── route-level test + auto CVE-ID linking (runner.py hook) ──────────

def test_container_scan_import_route_auto_links_cve(client):
    from tests.conftest import login
    login(client, "container-route-user1")
    r = client.post("/security/api/assessments", json={"name": "Container Route Test"})
    aid = r.get_json()["assessment"]["id"]

    coll = storage.Collection("container-route-user1", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    a["scope_snapshot"] = {"target_host": "127.0.0.1"}
    coll.save(aid, a)

    doc = _trivy_doc([{
        "VulnerabilityID": "CVE-2021-44228", "PkgName": "log4j", "InstalledVersion": "2.14.1",
        "FixedVersion": "2.17.1", "Severity": "CRITICAL", "Title": "Log4Shell",
    }])
    data = io.BytesIO(json.dumps(doc).encode())
    r = client.post(f"/security/api/assessments/{aid}/evidence/import",
                     data={"tool_name": "container_scan", "file": (data, "trivy.json")},
                     content_type="multipart/form-data")
    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    assert len(body["findings"]) == 1
    f = body["findings"][0]
    assert f["cve_id"] == "CVE-2021-44228"
    assert f["severity"] == "CRITICAL"
