# -*- coding: utf-8 -*-
"""tests/test_sbom_import.py — v14's SBOM (CycloneDX) evidence importer
(orchestra_security/adapters/sbom_importer.py), plus its wiring into
runner.py's IMPORT_ADAPTERS and the evidence-import route."""

import json

import pytest

from orchestra_security import storage
from orchestra_security.adapters.sbom_importer import SbomImporterAdapter

_CYCLONEDX_WITH_VULNS = json.dumps({
    "bomFormat": "CycloneDX",
    "specVersion": "1.4",
    "components": [
        {"bom-ref": "pkg:npm/lodash@4.17.15", "type": "library", "name": "lodash", "version": "4.17.15",
         "purl": "pkg:npm/lodash@4.17.15"},
        {"bom-ref": "pkg:npm/minimist@1.2.0", "type": "library", "name": "minimist", "version": "1.2.0",
         "purl": "pkg:npm/minimist@1.2.0"},
    ],
    "vulnerabilities": [
        {
            "id": "CVE-2021-23337", "description": "Command injection in lodash template.",
            "ratings": [{"severity": "high"}],
            "recommendation": "Upgrade to 4.17.21",
            "affects": [{"ref": "pkg:npm/lodash@4.17.15"}],
        },
        {
            "id": "CVE-2020-7598", "description": "Prototype pollution in minimist.",
            "ratings": [{"severity": "critical"}],
            "recommendation": "Upgrade to 1.2.5",
            "affects": [{"ref": "pkg:npm/minimist@1.2.0"}],
        },
    ],
}).encode()

_CYCLONEDX_NO_VULNS = json.dumps({
    "bomFormat": "CycloneDX", "specVersion": "1.4",
    "components": [{"bom-ref": "pkg:npm/left-pad@1.0.0", "name": "left-pad", "version": "1.0.0"}],
}).encode()

_CYCLONEDX_MULTI_AFFECTS = json.dumps({
    "bomFormat": "CycloneDX", "specVersion": "1.4",
    "components": [
        {"bom-ref": "a", "name": "pkg-a", "version": "1.0.0"},
        {"bom-ref": "b", "name": "pkg-b", "version": "2.0.0"},
    ],
    "vulnerabilities": [{
        "id": "CVE-2022-99999", "ratings": [{"severity": "medium"}],
        "affects": [{"ref": "a"}, {"ref": "b"}],
    }],
}).encode()

_CYCLONEDX_UNRECOGNIZED_SEVERITY = json.dumps({
    "bomFormat": "CycloneDX",
    "components": [{"bom-ref": "a", "name": "pkg-a", "version": "1.0.0"}],
    "vulnerabilities": [{"id": "CVE-2023-1", "affects": [{"ref": "a"}]}],  # no ratings at all
}).encode()

_NOT_CYCLONEDX = json.dumps({"bomFormat": "SPDX", "spdxVersion": "SPDX-2.3"}).encode()


# ── sbom_importer.py ────────────────────────────────────────────────

def test_sbom_importer_parses_vulnerabilities_and_maps_severity():
    adapter = SbomImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _CYCLONEDX_WITH_VULNS, "format": "cyclonedx"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 2
    by_title = {f["title"]: f for f in result.normalized_findings}
    lodash_finding = next(f for t, f in by_title.items() if "lodash" in t)
    minimist_finding = next(f for t, f in by_title.items() if "minimist" in t)
    assert lodash_finding["severity_hint"] == "HIGH"
    assert minimist_finding["severity_hint"] == "CRITICAL"


def test_sbom_importer_includes_component_version_in_asset():
    adapter = SbomImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _CYCLONEDX_WITH_VULNS, "format": "cyclonedx"},
                          scope_snapshot={}, timeout_s=10)
    assets = [f["affected_asset"] for f in result.normalized_findings]
    assert "lodash@4.17.15" in assets
    assert "minimist@1.2.0" in assets


def test_sbom_importer_category_embeds_vuln_id():
    adapter = SbomImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _CYCLONEDX_WITH_VULNS, "format": "cyclonedx"},
                          scope_snapshot={}, timeout_s=10)
    categories = {f["category"] for f in result.normalized_findings}
    assert "sbom_CVE-2021-23337" in categories
    assert "sbom_CVE-2020-7598" in categories


def test_sbom_importer_no_vulnerabilities_is_ok_with_zero_findings():
    adapter = SbomImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _CYCLONEDX_NO_VULNS, "format": "cyclonedx"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "ok"
    assert result.normalized_findings == []


def test_sbom_importer_one_finding_per_affected_component():
    adapter = SbomImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _CYCLONEDX_MULTI_AFFECTS, "format": "cyclonedx"},
                          scope_snapshot={}, timeout_s=10)
    assert len(result.normalized_findings) == 2
    assets = {f["affected_asset"] for f in result.normalized_findings}
    assert assets == {"pkg-a@1.0.0", "pkg-b@2.0.0"}


def test_sbom_importer_missing_ratings_falls_back_to_provisional():
    adapter = SbomImporterAdapter()
    result = adapter.run(target="imported",
                          params={"raw_bytes": _CYCLONEDX_UNRECOGNIZED_SEVERITY, "format": "cyclonedx"},
                          scope_snapshot={}, timeout_s=10)
    assert result.normalized_findings[0]["severity_hint"] == "PROVISIONAL"


def test_sbom_importer_rejects_non_cyclonedx_bom_format():
    adapter = SbomImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _NOT_CYCLONEDX, "format": "cyclonedx"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "error"


def test_sbom_importer_rejects_malformed_json():
    adapter = SbomImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": b"not json", "format": "cyclonedx"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "error"


def test_sbom_importer_rejects_unsupported_format():
    adapter = SbomImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _CYCLONEDX_WITH_VULNS, "format": "spdx"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "error"


def test_sbom_importer_is_available():
    assert SbomImporterAdapter.is_available() is True


# ── wiring: runner.py / ADAPTERS registry ────────────────────────────

def test_sbom_importer_is_registered():
    from orchestra_security import runner
    from orchestra_security.adapters import ADAPTERS
    assert "sbom_importer" in ADAPTERS
    assert "sbom_importer" in runner.IMPORT_ADAPTERS
    assert "sbom_importer" not in runner.NETWORK_ADAPTERS


# ── route-level test ─────────────────────────────────────────────────

def test_import_route_accepts_sbom(client):
    from tests.conftest import login
    login(client, "route-sbom-user1")
    r = client.post("/security/api/assessments", json={"name": "SBOM Import Route Test"})
    aid = r.get_json()["assessment"]["id"]
    a = storage.Collection("route-sbom-user1", "assessments").load(aid)
    a["state"] = "EVIDENCE_READY"
    a["scope_snapshot"] = {"target_host": "localhost"}
    storage.Collection("route-sbom-user1", "assessments").save(aid, a)

    r = client.post(
        f"/security/api/assessments/{aid}/evidence/import",
        data={"tool_name": "sbom_importer", "format": "cyclonedx",
              "file": (__import__("io").BytesIO(_CYCLONEDX_WITH_VULNS), "sbom.json")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 200
    body = r.get_json()
    assert len(body["findings"]) == 2
