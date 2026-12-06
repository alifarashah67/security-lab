# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/sbom_importer.py — SBOM (Software Bill of
Materials) evidence import (v14). Import-only, same posture as every
other *_importer.py in this package.

HONEST SCOPE NOTE, read this before relying on this for anything real:
this project does NOT maintain its own vulnerability database, and
does NOT itself match SBOM components against any vulnerability feed.
It imports vulnerabilities that a SCANNING TOOL has ALREADY identified
and embedded directly into the SBOM document -- this is exactly how
tools like Trivy, Grype, and OWASP Dependency-Track actually work in
practice: they scan a container image / dependency tree, then emit a
CycloneDX (or SPDX) document whose top-level `vulnerabilities` array
already contains the CVE IDs, severities, and affected component
references. This adapter simply parses that array into findings.

Supported input: CycloneDX JSON (`format="cyclonedx"`, the only format
this version supports -- see SECURITY_MODEL.md's honest limitation
about SPDX not being supported, since the mainstream SPDX JSON schema
does not have a standardized embedded-vulnerabilities section the way
CycloneDX does).

An SBOM with NO `vulnerabilities` array (a plain component inventory,
with nothing flagged by the tool that generated it) parses successfully
with zero findings -- this is a normal, non-exceptional outcome
(nothing wrong was found), not an error.

Severity comes from the vulnerability's own CycloneDX `ratings[0].severity`
field (CycloneDX's own vocabulary: critical/high/medium/low/info/none),
mapped case-insensitively into this project's CRITICAL/HIGH/MEDIUM/LOW/
INFO scale. A vulnerability entry with no ratings at all falls back to
PROVISIONAL, same as every other importer in this package when severity
data is missing or unrecognized.

One finding is created per (vulnerability, affected component) pair --
a single CVE affecting three components in the SBOM produces three
findings, one per affected component, since each is a distinct
instance of exposure (a different package/version at a different
place in the dependency tree) even though they share the same
underlying vulnerability. The vulnerability ID is embedded in each
finding's `category` (`sbom_<vuln-id>`) and title; a reviewer who wants
v13's CVE/EPSS enrichment or v13's same-CVE duplicate detection can set
that finding's `cve_id` explicitly via `POST .../findings/<id>/cve` --
this adapter does not set it automatically, since not every SBOM
vulnerability ID is a CVE (some are GHSA/OSV-only advisories).
"""

import json
import time

from .base import AdapterResult, BaseAdapter

_CYCLONEDX_SEVERITY_MAP = {
    "critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
    "low": "LOW", "info": "INFO", "none": "INFO", "unknown": "PROVISIONAL",
}


class SbomImporterAdapter(BaseAdapter):
    name = "sbom_importer"
    version = "1.0"
    category = "evidence_import"

    @classmethod
    def is_available(cls):
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        raw_bytes = params.get("raw_bytes", b"")
        fmt = params.get("format", "cyclonedx")
        if fmt != "cyclonedx":
            return AdapterResult(
                exit_status="error", tool_name=self.name, tool_version=self.version,
                raw_stdout=raw_bytes, error_message=f"unsupported SBOM format: {fmt!r} (only 'cyclonedx' is supported)",
                started_at=started, finished_at=time.time(),
            )
        try:
            findings = self._parse_cyclonedx(raw_bytes)
        except ValueError as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  raw_stdout=raw_bytes, error_message=str(e),
                                  started_at=started, finished_at=time.time())
        return AdapterResult(
            exit_status="ok", tool_name=self.name, tool_version=self.version,
            raw_stdout=raw_bytes, normalized_findings=findings,
            started_at=started, finished_at=time.time(),
        )

    def _parse_cyclonedx(self, raw_bytes):
        try:
            doc = json.loads(raw_bytes)
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise ValueError(f"could not parse CycloneDX JSON: {e}")
        if not isinstance(doc, dict):
            raise ValueError("CycloneDX document must be a JSON object")
        if doc.get("bomFormat") and doc.get("bomFormat") != "CycloneDX":
            raise ValueError(f"not a CycloneDX document (bomFormat={doc.get('bomFormat')!r})")

        components_by_ref = {}
        for comp in doc.get("components") or []:
            ref = comp.get("bom-ref") or comp.get("purl") or comp.get("name", "")
            components_by_ref[ref] = comp

        findings = []
        for vuln in doc.get("vulnerabilities") or []:
            vuln_id = vuln.get("id", "") or "UNKNOWN"
            ratings = vuln.get("ratings") or []
            severity_raw = (ratings[0].get("severity", "") if ratings else "").strip().lower()
            severity = _CYCLONEDX_SEVERITY_MAP.get(severity_raw, "PROVISIONAL")
            description = (vuln.get("description") or "")[:2000]
            recommendation = (vuln.get("recommendation") or "")[:1000]

            affects = vuln.get("affects") or []
            if not affects:
                # A vulnerability with no recorded "affects" target still
                # gets ONE finding rather than being silently dropped --
                # the vulnerability itself is real data from the SBOM,
                # even if the tool that generated it didn't record which
                # specific component it maps to.
                affects = [{"ref": ""}]

            for affect in affects:
                ref = affect.get("ref", "")
                comp = components_by_ref.get(ref, {})
                comp_name = comp.get("name") or ref or "unknown component"
                comp_version = comp.get("version", "")
                asset = f"{comp_name}@{comp_version}" if comp_version else comp_name
                findings.append({
                    "title": f"{vuln_id}: {comp_name}" + (f" {comp_version}" if comp_version else ""),
                    "category": f"sbom_{vuln_id}",
                    "severity_hint": severity,
                    "affected_asset": asset,
                    "endpoint": comp.get("purl", "") or asset,
                    "deterministic_reasoning": description,
                    "remediation_recommendation": recommendation,
                })
        return findings
