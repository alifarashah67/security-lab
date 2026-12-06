# -*- coding: utf-8 -*-
"""
orchestra_security/container_scan.py — container image vulnerability
scan import (v20). Import-only, same posture as every other
*_importer.py in this package (nessus/qualys/sbom/k8s): no network
access, no container runtime access, entirely offline over a JSON
report a reviewer already generated with an external tool (Trivy or
Grype) and uploads here.

HONEST SCOPE NOTE: this module does NOT run `trivy image` or
`grype <image>` itself, does NOT pull or inspect any container image,
and does NOT connect to any registry — doing so would be exactly the
kind of live, credentialed action this codebase's scope/approval model
exists to gate for network-touching adapters, and this feature is
deliberately import-only, same boundary as sbom_importer.py and
k8s_importer.py. A reviewer runs Trivy or Grype themselves, against an
image they are authorized to scan, and uploads its JSON output here.

Two supported formats:

`format="trivy"` — Trivy's own JSON report schema: a top-level object
with a `Results` array; each result has a `Target` (e.g. an image
layer or lockfile path) and a `Vulnerabilities` array, each vulnerability
carrying `VulnerabilityID`, `PkgName`, `InstalledVersion`,
`FixedVersion`, `Severity` (already `UNKNOWN`/`LOW`/`MEDIUM`/`HIGH`/
`CRITICAL`, matching this codebase's own severity vocabulary directly),
`Title`, and `Description`. A `Results` entry with no `Vulnerabilities`
key (e.g. a config/secret-only result) is skipped for this scan --
config misconfigurations in a Trivy report are out of scope for this
module (see v20's separate `iac_scan.py` for infrastructure-config
misconfiguration checks; a Trivy *config* scan of Kubernetes manifests
is closer to that domain than to a package-vulnerability import).

`format="grype"` — Grype's own JSON report schema: a top-level object
with a `matches` array; each match has a `vulnerability` object
(`id`, `severity` -- title-cased `Negligible`/`Low`/`Medium`/`High`/
`Critical`, mapped here to this codebase's `UNKNOWN`/`LOW`/`MEDIUM`/
`HIGH`/`CRITICAL` vocabulary -- and optionally `description`,
`fix.versions`) and an `artifact` object (`name`, `version`).

Neither format's "unknown/negligible" severity is dropped -- both are
kept as their own findings (mapped to `UNKNOWN`, which this codebase's
`risk.py` already treats as needing explicit CVSS input before it can
be scored, same as every other importer's unrecognized-severity
handling), not silently discarded, so scan coverage stays visible.
"""

_TRIVY_SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
_GRYPE_SEVERITY_MAP = {
    "NEGLIGIBLE": "UNKNOWN", "LOW": "LOW", "MEDIUM": "MEDIUM",
    "HIGH": "HIGH", "CRITICAL": "CRITICAL", "UNKNOWN": "UNKNOWN",
}


class ContainerScanError(ValueError):
    pass


def parse_trivy(doc):
    if not isinstance(doc, dict):
        raise ContainerScanError("Trivy JSON must be a top-level object")
    results = doc.get("Results")
    if results is None:
        raise ContainerScanError("Trivy JSON has no top-level 'Results' array")
    findings = []
    for result in results or []:
        target = result.get("Target", "unknown target")
        for vuln in result.get("Vulnerabilities") or []:
            vuln_id = vuln.get("VulnerabilityID", "UNKNOWN-VULN")
            pkg = vuln.get("PkgName", "unknown package")
            installed = vuln.get("InstalledVersion", "")
            fixed = vuln.get("FixedVersion", "")
            severity = (vuln.get("Severity") or "UNKNOWN").upper()
            if severity not in _TRIVY_SEVERITIES:
                severity = "UNKNOWN"
            asset = f"{pkg}@{installed}" if installed else pkg
            title = vuln.get("Title") or f"{vuln_id} in {pkg}"
            fix_note = f" Fixed in: {fixed}." if fixed else " No fix currently available."
            findings.append({
                "title": f"{vuln_id}: {title}"[:300],
                "category": "container_vuln",
                "severity_hint": severity,
                "affected_asset": asset,
                "endpoint": target,
                "cve_id": vuln_id if vuln_id.startswith("CVE-") else "",
                "deterministic_reasoning": (
                    f"Trivy reported {vuln_id} (severity={severity}) for {pkg} {installed} in "
                    f"image target {target}.{fix_note} {vuln.get('Description', '')}"
                )[:1500],
                "remediation_recommendation": (
                    f"Upgrade {pkg} to {fixed}." if fixed else
                    f"No fixed version is published yet for {pkg}/{vuln_id} -- track upstream "
                    f"for a patch and consider whether the vulnerable code path is reachable."
                )[:1500],
            })
    return findings


def parse_grype(doc):
    if not isinstance(doc, dict):
        raise ContainerScanError("Grype JSON must be a top-level object")
    matches = doc.get("matches")
    if matches is None:
        raise ContainerScanError("Grype JSON has no top-level 'matches' array")
    findings = []
    for match in matches or []:
        vuln = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        vuln_id = vuln.get("id", "UNKNOWN-VULN")
        pkg = artifact.get("name", "unknown package")
        version = artifact.get("version", "")
        severity_raw = (vuln.get("severity") or "Unknown").upper()
        severity = _GRYPE_SEVERITY_MAP.get(severity_raw, "UNKNOWN")
        asset = f"{pkg}@{version}" if version else pkg
        fix_versions = ((vuln.get("fix") or {}).get("versions")) or []
        fix_note = f" Fixed in: {', '.join(fix_versions)}." if fix_versions else " No fix currently available."
        findings.append({
            "title": f"{vuln_id} in {asset}"[:300],
            "category": "container_vuln",
            "severity_hint": severity,
            "affected_asset": asset,
            "endpoint": asset,
            "cve_id": vuln_id if vuln_id.startswith("CVE-") else "",
            "deterministic_reasoning": (
                f"Grype reported {vuln_id} (severity={severity_raw}) for {asset}.{fix_note} "
                f"{vuln.get('description', '')}"
            )[:1500],
            "remediation_recommendation": (
                f"Upgrade {pkg} to one of: {', '.join(fix_versions)}." if fix_versions else
                f"No fixed version is published yet for {pkg}/{vuln_id} -- track upstream for a "
                f"patch and consider whether the vulnerable code path is reachable."
            )[:1500],
        })
    return findings
