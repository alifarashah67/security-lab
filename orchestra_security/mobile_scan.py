# -*- coding: utf-8 -*-
"""
orchestra_security/mobile_scan.py — mobile app (APK/IPA) static
analysis import (v21), parsing MobSF (Mobile Security Framework)'s own
JSON static-analysis report. Import-only, same posture as every other
`*_importer`/`*_scan` module in this package: no network access, no
device/emulator access, entirely offline over a JSON report a reviewer
already generated with MobSF and uploads here.

HONEST SCOPE NOTE: this module does NOT run MobSF itself, does NOT
decompile or install any APK/IPA, and does NOT connect to MobSF's own
API server -- a reviewer runs MobSF's static analysis (`mobsf` CLI, or
its web UI's "Generate JSON Report") themselves, against an app
package they are authorized to assess, and uploads that JSON output
here, same boundary as `sbom_importer.py`/`k8s_importer.py`.

MobSF's JSON report schema has drifted across versions and differs
between Android/iOS reports; this module deliberately reads only THREE
sections that have stayed stable across recent MobSF versions, rather
than attempting to parse its full report exhaustively:

- `manifest_analysis.manifest_findings` (Android manifest misconfigs,
  e.g. exported components, cleartext traffic allowed, debuggable
  build) — MobSF's own `severity` of `high`/`warning`/`info` maps
  directly to this codebase's HIGH/MEDIUM/LOW; `good`/`secure` (a
  passed check, not a finding) is skipped, same "don't manufacture a
  finding out of a non-finding" discipline as every other importer.
- `code_analysis.findings` (static code-pattern matches, e.g. insecure
  crypto usage, hardcoded secrets, WebView misconfigurations) — same
  severity mapping, with the finding's own MobSF-assigned CWE ID
  (when present) folded into the reasoning text.
- `permissions` (the app's declared permission list) — only entries
  MobSF itself flags `status: "dangerous"` become findings, always at
  LOW severity (a dangerous permission is attack SURFACE, not
  automatically a vulnerability -- whether it's actually misused is
  what `code_analysis` would separately catch).

Sections this module does NOT read (not a completeness claim, just
scope discipline, same as `container_scan.py`'s explicit non-goals):
`binary_analysis`, `trackers`, `certificate_analysis`,
`network_security`, `firebase_analysis`, `secrets` (that overlaps with
this codebase's own `secrets_scan.py`, which should be used against
the app's decompiled source directly rather than a MobSF report).
"""

_MOBSF_SEVERITY_MAP = {"high": "HIGH", "warning": "MEDIUM", "info": "LOW"}
_SKIPPED_SEVERITIES = {"good", "secure", ""}


class MobileScanError(ValueError):
    pass


def _app_asset(doc):
    app_name = doc.get("app_name") or doc.get("title") or "mobile app"
    package_name = doc.get("package_name") or doc.get("packagename") or ""
    return f"{app_name} ({package_name})" if package_name else app_name


def _parse_manifest_findings(doc, asset):
    findings = []
    manifest = doc.get("manifest_analysis") or {}
    for mf in manifest.get("manifest_findings") or []:
        severity_raw = (mf.get("severity") or "").strip().lower()
        if severity_raw in _SKIPPED_SEVERITIES or severity_raw not in _MOBSF_SEVERITY_MAP:
            continue
        title = mf.get("title") or mf.get("name") or "Manifest finding"
        findings.append({
            "title": title[:300],
            "category": "mobile_manifest",
            "severity_hint": _MOBSF_SEVERITY_MAP[severity_raw],
            "affected_asset": asset,
            "endpoint": "AndroidManifest.xml",
            "deterministic_reasoning": (mf.get("description") or "")[:1500],
        })
    return findings


def _parse_code_findings(doc, asset):
    findings = []
    code = (doc.get("code_analysis") or {}).get("findings") or {}
    for finding_id, entry in code.items():
        if not isinstance(entry, dict):
            continue
        meta = entry.get("metadata") or {}
        severity_raw = (meta.get("severity") or "").strip().lower()
        if severity_raw in _SKIPPED_SEVERITIES or severity_raw not in _MOBSF_SEVERITY_MAP:
            continue
        files = entry.get("files") or {}
        file_list = ", ".join(sorted(files.keys())[:3]) if files else "unspecified file"
        description = meta.get("description") or finding_id
        cwe = meta.get("cwe", "")
        reasoning = f"CWE: {cwe}. {description}" if cwe else description
        findings.append({
            "title": f"{description}"[:300],
            "category": "mobile_code",
            "severity_hint": _MOBSF_SEVERITY_MAP[severity_raw],
            "affected_asset": asset,
            "endpoint": file_list,
            "deterministic_reasoning": reasoning[:1500],
        })
    return findings


def _parse_dangerous_permissions(doc, asset):
    findings = []
    perms = doc.get("permissions") or {}
    if not isinstance(perms, dict):
        return findings
    for perm_name, info in perms.items():
        if not isinstance(info, dict):
            continue
        status = (info.get("status") or "").strip().lower()
        if status != "dangerous":
            continue
        findings.append({
            "title": f"Dangerous permission requested: {perm_name}"[:300],
            "category": "mobile_dangerous_permission",
            "severity_hint": "LOW",
            "affected_asset": asset,
            "endpoint": perm_name,
            "deterministic_reasoning": (info.get("description") or info.get("info") or "")[:1500],
        })
    return findings


def parse_mobsf(doc):
    """`doc` is an already-JSON-decoded MobSF static analysis report.
    Returns a list of finding-shaped dicts. Raises MobileScanError if
    the document has none of the three recognized top-level sections
    at all (a genuinely unrelated JSON document), rather than silently
    returning an empty finding list that would look identical to "MobSF
    found nothing wrong"."""
    if not isinstance(doc, dict):
        raise MobileScanError("MobSF report JSON must be a top-level object")
    if not any(k in doc for k in ("manifest_analysis", "code_analysis", "permissions")):
        raise MobileScanError(
            "no recognizable MobSF sections found (expected at least one of "
            "'manifest_analysis', 'code_analysis', 'permissions') -- is this a MobSF JSON report?")

    asset = _app_asset(doc)
    findings = []
    findings.extend(_parse_manifest_findings(doc, asset))
    findings.extend(_parse_code_findings(doc, asset))
    findings.extend(_parse_dangerous_permissions(doc, asset))
    return findings
