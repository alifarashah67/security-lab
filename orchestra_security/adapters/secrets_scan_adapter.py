# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/secrets_scan_adapter.py — evidence-import
wrapper around secrets_scan.py's regex-based secret detection (v15).
Import-only (category="evidence_import"), same posture as
sbom_importer.py/nessus_importer.py/qualys_importer.py: no network
access, entirely offline, works on a file the reviewer uploads.

One finding is created per DISTINCT (pattern, redacted value) match --
see secrets_scan.py's dedup behavior. Every finding's fields only ever
carry the REDACTED form (see secrets_scan.redact()); the actual secret
value is never written to storage, evidence, or the finding record at
any point in this adapter.
"""

import time

from .base import AdapterResult, BaseAdapter
from .. import secrets_scan


class SecretsScanAdapter(BaseAdapter):
    name = "secrets_scan"
    version = "1.0"
    category = "evidence_import"

    @classmethod
    def is_available(cls):
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        raw_bytes = params.get("raw_bytes", b"")
        filename = (params.get("filename") or "uploaded evidence").strip() or "uploaded evidence"
        try:
            text = raw_bytes.decode("utf-8", errors="replace") if isinstance(raw_bytes, (bytes, bytearray)) else str(raw_bytes)
        except Exception as e:
            return AdapterResult(
                exit_status="error", tool_name=self.name, tool_version=self.version,
                raw_stdout=raw_bytes, error_message=f"could not decode file as text: {e}",
                started_at=started, finished_at=time.time(),
            )

        matches = secrets_scan.scan_text(text)
        findings = []
        for match in matches:
            pattern_slug = match["pattern_name"].lower().replace(" ", "_")
            findings.append({
                "title": f"Possible {match['pattern_name']} exposed in {filename} (line {match['line']})",
                "category": f"secret_{pattern_slug}",
                "severity_hint": match["severity"],
                "affected_asset": filename,
                "endpoint": f"{filename}:{match['line']}",
                "deterministic_reasoning": (
                    f"Regex pattern '{match['pattern_name']}' matched at line {match['line']} of "
                    f"{filename}. This is a heuristic shape match, not a validity check against the "
                    f"issuing service. Redacted value: {match['redacted']}"
                ),
                "remediation_recommendation": (
                    "If this is a real, still-active credential, rotate/revoke it immediately at its "
                    "issuing service, remove it from this source, and replace it with a secrets manager "
                    "or environment-variable injection. If this is a test fixture or already-rotated "
                    "value, mark this finding as a false positive."
                ),
            })

        return AdapterResult(
            exit_status="ok", tool_name=self.name, tool_version=self.version,
            raw_stdout=raw_bytes, normalized_findings=findings,
            started_at=started, finished_at=time.time(),
        )
