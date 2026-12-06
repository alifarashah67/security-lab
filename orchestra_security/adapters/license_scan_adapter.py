# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/license_scan_adapter.py — evidence-import
wrapper around license_scan.py's static SPDX license-risk
classification (v19). Import-only (category="evidence_import"), same
posture as sbom_importer.py/secrets_scan_adapter.py: no network access,
entirely offline, works on a CycloneDX SBOM file the reviewer uploads
(the SAME kind of file sbom_importer.py accepts -- this is a second,
independent lens over that same document, not a competing importer;
uploading the same SBOM through both `sbom_importer` and
`license_scan` is the expected way to get both the embedded-
vulnerability findings AND the license findings from one document).
"""

import json
import time

from .base import AdapterResult, BaseAdapter
from .. import license_scan


class LicenseScanAdapter(BaseAdapter):
    name = "license_scan"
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
                raw_stdout=raw_bytes,
                error_message=f"unsupported SBOM format: {fmt!r} (only 'cyclonedx' is supported)",
                started_at=started, finished_at=time.time(),
            )
        try:
            doc = json.loads(raw_bytes)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as e:
            return AdapterResult(
                exit_status="error", tool_name=self.name, tool_version=self.version,
                raw_stdout=raw_bytes, error_message=f"could not parse CycloneDX JSON: {e}",
                started_at=started, finished_at=time.time(),
            )
        if not isinstance(doc, dict):
            return AdapterResult(
                exit_status="error", tool_name=self.name, tool_version=self.version,
                raw_stdout=raw_bytes, error_message="CycloneDX document must be a JSON object",
                started_at=started, finished_at=time.time(),
            )

        findings = license_scan.scan_components(doc)
        return AdapterResult(
            exit_status="ok", tool_name=self.name, tool_version=self.version,
            raw_stdout=raw_bytes, normalized_findings=findings,
            started_at=started, finished_at=time.time(),
        )
