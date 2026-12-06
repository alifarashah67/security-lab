# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/container_scan_adapter.py — evidence-import
wrapper around container_scan.py's Trivy/Grype JSON parsing (v20).
Import-only (category="evidence_import"), same posture as
nessus_importer.py/qualys_importer.py: no network access, no container
runtime access, entirely offline over a JSON report a reviewer already
generated with an external tool and uploads here.
"""

import json
import time

from .base import AdapterResult, BaseAdapter
from .. import container_scan


class ContainerScanAdapter(BaseAdapter):
    name = "container_scan"
    version = "1.0"
    category = "evidence_import"

    @classmethod
    def is_available(cls):
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        raw_bytes = params.get("raw_bytes", b"")
        fmt = params.get("format", "trivy")
        if fmt not in ("trivy", "grype"):
            return AdapterResult(
                exit_status="error", tool_name=self.name, tool_version=self.version,
                raw_stdout=raw_bytes,
                error_message=f"unsupported format: {fmt!r} (must be 'trivy' or 'grype')",
                started_at=started, finished_at=time.time(),
            )
        try:
            doc = json.loads(raw_bytes)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as e:
            return AdapterResult(
                exit_status="error", tool_name=self.name, tool_version=self.version,
                raw_stdout=raw_bytes, error_message=f"could not parse container scan JSON: {e}",
                started_at=started, finished_at=time.time(),
            )

        try:
            if fmt == "trivy":
                findings = container_scan.parse_trivy(doc)
            else:
                findings = container_scan.parse_grype(doc)
        except container_scan.ContainerScanError as e:
            return AdapterResult(
                exit_status="error", tool_name=self.name, tool_version=self.version,
                raw_stdout=raw_bytes, error_message=str(e),
                started_at=started, finished_at=time.time(),
            )

        return AdapterResult(
            exit_status="ok", tool_name=self.name, tool_version=self.version,
            raw_stdout=raw_bytes, normalized_findings=findings,
            started_at=started, finished_at=time.time(),
        )
