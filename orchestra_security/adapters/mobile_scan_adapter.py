# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/mobile_scan_adapter.py — evidence-import
wrapper around mobile_scan.py's MobSF JSON parsing (v21). Import-only
(category="evidence_import"), same posture as k8s_importer.py/
sbom_importer.py: no network access, no device/emulator access,
entirely offline over a JSON report a reviewer already generated with
MobSF and uploads here.
"""

import json
import time

from .base import AdapterResult, BaseAdapter
from .. import mobile_scan


class MobileScanAdapter(BaseAdapter):
    name = "mobile_scan"
    version = "1.0"
    category = "evidence_import"

    @classmethod
    def is_available(cls):
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        raw_bytes = params.get("raw_bytes", b"")
        fmt = params.get("format", "mobsf")
        if fmt != "mobsf":
            return AdapterResult(
                exit_status="error", tool_name=self.name, tool_version=self.version,
                raw_stdout=raw_bytes,
                error_message=f"unsupported format: {fmt!r} (only 'mobsf' is supported)",
                started_at=started, finished_at=time.time(),
            )
        try:
            doc = json.loads(raw_bytes)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as e:
            return AdapterResult(
                exit_status="error", tool_name=self.name, tool_version=self.version,
                raw_stdout=raw_bytes, error_message=f"could not parse MobSF JSON: {e}",
                started_at=started, finished_at=time.time(),
            )

        try:
            findings = mobile_scan.parse_mobsf(doc)
        except mobile_scan.MobileScanError as e:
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
