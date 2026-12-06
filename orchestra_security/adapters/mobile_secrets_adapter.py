# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/mobile_secrets_adapter.py — evidence-import wrapper
around mobile_secrets.py (v40). Import-only (category="evidence_import"): no
network access, no device/emulator access, offline over a file the reviewer
uploads (a MobSF JSON report or the app package itself).

Unlike the other importers, the stored evidence (`raw_stdout`) is NOT the
uploaded file: an APK/IPA/MobSF report would contain the very secrets being
reported. What is stored is the redacted findings report.
"""

import json
import time

from .base import AdapterResult, BaseAdapter
from .. import mobile_secrets


class MobileSecretsAdapter(BaseAdapter):
    name = "mobile_secrets"
    version = "1.0"
    category = "evidence_import"

    @classmethod
    def is_available(cls):
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        raw_bytes = params.get("raw_bytes", b"") or b""
        try:
            findings, summary = mobile_secrets.analyze(raw_bytes, params.get("format", "auto"),
                                                       (params.get("filename") or "uploaded app").strip() or "uploaded app")
        except mobile_secrets.MobileSecretsError as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                 raw_stdout=json.dumps({"error": str(e)}).encode(), error_message=str(e),
                                 started_at=started, finished_at=time.time())
        report = json.dumps({"summary": summary, "findings": findings}, default=str, indent=1).encode("utf-8")
        return AdapterResult(exit_status="ok", tool_name=self.name, tool_version=self.version, raw_stdout=report,
                             normalized_findings=findings, started_at=started, finished_at=time.time())
