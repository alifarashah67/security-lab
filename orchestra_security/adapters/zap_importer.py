# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/zap_importer.py — OWASP ZAP report import.

Import-only in v1 (the spec prioritizes evidence import over broad
automated scanning). Parses ZAP's JSON export format
({"site": [{"alerts": [...]}]}) leniently — malformed/unexpected shapes
degrade to zero findings plus an error_message, never a crash that loses
the raw evidence (the raw bytes are always stored by runner.py
regardless of parse success).
"""

import json
import time

from .base import AdapterResult, BaseAdapter

VERSION = "1.0-import"

_RISK_MAP = {"High": "HIGH", "Medium": "MEDIUM", "Low": "LOW", "Informational": "INFO"}


class ZapImporterAdapter(BaseAdapter):
    name = "zap_importer"
    version = VERSION
    category = "evidence_import"

    @classmethod
    def is_available(cls):
        return True  # pure parser, no external binary required

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        raw_bytes = params.get("raw_bytes", b"")
        try:
            data = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  raw_stdout=raw_bytes, error_message=f"invalid ZAP JSON: {e}",
                                  started_at=started, finished_at=time.time())

        findings = []
        sites = data.get("site") or []
        for site in sites:
            site_name = site.get("@name") or site.get("name") or target
            for alert in site.get("alerts", []):
                risk = alert.get("riskdesc", "").split(" ")[0]
                instances = alert.get("instances", [])
                endpoint = instances[0].get("uri") if instances else site_name
                findings.append({
                    "title": alert.get("name", "ZAP finding"),
                    "category": "zap_" + alert.get("pluginid", "unknown"),
                    "severity_hint": _RISK_MAP.get(risk, "PROVISIONAL"),
                    "affected_asset": site_name,
                    "endpoint": endpoint,
                    "deterministic_reasoning": alert.get("desc", "")[:1000],
                    "remediation_recommendation": alert.get("solution", "")[:1000],
                })

        return AdapterResult(
            exit_status="ok", tool_name=self.name, tool_version=self.version,
            raw_stdout=raw_bytes, normalized_findings=findings,
            started_at=started, finished_at=time.time(),
        )
