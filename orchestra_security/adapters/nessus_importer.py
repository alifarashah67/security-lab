# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/nessus_importer.py — Tenable Nessus .nessus
(NessusClientData_v2 XML) evidence import (v12). Import-only, same
posture as burp_importer.py/zap_importer.py/nuclei_importer.py — no
automatic control of a Nessus scanner, only parsing an already-exported
report file the user supplies.

XXE note: .nessus files are XML, so this goes through the exact same
shared xml_safety.safe_fromstring() every other XML-consuming adapter
in this package uses (one XXE defense implementation, not a second one
that could quietly drift out of sync).

Severity mapping: Nessus's own `severity` attribute on each
<ReportItem> is a plain integer 0-4 (0=Info, 1=Low, 2=Medium, 3=High,
4=Critical) — a fixed, documented Tenable convention, not something
this module has to guess at or maintain a name-based lookup table for
the way burp_importer.py's string severities need.
"""

import time

from .. import xml_safety
from .base import AdapterResult, BaseAdapter

_SEVERITY_MAP = {"0": "INFO", "1": "LOW", "2": "MEDIUM", "3": "HIGH", "4": "CRITICAL"}


class NessusImporterAdapter(BaseAdapter):
    name = "nessus_importer"
    version = "1.0"
    category = "evidence_import"
    xxe_defense = xml_safety.XXE_DEFENSE_NAME

    @classmethod
    def is_available(cls):
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        raw_bytes = params.get("raw_bytes", b"")
        try:
            findings = self._parse(raw_bytes)
        except ValueError as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  raw_stdout=raw_bytes, error_message=str(e),
                                  started_at=started, finished_at=time.time())
        return AdapterResult(
            exit_status="ok", tool_name=self.name, tool_version=self.version,
            raw_stdout=raw_bytes, normalized_findings=findings,
            started_at=started, finished_at=time.time(),
        )

    def _parse(self, raw_bytes):
        try:
            root = xml_safety.safe_fromstring(raw_bytes)
        except xml_safety.UnsafeOrInvalidXML as e:
            raise ValueError(str(e))

        findings = []
        for report_host in root.findall(".//ReportHost"):
            host = report_host.get("name", "")
            for item in report_host.findall("ReportItem"):
                severity = _SEVERITY_MAP.get(item.get("severity", ""), "PROVISIONAL")
                # Info-severity (0) ReportItems are Nessus's "plugin ran,
                # nothing wrong found" bookkeeping entries (service
                # detection, patch-audit success, etc.) far more often
                # than they're an actual issue -- importing every one of
                # these as a "finding" would flood the assessment with
                # noise. Skip severity-0 items entirely rather than
                # importing hundreds of non-findings; a genuinely
                # informational SECURITY finding from a real plugin
                # still has a plugin name and shows up fine at severity
                # 1+ in practice, and this mirrors how this codebase
                # already treats "no issue found" as not worth a finding
                # record elsewhere (e.g. http_inspector's clean-header
                # checks).
                if severity == "INFO":
                    continue
                plugin_name = item.get("pluginName", "Nessus finding")
                plugin_id = item.get("pluginID", "unknown")
                port = item.get("port", "0")
                svc_name = item.get("svc_name", "")

                def text(tag):
                    el = item.find(tag)
                    return (el.text or "").strip() if el is not None else ""

                findings.append({
                    "title": plugin_name,
                    "category": f"nessus_{plugin_id}",
                    "severity_hint": severity,
                    "affected_asset": host,
                    "endpoint": f"{host}:{port}" + (f"/{svc_name}" if svc_name and svc_name != "unknown" else ""),
                    "deterministic_reasoning": text("description")[:1000],
                    "remediation_recommendation": text("solution")[:1000],
                })
        return findings
