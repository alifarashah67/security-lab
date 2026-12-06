# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/qualys_importer.py — Qualys VM evidence
import (v12). Import-only, same posture as every other *_importer.py
in this package.

HONEST SCOPE NOTE: Qualys's exportable report formats vary more than
Nessus's single well-documented .nessus schema, and this project has no
live Qualys account to validate against every report template Qualys
offers. This adapter supports the two most portable, most commonly
used export shapes:

- CSV (`format="csv"`, the default and RECOMMENDED path) — Qualys's
  "Scan Results" / "Host List Detection" CSV export, read via stdlib
  `csv.DictReader`. Column names are matched case-insensitively against
  a small set of known aliases (`QID`/`Vuln ID`, `Title`/`Vulnerability
  Title`, `Severity`/`Risk`, `IP`/`IP Address`, `Port`, `Threat`/
  `Diagnosis`, `Solution`) rather than one fixed header row, since
  Qualys lets an account customize which columns an export includes.
  Any row missing BOTH a QID/Vuln-ID and a title is skipped rather than
  imported as a blank finding.
- XML (`format="xml"`) — a simplified reading of Qualys's
  ASSET_DATA_REPORT-style schema (`<HOST><IP>` + `<VULN_INFO><QID>/
  <TITLE>/<SEVERITY>/<PORT>/<DIAGNOSIS>/<SOLUTION>`). Real Qualys XML
  exports carry additional nesting and metadata this adapter does not
  attempt to interpret; unrecognized elements are silently ignored
  rather than causing a parse failure, matching this codebase's
  "best-effort import, never crash on an unfamiliar field" convention
  (see compliance.py's coarse-fallback framing for the same honesty
  posture applied to a different problem).

Severity mapping: Qualys uses a 1-5 numeric scale (5=Urgent/Critical,
4=Critical/Serious, 3=Medium/Moderate, 2=Low/Minor, 1=Informational) --
naming varies slightly by Qualys product (VM vs WAS), so this module
maps by the NUMBER, not the label text, which is the one part of
Qualys's severity scheme that's stayed consistent across products.
"""

import csv
import io
import time

from .. import xml_safety
from .base import AdapterResult, BaseAdapter

# Qualys 1-5 -> this codebase's severity vocabulary.
_SEVERITY_MAP = {"5": "CRITICAL", "4": "HIGH", "3": "MEDIUM", "2": "LOW", "1": "INFO"}

_QID_ALIASES = ("qid", "vuln id", "vulnerability id")
_TITLE_ALIASES = ("title", "vulnerability title", "vuln title")
_SEVERITY_ALIASES = ("severity", "risk")
_IP_ALIASES = ("ip", "ip address", "host")
_PORT_ALIASES = ("port",)
_DESC_ALIASES = ("threat", "diagnosis", "description")
_SOLUTION_ALIASES = ("solution", "consequence", "remediation")


def _find_col(fieldnames, aliases):
    lowered = {(fn or "").strip().lower(): fn for fn in fieldnames}
    for alias in aliases:
        if alias in lowered:
            return lowered[alias]
    return None


class QualysImporterAdapter(BaseAdapter):
    name = "qualys_importer"
    version = "1.0"
    category = "evidence_import"

    @classmethod
    def is_available(cls):
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        raw_bytes = params.get("raw_bytes", b"")
        fmt = params.get("format", "csv")
        try:
            if fmt == "xml":
                findings = self._parse_xml(raw_bytes)
            else:
                findings = self._parse_csv(raw_bytes)
        except ValueError as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  raw_stdout=raw_bytes, error_message=str(e),
                                  started_at=started, finished_at=time.time())
        return AdapterResult(
            exit_status="ok", tool_name=self.name, tool_version=self.version,
            raw_stdout=raw_bytes, normalized_findings=findings,
            started_at=started, finished_at=time.time(),
        )

    def _parse_csv(self, raw_bytes):
        try:
            text = raw_bytes.decode("utf-8-sig", errors="replace")
        except Exception as e:
            raise ValueError(f"could not decode Qualys CSV: {e}")
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            raise ValueError("Qualys CSV has no header row")

        qid_col = _find_col(reader.fieldnames, _QID_ALIASES)
        title_col = _find_col(reader.fieldnames, _TITLE_ALIASES)
        severity_col = _find_col(reader.fieldnames, _SEVERITY_ALIASES)
        ip_col = _find_col(reader.fieldnames, _IP_ALIASES)
        port_col = _find_col(reader.fieldnames, _PORT_ALIASES)
        desc_col = _find_col(reader.fieldnames, _DESC_ALIASES)
        solution_col = _find_col(reader.fieldnames, _SOLUTION_ALIASES)

        findings = []
        for row in reader:
            qid = (row.get(qid_col, "") if qid_col else "").strip()
            title = (row.get(title_col, "") if title_col else "").strip()
            if not qid and not title:
                continue  # not a real vulnerability row -- skip rather than import blank
            severity_raw = (row.get(severity_col, "") if severity_col else "").strip()
            severity = _SEVERITY_MAP.get(severity_raw, "PROVISIONAL")
            host = (row.get(ip_col, "") if ip_col else "").strip()
            port = (row.get(port_col, "") if port_col else "").strip()
            findings.append({
                "title": title or f"Qualys QID {qid}",
                "category": f"qualys_{qid or 'unknown'}",
                "severity_hint": severity,
                "affected_asset": host,
                "endpoint": f"{host}:{port}" if port else host,
                "deterministic_reasoning": (row.get(desc_col, "") if desc_col else "").strip()[:1000],
                "remediation_recommendation": (row.get(solution_col, "") if solution_col else "").strip()[:1000],
            })
        return findings

    def _parse_xml(self, raw_bytes):
        try:
            root = xml_safety.safe_fromstring(raw_bytes)
        except xml_safety.UnsafeOrInvalidXML as e:
            raise ValueError(str(e))

        findings = []
        for host_el in root.findall(".//HOST"):
            ip_el = host_el.find("IP")
            host = (ip_el.text or "").strip() if ip_el is not None else ""
            for vuln in host_el.findall(".//VULN_INFO"):
                def text(tag):
                    el = vuln.find(tag)
                    return (el.text or "").strip() if el is not None else ""

                qid = text("QID")
                title = text("TITLE")
                if not qid and not title:
                    continue
                severity = _SEVERITY_MAP.get(text("SEVERITY"), "PROVISIONAL")
                port = text("PORT")
                findings.append({
                    "title": title or f"Qualys QID {qid}",
                    "category": f"qualys_{qid or 'unknown'}",
                    "severity_hint": severity,
                    "affected_asset": host,
                    "endpoint": f"{host}:{port}" if port else host,
                    "deterministic_reasoning": text("DIAGNOSIS")[:1000],
                    "remediation_recommendation": text("SOLUTION")[:1000],
                })
        return findings
