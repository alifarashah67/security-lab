# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/burp_importer.py — Burp Suite XML/JSON
evidence import. Import-only, no automatic control of Burp itself (an
explicit v1 exclusion).

XML parsing note: Burp exports are XML, which is a classic XXE (XML
External Entity) injection vector for untrusted input. v3 factors the
defusedxml-preferring / string-level-fallback parsing logic out into
xml_safety.py (shared with nmap_scanner.py's -oX output parsing, so
there's exactly one XXE defense implementation in this package, not two
that can quietly drift apart). See SECURITY_MODEL.md for the honest
comparison of the two backend paths.
"""

import base64
import json
import time

from .. import xml_safety
from .base import AdapterResult, BaseAdapter

# Kept as module-level names for backward compatibility with anything
# (including v2's tests) that referenced these directly on this module.
_HAVE_DEFUSEDXML = xml_safety.HAVE_DEFUSEDXML

VERSION = "3.0-defusedxml" if _HAVE_DEFUSEDXML else "3.0-stdlib-fallback"

_SEVERITY_MAP = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW",
                  "information": "INFO", "informational": "INFO"}


class BurpImporterAdapter(BaseAdapter):
    name = "burp_importer"
    version = VERSION
    category = "evidence_import"
    xxe_defense = xml_safety.XXE_DEFENSE_NAME

    @classmethod
    def is_available(cls):
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        raw_bytes = params.get("raw_bytes", b"")
        fmt = params.get("format", "xml")
        try:
            if fmt == "json":
                findings = self._parse_json(raw_bytes)
            else:
                findings = self._parse_xml(raw_bytes)
        except ValueError as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  raw_stdout=raw_bytes, error_message=str(e),
                                  started_at=started, finished_at=time.time())

        return AdapterResult(
            exit_status="ok", tool_name=self.name, tool_version=self.version,
            raw_stdout=raw_bytes, normalized_findings=findings,
            started_at=started, finished_at=time.time(),
        )

    def _parse_xml(self, raw_bytes):
        try:
            root = xml_safety.safe_fromstring(raw_bytes)
        except xml_safety.UnsafeOrInvalidXML as e:
            raise ValueError(str(e))

        findings = []
        for issue in root.findall(".//issue"):
            def text(tag):
                el = issue.find(tag)
                return (el.text or "").strip() if el is not None else ""

            host_el = issue.find("host")
            host = (host_el.text or "").strip() if host_el is not None else ""
            severity = _SEVERITY_MAP.get(text("severity").lower(), "PROVISIONAL")
            findings.append({
                "title": text("name") or "Burp finding",
                "category": "burp_" + (text("type") or "unknown"),
                "severity_hint": severity,
                "affected_asset": host,
                "endpoint": host + text("path"),
                "deterministic_reasoning": _decoded_base64_field(text("issueBackground"))[:1000],
                "remediation_recommendation": _decoded_base64_field(text("remediationBackground"))[:1000],
            })
        return findings

    def _parse_json(self, raw_bytes):
        try:
            data = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise ValueError(f"invalid Burp JSON: {e}")
        issues = data.get("issue_events") or data.get("issues") or []
        findings = []
        for entry in issues:
            issue = entry.get("issue", entry)
            severity = _SEVERITY_MAP.get(str(issue.get("severity", "")).lower(), "PROVISIONAL")
            host = (issue.get("origin") or issue.get("host") or "")
            path = issue.get("path", "")
            findings.append({
                "title": issue.get("name", "Burp finding"),
                "category": "burp_" + str(issue.get("type_index", "unknown")),
                "severity_hint": severity,
                "affected_asset": host,
                "endpoint": host + path,
                "deterministic_reasoning": str(issue.get("description", ""))[:1000],
                "remediation_recommendation": str(issue.get("remediation", ""))[:1000],
            })
        return findings


def _decoded_base64_field(value):
    """Burp XML exports sometimes base64-encode long text fields."""
    if not value:
        return ""
    try:
        return base64.b64decode(value).decode("utf-8", errors="replace")
    except Exception:
        return value
