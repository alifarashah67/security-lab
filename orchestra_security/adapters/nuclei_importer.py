# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/nuclei_importer.py — Nuclei JSONL output
import. Import-only: takes a report file the user already generated
elsewhere (this adapter never invokes nuclei itself — see
nuclei_scanner.py (v4) for the live, scope-gated, tag-restricted
adapter that does).

The JSONL-parsing logic (`parse_nuclei_jsonl` below) is shared with
nuclei_scanner.py so a live scan's stdout and an imported report file
are classified identically, one implementation, not two that could
drift apart.
"""

import json
import time

from .base import AdapterResult, BaseAdapter

VERSION = "1.0-import"

_SEVERITY_MAP = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
                  "low": "LOW", "info": "INFO", "unknown": "PROVISIONAL"}


def parse_nuclei_jsonl(raw_bytes, default_target):
    """Parses nuclei's JSONL output format (one JSON object per line,
    each with an `info` block and a `template-id`) into the
    finding-shaped dicts adapters return. Returns (findings, error_count)
    — never raises; a line that fails to parse as JSON is skipped and
    counted, not fatal to the rest of the output."""
    text = raw_bytes.decode("utf-8", errors="replace")
    findings = []
    errors = 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            errors += 1
            continue
        info = entry.get("info", {})
        severity = _SEVERITY_MAP.get(str(info.get("severity", "unknown")).lower(), "PROVISIONAL")
        host = entry.get("host", default_target)
        matched = entry.get("matched-at", host)
        findings.append({
            "title": info.get("name", entry.get("template-id", "Nuclei finding")),
            "category": "nuclei_" + entry.get("template-id", "unknown"),
            "severity_hint": severity,
            "affected_asset": host,
            "endpoint": matched,
            "deterministic_reasoning": (info.get("description") or "")[:1000],
            "remediation_recommendation": (info.get("remediation") or "")[:1000],
        })
    return findings, errors


class NucleiImporterAdapter(BaseAdapter):
    name = "nuclei_importer"
    version = VERSION
    category = "evidence_import"

    @classmethod
    def is_available(cls):
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        raw_bytes = params.get("raw_bytes", b"")
        findings, errors = parse_nuclei_jsonl(raw_bytes, target)

        if not findings and errors > 0:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  raw_stdout=raw_bytes, error_message=f"{errors} lines failed to parse as JSON",
                                  started_at=started, finished_at=time.time())

        return AdapterResult(
            exit_status="ok", tool_name=self.name, tool_version=self.version,
            raw_stdout=raw_bytes, normalized_findings=findings,
            started_at=started, finished_at=time.time(),
        )
