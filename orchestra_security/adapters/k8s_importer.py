# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/k8s_importer.py — Kubernetes/container CIS
benchmark scan import (v16). Import-only, same posture as every other
*_importer.py in this package (nessus/qualys/sbom/secrets_scan): no
network access, entirely offline, works on a JSON report a reviewer
already generated with an external tool and uploads here.

HONEST SCOPE NOTE: this adapter does NOT run kube-bench, kubescape, or
any other scanner itself, and does not connect to any Kubernetes API
server or container runtime -- doing so would be exactly the kind of
live network/credentialed action this codebase's scope/approval model
exists to gate, and this feature is deliberately import-only, same
boundary as the SBOM importer. A reviewer runs kube-bench (or a
compatible tool) themselves, against a cluster they are authorized to
assess, and uploads its JSON output here.

Supported input: `format="kube-bench"` (the default and only format
this version supports) -- kube-bench's own JSON report schema, either
a top-level `{"Controls": [...]}` object or a bare top-level list of
those same control objects (both shapes are seen in the wild across
kube-bench versions). Each control has one or more `tests`, each test
has one or more `results`, each result carries a `status` of PASS,
FAIL, WARN, or INFO for one specific CIS Kubernetes Benchmark check.

Only FAIL and WARN results become findings -- PASS (the check
succeeded, nothing to report) and INFO (an advisory/manual-review item
with no pass/fail verdict) are skipped, the same "don't manufacture a
finding out of a non-finding" discipline as every other importer's
severity-0/informational-row handling (see nessus_importer.py). FAIL
maps to HIGH, WARN maps to MEDIUM -- a CIS benchmark failure is
generally a real, actionable misconfiguration, not merely advisory, so
neither is downgraded to PROVISIONAL the way an unrecognized/missing
severity elsewhere in this codebase would be.

One finding per result, `category=f"k8s_cis_{test_number}"` (e.g.
`k8s_cis_1.1.1`) so the specific CIS control ID is always visible and
groupable, `affected_asset` derived from the control's own `node_type`
(e.g. "k8s master node", "k8s worker node") since kube-bench's JSON
output does not carry a specific hostname/IP by default.
"""

import json
import time

from .base import AdapterResult, BaseAdapter

_STATUS_SEVERITY_MAP = {"FAIL": "HIGH", "WARN": "MEDIUM"}
_SKIPPED_STATUSES = {"PASS", "INFO"}


class K8sImporterAdapter(BaseAdapter):
    name = "k8s_importer"
    version = "1.0"
    category = "evidence_import"

    @classmethod
    def is_available(cls):
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        raw_bytes = params.get("raw_bytes", b"")
        fmt = params.get("format", "kube-bench")
        if fmt != "kube-bench":
            return AdapterResult(
                exit_status="error", tool_name=self.name, tool_version=self.version,
                raw_stdout=raw_bytes, error_message=f"unsupported format: {fmt!r} (only 'kube-bench' is supported)",
                started_at=started, finished_at=time.time(),
            )
        try:
            findings = self._parse_kube_bench(raw_bytes)
        except ValueError as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  raw_stdout=raw_bytes, error_message=str(e),
                                  started_at=started, finished_at=time.time())
        return AdapterResult(
            exit_status="ok", tool_name=self.name, tool_version=self.version,
            raw_stdout=raw_bytes, normalized_findings=findings,
            started_at=started, finished_at=time.time(),
        )

    def _parse_kube_bench(self, raw_bytes):
        try:
            doc = json.loads(raw_bytes)
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise ValueError(f"could not parse kube-bench JSON: {e}")

        if isinstance(doc, dict):
            controls = doc.get("Controls")
            if controls is None:
                raise ValueError("kube-bench JSON has no top-level 'Controls' array")
        elif isinstance(doc, list):
            controls = doc
        else:
            raise ValueError("kube-bench JSON must be an object with 'Controls' or a top-level array")

        findings = []
        for control in controls or []:
            node_type = (control.get("node_type") or "node").strip()
            asset = f"k8s {node_type} node" if node_type else "k8s node"
            for test in control.get("tests") or []:
                for result in test.get("results") or []:
                    status = (result.get("status") or "").strip().upper()
                    if status not in _STATUS_SEVERITY_MAP:
                        continue  # PASS/INFO/unrecognized -- not a finding, see module docstring
                    test_number = result.get("test_number", "") or "unknown"
                    desc = result.get("test_desc", "") or f"CIS Kubernetes Benchmark check {test_number}"
                    findings.append({
                        "title": f"CIS {test_number}: {desc}"[:300],
                        "category": f"k8s_cis_{test_number}",
                        "severity_hint": _STATUS_SEVERITY_MAP[status],
                        "affected_asset": asset,
                        "endpoint": test_number,
                        "deterministic_reasoning": (
                            f"kube-bench reported status={status} for CIS control {test_number} "
                            f"on a {node_type} node. Audit command: {result.get('audit', '')}"
                        )[:1500],
                        "remediation_recommendation": (result.get("remediation") or "")[:1500],
                    })
        return findings
