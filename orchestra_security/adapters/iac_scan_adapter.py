# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/iac_scan_adapter.py — evidence-import
wrapper around iac_scan.py's static Terraform/CloudFormation
misconfiguration checks (v20). Import-only (category="evidence_import"),
same posture as sbom_importer.py/k8s_importer.py: no network access, no
cloud credentials, entirely offline over a document a reviewer already
generated/authored and uploads here.

Two supported `format` values, since Terraform and CloudFormation
documents are structurally unrelated and this module makes no attempt
to auto-detect one from the other:
  - `"terraform-plan-json"` (default) — the output of
    `terraform show -json <planfile> > plan.json`, NOT a raw `.tf` file.
  - `"cloudformation"` — a raw CloudFormation template JSON document.
"""

import json
import time

from .base import AdapterResult, BaseAdapter
from .. import iac_scan


class IacScanAdapter(BaseAdapter):
    name = "iac_scan"
    version = "1.0"
    category = "evidence_import"

    @classmethod
    def is_available(cls):
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        raw_bytes = params.get("raw_bytes", b"")
        fmt = params.get("format", "terraform-plan-json")
        if fmt not in ("terraform-plan-json", "cloudformation"):
            return AdapterResult(
                exit_status="error", tool_name=self.name, tool_version=self.version,
                raw_stdout=raw_bytes,
                error_message=f"unsupported format: {fmt!r} (must be 'terraform-plan-json' or 'cloudformation')",
                started_at=started, finished_at=time.time(),
            )
        try:
            doc = json.loads(raw_bytes)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as e:
            return AdapterResult(
                exit_status="error", tool_name=self.name, tool_version=self.version,
                raw_stdout=raw_bytes, error_message=f"could not parse IaC JSON: {e}",
                started_at=started, finished_at=time.time(),
            )

        try:
            if fmt == "terraform-plan-json":
                findings = iac_scan.scan_terraform_plan(doc)
            else:
                findings = iac_scan.scan_cloudformation(doc)
        except iac_scan.IacScanError as e:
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
