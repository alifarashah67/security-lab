# -*- coding: utf-8 -*-
"""tests/test_k8s_importer.py — v16's Kubernetes/container CIS
benchmark scan importer (orchestra_security/adapters/k8s_importer.py),
plus its wiring into runner.py/compliance.py/the evidence-import route."""

import json
import io

import pytest

from orchestra_security import storage
from orchestra_security.adapters.k8s_importer import K8sImporterAdapter

_KUBE_BENCH_WRAPPED = json.dumps({
    "Controls": [
        {
            "id": "1", "text": "Master Node Security Configuration", "node_type": "master",
            "tests": [
                {
                    "section": "1.1",
                    "results": [
                        {"test_number": "1.1.1", "test_desc": "API server pod spec permissions",
                         "status": "FAIL", "audit": "stat -c %a file", "remediation": "chmod 644 file"},
                        {"test_number": "1.1.2", "test_desc": "API server pod spec ownership",
                         "status": "PASS", "audit": "stat -c %U:%G file", "remediation": ""},
                        {"test_number": "1.1.3", "test_desc": "Manual review item",
                         "status": "WARN", "audit": "manual", "remediation": "review manually"},
                    ],
                }
            ],
        }
    ]
}).encode()

_KUBE_BENCH_BARE_LIST = json.dumps([
    {
        "id": "2", "text": "Worker Node Security Configuration", "node_type": "node",
        "tests": [{"section": "4.1", "results": [
            {"test_number": "4.1.1", "test_desc": "kubelet config permissions", "status": "FAIL",
             "audit": "stat kubelet.conf", "remediation": "chmod 644 kubelet.conf"},
        ]}],
    }
]).encode()

_KUBE_BENCH_NO_FAILS = json.dumps({
    "Controls": [{"id": "1", "node_type": "master", "tests": [{"section": "1.1", "results": [
        {"test_number": "1.1.1", "status": "PASS"},
        {"test_number": "1.1.2", "status": "INFO"},
    ]}]}]
}).encode()


def test_adapter_is_available():
    assert K8sImporterAdapter.is_available() is True


def test_parses_fail_and_warn_skips_pass():
    adapter = K8sImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _KUBE_BENCH_WRAPPED, "format": "kube-bench"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 2  # FAIL + WARN, not the PASS
    categories = {f["category"] for f in result.normalized_findings}
    assert "k8s_cis_1.1.1" in categories
    assert "k8s_cis_1.1.3" in categories


def test_fail_maps_to_high_warn_maps_to_medium():
    adapter = K8sImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _KUBE_BENCH_WRAPPED, "format": "kube-bench"},
                          scope_snapshot={}, timeout_s=10)
    by_cat = {f["category"]: f for f in result.normalized_findings}
    assert by_cat["k8s_cis_1.1.1"]["severity_hint"] == "HIGH"
    assert by_cat["k8s_cis_1.1.3"]["severity_hint"] == "MEDIUM"


def test_affected_asset_reflects_node_type():
    adapter = K8sImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _KUBE_BENCH_WRAPPED, "format": "kube-bench"},
                          scope_snapshot={}, timeout_s=10)
    assert all("master" in f["affected_asset"] for f in result.normalized_findings)


def test_accepts_bare_list_top_level_shape():
    adapter = K8sImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _KUBE_BENCH_BARE_LIST, "format": "kube-bench"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 1
    assert result.normalized_findings[0]["category"] == "k8s_cis_4.1.1"


def test_no_fails_or_warns_is_ok_with_zero_findings():
    adapter = K8sImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _KUBE_BENCH_NO_FAILS, "format": "kube-bench"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "ok"
    assert result.normalized_findings == []


def test_rejects_unsupported_format():
    adapter = K8sImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _KUBE_BENCH_WRAPPED, "format": "kubescape"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "error"


def test_rejects_malformed_json():
    adapter = K8sImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": b"not json", "format": "kube-bench"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "error"


def test_rejects_missing_controls_key():
    adapter = K8sImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": b'{"foo": "bar"}', "format": "kube-bench"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "error"


def test_adapter_is_registered():
    from orchestra_security import runner
    from orchestra_security.adapters import ADAPTERS
    assert "k8s_importer" in ADAPTERS
    assert "k8s_importer" in runner.IMPORT_ADAPTERS
    assert "k8s_importer" not in runner.NETWORK_ADAPTERS


def test_k8s_cis_prefix_has_compliance_mapping():
    from orchestra_security import compliance
    owasp, cis, nist, iso, method = compliance.map_finding_category("k8s_cis_1.1.1")
    assert owasp is not None
    assert method == "prefix_fallback"


# ── route-level test ─────────────────────────────────────────────────

def test_import_route_accepts_k8s_importer(client):
    from tests.conftest import login
    login(client, "route-k8s-user1")
    r = client.post("/security/api/assessments", json={"name": "K8s Import Route Test"})
    aid = r.get_json()["assessment"]["id"]
    a = storage.Collection("route-k8s-user1", "assessments").load(aid)
    a["state"] = "EVIDENCE_READY"
    a["scope_snapshot"] = {"target_host": "localhost"}
    storage.Collection("route-k8s-user1", "assessments").save(aid, a)

    r = client.post(
        f"/security/api/assessments/{aid}/evidence/import",
        data={"tool_name": "k8s_importer", "format": "kube-bench",
              "file": (io.BytesIO(_KUBE_BENCH_WRAPPED), "kube-bench-report.json")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 200
    body = r.get_json()
    assert len(body["findings"]) == 2
