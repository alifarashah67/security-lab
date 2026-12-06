# -*- coding: utf-8 -*-
"""tests/test_k8s_netpol_audit.py — v35's Kubernetes NetworkPolicy audit
(orchestra_security/k8s_netpol_audit.py). The pure audit() is driven with
list documents; one test goes through k8s_scan.py's GET helper with a
FakeConn -- never a real cluster."""

import json

import pytest

from orchestra_security import compliance, k8s_netpol_audit as npa, k8s_scan, storage


def _ns(*names):
    return {"items": [{"metadata": {"name": n}} for n in names]}


def _pod(ns, name, labels, host_network=False, phase="Running"):
    return {"metadata": {"namespace": ns, "name": name, "labels": labels},
            "spec": {"hostNetwork": host_network}, "status": {"phase": phase}}


def _pol(ns, name, pod_selector, ingress=None, egress=None, types=None):
    spec = {"podSelector": pod_selector}
    if ingress is not None:
        spec["ingress"] = ingress
    if egress is not None:
        spec["egress"] = egress
    if types is not None:
        spec["policyTypes"] = types
    return {"metadata": {"namespace": ns, "name": name}, "spec": spec}


DENY_ALL = lambda ns: _pol(ns, "default-deny", {}, types=["Ingress"])


def _run(namespaces, policies, pods):
    return npa.audit(_ns(*namespaces), {"items": policies}, {"items": pods})


def _cats(findings):
    return sorted(f["category"] for f in findings)


@pytest.mark.parametrize("selector, labels, expected", [
    ({}, {"app": "x"}, True),
    (None, {"app": "x"}, False),
    ({"matchLabels": {"app": "web"}}, {"app": "web", "tier": "fe"}, True),
    ({"matchLabels": {"app": "web"}}, {"app": "api"}, False),
    ({"matchExpressions": [{"key": "tier", "operator": "In", "values": ["fe", "be"]}]}, {"tier": "be"}, True),
    ({"matchExpressions": [{"key": "tier", "operator": "NotIn", "values": ["fe"]}]}, {"tier": "fe"}, False),
    ({"matchExpressions": [{"key": "tier", "operator": "NotIn", "values": ["fe"]}]}, {}, True),
    ({"matchExpressions": [{"key": "canary", "operator": "Exists"}]}, {}, False),
    ({"matchExpressions": [{"key": "canary", "operator": "DoesNotExist"}]}, {}, True),
])
def test_selector_semantics(selector, labels, expected):
    assert npa.selector_matches(selector, labels) is expected


def test_locked_down_namespace_is_clean():
    pols = [DENY_ALL("shop"), _pol("shop", "web-from-ingress", {"matchLabels": {"app": "web"}},
                                   ingress=[{"from": [{"namespaceSelector": {"matchLabels": {"name": "ingress"}}}]}])]
    findings, summary = _run(["shop"], pols, [_pod("shop", "web-1", {"app": "web"})])
    assert findings == [] and summary["policies"] == 2


def test_namespace_without_policy_is_left_to_k8s_scan():
    findings, summary = _run(["empty", "kube-system"], [], [_pod("empty", "p", {})])
    assert findings == []
    assert summary["namespaces_without_policy"] == ["empty"]  # kube-system excluded like k8s_scan.py


def test_uncovered_pods_despite_policies():
    pols = [_pol("shop", "web-only", {"matchLabels": {"app": "web"}}, ingress=[{"from": [{"podSelector": {}}]}])]
    pods = [_pod("shop", "web-1", {"app": "web"}), _pod("shop", "redis-0", {"app": "redis"}),
            _pod("shop", "node-exporter", {"app": "ne"}, host_network=True),
            _pod("shop", "job-done", {"app": "batch"}, phase="Succeeded")]
    findings, _ = _run(["shop"], pols, pods)
    assert _cats(findings) == ["k8s_netpol_uncovered_pods"]
    assert "redis-0" in findings[0]["deterministic_reasoning"]
    assert "node-exporter" not in findings[0]["deterministic_reasoning"] and "job-done" not in findings[0]["deterministic_reasoning"]


def test_covered_but_no_default_deny_is_low():
    pols = [_pol("shop", "web-only", {"matchLabels": {"app": "web"}}, ingress=[{"from": [{"podSelector": {}}]}])]
    findings, _ = _run(["shop"], pols, [_pod("shop", "web-1", {"app": "web"})])
    assert [(f["category"], f["severity_hint"]) for f in findings] == [("k8s_netpol_no_default_deny", "LOW")]


def test_egress_only_policy_does_not_cover_ingress():
    pols = [_pol("shop", "egress-dns", {}, egress=[{"to": [{"namespaceSelector": {}}]}], types=["Egress"])]
    findings, _ = _run(["shop"], pols, [_pod("shop", "web-1", {"app": "web"})])
    assert "k8s_netpol_uncovered_pods" in _cats(findings)


@pytest.mark.parametrize("rule, selector, expected", [
    ({}, {}, ("k8s_netpol_allow_all_ingress", "HIGH")),
    ({"ports": [{"port": 80}]}, {"matchLabels": {"app": "web"}}, ("k8s_netpol_allow_all_ingress", "MEDIUM")),
    ({"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}, {}, ("k8s_netpol_internet_cidr", "HIGH")),
    ({"from": [{"namespaceSelector": {}}]}, {}, ("k8s_netpol_open_to_all_namespaces", "MEDIUM")),
])
def test_over_broad_ingress_rules(rule, selector, expected):
    pols = [DENY_ALL("shop"), _pol("shop", "too-open", selector, ingress=[rule])]
    findings, _ = _run(["shop"], pols, [_pod("shop", "web-1", {"app": "web"})])
    assert [(f["category"], f["severity_hint"]) for f in findings] == [expected]
    assert findings[0]["affected_asset"] == "networkpolicy/shop/too-open"


def test_internet_cidr_with_except_and_scoped_namespace_peer_are_not_flagged():
    pols = [DENY_ALL("shop"), _pol("shop", "lb", {}, ingress=[
        {"from": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8"]}}]},
        {"from": [{"namespaceSelector": {}, "podSelector": {"matchLabels": {"app": "prom"}}}]}])]
    findings, _ = _run(["shop"], pols, [_pod("shop", "web-1", {})])
    assert findings == []


def test_allow_all_egress_is_low():
    pols = [DENY_ALL("shop"), _pol("shop", "egress-any", {}, egress=[{}], types=["Egress"])]
    findings, _ = _run(["shop"], pols, [_pod("shop", "web-1", {})])
    assert [(f["category"], f["severity_hint"]) for f in findings] == [("k8s_netpol_allow_all_egress", "LOW")]


@pytest.mark.parametrize("category, expected", [
    ("k8s_netpol_uncovered_pods", ("A05", "CIS-12", "SC-7", "A.8.20", "prefix_fallback")),
    ("k8s_netpol_internet_cidr", ("A05", "CIS-12", "SC-7", "A.8.20", "prefix_fallback")),
    ("k8s_netpol_allow_all_ingress", ("A05", "CIS-12", "SC-7", "A.8.20", "prefix_fallback")),
])
def test_categories_mapped_to_network_segmentation(category, expected):
    assert compliance.map_finding_category(category) == expected


def test_scan_findings_through_k8s_scan_helper(monkeypatch):
    k8s_scan.set_settings("npa-u1", api_server="https://k8s.example:6443", bearer_token="tok")
    docs = {"/api/v1/namespaces": _ns("shop"),
            "/apis/networking.k8s.io/v1/networkpolicies": {"items": [_pol("shop", "x", {}, ingress=[{}])]},
            "/api/v1/pods": {"items": [_pod("shop", "web", {})]}}
    class FakeResp:
        def __init__(self, body):
            self.status, self._b = 200, json.dumps(body).encode()
        def read(self):
            return self._b
    class FakeConn:
        def __init__(self, *a, **k):
            pass
        def request(self, method, path, body=None, headers=None):
            assert method == "GET"; self.path = path
        def getresponse(self):
            return FakeResp(docs[self.path])
        def close(self):
            pass
    monkeypatch.setattr(k8s_scan.http.client, "HTTPSConnection", FakeConn)
    findings, summary = npa.scan_findings("npa-u1")
    assert _cats(findings) == ["k8s_netpol_allow_all_ingress"]


def test_route(client, monkeypatch):
    from tests.conftest import login
    login(client, "npa-route")
    aid = client.post("/security/api/assessments", json={"name": "NP"}).get_json()["assessment"]["id"]
    coll = storage.Collection("npa-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    assert client.post(f"/security/api/assessments/{aid}/k8s-netpol-audit/run", json={}).status_code == 400  # no k8s creds
    monkeypatch.setattr(npa, "scan_findings", lambda uid: _run(["shop"], [_pol("shop", "x", {}, ingress=[{}])], []))
    r = client.post(f"/security/api/assessments/{aid}/k8s-netpol-audit/run", json={})
    assert r.status_code == 200 and [f["category"] for f in r.get_json()["findings"]] == ["k8s_netpol_allow_all_ingress"]
