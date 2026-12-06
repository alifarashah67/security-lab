# -*- coding: utf-8 -*-
"""tests/test_k8s_scan.py — v24's live read-only Kubernetes cluster
scanning (orchestra_security/k8s_scan.py): settings, the bearer-token
GET calls, pod/RBAC/NetworkPolicy checks. Same convention as
test_aws_scan.py/test_gcp_scan.py/test_azure_scan.py: every outbound
call is monkeypatched via a FakeConn, never a real network call."""

import json

import pytest

from orchestra_security import k8s_scan, storage

_PODS_RESPONSE = (200, {"items": [
    {"metadata": {"namespace": "default", "name": "normal-pod"},
     "spec": {"containers": [{"securityContext": {}}]}},
    {"metadata": {"namespace": "default", "name": "privileged-pod"},
     "spec": {"containers": [{"securityContext": {"privileged": True}}]}},
    {"metadata": {"namespace": "kube-system", "name": "host-net-pod"},
     "spec": {"hostNetwork": True, "containers": [{"securityContext": {}}]}},
]})

_CRB_RESPONSE = (200, {"items": [
    {"metadata": {"name": "cluster-admin-binding"},
     "roleRef": {"name": "cluster-admin"},
     "subjects": [{"kind": "Group", "namespace": "", "name": "system:masters"}]},
    {"metadata": {"name": "sketchy-binding"},
     "roleRef": {"name": "cluster-admin"},
     "subjects": [{"kind": "ServiceAccount", "namespace": "default", "name": "some-app"}]},
    {"metadata": {"name": "edit-binding"},
     "roleRef": {"name": "edit"},
     "subjects": [{"kind": "ServiceAccount", "namespace": "default", "name": "some-app"}]},
]})

_NAMESPACES_RESPONSE = (200, {"items": [
    {"metadata": {"name": "default"}},
    {"metadata": {"name": "prod"}},
    {"metadata": {"name": "kube-system"}},
]})

_NETPOL_RESPONSE = (200, {"items": [
    {"metadata": {"namespace": "prod", "name": "default-deny"}},
]})


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn_router(responses_by_path):
    class FakeConn:
        def __init__(self, host, port=None, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            self._path = path

        def getresponse(self):
            for prefix, resp in responses_by_path.items():
                if self._path.startswith(prefix):
                    return _FakeResp(*resp)
            raise AssertionError(f"unexpected path {self._path}")

        def close(self):
            pass

    return FakeConn


def _configure(user_id):
    k8s_scan.set_settings(user_id, api_server="https://10.0.0.5:6443", bearer_token="shh-token")


# ── settings ──────────────────────────────────────────────────────────

def test_default_settings():
    s = k8s_scan.get_settings("k8s-user1")
    assert s == {"api_server": "", "insecure_skip_tls_verify": False, "token_configured": False}


def test_set_settings_stores_non_secret_fields_visibly():
    _configure("k8s-user2")
    s = k8s_scan.get_settings("k8s-user2")
    assert s["api_server"] == "https://10.0.0.5:6443"
    assert s["token_configured"] is True


def test_settings_never_echo_token_back():
    _configure("k8s-user3")
    s = k8s_scan.get_settings("k8s-user3")
    assert "shh-token" not in json.dumps(s)
    assert "bearer_token" not in s


def test_scan_requires_credentials_at_all():
    with pytest.raises(k8s_scan.K8sScanError):
        k8s_scan.list_risky_pods("k8s-user4")


def test_scan_requires_all_credentials():
    k8s_scan.set_settings("k8s-user5", api_server="https://10.0.0.5:6443")  # missing bearer_token
    with pytest.raises(k8s_scan.K8sScanError, match="missing Kubernetes settings"):
        k8s_scan.list_risky_pods("k8s-user5")


def test_insecure_skip_tls_verify_defaults_false_and_is_settable():
    _configure("k8s-user6")
    assert k8s_scan.get_settings("k8s-user6")["insecure_skip_tls_verify"] is False
    k8s_scan.set_settings("k8s-user6", insecure_skip_tls_verify=True)
    assert k8s_scan.get_settings("k8s-user6")["insecure_skip_tls_verify"] is True


# ── pods ────────────────────────────────────────────────────────────────

def test_list_risky_pods_flags_privileged_and_host_flags(monkeypatch):
    _configure("k8s-user7")
    FakeConn = _fake_conn_router({"/api/v1/pods": _PODS_RESPONSE})
    monkeypatch.setattr(k8s_scan.http.client, "HTTPSConnection", FakeConn)
    risky = k8s_scan.list_risky_pods("k8s-user7")
    assert len(risky) == 2
    privileged = next(p for p in risky if p["name"] == "privileged-pod")
    assert "privileged" in privileged["flags"]
    hostnet = next(p for p in risky if p["name"] == "host-net-pod")
    assert "hostNetwork" in hostnet["flags"]
    assert not any(p["name"] == "normal-pod" for p in risky)


# ── ClusterRoleBindings ──────────────────────────────────────────────────

def test_list_unexpected_cluster_admin_bindings(monkeypatch):
    _configure("k8s-user8")
    FakeConn = _fake_conn_router({
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings": _CRB_RESPONSE,
    })
    monkeypatch.setattr(k8s_scan.http.client, "HTTPSConnection", FakeConn)
    findings = k8s_scan.list_unexpected_cluster_admin_bindings("k8s-user8")
    assert len(findings) == 1  # system:masters is expected; the ServiceAccount is not; the edit binding is skipped
    assert findings[0]["binding_name"] == "sketchy-binding"


# ── NetworkPolicies ──────────────────────────────────────────────────────

def test_list_namespaces_without_network_policy(monkeypatch):
    _configure("k8s-user9")
    FakeConn = _fake_conn_router({
        "/api/v1/namespaces": _NAMESPACES_RESPONSE,
        "/apis/networking.k8s.io/v1/networkpolicies": _NETPOL_RESPONSE,
    })
    monkeypatch.setattr(k8s_scan.http.client, "HTTPSConnection", FakeConn)
    missing = k8s_scan.list_namespaces_without_network_policy("k8s-user9")
    assert missing == ["default"]  # prod has a policy; kube-system is excluded as a system namespace


# ── scan_findings() ────────────────────────────────────────────────────

def test_scan_findings_combines_all_three_checks(monkeypatch):
    _configure("k8s-user10")
    FakeConn = _fake_conn_router({
        "/api/v1/pods": _PODS_RESPONSE,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings": _CRB_RESPONSE,
        "/api/v1/namespaces": _NAMESPACES_RESPONSE,
        "/apis/networking.k8s.io/v1/networkpolicies": _NETPOL_RESPONSE,
    })
    monkeypatch.setattr(k8s_scan.http.client, "HTTPSConnection", FakeConn)
    raw = k8s_scan.scan_findings("k8s-user10")
    categories = {r["category"] for r in raw}
    assert categories == {"k8s_live_pod_elevated_access", "k8s_live_unexpected_cluster_admin",
                           "k8s_live_namespace_missing_network_policy"}
    assert len(raw) == 4  # 2 risky pods + 1 unexpected binding + 1 namespace missing a policy


# ── route-level tests ───────────────────────────────────────────────────

def test_settings_routes(client):
    from tests.conftest import login
    login(client, "k8s-route-user1")
    r = client.get("/security/api/settings/k8s-scan")
    assert r.status_code == 200
    assert r.get_json()["settings"]["api_server"] == ""

    r = client.post("/security/api/settings/k8s-scan",
                     json={"api_server": "https://10.0.0.5:6443", "bearer_token": "tok"})
    assert r.status_code == 200
    settings = r.get_json()["settings"]
    assert settings["api_server"] == "https://10.0.0.5:6443"
    assert settings["token_configured"] is True


def test_run_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "k8s-route-user2")
    client.post("/security/api/settings/k8s-scan",
                json={"api_server": "https://10.0.0.5:6443", "bearer_token": "tok"})

    r = client.post("/security/api/assessments", json={"name": "K8s Scan Route Test"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("k8s-route-user2", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)

    FakeConn = _fake_conn_router({
        "/api/v1/pods": _PODS_RESPONSE,
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings": _CRB_RESPONSE,
        "/api/v1/namespaces": _NAMESPACES_RESPONSE,
        "/apis/networking.k8s.io/v1/networkpolicies": _NETPOL_RESPONSE,
    })
    monkeypatch.setattr(k8s_scan.http.client, "HTTPSConnection", FakeConn)

    r = client.post(f"/security/api/assessments/{aid}/k8s-scan/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    findings = r.get_json()["findings"]
    assert len(findings) == 4
    assert all(f["evidence_ids"] for f in findings)


def test_run_route_fails_without_credentials(client):
    from tests.conftest import login
    login(client, "k8s-route-user3")
    r = client.post("/security/api/assessments", json={"name": "K8s Scan Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("k8s-route-user3", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)
    r = client.post(f"/security/api/assessments/{aid}/k8s-scan/run", json={})
    assert r.status_code == 400
