# -*- coding: utf-8 -*-
"""tests/test_k8s_rbac_audit.py — v33's live Kubernetes RBAC
over-permission audit (orchestra_security/k8s_rbac_audit.py). Most tests
drive the pure audit() function directly with RBAC list documents; one
goes through k8s_scan.py's real GET helper with the same FakeConn
convention test_k8s_scan.py uses -- never a real cluster."""

import json

import pytest

from orchestra_security import compliance, k8s_rbac_audit as rbac, k8s_scan, storage

CLUSTER_ADMIN_RULES = [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]
VIEW_RULES = [{"apiGroups": [""], "resources": ["pods", "services"], "verbs": ["get", "list", "watch"]}]


def _role(name, rules, namespace=None):
    meta = {"name": name}
    if namespace:
        meta["namespace"] = namespace
    return {"metadata": meta, "rules": rules}


def _binding(name, ref_name, subjects, ref_kind="ClusterRole", namespace=None):
    meta = {"name": name}
    if namespace:
        meta["namespace"] = namespace
    return {"metadata": meta, "roleRef": {"kind": ref_kind, "name": ref_name}, "subjects": subjects}


def _user(name):
    return {"kind": "User", "name": name}


def _group(name):
    return {"kind": "Group", "name": name}


def _sa(name, namespace):
    return {"kind": "ServiceAccount", "name": name, "namespace": namespace}


def _docs(cluster_roles=(), crbs=(), roles=(), rbs=()):
    return {"clusterroles": {"items": list(cluster_roles)}, "clusterrolebindings": {"items": list(crbs)},
            "roles": {"items": list(roles)}, "rolebindings": {"items": list(rbs)}}


def _base_roles():
    return [_role("cluster-admin", CLUSTER_ADMIN_RULES), _role("view", VIEW_RULES),
            _role("system:public-info-viewer", [{"nonResourceURLs": ["/healthz"], "verbs": ["get"]}])]


# ── rule analysis ────────────────────────────────────────────────────────

@pytest.mark.parametrize("rule, expected", [
    ({"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]},
     {"full_wildcard", "privilege_escalation", "secret_read", "pod_exec"}),
    ({"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"], "verbs": ["bind"]},
     {"privilege_escalation"}),
    ({"apiGroups": [""], "resources": ["users"], "verbs": ["impersonate"]}, {"privilege_escalation"}),
    ({"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}, {"secret_read"}),
    ({"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]}, {"pod_exec"}),
    ({"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}, set()),
    ({"apiGroups": [""], "resources": ["secrets"], "verbs": ["create"]}, set()),
])
def test_rule_risks(rule, expected):
    assert rbac.rule_risks(rule) == expected


# ── classification ───────────────────────────────────────────────────────

def test_clean_cluster_has_no_findings():
    docs = _docs(_base_roles(), crbs=[
        _binding("system:public-info-viewer", "system:public-info-viewer",
                 [_group("system:authenticated"), _group("system:unauthenticated")]),
        _binding("readers", "view", [_group("devs")]),
        _binding("kubeadm:cluster-admins", "cluster-admin", [_group("kubeadm:cluster-admins")]),
    ])
    # the last one is k8s_scan.py's existing finding -- deliberately not repeated here
    assert rbac.audit(docs) == []


def test_public_group_with_power_is_critical_and_closes_k8s_scan_gap():
    docs = _docs(_base_roles(), crbs=[_binding("oops", "cluster-admin", [_user("system:anonymous")])])
    findings = rbac.audit(docs)
    assert len(findings) == 1
    assert findings[0]["category"] == "k8s_rbac_public_group_binding"
    assert findings[0]["severity_hint"] == "CRITICAL"
    assert "unauthenticated" in findings[0]["deterministic_reasoning"]


def test_system_authenticated_with_secret_read():
    reader = _role("secret-reader", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}])
    docs = _docs(_base_roles() + [reader], crbs=[_binding("b", "secret-reader", [_group("system:authenticated")])])
    assert [f["category"] for f in rbac.audit(docs)] == ["k8s_rbac_public_group_binding"]


def test_namespaced_rolebinding_to_cluster_admin():
    docs = _docs(_base_roles(), rbs=[_binding("team-admin", "cluster-admin", [_user("alice")], namespace="team-a")])
    findings = rbac.audit(docs)
    assert [f["category"] for f in findings] == ["k8s_rbac_namespaced_cluster_admin"]
    assert findings[0]["endpoint"] == "RoleBinding/team-a/team-admin"
    assert "in namespace 'team-a'" in findings[0]["title"]


def test_custom_wildcard_role_is_cluster_admin_in_all_but_name():
    docs = _docs(_base_roles() + [_role("god-mode", CLUSTER_ADMIN_RULES)],
                 crbs=[_binding("ci", "god-mode", [_sa("deployer", "ci")])])
    findings = rbac.audit(docs)
    assert [f["category"] for f in findings] == ["k8s_rbac_wildcard_permissions"]
    assert findings[0]["affected_asset"] == "ServiceAccount:ci/deployer"


def test_escalation_verbs_in_namespaced_role():
    binder = _role("binder", [{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles"],
                               "verbs": ["bind", "escalate"]}], namespace="apps")
    docs = _docs(_base_roles(), roles=[binder],
                 rbs=[_binding("b", "binder", [_user("bob")], ref_kind="Role", namespace="apps")])
    assert [f["category"] for f in rbac.audit(docs)] == ["k8s_rbac_privilege_escalation_verbs"]


def test_secret_read_and_pod_exec_only_flagged_cluster_wide():
    reader = _role("secrets", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["watch"]}])
    execer = _role("exec", [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]}])
    docs = _docs(_base_roles() + [reader, execer], crbs=[
        _binding("r", "secrets", [_user("carol")]), _binding("e", "exec", [_user("dave")]),
    ], rbs=[_binding("r-ns", "secrets", [_user("erin")], namespace="apps")])
    cats = sorted((f["affected_asset"], f["category"], f["severity_hint"]) for f in rbac.audit(docs))
    assert cats == [("User:carol", "k8s_rbac_cluster_wide_secret_read", "HIGH"),
                    ("User:dave", "k8s_rbac_cluster_wide_pod_exec", "MEDIUM")]


def test_default_service_account_with_power():
    reader = _role("secrets", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}], namespace="web")
    docs = _docs(_base_roles(), roles=[reader],
                 rbs=[_binding("b", "secrets", [_sa("default", "web")], ref_kind="Role", namespace="web")])
    findings = rbac.audit(docs)
    assert [f["category"] for f in findings] == ["k8s_rbac_default_service_account_bound"]
    assert "serviceAccountName" in findings[0]["deterministic_reasoning"]


def test_system_subjects_and_system_namespace_service_accounts_skipped():
    docs = _docs(_base_roles() + [_role("god-mode", CLUSTER_ADMIN_RULES)], crbs=[
        _binding("a", "god-mode", [_user("system:kube-controller-manager"), _sa("coredns", "kube-system")]),
    ])
    assert rbac.audit(docs) == []


def test_dangling_role_ref_grants_nothing():
    docs = _docs(_base_roles(), crbs=[_binding("x", "does-not-exist", [_group("system:authenticated")])])
    assert rbac.audit(docs) == []


def test_one_finding_per_subject_most_specific_category():
    docs = _docs(_base_roles() + [_role("god-mode", CLUSTER_ADMIN_RULES)], crbs=[
        _binding("mixed", "god-mode", [_user("frank"), _group("system:unauthenticated"), _sa("default", "apps")]),
    ])
    cats = sorted(f["category"] for f in rbac.audit(docs))
    assert cats == ["k8s_rbac_default_service_account_bound", "k8s_rbac_public_group_binding",
                    "k8s_rbac_wildcard_permissions"]


@pytest.mark.parametrize("category", ["k8s_rbac_public_group_binding", "k8s_rbac_default_service_account_bound",
                                      "k8s_rbac_namespaced_cluster_admin", "k8s_rbac_wildcard_permissions",
                                      "k8s_rbac_privilege_escalation_verbs", "k8s_rbac_cluster_wide_secret_read",
                                      "k8s_rbac_cluster_wide_pod_exec"])
def test_rbac_categories_map_to_access_control(category):
    assert compliance.map_finding_category(category) == ("A01", "CIS-4", "AC-3", "A.5.15", "prefix_fallback")


# ── live fetch through k8s_scan.py's helper ────────────────────────────────

class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn(by_path):
    class FakeConn:
        def __init__(self, host, port=None, *a, **k):
            self.path = None

        def request(self, method, path, body=None, headers=None):
            assert method == "GET"
            self.path = path

        def getresponse(self):
            return _FakeResp(*by_path[self.path])

        def close(self):
            pass
    return FakeConn


def test_scan_findings_reads_four_rbac_lists(monkeypatch):
    k8s_scan.set_settings("rbac-u1", api_server="https://k8s.example:6443", bearer_token="tok")
    base = "/apis/rbac.authorization.k8s.io/v1/"
    monkeypatch.setattr(k8s_scan.http.client, "HTTPSConnection", _fake_conn({
        base + "clusterroles": (200, {"items": _base_roles()}),
        base + "clusterrolebindings": (200, {"items": [_binding("x", "cluster-admin", [_group("system:authenticated")])]}),
        base + "roles": (200, {"items": []}),
        base + "rolebindings": (200, {"items": []}),
    }))
    findings = rbac.scan_findings("rbac-u1")
    assert [f["category"] for f in findings] == ["k8s_rbac_public_group_binding"]


def test_scan_requires_k8s_credentials():
    with pytest.raises(k8s_scan.K8sScanError):
        rbac.scan_findings("rbac-u2")


def test_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "rbac-route-1")
    aid = client.post("/security/api/assessments", json={"name": "RBAC"}).get_json()["assessment"]["id"]
    coll = storage.Collection("rbac-route-1", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)
    r = client.post(f"/security/api/assessments/{aid}/k8s-rbac-audit/run", json={})
    assert r.status_code == 400  # no k8s credentials yet
    monkeypatch.setattr(rbac, "_fetch", lambda uid: _docs(_base_roles(), rbs=[
        _binding("t", "cluster-admin", [_user("alice")], namespace="team")]))
    r = client.post(f"/security/api/assessments/{aid}/k8s-rbac-audit/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert [f["category"] for f in r.get_json()["findings"]] == ["k8s_rbac_namespaced_cluster_admin"]
