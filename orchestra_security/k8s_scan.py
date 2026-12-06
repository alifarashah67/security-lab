# -*- coding: utf-8 -*-
"""
orchestra_security/k8s_scan.py — live, read-only Kubernetes cluster
scanning (v24): connects directly to a cluster's API server with a
stored bearer token and runs a small set of CIS-Kubernetes-Benchmark-
style checks against LIVE cluster configuration, completing the
AWS(v22)/GCP(v23)/Azure(v24) cloud-scanning quartet with the same
posture and honesty framing — read those three modules' docstrings
alongside this one for the shared reasoning ("operator-configured
infrastructure, not an assessment target", why this bypasses runner.py's
scope pipeline, why findings are created directly by the route rather
than through a runner.py adapter).

**Relationship to adapters/k8s_importer.py (v16)**: that adapter is
import-only — a reviewer runs kube-bench themselves and uploads its
JSON report, no network access at all. This module is the live
counterpart the capability description asked for: it connects directly
to the API server itself and inspects live pod/RBAC/NetworkPolicy
objects, rather than parsing an externally-generated kube-bench report.
Findings from this module use a DIFFERENT category prefix
(`k8s_live_...`, not `k8s_cis_...`) specifically so a reviewer can always
tell, from the category alone, whether a Kubernetes finding came from a
static kube-bench upload or a live API scan — they check different
things (kube-bench's ~100 CIS controls vs. this module's 3 curated
live-config checks) and should never be conflated as the same
evidence source.

**Read-only, by construction**: every Kubernetes API call this module
issues is a `GET` against the cluster's REST API (`/api/v1/pods`,
`/apis/rbac.authorization.k8s.io/v1/clusterrolebindings`,
`/apis/networking.k8s.io/v1/networkpolicies`, `/api/v1/namespaces`).
There is no code path capable of constructing a mutating request (no
pod eviction, no RBAC change, no NetworkPolicy creation).

**Credential storage**: same "stored in this feature's own per-user
SQLite database, in plaintext, secret never echoed back once set"
convention as every other credential in this codebase. The bearer token
is the one secret; `api_server` (a URL) and `insecure_skip_tls_verify`
(a boolean) are shown back in get_settings() since neither is
sensitive.

**TLS verification, and the one deliberate escape hatch**: by default
this module verifies the API server's TLS certificate using the
system's trust store, same as any other HTTPS call in this codebase. A
great many real clusters (especially on-prem/self-managed ones) present
a self-signed or private-CA certificate that the system trust store does
not know about, so `insecure_skip_tls_verify` (named identically to
kubeconfig's own well-known field of the same name, so operators
recognize exactly what it does) is an OPT-IN, off-by-default setting
that disables certificate verification for this one connection. This is
a real, named risk — see SECURITY_MODEL.md's credential-storage section
for how this codebase already handles similarly-named honest escape
hatches (e.g. per-target scope overrides).

**RBAC permissions actually required** (documented, not enforced): the
bearer token's ServiceAccount/user needs read (`get`/`list`) on `pods`
(all namespaces), `clusterrolebindings.rbac.authorization.k8s.io`,
`networkpolicies.networking.k8s.io` (all namespaces), and `namespaces`
— a built-in `view` ClusterRole (bound cluster-wide) covers all four. A
token with broader access simply works; this module asks for nothing
beyond these four read operations.

**What this does NOT do** (honesty, not a roadmap): does not run
kube-bench's actual ~100 CIS control checks live (that remains
k8s_importer.py's job, against an uploaded report) — only the 3 curated
live-config checks below. Does not inspect Secrets, ConfigMaps, Ingress
resources, PodSecurityPolicies/Pod Security Admission labels, or
admission webhook configuration. Does not scan every namespace's
NetworkPolicies beyond a namespace/policy-existence check ("does this
namespace have at least one NetworkPolicy", not "is this namespace's
NetworkPolicy actually restrictive"). Does not paginate beyond one page
of pods/bindings/policies/namespaces (the Kubernetes API returns a
`continue` token for very large clusters; a cluster with pod/binding
counts beyond one default page size is not fully covered by this
version, same single-page caveat aws_scan.py/gcp_scan.py/azure_scan.py
already carry for their own list APIs).
"""

import http.client
import json
import ssl
import urllib.parse

from . import storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "k8s_scan"
_REQUEST_TIMEOUT_S = 20

# Namespaces Kubernetes itself creates/manages -- excluded from the
# "namespace has no NetworkPolicy" check the same way a cloud scanner
# excludes its own provider's managed/system-owned resources from a
# misconfiguration check (noise, not something an operator can usefully
# "fix" by adding a NetworkPolicy to a control-plane-owned namespace).
_SYSTEM_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease"}

# A ClusterRoleBinding subject naming one of these is expected/normal
# for cluster-admin (the control plane's own components) -- flagging
# every one of these would be pure noise on every cluster. Anything
# else bound to cluster-admin is the actual finding.
_EXPECTED_CLUSTER_ADMIN_SUBJECT_PREFIXES = ("system:", "kube-system/")


class K8sScanError(Exception):
    pass


# ── settings (never echo back the bearer token) ────────────────────────

def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    s = _load(user_id)
    return {
        "api_server": s.get("api_server", ""),
        "insecure_skip_tls_verify": bool(s.get("insecure_skip_tls_verify", False)),
        "token_configured": bool(s.get("bearer_token")),
    }


def set_settings(user_id, api_server=None, bearer_token=None, insecure_skip_tls_verify=None):
    s = _load(user_id)
    if api_server is not None:
        s["api_server"] = api_server.strip()
    if bearer_token is not None:
        s["bearer_token"] = bearer_token.strip()
    if insecure_skip_tls_verify is not None:
        s["insecure_skip_tls_verify"] = bool(insecure_skip_tls_verify)
    _save(user_id, s)
    return get_settings(user_id)


def _credentials(user_id):
    s = _load(user_id)
    api_server = (s.get("api_server") or "").strip()
    bearer_token = (s.get("bearer_token") or "").strip()
    insecure = bool(s.get("insecure_skip_tls_verify", False))
    missing = [name for name, val in [("api_server", api_server), ("bearer_token", bearer_token)] if not val]
    if missing:
        raise K8sScanError(f"missing Kubernetes settings: {', '.join(missing)} -- set them first")
    return api_server, bearer_token, insecure


# ── HTTP ────────────────────────────────────────────────────────────────

def _connection(host, port, insecure):
    if insecure:
        ctx = ssl._create_unverified_context()
    else:
        ctx = ssl.create_default_context()
    return http.client.HTTPSConnection(host, port, timeout=_REQUEST_TIMEOUT_S, context=ctx)


def _signed_get(api_server, path, bearer_token, insecure):
    parsed = urllib.parse.urlsplit(api_server)
    host = parsed.hostname
    port = parsed.port or 443
    if not host:
        raise K8sScanError(f"api_server {api_server!r} is not a valid URL (expected e.g. https://host:6443)")
    conn = _connection(host, port, insecure)
    try:
        conn.request("GET", path, headers={"Authorization": f"Bearer {bearer_token}",
                                            "Accept": "application/json"})
        resp = conn.getresponse()
        raw = resp.read()
    except (OSError, ssl.SSLError) as e:
        raise K8sScanError(f"could not reach {host}:{port}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise K8sScanError(f"Kubernetes API returned HTTP {resp.status} from {path}: {raw[:800]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise K8sScanError(f"unexpected non-JSON response from {path}: {e}")


# ── Pods: privileged / hostNetwork / hostPID / hostIPC ─────────────────

def list_risky_pods(user_id):
    """Returns [{"namespace", "name", "flags": [...]}] for every pod that
    runs any container with securityContext.privileged=true, or that
    itself sets hostNetwork/hostPID/hostIPC=true at the pod spec level --
    each of these grants the pod meaningfully more access to the host
    than an ordinary containerized workload needs."""
    api_server, bearer_token, insecure = _credentials(user_id)
    doc = _signed_get(api_server, "/api/v1/pods", bearer_token, insecure)
    risky = []
    for item in doc.get("items", []):
        namespace = (item.get("metadata") or {}).get("namespace", "")
        name = (item.get("metadata") or {}).get("name", "")
        spec = item.get("spec") or {}
        flags = []
        if spec.get("hostNetwork"):
            flags.append("hostNetwork")
        if spec.get("hostPID"):
            flags.append("hostPID")
        if spec.get("hostIPC"):
            flags.append("hostIPC")
        containers = (spec.get("containers") or []) + (spec.get("initContainers") or [])
        if any((c.get("securityContext") or {}).get("privileged") for c in containers):
            flags.append("privileged")
        if flags:
            risky.append({"namespace": namespace, "name": name, "flags": flags})
    return risky


# ── ClusterRoleBindings: cluster-admin bound to an unexpected subject ──

def list_unexpected_cluster_admin_bindings(user_id):
    api_server, bearer_token, insecure = _credentials(user_id)
    doc = _signed_get(
        api_server, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", bearer_token, insecure,
    )
    findings = []
    for item in doc.get("items", []):
        role_ref = item.get("roleRef", {}) or {}
        if role_ref.get("name") != "cluster-admin":
            continue
        binding_name = (item.get("metadata") or {}).get("name", "")
        for subject in item.get("subjects", []) or []:
            subject_desc = f"{subject.get('kind', '')}:{subject.get('namespace', '')}/{subject.get('name', '')}"
            if subject_desc.startswith(_EXPECTED_CLUSTER_ADMIN_SUBJECT_PREFIXES):
                continue
            if (subject.get("name") or "").startswith("system:"):
                continue
            findings.append({"binding_name": binding_name, "subject": subject_desc})
    return findings


# ── Namespaces with zero NetworkPolicies ────────────────────────────────

def list_namespaces_without_network_policy(user_id):
    api_server, bearer_token, insecure = _credentials(user_id)
    ns_doc = _signed_get(api_server, "/api/v1/namespaces", bearer_token, insecure)
    all_namespaces = {
        (item.get("metadata") or {}).get("name", "") for item in ns_doc.get("items", [])
    } - {""} - _SYSTEM_NAMESPACES

    np_doc = _signed_get(
        api_server, "/apis/networking.k8s.io/v1/networkpolicies", bearer_token, insecure,
    )
    namespaces_with_policy = {
        (item.get("metadata") or {}).get("namespace", "") for item in np_doc.get("items", [])
    }
    return sorted(all_namespaces - namespaces_with_policy)


# ── finding-shaping ────────────────────────────────────────────────────

def scan_findings(user_id):
    """Runs all three live checks and returns a flat list of raw-finding
    dicts, same shape/division-of-labor as aws_scan.py's/gcp_scan.py's/
    azure_scan.py's own scan_findings() -- the caller (security_lab.py's
    route) turns these into real Finding records."""
    raw = []

    for pod in list_risky_pods(user_id):
        flags_label = ", ".join(pod["flags"])
        raw.append({
            "title": f"Pod '{pod['namespace']}/{pod['name']}' runs with elevated host access ({flags_label})",
            "category": "k8s_live_pod_elevated_access",
            "severity_hint": "CRITICAL" if "privileged" in pod["flags"] else "HIGH",
            "affected_asset": f"{pod['namespace']}/{pod['name']}",
            "endpoint": f"{pod['namespace']}/{pod['name']}",
            "deterministic_reasoning": (
                f"Live Kubernetes API scan found pod '{pod['namespace']}/{pod['name']}' set: "
                f"{flags_label}. Each of these grants the pod materially more access to the "
                f"underlying host than an ordinary containerized workload needs."
            ),
            "remediation_recommendation": (
                "Remove privileged: true from every container's securityContext and set "
                "hostNetwork/hostPID/hostIPC to false unless this pod has a specific, "
                "documented need for host-level access (e.g. a CNI or monitoring DaemonSet)."
            ),
        })

    for binding in list_unexpected_cluster_admin_bindings(user_id):
        raw.append({
            "title": f"ClusterRoleBinding '{binding['binding_name']}' grants cluster-admin to {binding['subject']}",
            "category": "k8s_live_unexpected_cluster_admin",
            "severity_hint": "CRITICAL",
            "affected_asset": binding["binding_name"],
            "endpoint": binding["subject"],
            "deterministic_reasoning": (
                f"Live Kubernetes API scan found ClusterRoleBinding '{binding['binding_name']}' "
                f"binds the built-in 'cluster-admin' ClusterRole to {binding['subject']}, a subject "
                f"outside the expected system:/kube-system control-plane set."
            ),
            "remediation_recommendation": (
                "Remove this binding, or replace it with a narrower Role/ClusterRole granting only "
                "the specific permissions this subject actually needs."
            ),
        })

    missing = list_namespaces_without_network_policy(user_id)
    for namespace in missing:
        raw.append({
            "title": f"Namespace '{namespace}' has no NetworkPolicy",
            "category": "k8s_live_namespace_missing_network_policy",
            "severity_hint": "MEDIUM",
            "affected_asset": namespace,
            "endpoint": namespace,
            "deterministic_reasoning": (
                f"Live Kubernetes API scan found namespace '{namespace}' has zero NetworkPolicy "
                f"objects -- by default Kubernetes allows all pod-to-pod traffic within and across "
                f"namespaces unless a NetworkPolicy restricts it, so this namespace's pods currently "
                f"have no network segmentation at all."
            ),
            "remediation_recommendation": (
                "Add a default-deny NetworkPolicy for this namespace, then explicitly allow only the "
                "specific traffic each workload actually needs."
            ),
        })

    return raw
