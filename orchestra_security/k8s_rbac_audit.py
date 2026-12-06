# -*- coding: utf-8 -*-
"""
orchestra_security/k8s_rbac_audit.py — v33's live Kubernetes RBAC
over-permission audit: resolves every ClusterRoleBinding AND RoleBinding
to the actual rules of the role it grants, and flags subjects that end
up with more power than they should.

**Relationship to k8s_scan.py (v24)**: that module's single RBAC check
flags a ClusterRoleBinding to the built-in `cluster-admin` role for a
subject whose name does not start with `system:`. That leaves real gaps
this module closes, without re-flagging what k8s_scan.py already does:

- **Broad built-in groups** — k8s_scan.py skips every `system:`-prefixed
  subject as "control plane", which also skips `system:anonymous`,
  `system:unauthenticated` and `system:authenticated`: a binding to one
  of those grants its rights to EVERY caller (or every caller with any
  valid credential). Flagged here as `k8s_rbac_public_group_binding`.
- **Namespaced RoleBindings** — k8s_scan.py never reads RoleBindings. A
  RoleBinding that grants the `cluster-admin` ClusterRole gives full
  control of that namespace, secrets included:
  `k8s_rbac_namespaced_cluster_admin`.
- **Custom roles that are cluster-admin in all but name** — a role with
  `*` verbs on `*` resources in `*` API groups is exactly as powerful as
  `cluster-admin`, but k8s_scan.py only matches the role NAME:
  `k8s_rbac_wildcard_permissions`.
- **Privilege-escalation verbs** — `escalate`/`bind` on roles or
  `impersonate` on users/groups/serviceaccounts let a subject grant
  itself anything: `k8s_rbac_privilege_escalation_verbs`.
- **Cluster-wide secret read** — get/list/watch on `secrets` through a
  ClusterRoleBinding reads every credential in the cluster:
  `k8s_rbac_cluster_wide_secret_read`.
- **Cluster-wide pod exec** — `create` on `pods/exec` cluster-wide is a
  shell in every workload: `k8s_rbac_cluster_wide_pod_exec`.
- **The `default` ServiceAccount holding any of the above** — every pod
  in that namespace that doesn't name a ServiceAccount inherits it:
  `k8s_rbac_default_service_account_bound`.

A `cluster-admin` ClusterRoleBinding to an ordinary user/group/SA is
deliberately NOT reported again here (k8s_scan.py's
`k8s_live_unexpected_cluster_admin` already does), unless the subject is a
broad group or a `default` ServiceAccount, which get the more specific
category above. One finding per (binding, subject), carrying the single
most severe category, with every risk the role carries listed in the
reasoning.

**Reuses k8s_scan.py's credentials and GET helper** — same API server,
bearer token and `insecure_skip_tls_verify` setting, no second
credential step. The token additionally needs `list` on `roles` and
`rolebindings` (all namespaces) beyond what k8s_scan.py needs; the
built-in `view` ClusterRole does NOT include RBAC objects, so a
dedicated read-only ClusterRole with `get`/`list` on
`rbac.authorization.k8s.io` `roles, rolebindings, clusterroles,
clusterrolebindings` is required (see DEPLOYMENT.md).

**Read-only, by construction**: four GETs
(`/apis/rbac.authorization.k8s.io/v1/{clusterroles,clusterrolebindings,
roles,rolebindings}`), no mutating code path.

**What this does NOT do** (honesty, not a roadmap): does not evaluate
aggregated ClusterRoles' aggregation selectors itself (it reads the
aggregated `rules` the API server has already filled in, which is
correct for built-ins like `admin`/`edit`/`view` but means a role whose
aggregation has not yet reconciled is judged on its current rules);
does not model `resourceNames` restrictions (a rule limited to one named
secret is treated like one on all secrets — conservative, may
over-report); ignores `nonResourceURLs` rules; does not check which pods
actually USE a flagged ServiceAccount, or whether a flagged user/group
still exists in the identity provider; does not flag subjects in
kube-system/kube-public/kube-node-lease or `system:`-named control-plane
identities (same exclusion k8s_scan.py uses); single page per list call,
same caveat as k8s_scan.py.
"""

from . import k8s_scan

_RBAC = "/apis/rbac.authorization.k8s.io/v1"
_PUBLIC_GROUPS = {
    "system:anonymous": "every unauthenticated request (anonymous user)",
    "system:unauthenticated": "every unauthenticated request",
    "system:authenticated": "every caller with ANY valid credential, cluster-wide",
}
_READ_VERBS = {"get", "list", "watch"}
_ESCALATION_TARGETS = {
    "escalate": {"roles", "clusterroles"},
    "bind": {"roles", "clusterroles"},
    "impersonate": {"users", "groups", "serviceaccounts", "userextras"},
}

# risk tag -> human description, in the order used for reasoning text
_RISK_TEXT = {
    "full_wildcard": "'*' verbs on '*' resources in '*' API groups (equivalent to cluster-admin)",
    "privilege_escalation": "escalate/bind/impersonate (can grant itself any permission)",
    "secret_read": "get/list/watch on secrets",
    "pod_exec": "create on pods/exec (shell into running workloads)",
}

# (category, severity) chosen for a (binding, subject), most specific first
_SEVERITY = {
    "k8s_rbac_public_group_binding": "CRITICAL",
    "k8s_rbac_default_service_account_bound": "HIGH",
    "k8s_rbac_namespaced_cluster_admin": "HIGH",
    "k8s_rbac_wildcard_permissions": "HIGH",
    "k8s_rbac_privilege_escalation_verbs": "HIGH",
    "k8s_rbac_cluster_wide_secret_read": "HIGH",
    "k8s_rbac_cluster_wide_pod_exec": "MEDIUM",
}


class K8sRbacAuditError(Exception):
    pass


# ── rule analysis ────────────────────────────────────────────────────────

def _matches(values, wanted):
    values = set(values or [])
    return "*" in values or bool(values & wanted)


def rule_risks(rule):
    """Returns the set of risk tags a single PolicyRule carries."""
    verbs = set(rule.get("verbs") or [])
    resources = set(rule.get("resources") or [])
    api_groups = set(rule.get("apiGroups") or [])
    risks = set()
    if "*" in verbs and "*" in resources and "*" in api_groups:
        risks.add("full_wildcard")
    for verb, targets in _ESCALATION_TARGETS.items():
        if _matches(verbs, {verb}) and _matches(resources, targets):
            risks.add("privilege_escalation")
    if _matches(verbs, _READ_VERBS) and _matches(resources, {"secrets"}):
        risks.add("secret_read")
    if _matches(verbs, {"create"}) and _matches(resources, {"pods/exec"}):
        risks.add("pod_exec")
    return risks


def role_risks(rules):
    risks = set()
    for rule in rules or []:
        risks |= rule_risks(rule)
    return risks


# ── live fetch ───────────────────────────────────────────────────────────

def _fetch(user_id):
    api_server, bearer_token, insecure = k8s_scan._credentials(user_id)
    docs = {}
    for kind in ("clusterroles", "clusterrolebindings", "roles", "rolebindings"):
        docs[kind] = k8s_scan._signed_get(api_server, f"{_RBAC}/{kind}", bearer_token, insecure)
    return docs


def _meta(item):
    return item.get("metadata") or {}


# ── classification ────────────────────────────────────────────────────────

def _classify(binding_kind, role_ref_name, risks, subject):
    """Returns the category for one (binding, subject), or None."""
    kind, name = subject.get("kind", ""), subject.get("name", "")
    cluster_wide = binding_kind == "ClusterRoleBinding"
    is_cluster_admin = role_ref_name == "cluster-admin"

    if kind in ("Group", "User") and name in _PUBLIC_GROUPS:
        # the built-in discovery/public-info roles bound to these groups carry
        # no risk tag and are normal on every cluster -- only flag real power
        if risks or is_cluster_admin:
            return "k8s_rbac_public_group_binding"
        return None
    if name.startswith("system:"):
        return None
    if kind == "ServiceAccount" and subject.get("namespace", "") in k8s_scan._SYSTEM_NAMESPACES:
        return None
    if kind == "ServiceAccount" and name == "default" and (risks or is_cluster_admin):
        return "k8s_rbac_default_service_account_bound"
    if is_cluster_admin:
        # ClusterRoleBinding -> cluster-admin is k8s_scan.py's existing finding
        return None if cluster_wide else "k8s_rbac_namespaced_cluster_admin"
    if "full_wildcard" in risks:
        return "k8s_rbac_wildcard_permissions"
    if "privilege_escalation" in risks:
        return "k8s_rbac_privilege_escalation_verbs"
    if cluster_wide and "secret_read" in risks:
        return "k8s_rbac_cluster_wide_secret_read"
    if cluster_wide and "pod_exec" in risks:
        return "k8s_rbac_cluster_wide_pod_exec"
    return None


def audit(docs):
    """Pure function over the four fetched RBAC list documents -- returns
    raw-finding dicts. Split out from scan_findings() so the whole
    decision logic is testable without any HTTP mocking."""
    cluster_roles = {_meta(r).get("name", ""): r.get("rules") or [] for r in docs["clusterroles"].get("items", [])}
    roles = {(_meta(r).get("namespace", ""), _meta(r).get("name", "")): r.get("rules") or []
             for r in docs["roles"].get("items", [])}

    findings = []
    bindings = ([("ClusterRoleBinding", b) for b in docs["clusterrolebindings"].get("items", [])] +
                [("RoleBinding", b) for b in docs["rolebindings"].get("items", [])])
    for binding_kind, b in bindings:
        meta = _meta(b)
        binding_name, binding_ns = meta.get("name", ""), meta.get("namespace", "")
        role_ref = b.get("roleRef") or {}
        ref_kind, ref_name = role_ref.get("kind", ""), role_ref.get("name", "")
        if ref_kind == "ClusterRole":
            rules = cluster_roles.get(ref_name)
        else:
            rules = roles.get((binding_ns, ref_name))
        if rules is None and ref_name != "cluster-admin":
            continue  # dangling roleRef -- grants nothing until the role exists
        risks = role_risks(rules or [])
        if ref_name == "cluster-admin":
            risks.add("full_wildcard")

        for subject in b.get("subjects") or []:
            category = _classify(binding_kind, ref_name, risks, subject)
            if not category:
                continue
            findings.append(_finding(category, binding_kind, binding_name, binding_ns,
                                     ref_kind, ref_name, risks, subject))
    return findings


def _subject_label(subject):
    ns = subject.get("namespace")
    return f"{subject.get('kind', '')}:{ns + '/' if ns else ''}{subject.get('name', '')}"


def _finding(category, binding_kind, binding_name, binding_ns, ref_kind, ref_name, risks, subject):
    subject_desc = _subject_label(subject)
    where = "cluster-wide" if binding_kind == "ClusterRoleBinding" else f"in namespace '{binding_ns}'"
    binding_desc = f"{binding_kind} '{binding_ns + '/' if binding_ns else ''}{binding_name}'"
    risk_text = "; ".join(_RISK_TEXT[t] for t in _RISK_TEXT if t in risks) or "custom permissions"
    extra = ""
    if category == "k8s_rbac_public_group_binding":
        extra = f" '{subject.get('name')}' means {_PUBLIC_GROUPS[subject.get('name')]}."
    elif category == "k8s_rbac_default_service_account_bound":
        extra = (f" Every pod in namespace '{subject.get('namespace', '')}' that does not set "
                 f"serviceAccountName runs with these rights.")
    return {
        "title": f"{subject_desc} is granted {ref_kind} '{ref_name}' {where} via {binding_desc}",
        "category": category,
        "severity_hint": _SEVERITY[category],
        "affected_asset": subject_desc,
        "endpoint": f"{binding_kind}/{binding_ns + '/' if binding_ns else ''}{binding_name}",
        "deterministic_reasoning": (
            f"Live Kubernetes RBAC audit: {binding_desc} binds {subject_desc} to {ref_kind} '{ref_name}' "
            f"{where}. That role grants: {risk_text}.{extra}"
        ),
        "remediation_recommendation": (
            "Replace this binding with a role scoped to the verbs, resources and namespaces the subject "
            "actually needs (least privilege); never bind broad system groups or the 'default' "
            "ServiceAccount to powerful roles -- create a dedicated ServiceAccount instead."
        ),
    }


def scan_findings(user_id):
    """Runs the live audit and returns a flat list of raw-finding dicts,
    same shape as k8s_scan.scan_findings()."""
    return audit(_fetch(user_id))
