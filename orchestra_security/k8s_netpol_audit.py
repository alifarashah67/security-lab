# -*- coding: utf-8 -*-
"""
orchestra_security/k8s_netpol_audit.py — v35's live Kubernetes
NetworkPolicy audit: are the policies that exist actually restrictive?

**Relationship to the other Kubernetes modules**: k8s_scan.py (v24) already
reports a namespace with NO NetworkPolicy at all
(`k8s_live_namespace_missing_network_policy`) — this module does not repeat
that finding (it only counts those namespaces in its summary). k8s_rbac_audit.py
(v33) is about API permissions, not network traffic. This module answers the
next question: in namespaces that DO have policies, is traffic still
effectively default-allow?

Kubernetes semantics this relies on: a pod is isolated for ingress (or
egress) only once at least one policy with that policyType selects it;
an unselected pod accepts all traffic. Findings, per namespace:

- `k8s_netpol_uncovered_pods` (MEDIUM) — running pods that no Ingress policy
  selects, so they accept traffic from anywhere in the cluster, even though
  the namespace has policies (it looks protected, it isn't). Pods with
  hostNetwork are skipped (policies don't apply to them).
- `k8s_netpol_no_default_deny` (LOW) — every current pod happens to be
  covered, but no Ingress policy selects ALL pods (`podSelector: {}`), so the
  next pod with new labels starts wide open. (A `{}` policy whose rules are
  themselves too open is reported by the rule checks below instead.)
- `k8s_netpol_allow_all_ingress` (HIGH if the policy selects every pod in the
  namespace, else MEDIUM) — an ingress rule that is `{}` or has no `from`:
  any source, cluster-wide, is allowed — the policy is default-allow in
  disguise.
- `k8s_netpol_internet_cidr` (HIGH) — an ingress `ipBlock` of 0.0.0.0/0 or
  ::/0 (minus no exceptions): reachable from anywhere the network routes.
- `k8s_netpol_open_to_all_namespaces` (MEDIUM) — an ingress peer with
  `namespaceSelector: {}` and no podSelector: every pod in every namespace.
- `k8s_netpol_allow_all_egress` (LOW) — an Egress policy with a `{}` rule or
  no `to`: egress filtering is declared but allows everything (exfiltration
  path stays open).

Label matching implements `matchLabels` and `matchExpressions`
(In/NotIn/Exists/DoesNotExist) exactly as the API defines them.

**Reuses k8s_scan.py's API server, token and TLS setting** (no new
credential). Needs list on networkpolicies, pods and namespaces — the built-in
`view` ClusterRole covers all three. Read-only: three GETs.

**What this does NOT do** (honesty, not a roadmap): cannot tell whether the
cluster's CNI actually ENFORCES NetworkPolicy (some don't, and then every
policy is decorative — check your CNI); does not evaluate CNI-specific
policy kinds (Calico GlobalNetworkPolicy, Cilium policies) or AdminNetworkPolicy;
does not check ports or named-port resolution; skips kube-system/kube-public/
kube-node-lease (same exclusion k8s_scan.py uses); single page per list call.
"""

from . import k8s_scan

_INTERNET = {"0.0.0.0/0", "::/0"}


class K8sNetpolAuditError(Exception):
    pass


# ── label selectors ──────────────────────────────────────────────────────

def selector_matches(selector, labels):
    """Kubernetes LabelSelector semantics. An empty selector ({}) matches
    everything; a missing selector (None) matches nothing."""
    if selector is None:
        return False
    labels = labels or {}
    for k, v in (selector.get("matchLabels") or {}).items():
        if labels.get(k) != v:
            return False
    for expr in selector.get("matchExpressions") or []:
        key, op, values = expr.get("key"), expr.get("operator"), expr.get("values") or []
        if op == "In" and labels.get(key) not in values:
            return False
        if op == "NotIn" and key in labels and labels[key] in values:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
    return True


def _is_empty_selector(sel):
    return sel is not None and not sel.get("matchLabels") and not sel.get("matchExpressions")


def _policy_types(spec):
    types = spec.get("policyTypes")
    if types:
        return set(types)
    # API default: Ingress always; Egress only if egress rules are present
    return {"Ingress"} | ({"Egress"} if spec.get("egress") else set())


# ── analysis ─────────────────────────────────────────────────────────────

def _f(category, severity, ns, asset, title, reasoning, remediation):
    return {"title": title, "category": category, "severity_hint": severity, "affected_asset": asset,
            "endpoint": f"namespace/{ns}", "deterministic_reasoning": reasoning,
            "remediation_recommendation": remediation}


def audit(namespaces_doc, policies_doc, pods_doc):
    """Pure function over the three list documents. Returns (findings, summary)."""
    namespaces = sorted({(n.get("metadata") or {}).get("name", "") for n in namespaces_doc.get("items", [])}
                        - {""} - k8s_scan._SYSTEM_NAMESPACES)
    pols_by_ns, pods_by_ns = {}, {}
    for p in policies_doc.get("items", []):
        pols_by_ns.setdefault((p.get("metadata") or {}).get("namespace", ""), []).append(p)
    for p in pods_doc.get("items", []):
        spec, status = p.get("spec") or {}, p.get("status") or {}
        if spec.get("hostNetwork") or status.get("phase") in ("Succeeded", "Failed"):
            continue
        pods_by_ns.setdefault((p.get("metadata") or {}).get("namespace", ""), []).append(p)

    findings = []
    without_policy = []
    for ns in namespaces:
        pols = pols_by_ns.get(ns, [])
        if not pols:
            without_policy.append(ns)   # reported by k8s_scan.py -- not repeated here
            continue
        ingress_pols = [p for p in pols if "Ingress" in _policy_types(p.get("spec") or {})]
        # an Ingress policy selecting EVERY pod ({}) also isolates pods deployed later; whether
        # its rules are too open is judged separately (allow_all_ingress / internet_cidr / ...)
        covers_all_pods = any(_is_empty_selector((p.get("spec") or {}).get("podSelector")) for p in ingress_pols)
        uncovered = [((pod.get("metadata") or {}).get("name", "")) for pod in pods_by_ns.get(ns, [])
                     if not any(selector_matches((p.get("spec") or {}).get("podSelector"),
                                                 (pod.get("metadata") or {}).get("labels"))
                                for p in ingress_pols)]
        if uncovered:
            findings.append(_f(
                "k8s_netpol_uncovered_pods", "MEDIUM", ns, f"namespace/{ns}",
                f"{len(uncovered)} pod(s) in namespace '{ns}' are not selected by any ingress NetworkPolicy",
                f"Namespace '{ns}' has {len(pols)} NetworkPolicy object(s), but no Ingress policy selects "
                f"{', '.join(uncovered[:8])}{' …' if len(uncovered) > 8 else ''}. An unselected pod accepts "
                f"traffic from every pod in the cluster — the namespace looks protected but these pods are not.",
                "Add a default-deny policy (podSelector: {}, policyTypes: [Ingress], no rules) and then "
                "explicit allow policies for the traffic each workload needs."))
        elif not covers_all_pods:
            findings.append(_f(
                "k8s_netpol_no_default_deny", "LOW", ns, f"namespace/{ns}",
                f"Namespace '{ns}' has no default-deny ingress NetworkPolicy",
                "Every running pod is currently selected by some ingress policy, but there is no "
                "podSelector: {} default-deny. The next pod deployed with different labels will accept "
                "traffic from the whole cluster.",
                "Add a default-deny ingress policy for the namespace."))

        for p in pols:
            name = (p.get("metadata") or {}).get("name", "")
            spec = p.get("spec") or {}
            whole_ns = _is_empty_selector(spec.get("podSelector"))
            types = _policy_types(spec)
            pol_asset = f"networkpolicy/{ns}/{name}"
            if "Ingress" in types:
                for rule in spec.get("ingress") or []:
                    peers = rule.get("from")
                    if not peers:
                        findings.append(_f(
                            "k8s_netpol_allow_all_ingress", "HIGH" if whole_ns else "MEDIUM", ns, pol_asset,
                            f"NetworkPolicy '{name}' in '{ns}' allows ingress from any source",
                            f"An ingress rule with no 'from' matches every source in the cluster (and outside "
                            f"it){', for every pod in the namespace' if whole_ns else ''}: this policy is "
                            f"default-allow in disguise.",
                            "List the specific pods/namespaces (podSelector/namespaceSelector) that need access."))
                        continue
                    for peer in peers:
                        cidr = (peer.get("ipBlock") or {}).get("cidr")
                        if cidr in _INTERNET and not (peer.get("ipBlock") or {}).get("except"):
                            findings.append(_f(
                                "k8s_netpol_internet_cidr", "HIGH", ns, pol_asset,
                                f"NetworkPolicy '{name}' in '{ns}' allows ingress from {cidr}",
                                f"An ipBlock of {cidr} admits traffic from any address the network can route "
                                f"to these pods{' (every pod in the namespace)' if whole_ns else ''}.",
                                "Restrict the ipBlock to the ranges that really need access (e.g. the load "
                                "balancer's subnet)."))
                        elif (_is_empty_selector(peer.get("namespaceSelector"))
                              and peer.get("podSelector") is None):
                            findings.append(_f(
                                "k8s_netpol_open_to_all_namespaces", "MEDIUM", ns, pol_asset,
                                f"NetworkPolicy '{name}' in '{ns}' allows ingress from every namespace",
                                "A peer with namespaceSelector: {} and no podSelector admits every pod in "
                                "every namespace of the cluster.",
                                "Select the specific namespaces (by label) and pods that need access."))
            if "Egress" in types and any(not r.get("to") for r in spec.get("egress") or []):
                findings.append(_f(
                    "k8s_netpol_allow_all_egress", "LOW", ns, pol_asset,
                    f"NetworkPolicy '{name}' in '{ns}' declares egress filtering but allows all egress",
                    "An egress rule with no 'to' allows connections to any destination, so the pods it "
                    "selects can still reach the internet or any internal service (an exfiltration path).",
                    "Allow only the destinations the workload needs (DNS, its databases, specific APIs)."))
    summary = {"namespaces_checked": len(namespaces), "namespaces_without_policy": without_policy,
               "namespaces_without_policy_note": "reported by the Kubernetes cluster scan, not repeated here",
               "policies": sum(len(v) for v in pols_by_ns.values())}
    return findings, summary


def scan_findings(user_id):
    api_server, token, insecure = k8s_scan._credentials(user_id)
    get = lambda path: k8s_scan._signed_get(api_server, path, token, insecure)
    return audit(get("/api/v1/namespaces"), get("/apis/networking.k8s.io/v1/networkpolicies"),
                 get("/api/v1/pods"))
