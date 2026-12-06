# -*- coding: utf-8 -*-
"""
orchestra_security/playbooks.py — remediation playbook library (v16).

WHAT THIS DOES: a small, static, hand-curated knowledge base mapping a
finding's `category` to a standard, generic remediation write-up.
`findings.create_finding()` consults it ONLY when the caller did not
already supply a `remediation_recommendation` (an adapter's own
specific text, e.g. an SBOM vulnerability's `recommendation` field or a
Qualys row's `Solution` column, always wins -- this library is a
fallback for the common case where an adapter has nothing more specific
to say, not an override). This is still the SAME initial write
`create_finding()` already performs -- see findings.py's docstring --
not a second function claiming ownership of `remediation_recommendation`.

HONEST LIMITATION: this is GENERIC, category-level guidance, not a
finding-specific remediation plan -- it cannot know this particular
target's actual configuration, business constraints, or compensating
controls. A reviewer should always treat a playbook-sourced
recommendation as a reasonable starting point to edit/replace, not a
final answer to copy-paste into a client report unread. Matching is
two-tier, mirroring compliance.py's own honest coarse-fallback
framing: an EXACT category match first, then a PREFIX match (e.g.
`k8s_cis_1.1.1` falls back to the `k8s_cis_` entry) -- a category with
neither is left with an empty remediation_recommendation, exactly as
it would have been before this library existed, rather than a
misleading generic guess.
"""

_EXACT = {
    "http_misconfiguration": (
        "Review the flagged HTTP response header(s)/configuration against current "
        "best practice (e.g. OWASP Secure Headers Project): set Strict-Transport-Security, "
        "X-Content-Type-Options, X-Frame-Options/frame-ancestors, and a Content-Security-Policy "
        "appropriate to this application; remove or restrict any server/version-disclosure headers."
    ),
    "tls_misconfiguration": (
        "Disable deprecated protocol versions (SSLv3, TLS 1.0/1.1) and weak cipher suites; enable "
        "only TLS 1.2+ with forward-secret cipher suites. Renew any expired/soon-to-expire "
        "certificate and ensure the full chain (including intermediates) is served."
    ),
}

_PREFIX = {
    "port_": (
        "Confirm whether this open port/service is actually required from this network path. "
        "If not, disable the service or restrict access via firewall/security-group rules to only "
        "the specific hosts that need it."
    ),
    "nmap_": (
        "Review this discovered service against your intended network exposure. Close or firewall "
        "off any port/service that is not deliberately meant to be reachable from this vantage point."
    ),
    "zap_": (
        "Consult the OWASP ZAP finding's own alert reference for this rule ID and apply the "
        "framework/library-specific fix it recommends; re-scan afterward to confirm the alert clears."
    ),
    "burp_": (
        "Consult Burp Suite's own issue-type documentation for this finding and apply the "
        "framework/library-specific fix it recommends; re-scan afterward to confirm it clears."
    ),
    "nuclei_": (
        "This was flagged by a nuclei template targeting a specific known issue -- check the "
        "referenced template/CVE for the vendor's official patch or configuration fix, and apply it."
    ),
    "nessus_": (
        "Apply the vendor patch or configuration change Nessus's own plugin output recommends for "
        "this specific plugin ID, then re-scan to confirm the finding clears."
    ),
    "qualys_": (
        "Apply the vendor patch or configuration change Qualys's own QID solution text recommends, "
        "then re-scan to confirm the finding clears."
    ),
    "sbom_": (
        "Upgrade the affected component to a patched version per the vulnerability's own advisory. "
        "If no patched version exists yet, evaluate a temporary mitigation (e.g. disabling the "
        "affected code path) or an alternative component, and track this for re-scan once a fix ships."
    ),
    "secret_": (
        "If this is a real, still-active credential: rotate/revoke it immediately at its issuing "
        "service, remove it from this source entirely (including version-control history if "
        "committed), and replace it with a secrets manager or environment-variable injection. "
        "If it is a test fixture or already-rotated value, mark this finding as a false positive."
    ),
    "k8s_cis_": (
        "Apply the specific CIS Kubernetes Benchmark remediation for this control ID (see the "
        "finding's own remediation text from the scanning tool, which includes the exact "
        "kubelet/API-server flag or manifest change required), then re-run the benchmark to confirm."
    ),
}


def get_playbook(category):
    """Returns a guidance string, or None if no exact or prefix match
    exists for this category -- callers should treat None as "no
    fallback available," not an error."""
    if not category:
        return None
    c = str(category).strip().lower()
    if c in _EXACT:
        return _EXACT[c]
    for prefix, text in _PREFIX.items():
        if c.startswith(prefix):
            return text
    return None


def list_playbooks():
    """A flat reference list (category or category-prefix + guidance +
    match type) for the dashboard/API's read-only reference view --
    not used by create_finding() itself, which calls get_playbook()
    directly for a single category."""
    out = [{"category": k, "guidance": v, "match": "exact"} for k, v in _EXACT.items()]
    out += [{"category": k + "*", "guidance": v, "match": "prefix"} for k, v in _PREFIX.items()]
    out.sort(key=lambda p: p["category"])
    return out
