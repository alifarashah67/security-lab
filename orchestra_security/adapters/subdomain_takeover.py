# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/subdomain_takeover.py — passive subdomain
takeover risk detection (v23).

Same classification and scope reasoning as v17's `ct_recon.py` and v18's
`dns_security_check.py`: this is a `runner.NETWORK_ADAPTERS`-style tool
(requires an approval, goes through `scope.validate_target()`), even
though the actual outbound query targets a fixed, well-known public DNS
resolver (`dns_lite.py`), not the subdomain's own infrastructure.
`scope.validate_target()` is called with `recheck_dns=False` and no
port/protocol -- this adapter never connects to the subdomain itself,
only asks a public resolver what its CNAME record says, exactly the
same non-invasive posture as `ct_recon.py`'s crt.sh lookup and
`dns_security_check.py`'s SPF/DMARC/CAA lookups. `check_host_allowed()`
already permits any subdomain of the assessment's `target_host`, so a
subdomain discovered by v17's `ct_recon_subdomain` findings is always
a valid target for this adapter without any extra scope configuration.

**What "detection" means here, and its real limit**: this adapter
resolves the target's CNAME record and checks whether it points at a
domain suffix associated with a third-party hosting/SaaS service known
to be exploitable via subdomain takeover WHEN the underlying resource
has been de-provisioned (the classic pattern: a CNAME to
`myapp.herokuapp.com` after that Heroku app was deleted lets anyone
create a new Heroku app with that exact name and serve content on the
victim's subdomain). This adapter has NO way to confirm the resource is
actually de-provisioned/unclaimed without making an HTTP request to the
subdomain itself or to the third-party service to check for a
"no such app"/"there isn't a GitHub Pages site here" style response —
and deliberately does not do that, staying purely passive DNS, per this
version's explicit scope. Every match this adapter reports is
therefore a **candidate requiring manual verification**, not a
confirmed takeover — the finding's own text says so, and the severity
is fixed at HIGH (not CRITICAL) specifically because it is unconfirmed.
A subdomain that resolves normally to a live, still-owned resource at
one of these same providers produces an IDENTICAL-looking CNAME match
and is a false positive from this adapter's point of view; only a
human checking the actual destination can tell the two apart.

**The fingerprint table is curated and inherently incomplete** — new
SaaS/PaaS providers vulnerable to this pattern appear continuously, and
this module tracks only a fixed, well-known subset (`_FINGERPRINTS`
below). A CNAME to an unlisted provider is not flagged, not "confirmed
safe."
"""

import time

from .. import dns_lite
from .. import scope as scope_mod
from .base import AdapterResult, BaseAdapter

VERSION = "1.0-stdlib"

# CNAME target suffix -> human-readable service name. Suffix-matched
# against the lowercased CNAME value (e.g. "myapp.herokuapp.com."
# matches the ".herokuapp.com" entry). Curated, not exhaustive -- see
# module docstring.
_FINGERPRINTS = {
    ".github.io": "GitHub Pages",
    ".herokuapp.com": "Heroku",
    ".herokudns.com": "Heroku (custom domain)",
    ".s3.amazonaws.com": "AWS S3 (static website hosting)",
    ".s3-website": "AWS S3 (static website hosting, region-suffixed)",
    ".azurewebsites.net": "Azure App Service",
    ".cloudapp.net": "Azure Cloud Service",
    ".trafficmanager.net": "Azure Traffic Manager",
    ".blob.core.windows.net": "Azure Blob Storage",
    ".fastly.net": "Fastly",
    ".pantheonsite.io": "Pantheon",
    ".wpengine.com": "WP Engine",
    ".myshopify.com": "Shopify",
    ".zendesk.com": "Zendesk",
    ".surge.sh": "Surge.sh",
    ".bitbucket.io": "Bitbucket Pages",
    ".ghost.io": "Ghost(Pro)",
    ".statuspage.io": "Statuspage",
    ".unbouncepages.com": "Unbounce",
    ".helpjuice.com": "Helpjuice",
    ".helpscoutdocs.com": "Help Scout Docs",
    ".webflow.io": "Webflow",
    ".readme.io": "ReadMe",
    ".ngrok.io": "ngrok",
}


def classify_cname(cname):
    """Returns the matched service name, or None if the CNAME doesn't
    match any entry in the curated fingerprint table."""
    c = cname.lower().rstrip(".")
    for suffix, service in _FINGERPRINTS.items():
        if c.endswith(suffix):
            return service
    return None


class SubdomainTakeoverAdapter(BaseAdapter):
    name = "subdomain_takeover_scan"
    version = VERSION
    category = "passive_recon"

    @classmethod
    def is_available(cls):
        return True  # pure stdlib (+ dns_lite), always available

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        subdomain = scope_mod.normalize_host(target)
        try:
            scope_mod.validate_target(scope_snapshot, subdomain, recheck_dns=False)

            cnames = dns_lite.query(subdomain, dns_lite.TYPE_CNAME, timeout_s=timeout_s)
            findings = []
            for cname in cnames:
                service = classify_cname(cname)
                if service:
                    findings.append({
                        "title": f"Possible subdomain takeover: {subdomain} -> {cname} ({service})",
                        "category": "subdomain_takeover_risk",
                        "affected_asset": subdomain,
                        "endpoint": subdomain,
                        "severity_hint": "HIGH",
                        "deterministic_reasoning": (
                            f"{subdomain} has a CNAME record pointing to {cname!r}, which matches "
                            f"the known DNS suffix pattern for {service}. If the {service} resource "
                            f"this CNAME points to has been de-provisioned/deleted, an attacker could "
                            f"claim it on {service} and serve content on {subdomain}. This is NOT "
                            f"independently confirmed to be an actual takeover -- a live, still-owned "
                            f"{service} resource produces an identical CNAME pattern. A human reviewer "
                            f"must manually check whether the destination resource still exists and is "
                            f"still owned by this organization before treating this as confirmed."
                        ),
                        "remediation_recommendation": (
                            f"Verify whether the {service} resource {cname!r} still exists and is "
                            f"still owned by this organization. If it has been deleted/released, "
                            f"either remove this DNS record or re-claim the resource immediately."
                        ),
                    })

            return AdapterResult(
                exit_status="ok", tool_name=self.name, tool_version=self.version,
                raw_stdout=f"{subdomain} CNAME: {cnames or '(none)'}".encode("utf-8"),
                normalized_findings=findings,
                started_at=started, finished_at=time.time(),
            )
        except scope_mod.ScopeViolation as e:
            return AdapterResult(exit_status="blocked", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())
        except dns_lite.DnsQueryError as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())
