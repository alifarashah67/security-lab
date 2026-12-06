# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/ct_recon.py — passive subdomain discovery
via Certificate Transparency logs (v17).

Queries crt.sh (a free, publicly-operated Certificate Transparency log
search service) for every certificate ever logged that covers the
in-scope target domain, and extracts the distinct subdomain names found
in those certificates' Subject Alternative Names. This is PASSIVE
reconnaissance in the strictest sense: no connection of any kind is ever
made to the target itself or to any discovered subdomain -- the only
network call this adapter makes is a read-only GET to crt.sh.

Classified as a NETWORK_ADAPTERS-style tool in runner.py (see that
module's NETWORK_ADAPTERS set) even though the actual outbound HTTP
request targets crt.sh, a third party, not the assessment's own target.
The reasoning: the QUERY parameter IS the target domain, so this
adapter still needs the existing approval + rate-limit +
scope.validate_target() admission-control chokepoint applied to that
domain before running an OSINT lookup ABOUT it -- an operator who
hasn't approved reconnaissance against a domain shouldn't have this
tool silently enumerate its subdomains either. scope.validate_target()
is called with recheck_dns=False and no port/protocol, since this
adapter never actually connects to the target host -- only the
host-allowlist/exclusion/time-window checks are meaningful here, not a
live DNS/IP check for a host this adapter never dials.

Every discovered subdomain becomes its own INFORMATIONAL finding
(category="ct_recon_subdomain", severity_hint="PROVISIONAL") so a human
reviewer sees new attack surface to consider explicitly adding to scope
-- this adapter never expands scope on its own, it only surfaces
candidates.

HONEST LIMITATIONS:
- crt.sh's dataset is exactly as complete as public CT logs are: a
  subdomain with a certificate that predates CT-log requirements, or
  one using a wildcard cert with no per-name SAN entry, will not appear
  here. This is a discovery aid, not an exhaustive enumeration.
- crt.sh has no formal SLA and occasionally rate-limits or times out
  under load; a failure here is reported as an adapter error (exit
  status "error"), same as any other adapter's live-network failure --
  it does not crash the caller or the assessment.
- Results are capped at MAX_SUBDOMAINS_PER_RUN to bound how many
  findings a single run can create.
"""

import http.client
import json
import time

from .. import scope as scope_mod
from .base import AdapterResult, BaseAdapter

VERSION = "1.0-stdlib"
MAX_SUBDOMAINS_PER_RUN = 200


class CtReconAdapter(BaseAdapter):
    name = "ct_recon"
    version = VERSION
    category = "passive_recon"

    @classmethod
    def is_available(cls):
        return True  # pure stdlib, always available

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        domain = scope_mod.normalize_host(target)
        try:
            # See module docstring: recheck_dns=False, no port/protocol --
            # this adapter never connects to `domain` itself, only queries
            # a third party ABOUT it.
            scope_mod.validate_target(scope_snapshot, domain, recheck_dns=False)

            conn = http.client.HTTPSConnection("crt.sh", timeout=timeout_s)
            try:
                path = f"/?q=%25.{domain}&output=json"
                conn.request("GET", path, headers={"User-Agent": "ai-orchestra-security-lab"})
                resp = conn.getresponse()
                raw = resp.read()
            finally:
                conn.close()

            if resp.status != 200:
                return AdapterResult(
                    exit_status="error", tool_name=self.name, tool_version=self.version,
                    error_message=f"crt.sh returned HTTP {resp.status}",
                    started_at=started, finished_at=time.time(),
                )
            try:
                rows = json.loads(raw) if raw.strip() else []
            except json.JSONDecodeError:
                return AdapterResult(
                    exit_status="error", tool_name=self.name, tool_version=self.version,
                    error_message="crt.sh returned an unparseable response",
                    started_at=started, finished_at=time.time(),
                )

            subdomains = _extract_subdomains(rows, domain)
            result = AdapterResult(
                exit_status="ok", tool_name=self.name, tool_version=self.version,
                raw_stdout=json.dumps(sorted(subdomains), indent=2).encode("utf-8"),
                started_at=started, finished_at=time.time(),
            )
            result.normalized_findings = [
                {
                    "title": f"Subdomain discovered via Certificate Transparency: {sub}",
                    "category": "ct_recon_subdomain",
                    "affected_asset": sub,
                    "endpoint": sub,
                    "severity_hint": "PROVISIONAL",
                    "deterministic_reasoning": f"{sub} appears in the Subject Alternative Names of a "
                                               f"certificate logged in Certificate Transparency for {domain}, "
                                               f"found via a crt.sh lookup. Not independently verified as "
                                               f"live/reachable -- purely a passive DNS-name observation.",
                }
                for sub in sorted(subdomains)[:MAX_SUBDOMAINS_PER_RUN]
            ]
            return result
        except scope_mod.ScopeViolation as e:
            return AdapterResult(exit_status="blocked", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())
        except OSError as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())


def _extract_subdomains(rows, domain):
    """crt.sh's name_value field can contain multiple newline-separated
    names per certificate row (one per SAN entry). Only names that are
    the domain itself or a strict subdomain of it are kept -- crt.sh's
    wildcard search can occasionally surface unrelated names."""
    domain = domain.lower().lstrip(".")
    found = set()
    for row in rows:
        raw_names = (row.get("name_value") or "")
        for name in raw_names.split("\n"):
            name = name.strip().lower().lstrip("*.")
            if not name:
                continue
            if name == domain or name.endswith("." + domain):
                found.add(name)
    return found
