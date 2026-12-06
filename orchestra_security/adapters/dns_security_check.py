# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/dns_security_check.py — passive DNS email/
domain security posture check (v18): SPF, DMARC, and CAA records.

Classified as a `runner.NETWORK_ADAPTERS`-style tool, same
`passive_recon` category and same reasoning as v17's `ct_recon.py`:
the actual outbound network call goes to a fixed, well-known public DNS
resolver (see `dns_lite.py`'s module docstring), not to the target
domain's own infrastructure, but the QUERY parameter is still the
in-scope domain, so it still goes through the existing approval +
rate-limit + `scope.validate_target()` admission-control chokepoint
(called with `recheck_dns=False` and no port/protocol, same reasoning
as `ct_recon.py` -- this adapter never actually dials the target host).

Checks performed, each producing at most one informational/
misconfiguration finding:
- **SPF** (`TXT` at the apex domain, looking for a `v=spf1` record): no
  SPF record at all is flagged as a misconfiguration (mail sent
  claiming to be from this domain cannot be authenticated by SPF at
  all); an SPF record ending in `+all` (explicitly authorizing ANY
  sender) is flagged as a stronger misconfiguration than a soft-fail
  `~all` or hard-fail `-all` policy.
- **DMARC** (`TXT` at `_dmarc.<domain>`, looking for a `v=DMARC1`
  record): no DMARC record at all is flagged; a DMARC record present
  but with `p=none` (monitor-only, takes no enforcement action on a
  failing message) is flagged as a WEAKER finding than a missing SPF
  record but still worth a reviewer's attention.
- **CAA** (`CAA` at the apex domain): no CAA record at all is flagged
  as informational (CAA is optional infrastructure-hardening, not a
  baseline expectation the way SPF/DMARC increasingly are) -- an
  absent CAA record means ANY publicly trusted CA can issue a
  certificate for this domain, not just ones the domain owner
  explicitly authorized.

HONEST LIMITATIONS:
- **DKIM is deliberately NOT checked.** Unlike SPF/DMARC/CAA, a DKIM
  public key record lives at a selector-specific name
  (`<selector>._domainkey.<domain>`) and the selector is chosen by
  whatever mail-sending service the domain uses -- there is no
  standard, discoverable location to query without already knowing
  that selector. This adapter does not guess common selectors (a list
  of common provider-default selectors) because a guessed-and-missed
  selector would produce a false "no DKIM" finding that's actually just
  "we didn't guess the right name," which is worse than not checking at
  all. A human who knows the domain's actual DKIM selector can verify
  it directly with any public DNS lookup tool.
- **A domain with SPF/DMARC/CAA records that are syntactically present
  but semantically wrong in some other way** (e.g. an SPF record with
  more than 10 DNS lookups, a malformed DMARC tag) is NOT deeply
  validated here -- this adapter checks for PRESENCE and the specific
  `all`/`p=` policy keywords described above, not full RFC compliance.
- **Relies on a single public resolver's answer** (`dns_lite.py`'s
  default, Cloudflare's 1.1.1.1) -- if that resolver's cache is stale
  relative to a very recent DNS change, this check could report
  outdated results. No local resolver/cache is bundled.
"""

import re
import time

from .. import dns_lite
from .. import scope as scope_mod
from .base import AdapterResult, BaseAdapter

VERSION = "1.0-stdlib"


class DnsSecurityCheckAdapter(BaseAdapter):
    name = "dns_security_check"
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
            # this adapter never connects to `domain` itself, only asks
            # a third-party public resolver ABOUT it.
            scope_mod.validate_target(scope_snapshot, domain, recheck_dns=False)

            stdout_lines = []
            findings = []

            spf_txts = dns_lite.query(domain, dns_lite.TYPE_TXT, timeout_s=timeout_s)
            spf_records = [t for t in spf_txts if t.lower().startswith("v=spf1")]
            stdout_lines.append(f"SPF TXT records at {domain}: {spf_records or '(none)'}")
            findings.extend(_check_spf(domain, spf_records))

            dmarc_txts = dns_lite.query(f"_dmarc.{domain}", dns_lite.TYPE_TXT, timeout_s=timeout_s)
            dmarc_records = [t for t in dmarc_txts if t.lower().startswith("v=dmarc1")]
            stdout_lines.append(f"DMARC TXT records at _dmarc.{domain}: {dmarc_records or '(none)'}")
            findings.extend(_check_dmarc(domain, dmarc_records))

            caa_records = dns_lite.query(domain, dns_lite.TYPE_CAA, timeout_s=timeout_s)
            stdout_lines.append(f"CAA records at {domain}: {caa_records or '(none)'}")
            findings.extend(_check_caa(domain, caa_records))

            return AdapterResult(
                exit_status="ok", tool_name=self.name, tool_version=self.version,
                raw_stdout="\n".join(stdout_lines).encode("utf-8"),
                normalized_findings=findings,
                started_at=started, finished_at=time.time(),
            )
        except scope_mod.ScopeViolation as e:
            return AdapterResult(exit_status="blocked", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())
        except dns_lite.DnsQueryError as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())


_ALL_QUALIFIER_RE = re.compile(r"([+\-~?]?all)\b", re.IGNORECASE)


def _check_spf(domain, spf_records):
    if not spf_records:
        return [{
            "title": f"No SPF record found for {domain}",
            "category": "dns_missing_spf",
            "affected_asset": domain,
            "endpoint": domain,
            "severity_hint": "MEDIUM",
            "deterministic_reasoning": f"No TXT record starting with 'v=spf1' was found at {domain} -- "
                                       f"mail claiming to be from this domain cannot be authenticated via SPF.",
        }]
    findings = []
    for record in spf_records:
        m = _ALL_QUALIFIER_RE.search(record)
        if m and m.group(1).lower() == "+all":
            findings.append({
                "title": f"SPF record for {domain} uses a permissive '+all' policy",
                "category": "dns_permissive_spf",
                "affected_asset": domain,
                "endpoint": domain,
                "severity_hint": "HIGH",
                "deterministic_reasoning": f"SPF record {record!r} ends in '+all', which explicitly "
                                           f"authorizes ANY server to send mail as this domain -- "
                                           f"equivalent to having no SPF protection at all.",
            })
    return findings


def _check_dmarc(domain, dmarc_records):
    if not dmarc_records:
        return [{
            "title": f"No DMARC record found for {domain}",
            "category": "dns_missing_dmarc",
            "affected_asset": domain,
            "endpoint": domain,
            "severity_hint": "MEDIUM",
            "deterministic_reasoning": f"No TXT record starting with 'v=DMARC1' was found at "
                                       f"_dmarc.{domain} -- there is no policy telling receiving mail "
                                       f"servers what to do with mail that fails SPF/DKIM alignment.",
        }]
    findings = []
    for record in dmarc_records:
        m = re.search(r"p=(\w+)", record, re.IGNORECASE)
        if m and m.group(1).lower() == "none":
            findings.append({
                "title": f"DMARC policy for {domain} is monitor-only (p=none)",
                "category": "dns_weak_dmarc_policy",
                "affected_asset": domain,
                "endpoint": domain,
                "severity_hint": "LOW",
                "deterministic_reasoning": f"DMARC record {record!r} has p=none, which only requests "
                                           f"reporting and takes no enforcement action (quarantine/reject) "
                                           f"on mail that fails alignment.",
            })
    return findings


def _check_caa(domain, caa_records):
    if not caa_records:
        return [{
            "title": f"No CAA record found for {domain}",
            "category": "dns_missing_caa",
            "affected_asset": domain,
            "endpoint": domain,
            "severity_hint": "PROVISIONAL",
            "deterministic_reasoning": f"No CAA record was found at {domain} -- without one, any "
                                       f"publicly trusted certificate authority is permitted to issue a "
                                       f"certificate for this domain, not just explicitly authorized ones.",
        }]
    return []
