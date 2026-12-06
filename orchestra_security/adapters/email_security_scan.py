# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/email_security_scan.py — v28's email
security posture check: MX record presence, REAL DKIM record lookup
(completing what `dns_security_check.py`'s SPF/DMARC/CAA checks
deliberately left out), and a simple typosquat/look-alike domain
detector.

**Classified as a `runner.NETWORK_ADAPTERS`-style tool**, same
`passive_recon` category and reasoning as `dns_security_check.py`/
`ct_recon.py`: the actual outbound query goes to a fixed, well-known
public DNS resolver (`dns_lite.py`), not the target's own
infrastructure, but the QUERY parameter is the in-scope domain (and,
for the typosquat check, permutations of it), so this still goes
through the existing approval + rate-limit +
`scope.validate_target()` chokepoint (`recheck_dns=False`, no port/
protocol -- this adapter never dials the target host itself).

**Why DKIM wasn't in `dns_security_check.py` and IS here**: that
module's own docstring explains the reason precisely -- a DKIM public
key record lives at a SELECTOR-specific name
(`<selector>._domainkey.<domain>`), and the selector is chosen by
whatever mail-sending service the domain uses, with no standard,
discoverable location to query without already knowing it. This
adapter does NOT guess common provider-default selectors (same
reasoning as before: a guessed-and-missed selector produces a false
"no DKIM" finding, worse than not checking). Instead, this adapter
REQUIRES the operator to supply the selector explicitly via
`params["dkim_selector"]` — if omitted, the DKIM check is skipped
entirely (not flagged as missing), and `raw_stdout` says so explicitly
so a reviewer knows to re-run with a selector once they know it.

**MX check**: a domain with NO MX records at all is flagged as
informational (MEDIUM only if the domain is ALSO configured with SPF/
DMARC records elsewhere, indicating it's meant to send/receive mail —
this adapter does not cross-reference `dns_security_check.py`'s own
results, so it always flags at MEDIUM and lets a reviewer judge
relevance; a domain that genuinely never sends/receives mail can
reasonably dismiss this finding).

**Typosquat/look-alike domain detection**: generates a small, fixed
set of common single-edit permutations of the in-scope domain's
registrable name (character omission, adjacent-character transposition,
doubling, and a short curated list of common TLD swaps) — capped at
`_MAX_TYPOSQUAT_CANDIDATES` — and checks via a plain DNS A-record
lookup (through the SAME public resolver, not the target's own
infrastructure) whether each candidate currently resolves to
anything. A candidate that resolves is flagged as informational (a
REGISTERED look-alike domain is not proof of a phishing operation —
it could be defensively registered by the domain owner themselves,
parked, or coincidentally owned by an unrelated party — a human must
investigate before treating it as confirmed malicious).

HONEST LIMITATIONS:
- **DKIM presence-only, same posture as the SPF/DMARC checks this
  extends**: confirms a TXT record starting with `v=DKIM1` exists at
  the given selector, does not validate the key's cryptographic
  strength/algorithm or confirm the domain's actual outbound mail is
  signed with it.
- **Typosquat detection is a small, fixed permutation set, not an
  exhaustive one** — homoglyph/Unicode look-alikes (e.g. Cyrillic
  characters resembling Latin ones) and every possible TLD are NOT
  covered; a clean result means "none of this adapter's limited
  candidate set resolves," not "no look-alike domain exists anywhere."
- **A resolving candidate is a LEAD, not a confirmed threat** — see
  above.
"""

import time

from .. import dns_lite
from .. import scope as scope_mod
from .base import AdapterResult, BaseAdapter

VERSION = "1.0-stdlib"
_MAX_TYPOSQUAT_CANDIDATES = 15
_COMMON_TLD_SWAPS = ["net", "org", "co", "info"]


class EmailSecurityScanAdapter(BaseAdapter):
    name = "email_security_scan"
    version = VERSION
    category = "passive_recon"

    @classmethod
    def is_available(cls):
        return True  # pure stdlib, always available

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        domain = scope_mod.normalize_host(target)
        params = params or {}
        dkim_selector = (params.get("dkim_selector") or "").strip()
        try:
            # See module docstring: recheck_dns=False, no port/protocol --
            # this adapter never connects to `domain` itself, only asks a
            # third-party public resolver ABOUT it and its permutations.
            scope_mod.validate_target(scope_snapshot, domain, recheck_dns=False)

            stdout_lines = []
            findings = []

            mx_records = dns_lite.query(domain, dns_lite.TYPE_MX, timeout_s=timeout_s)
            stdout_lines.append(f"MX records at {domain}: {mx_records or '(none)'}")
            findings.extend(_check_mx(domain, mx_records))

            if dkim_selector:
                dkim_name = f"{dkim_selector}._domainkey.{domain}"
                dkim_txts = dns_lite.query(dkim_name, dns_lite.TYPE_TXT, timeout_s=timeout_s)
                dkim_records = [t for t in dkim_txts if t.lower().startswith("v=dkim1")]
                stdout_lines.append(f"DKIM TXT records at {dkim_name}: {dkim_records or '(none)'}")
                findings.extend(_check_dkim(domain, dkim_selector, dkim_records))
            else:
                stdout_lines.append(
                    "DKIM check skipped -- no dkim_selector parameter provided (see module docstring: "
                    "the selector cannot be guessed, an operator must supply the known one)"
                )

            candidates = _typosquat_candidates(domain)
            registered = []
            for candidate in candidates:
                a_records = dns_lite.query(candidate, dns_lite.TYPE_A, timeout_s=timeout_s)
                if a_records:
                    registered.append(candidate)
            stdout_lines.append(f"Typosquat candidates checked: {candidates}")
            stdout_lines.append(f"Registered look-alike domains found: {registered or '(none)'}")
            findings.extend(_check_typosquat(domain, registered))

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


def _check_mx(domain, mx_records):
    if mx_records:
        return []
    return [{
        "title": f"No MX records found for {domain}",
        "category": "email_no_mx_records",
        "affected_asset": domain,
        "endpoint": domain,
        "severity_hint": "MEDIUM",
        "deterministic_reasoning": f"No MX record was found at {domain} -- if this domain is expected to "
                                   f"send or receive email, mail delivery will fail entirely. If this "
                                   f"domain never sends/receives mail, this finding can be dismissed.",
    }]


def _check_dkim(domain, selector, dkim_records):
    if dkim_records:
        return []
    return [{
        "title": f"No DKIM record found for {domain} at selector {selector!r}",
        "category": "email_missing_dkim",
        "affected_asset": domain,
        "endpoint": f"{selector}._domainkey.{domain}",
        "severity_hint": "MEDIUM",
        "deterministic_reasoning": f"No TXT record starting with 'v=DKIM1' was found at "
                                   f"{selector}._domainkey.{domain} -- mail sent using this selector "
                                   f"cannot be DKIM-authenticated by receiving mail servers. Note: this "
                                   f"only checks the ONE selector provided -- a different, unconfirmed "
                                   f"selector may still be in active use.",
    }]


def _typosquat_candidates(domain):
    parts = domain.split(".", 1)
    if len(parts) != 2:
        return []
    name, tld = parts
    candidates = set()

    # character omission
    for i in range(len(name)):
        candidates.add(name[:i] + name[i + 1:] + "." + tld)
    # adjacent-character transposition
    for i in range(len(name) - 1):
        swapped = name[:i] + name[i + 1] + name[i] + name[i + 2:]
        candidates.add(swapped + "." + tld)
    # character doubling
    for i in range(len(name)):
        candidates.add(name[:i] + name[i] + name[i:] + "." + tld)
    # common TLD swaps
    for other_tld in _COMMON_TLD_SWAPS:
        if other_tld != tld:
            candidates.add(name + "." + other_tld)

    candidates.discard(domain)
    return sorted(candidates)[:_MAX_TYPOSQUAT_CANDIDATES]


def _check_typosquat(domain, registered):
    return [{
        "title": f"Registered look-alike domain found: {candidate} (possible typosquat of {domain})",
        "category": "email_typosquat_domain_registered",
        "affected_asset": candidate,
        "endpoint": candidate,
        "severity_hint": "MEDIUM",
        "deterministic_reasoning": f"{candidate} is a common single-edit permutation of {domain} and "
                                   f"currently resolves to an A record -- this is a LEAD requiring human "
                                   f"investigation, not confirmation of a phishing operation (see module "
                                   f"docstring for why).",
    } for candidate in registered]
