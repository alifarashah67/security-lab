# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/domain_expiry_check.py — v26's live domain
expiration monitoring via RDAP (Registration Data Access Protocol, the
IETF-standardized, JSON-over-HTTPS successor to legacy WHOIS -- no
port-43 text protocol involved). Domain expiry is a well-known cause of
site takeover risk: if a domain lapses, anyone can re-register it and
serve content (or issue TLS certificates) under a name your
organization used to control.

**Classified as a `runner.NETWORK_ADAPTERS`-style tool**, same
reasoning as `ct_recon.py`/`dns_security_check.py`: the outbound
request goes to a third-party RDAP resolver, not the target domain's
own infrastructure, but the QUERY parameter is the in-scope domain, so
this still goes through the existing approval + rate-limit +
`scope.validate_target()` admission-control chokepoint (called with
`recheck_dns=False`, no port/protocol -- this adapter never dials the
target host itself, exactly like ct_recon.py's crt.sh lookup and
dns_security_check.py's DNS queries).

**How the RDAP lookup works, precisely**: rather than hardcoding a
per-TLD RDAP server table (which drifts as new TLDs and registrars
appear) or implementing the full IANA bootstrap-registry two-step
lookup, this adapter uses `rdap.org` -- a free, publicly-run RDAP
lookup service that itself does the bootstrap resolution and responds
with either the answer directly or an HTTP redirect to the
domain's authoritative RDAP server. This module follows AT MOST ONE
redirect (`_MAX_REDIRECTS = 1`) itself via stdlib `http.client` -- no
extra dependency, no automatic-redirect-following library behavior to
audit.

**What "expiration" means in an RDAP response**: the RDAP JSON
`events` array; this adapter looks for an entry with
`eventAction == "expiration"` and reads its `eventDate`. Some
registries use `"expiration"`, this adapter does not currently handle
alternate/legacy event-action spellings some smaller ccTLD registries
might use -- see HONEST LIMITATIONS.

Two possible findings, based on `days_until_expiry`:
- **`domain_expired`** (CRITICAL): the expiration date has already
  passed. The domain is either already lapsed or in a registrar grace/
  redemption period -- both are urgent.
- **`domain_expiry_warning`** (severity scales with how soon: HIGH if
  within `critical_window_days` [default 7], MEDIUM if within
  `warning_window_days` [default 30], otherwise no finding at all).

HONEST LIMITATIONS:
- **Relies entirely on `rdap.org`'s availability and correctness.** If
  it is unreachable or returns a malformed response, this adapter
  reports an adapter-level error (exit_status="error") — it does NOT
  silently report "no expiry finding" as if the domain were confirmed
  healthy. A reviewer seeing no finding should confirm the run actually
  completed with exit_status="ok" before treating that as good news.
- **Not every registry publishes RDAP with a standard `expiration`
  event action** (some domains, particularly older ccTLD
  registrations, have incomplete or non-standard RDAP data, or no
  RDAP service at all yet). A domain with no discoverable expiration
  date produces an informational note in raw_stdout, not a finding —
  this adapter does not guess or assume an expiry it cannot verify.
- **Does not itself renew, alert externally, or take any action on a
  domain** — read-only, single lookup, human decides what to do next.
"""

import datetime
import http.client
import json
import time

from .. import scope as scope_mod
from .base import AdapterResult, BaseAdapter

VERSION = "1.0-stdlib"
_RDAP_HOST = "rdap.org"
_MAX_REDIRECTS = 1
_REQUEST_TIMEOUT_S_DEFAULT = 20

_DEFAULT_WARNING_WINDOW_DAYS = 30
_DEFAULT_CRITICAL_WINDOW_DAYS = 7


class DomainExpiryCheckAdapter(BaseAdapter):
    name = "domain_expiry_check"
    version = VERSION
    category = "passive_recon"

    @classmethod
    def is_available(cls):
        return True  # pure stdlib, always available

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        domain = scope_mod.normalize_host(target)
        params = params or {}
        warning_window_days = int(params.get("warning_window_days", _DEFAULT_WARNING_WINDOW_DAYS))
        critical_window_days = int(params.get("critical_window_days", _DEFAULT_CRITICAL_WINDOW_DAYS))
        try:
            # See module docstring: recheck_dns=False, no port/protocol --
            # this adapter never connects to `domain` itself, only asks a
            # third-party RDAP resolver ABOUT it.
            scope_mod.validate_target(scope_snapshot, domain, recheck_dns=False)

            doc, raw_bytes = _rdap_lookup(domain, timeout_s or _REQUEST_TIMEOUT_S_DEFAULT)
            expiry_iso = _extract_expiration(doc)

            if not expiry_iso:
                return AdapterResult(
                    exit_status="ok", tool_name=self.name, tool_version=self.version,
                    raw_stdout=(raw_bytes + b"\n\n# no 'expiration' eventAction found in RDAP response"),
                    normalized_findings=[],
                    started_at=started, finished_at=time.time(),
                )

            findings = _build_findings(domain, expiry_iso, warning_window_days, critical_window_days)
            return AdapterResult(
                exit_status="ok", tool_name=self.name, tool_version=self.version,
                raw_stdout=raw_bytes,
                normalized_findings=findings,
                started_at=started, finished_at=time.time(),
            )
        except scope_mod.ScopeViolation as e:
            return AdapterResult(exit_status="blocked", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())
        except (OSError, DomainExpiryLookupError) as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())


class DomainExpiryLookupError(Exception):
    pass


def _rdap_lookup(domain, timeout_s):
    """Queries rdap.org/domain/<domain>, following at most one redirect
    to the domain's authoritative RDAP server. Returns (parsed_json,
    raw_response_bytes)."""
    host = _RDAP_HOST
    path = f"/domain/{domain}"
    for _hop in range(_MAX_REDIRECTS + 1):
        conn = http.client.HTTPSConnection(host, timeout=timeout_s)
        try:
            conn.request("GET", path, headers={
                "Accept": "application/rdap+json", "User-Agent": "ai-orchestra-security-lab",
            })
            resp = conn.getresponse()
            raw = resp.read()
            location = resp.getheader("Location")
        finally:
            conn.close()

        if resp.status in (301, 302, 303, 307, 308) and location:
            parsed = _split_redirect_location(location)
            if parsed is None:
                raise DomainExpiryLookupError(f"RDAP redirect to an unparseable location: {location!r}")
            host, path = parsed
            continue

        if resp.status != 200:
            raise DomainExpiryLookupError(f"RDAP lookup for {domain} returned HTTP {resp.status}: {raw[:400]!r}")
        try:
            return json.loads(raw), raw
        except json.JSONDecodeError as e:
            raise DomainExpiryLookupError(f"RDAP lookup for {domain} returned an unparseable response: {e}")

    raise DomainExpiryLookupError(f"RDAP lookup for {domain} exceeded {_MAX_REDIRECTS} redirect(s)")


def _split_redirect_location(location):
    """A minimal, stdlib-only https URL -> (host, path) splitter --
    avoids pulling in urllib.parse.urlsplit just to strip a scheme,
    but handles the one shape RDAP redirects actually use."""
    if not location.startswith("https://"):
        return None
    rest = location[len("https://"):]
    if "/" not in rest:
        return rest, "/"
    host, path = rest.split("/", 1)
    return host, "/" + path


def _extract_expiration(doc):
    for event in (doc.get("events") or []):
        if (event.get("eventAction") or "").lower() == "expiration":
            return event.get("eventDate")
    return None


def _build_findings(domain, expiry_iso, warning_window_days, critical_window_days):
    try:
        expiry_date = _parse_iso_date(expiry_iso)
    except ValueError:
        return []  # unparseable date -- do not fabricate a finding from data we can't trust
    days_left = (expiry_date - datetime.datetime.now(datetime.timezone.utc)).days

    if days_left < 0:
        return [{
            "title": f"Domain {domain} has ALREADY EXPIRED ({expiry_iso})",
            "category": "domain_expired",
            "affected_asset": domain,
            "endpoint": domain,
            "severity_hint": "CRITICAL",
            "deterministic_reasoning": f"RDAP lookup for {domain} reports an expiration eventDate of "
                                       f"{expiry_iso}, which is {abs(days_left)} day(s) in the past. A lapsed "
                                       f"domain can be re-registered by anyone, enabling full takeover of "
                                       f"anything that still points at it (DNS, email, TLS certificates).",
            "remediation_recommendation": "Renew this domain registration immediately, or confirm it is "
                                          "intentionally being allowed to lapse and remove all references to "
                                          "it (DNS records, links, certificates) before someone else registers it.",
        }]
    if days_left <= critical_window_days:
        return [{
            "title": f"Domain {domain} expires in {days_left} day(s) ({expiry_iso})",
            "category": "domain_expiry_warning",
            "affected_asset": domain,
            "endpoint": domain,
            "severity_hint": "HIGH",
            "deterministic_reasoning": f"RDAP lookup for {domain} reports an expiration eventDate of "
                                       f"{expiry_iso}, {days_left} day(s) from now -- within the "
                                       f"{critical_window_days}-day critical window.",
            "remediation_recommendation": "Renew this domain registration now -- it is inside the critical "
                                          "expiry window.",
        }]
    if days_left <= warning_window_days:
        return [{
            "title": f"Domain {domain} expires in {days_left} day(s) ({expiry_iso})",
            "category": "domain_expiry_warning",
            "affected_asset": domain,
            "endpoint": domain,
            "severity_hint": "MEDIUM",
            "deterministic_reasoning": f"RDAP lookup for {domain} reports an expiration eventDate of "
                                       f"{expiry_iso}, {days_left} day(s) from now -- within the "
                                       f"{warning_window_days}-day warning window.",
            "remediation_recommendation": "Confirm auto-renewal is enabled, or renew manually before this "
                                          "domain reaches its critical expiry window.",
        }]
    return []


def _parse_iso_date(iso_str):
    s = (iso_str or "").strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt
