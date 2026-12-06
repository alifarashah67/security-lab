# -*- coding: utf-8 -*-
"""
orchestra_security/lookalike_domain_monitor.py — v33's live phishing /
look-alike domain monitoring: for each configured BRAND domain, generates
look-alike permutations, finds which ones are actually live (DNS), and
asks RDAP WHEN each was registered, so a domain registered last week
that already has mail servers stands out from one a squatter has held
for a decade.

**Relationship to adapters/email_security_scan.py (v28)**: that
adapter's typosquat check runs against one assessment's scope target,
generates a small fixed set (≤15) of single-edit permutations
(omission/transposition/doubling/4 TLD swaps) and reports any that
resolve to an A record — with no notion of WHEN it was registered. This
module goes further in four ways: (1) broader permutation techniques —
homoglyphs (`o`→`0`, `l`→`1`, `m`→`rn`, …), phishing affixes
(`-login`, `-secure`, `-verify`, …) and a wider TLD list, in addition to
the same single-edit techniques; (2) a candidate counts as live if it has
an A OR an MX record (a mail-only phishing domain has no website);
(3) an RDAP registration-date lookup for every live candidate, which is
what makes "newly registered" (the classic phishing-campaign signal)
distinguishable from long-standing third-party registrations; (4) it is
brand-configured monitoring (per-user settings, re-run any time) rather
than a per-assessment scope-target adapter, with an `owned_domains`
allowlist so the brand's own defensive registrations are never reported.

**Outbound calls, all passive**: DNS A/MX queries go to a public
recursive resolver via dns_lite.py (never to the candidate domain's own
nameservers), and RDAP lookups go to rdap.org via
adapters/domain_expiry_check.py's existing `_rdap_lookup()` (one
redirect max, reused as-is). Nothing is ever sent TO a candidate domain
— no HTTP fetch, no port probe — same passive posture as
email_security_scan.py. DNS lookups run on a small thread pool so a
~50-candidate domain completes in seconds, not minutes.

**Findings**: `lookalike_domain_newly_registered` (registered within
`newly_registered_window_days`, default 30 — HIGH if it has MX records,
i.e. can send/receive mail, MEDIUM otherwise) and
`lookalike_domain_registered` (LOW — live, but registered earlier, or
RDAP gave no registration date). Every finding is a LEAD requiring human
investigation — a look-alike domain can be a legitimate unrelated
business — never a confirmed phishing operation.

**What this does NOT do** (honesty, not a roadmap): does not use
certificate-transparency or newly-registered-domain commercial feeds, so
it only finds look-alikes that this module's own permutation techniques
generate (an attacker's creative spelling outside them is missed);
caps candidates per brand domain (`MAX_CANDIDATES_PER_DOMAIN`) and RDAP
lookups per run (`MAX_RDAP_LOOKUPS`) to stay polite to public services;
a registered domain with NO A and NO MX record (parked with no DNS) is
not detected; does not handle internationalized (IDN/punycode) homoglyphs
— ASCII look-alikes only; does not take down, block, or report anything
externally.
"""

import datetime
import http.client
import re
from concurrent.futures import ThreadPoolExecutor

from . import dns_lite, storage
from .adapters import domain_expiry_check

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "lookalike_domain_monitor"

MAX_BRAND_DOMAINS = 5
MAX_CANDIDATES_PER_DOMAIN = 60
MAX_RDAP_LOOKUPS = 25
DEFAULT_WINDOW_DAYS = 30
_DNS_TIMEOUT_S = 3
_RDAP_TIMEOUT_S = 15
_DNS_WORKERS = 8

_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_HOMOGLYPHS = {"o": ["0"], "l": ["1", "i"], "i": ["1", "l"], "e": ["3"], "a": ["4"], "s": ["5"],
               "m": ["rn"], "w": ["vv"], "rn": ["m"], "vv": ["w"], "g": ["q"], "q": ["g"]}
_AFFIXES = ["{n}-login", "{n}-secure", "{n}-verify", "{n}-account", "{n}-support", "{n}-help",
            "{n}login", "my{n}", "login-{n}", "secure-{n}"]
_TLDS = ["com", "net", "org", "co", "io", "info", "app", "online", "site", "xyz", "shop", "biz"]


class LookalikeDomainError(Exception):
    pass


# ── settings ───────────────────────────────────────────────────────────

def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def get_settings(user_id):
    s = _load(user_id)
    return {
        "brand_domains": list(s.get("brand_domains") or []),
        "owned_domains": list(s.get("owned_domains") or []),
        "newly_registered_window_days": int(s.get("newly_registered_window_days") or DEFAULT_WINDOW_DAYS),
    }


def _clean_domains(values, field):
    if isinstance(values, str):
        values = re.split(r"[\s,]+", values)
    out = []
    for v in values or []:
        d = (v or "").strip().lower().rstrip(".")
        if not d:
            continue
        if not _DOMAIN_RE.match(d):
            raise LookalikeDomainError(f"{field}: {v!r} is not a valid domain name")
        if d not in out:
            out.append(d)
    return out


def set_settings(user_id, brand_domains=None, owned_domains=None, newly_registered_window_days=None):
    s = _load(user_id)
    if brand_domains is not None:
        cleaned = _clean_domains(brand_domains, "brand_domains")
        if len(cleaned) > MAX_BRAND_DOMAINS:
            raise LookalikeDomainError(f"at most {MAX_BRAND_DOMAINS} brand domains are supported")
        s["brand_domains"] = cleaned
    if owned_domains is not None:
        s["owned_domains"] = _clean_domains(owned_domains, "owned_domains")
    if newly_registered_window_days is not None:
        try:
            days = int(newly_registered_window_days)
        except (TypeError, ValueError):
            raise LookalikeDomainError("newly_registered_window_days must be an integer")
        if not 1 <= days <= 365:
            raise LookalikeDomainError("newly_registered_window_days must be between 1 and 365")
        s["newly_registered_window_days"] = days
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, s)
    return get_settings(user_id)


# ── candidate generation ────────────────────────────────────────────────

def generate_candidates(domain):
    """Returns an ordered list of (candidate, technique) pairs, most
    phishing-typical techniques first, capped at MAX_CANDIDATES_PER_DOMAIN."""
    name, _, tld = domain.partition(".")
    if not name or not tld:
        return []
    raw = []
    for i in range(len(name)):
        for src, subs in _HOMOGLYPHS.items():
            if name.startswith(src, i):
                for sub in subs:
                    raw.append((name[:i] + sub + name[i + len(src):] + "." + tld, "homoglyph"))
    for other in _TLDS:
        if other != tld:
            raw.append((f"{name}.{other}", "tld_swap"))
    for pattern in _AFFIXES:
        raw.append((pattern.format(n=name) + "." + tld, "phishing_affix"))
    for i in range(len(name)):
        raw.append((name[:i] + name[i + 1:] + "." + tld, "omission"))
    for i in range(len(name) - 1):
        raw.append((name[:i] + name[i + 1] + name[i] + name[i + 2:] + "." + tld, "transposition"))
    for i in range(len(name)):
        raw.append((name[:i] + name[i] + name[i:] + "." + tld, "doubling"))

    seen, out = {domain}, []
    for candidate, technique in raw:
        label = candidate.partition(".")[0]
        if candidate in seen or not _LABEL_RE.match(label):
            continue
        seen.add(candidate)
        out.append((candidate, technique))
        if len(out) >= MAX_CANDIDATES_PER_DOMAIN:
            break
    return out


# ── live checks ─────────────────────────────────────────────────────────

def _dns_check(candidate):
    """Returns (candidate, a_records, mx_records, error_or_None)."""
    try:
        a = dns_lite.query(candidate, dns_lite.TYPE_A, timeout_s=_DNS_TIMEOUT_S)
        mx = dns_lite.query(candidate, dns_lite.TYPE_MX, timeout_s=_DNS_TIMEOUT_S)
        return candidate, a, mx, None
    except dns_lite.DnsQueryError as e:
        return candidate, [], [], str(e)


def _registration_date(candidate):
    """Returns an aware datetime, or None if RDAP has no usable answer."""
    try:
        doc, _raw = domain_expiry_check._rdap_lookup(candidate, _RDAP_TIMEOUT_S)
    except (domain_expiry_check.DomainExpiryLookupError, OSError, http.client.HTTPException):
        return None
    for event in doc.get("events") or []:
        if (event.get("eventAction") or "").lower() == "registration":
            try:
                return domain_expiry_check._parse_iso_date(event.get("eventDate"))
            except (ValueError, TypeError):
                return None
    return None


def _finding(brand, candidate, technique, a, mx, registered_at, window_days, now):
    age_days = (now - registered_at).days if registered_at else None
    dns_desc = f"A: {', '.join(a) or 'none'}; MX: {', '.join(mx) or 'none'}"
    if age_days is not None and age_days <= window_days:
        category = "lookalike_domain_newly_registered"
        severity = "HIGH" if mx else "MEDIUM"
        title = f"Look-alike of {brand} registered {age_days} day(s) ago: {candidate}"
    else:
        category = "lookalike_domain_registered"
        severity = "LOW"
        when = f"registered {registered_at.date().isoformat()}" if registered_at else "registration date unknown"
        title = f"Live look-alike of {brand}: {candidate} ({when})"
    reg_desc = (f"RDAP registration date {registered_at.isoformat()} ({age_days} day(s) ago)"
                if registered_at else "no RDAP registration date available")
    return {
        "title": title, "category": category, "severity_hint": severity,
        "affected_asset": candidate, "endpoint": candidate,
        "deterministic_reasoning": (
            f"{candidate} is a '{technique}' permutation of the monitored brand domain {brand} and is live "
            f"in DNS ({dns_desc}); {reg_desc}."
            + (" It has MX records, so it can send and receive email -- the typical setup for a phishing "
               "campaign." if mx else "")
            + " This is a LEAD requiring human investigation (it may be an unrelated legitimate business), "
              "not confirmation of phishing."
        ),
        "remediation_recommendation": (
            "Check the site and WHOIS/RDAP owner; if malicious, report it to the registrar's abuse contact "
            "and your email security provider (block the domain), and warn staff/customers. If it is yours, "
            "add it to owned_domains."
        ),
    }


def scan_findings(user_id):
    """Runs the monitor for every configured brand domain. Returns
    (raw_findings, summary)."""
    settings = get_settings(user_id)
    brands = settings["brand_domains"]
    if not brands:
        raise LookalikeDomainError("no brand domains configured -- set at least one first")
    owned = set(settings["owned_domains"]) | set(brands)
    window = settings["newly_registered_window_days"]

    candidates = []  # (brand, candidate, technique)
    seen = set()
    for brand in brands:
        for candidate, technique in generate_candidates(brand):
            if candidate not in owned and candidate not in seen:
                seen.add(candidate)
                candidates.append((brand, candidate, technique))

    with ThreadPoolExecutor(max_workers=_DNS_WORKERS) as pool:
        dns_results = {c: (a, mx, err) for c, a, mx, err in pool.map(_dns_check, [c for _, c, _ in candidates])}
    errors = sum(1 for _, _, err in dns_results.values() if err)
    if candidates and errors == len(candidates):
        raise LookalikeDomainError(
            f"every DNS lookup failed (first error: {next(iter(dns_results.values()))[2]}) -- "
            f"is outbound UDP port 53 to the public resolver blocked?"
        )

    live = [(b, c, t) for b, c, t in candidates if dns_results[c][0] or dns_results[c][1]]
    now = datetime.datetime.now(datetime.timezone.utc)
    findings = []
    for idx, (brand, candidate, technique) in enumerate(live):
        registered_at = _registration_date(candidate) if idx < MAX_RDAP_LOOKUPS else None
        a, mx, _err = dns_results[candidate]
        findings.append(_finding(brand, candidate, technique, a, mx, registered_at, window, now))

    summary = {
        "brand_domains": brands, "candidates_checked": len(candidates), "live_candidates": len(live),
        "dns_errors": errors, "rdap_lookups": min(len(live), MAX_RDAP_LOOKUPS),
        "rdap_truncated": len(live) > MAX_RDAP_LOOKUPS, "newly_registered_window_days": window,
    }
    return findings, summary
