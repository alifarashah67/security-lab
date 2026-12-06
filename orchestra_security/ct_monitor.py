# -*- coding: utf-8 -*-
"""
orchestra_security/ct_monitor.py — v35's live Certificate Transparency
MONITORING: watches public CT logs for newly issued certificates on the
organisation's domains and flags the ones that point at shadow IT —
subdomains nobody declared — or that came from a CA the organisation does
not use.

**Relationship to adapters/ct_recon.py (v17)**: that adapter is one-shot
recon for an assessment's scope target — it lists every subdomain crt.sh
has ever seen, with no memory between runs, no notion of "expected", and no
look at who issued what. This module is monitoring: per configured domain
it remembers which certificate entries it has already seen, so each run
reports only what is NEW since the last run (within `lookback_days`), and
judges each new certificate against two lists the operator maintains:

- `expected_subdomains` — shell-style patterns for the subdomains that are
  supposed to exist (`www`, `api`, `*.staging`, `mail*`). A new certificate
  naming anything else is `ct_monitor_unexpected_subdomain` (MEDIUM): a lead
  for shadow IT — a team spinning up an unreviewed service — or for a
  takeover. One finding per unexpected name, listing every new certificate.
- `expected_issuers` — substrings of the CAs the organisation actually uses
  (`Let's Encrypt`, `DigiCert`). When this list is set, a new certificate
  from any other CA is `ct_monitor_unexpected_issuer` (HIGH): the classic
  signal of mis-issuance or of someone obtaining a certificate for your name
  outside your process. Empty list = issuer check off.

The very first run on a domain records everything currently logged as the
baseline and still evaluates the certificates inside the lookback window, so
a recent unexpected issuance is not silently absorbed into the baseline.

**Source**: crt.sh (`/?q=%.<domain>&output=json&exclude=expired`), the same
free public CT search ct_recon.py uses — read-only GET, nothing is sent to
the organisation's own hosts. Remembered state is only crt.sh entry ids
(capped per domain), stored with the user's settings.

**What this does NOT do** (honesty, not a roadmap): crt.sh can be slow or
rate-limit large domains, and answers 404 when its database query times out
— fetches are retried twice, and a failure is reported per domain, never as
"nothing new"; at most `MAX_ROWS` rows are read per domain (newest first);
it cannot see certificates that were never logged to CT (private CAs);
unexpected-subdomain findings are leads, not proof of a rogue service; it
does not revoke anything or contact any CA.
"""

import datetime
import fnmatch
import http.client
import json
import re
import time
import urllib.parse

from . import storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "ct_monitor"
_STATE_KEY = "ct_monitor_state"
_HOST = "crt.sh"
_TIMEOUT_S = 45
MAX_DOMAINS = 5
MAX_ROWS = 5000
MAX_SEEN_PER_DOMAIN = 20000
DEFAULT_LOOKBACK_DAYS = 30
RETRY_DELAYS_S = (4, 10)  # waits before the 2nd and 3rd attempt
_RETRYABLE = {404, 429, 500, 502, 503, 504}
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class CtMonitorError(Exception):
    pass


# ── settings & state ───────────────────────────────────────────────────

def _coll(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION)


def _list(values):
    if isinstance(values, str):
        values = re.split(r"[,\n]+", values)
    out = []
    for v in values or []:
        v = (v or "").strip()
        if v and v not in out:
            out.append(v)
    return out


def get_settings(user_id):
    s = _coll(user_id).load(_SETTINGS_KEY) or {}
    return {"domains": list(s.get("domains") or []),
            "expected_subdomains": list(s.get("expected_subdomains") or []),
            "expected_issuers": list(s.get("expected_issuers") or []),
            "lookback_days": int(s.get("lookback_days") or DEFAULT_LOOKBACK_DAYS)}


def set_settings(user_id, domains=None, expected_subdomains=None, expected_issuers=None, lookback_days=None):
    s = _coll(user_id).load(_SETTINGS_KEY) or {}
    if domains is not None:
        cleaned = [d.lower().rstrip(".") for d in _list(domains)]
        for d in cleaned:
            if not _DOMAIN_RE.match(d):
                raise CtMonitorError(f"{d!r} is not a valid domain name")
        if len(cleaned) > MAX_DOMAINS:
            raise CtMonitorError(f"at most {MAX_DOMAINS} domains are supported")
        s["domains"] = cleaned
    if expected_subdomains is not None:
        s["expected_subdomains"] = [p.lower() for p in _list(expected_subdomains)]
    if expected_issuers is not None:
        s["expected_issuers"] = _list(expected_issuers)
    if lookback_days is not None:
        try:
            n = int(lookback_days)
        except (TypeError, ValueError):
            raise CtMonitorError("lookback_days must be an integer")
        if not 1 <= n <= 365:
            raise CtMonitorError("lookback_days must be between 1 and 365")
        s["lookback_days"] = n
    _coll(user_id).save(_SETTINGS_KEY, s)
    return get_settings(user_id)


def _load_state(user_id):
    return _coll(user_id).load(_STATE_KEY) or {}


def _save_state(user_id, state):
    _coll(user_id).save(_STATE_KEY, state)


# ── crt.sh ──────────────────────────────────────────────────────────────

def fetch_entries(domain):
    """Returns crt.sh rows for unexpired certificates under `domain`,
    newest entry first, at most MAX_ROWS.

    crt.sh answers HTTP 404 (not 5xx) when its backing database query fails or
    times out under load -- verified live on 2026-10-03: the same query got 404
    and, seconds later, 200 with data. So 404/429/5xx and connection errors are
    retried (RETRY_DELAYS_S) before the run reports a failure."""
    path = "/?q=" + urllib.parse.quote(f"%.{domain}", safe="") + "&output=json&exclude=expired"
    status, raw, last_error = None, b"", None
    for attempt, delay in enumerate((0,) + RETRY_DELAYS_S):
        if delay:
            time.sleep(delay)
        conn = http.client.HTTPSConnection(_HOST, timeout=_TIMEOUT_S)
        try:
            conn.request("GET", path, headers={"Accept": "application/json", "User-Agent": "ai-orchestra-security-lab"})
            resp = conn.getresponse()
            status, raw, last_error = resp.status, resp.read(), None
        except (OSError, http.client.HTTPException) as e:
            status, last_error = None, e
        finally:
            conn.close()
        if status == 200:
            break
        if status is not None and status not in _RETRYABLE:
            break
    if last_error is not None:
        raise CtMonitorError(f"could not reach crt.sh for {domain} after {len(RETRY_DELAYS_S) + 1} attempts: {last_error}")
    if status != 200:
        raise CtMonitorError(
            f"crt.sh returned HTTP {status} for {domain} after {len(RETRY_DELAYS_S) + 1} attempts "
            f"(crt.sh answers 404/5xx when its database query fails or times out under load; retry later)")
    try:
        rows = json.loads(raw) if raw.strip() else []
    except json.JSONDecodeError:
        raise CtMonitorError(f"crt.sh returned an unparseable response for {domain}")
    rows = [r for r in rows if isinstance(r, dict) and r.get("id") is not None]
    rows.sort(key=lambda r: str(r.get("entry_timestamp") or ""), reverse=True)
    return rows[:MAX_ROWS]


def _names(row, domain):
    out = set()
    for n in str(row.get("name_value") or "").split("\n"):
        n = n.strip().lower().rstrip(".")
        if n.startswith("*."):
            n = n[2:]
        if n == domain or n.endswith("." + domain):
            out.add(n)
    return out


def _parse_ts(value):
    try:
        dt = datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=datetime.timezone.utc)


def _expected(name, domain, patterns):
    if name == domain:
        return True
    label = name[: -len(domain) - 1]
    return any(fnmatch.fnmatchcase(label, p) for p in patterns)


def _issuer_ok(issuer, expected_issuers):
    return not expected_issuers or any(e.lower() in (issuer or "").lower() for e in expected_issuers)


# ── evaluation ───────────────────────────────────────────────────────────

def evaluate(domain, rows, seen_ids, expected_subdomains, expected_issuers, lookback_days, now=None):
    """Pure decision step. Returns (findings, new_ids, stats)."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    cutoff = now - datetime.timedelta(days=lookback_days)
    seen = set(seen_ids)
    unexpected_names, bad_issuers, new_ids = {}, {}, []
    new_in_window = 0
    for row in rows:
        rid = int(row["id"])
        if rid in seen:
            continue
        new_ids.append(rid)
        ts = _parse_ts(row.get("entry_timestamp"))
        if ts is None or ts < cutoff:
            continue  # older than the window: baseline only, never a finding
        new_in_window += 1
        issuer = str(row.get("issuer_name") or "")
        for name in _names(row, domain):
            if not _expected(name, domain, expected_subdomains):
                unexpected_names.setdefault(name, []).append((rid, ts, issuer))
        if not _issuer_ok(issuer, expected_issuers):
            bad_issuers.setdefault(issuer, []).append((rid, ts, sorted(_names(row, domain))))

    findings = []
    for name, certs in sorted(unexpected_names.items()):
        ids = ", ".join(f"crt.sh id {r} ({t.date()})" for r, t, _ in certs[:5])
        findings.append({
            "title": f"New certificate issued for undeclared subdomain {name}",
            "category": "ct_monitor_unexpected_subdomain", "severity_hint": "MEDIUM",
            "affected_asset": name, "endpoint": f"https://crt.sh/?q={name}",
            "deterministic_reasoning": (
                f"Public CT logs show {len(certs)} new certificate(s) naming {name} in the last {lookback_days} "
                f"day(s) ({ids}; issuer: {certs[0][2] or 'unknown'}), and {name} matches none of the expected "
                f"subdomain patterns for {domain}. A LEAD for shadow IT or a forgotten/abandoned service, not proof."),
            "remediation_recommendation": (
                "Find the owner of this service. If it is legitimate, add it to expected_subdomains; if not, "
                "take it down and check how the certificate was obtained."),
        })
    for issuer, certs in sorted(bad_issuers.items()):
        findings.append({
            "title": f"Certificate for {domain} issued by an unexpected CA: {issuer or 'unknown issuer'}",
            "category": "ct_monitor_unexpected_issuer", "severity_hint": "HIGH",
            "affected_asset": domain, "endpoint": f"https://crt.sh/?id={certs[0][0]}",
            "deterministic_reasoning": (
                f"{len(certs)} new certificate(s) for {', '.join(certs[0][2]) or domain} in the last "
                f"{lookback_days} day(s) were issued by '{issuer}', which matches none of the configured "
                f"expected issuers. That is how mis-issuance or a certificate obtained outside your process shows up."),
            "remediation_recommendation": (
                "Confirm with the CA and your teams whether this issuance was authorised; if not, request "
                "revocation and add a CAA record restricting which CAs may issue for the domain."),
        })
    stats = {"domain": domain, "rows": len(rows), "new_entries": len(new_ids), "new_in_window": new_in_window,
             "unexpected_subdomains": len(unexpected_names), "unexpected_issuers": len(bad_issuers),
             "first_run": not seen_ids}
    return findings, new_ids, stats


def scan_findings(user_id):
    """Returns (raw_findings, summary). Updates the per-domain seen state."""
    s = get_settings(user_id)
    if not s["domains"]:
        raise CtMonitorError("no domains configured -- set at least one first")
    state = _load_state(user_id)
    findings, stats, errors = [], [], []
    for domain in s["domains"]:
        try:
            rows = fetch_entries(domain)
        except CtMonitorError as e:
            errors.append(str(e))
            continue
        f, new_ids, st = evaluate(domain, rows, state.get(domain, []), s["expected_subdomains"],
                                  s["expected_issuers"], s["lookback_days"])
        findings += f
        stats.append(st)
        state[domain] = (new_ids + list(state.get(domain, [])))[:MAX_SEEN_PER_DOMAIN]
    if errors and not stats:
        raise CtMonitorError("; ".join(errors))
    _save_state(user_id, state)
    return findings, {"domains": stats, "errors": errors}
