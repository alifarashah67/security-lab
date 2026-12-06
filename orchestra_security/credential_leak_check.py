# -*- coding: utf-8 -*-
"""
orchestra_security/credential_leak_check.py — v27's live employee
credential-leak monitoring via the HaveIBeenPwned (HIBP) API v3: checks
a configured list of employee email addresses against HIBP's database
of known data breaches. A breached employee email is a well-known
initial-access vector (password reuse, credential-stuffing) even when
the breach itself has nothing to do with this organization.

**Same "operator-configured infrastructure, not an assessment scope
target" bypass of runner.py's pipeline** as every other live account-
level scanner in this codebase — the "target" here is a list of
employee email addresses the operator configures directly, not
anything derived from an assessment's scope_snapshot.

**Authentication and required header**: HIBP's v3 API requires an
`hibp-api-key` header (a paid subscription key — HIBP has not offered
a free tier for the breached-account endpoint since 2019) AND a
`User-Agent` header identifying the calling application (HIBP rejects
requests without one). Both are set on every request this module
makes.

**Rate limiting, respected explicitly, not just documented**: HIBP's
own published rate limit is one request per `_MIN_INTERVAL_S` seconds
per API key (the exact figure depends on subscription tier; this
module uses a conservative fixed default and sleeps between each
per-email lookup rather than firing all requests concurrently — an
intentionally SLOW, sequential design for a small, deliberately-
configured list of employee addresses, not a bulk enumeration tool).
`_MAX_EMPLOYEES_PER_RUN` additionally caps how many addresses a single
run will check, so a large configured list does not turn one "Run
now" click into a multi-minute blocking request.

**What a 404 from HIBP means**: HIBP's breached-account endpoint
returns HTTP 404 for an address with NO known breaches — this module
treats that as a normal, non-error, non-finding outcome (an address
with no findings is exactly what "clean" looks like here), not an
error to propagate.

**Read-only, by construction**: every request is a `GET`. Nothing this
module does can report an address TO HIBP or modify anything in
HIBP's own systems — it only reads HIBP's existing breach data.

HONEST LIMITATIONS:
- **Only checks the EMAIL ADDRESSES an operator explicitly configures**
  — does not discover employee emails automatically (no directory/
  Google Workspace/Azure AD integration in this version), and does not
  check a whole email domain at once (HIBP's domain-search endpoint
  requires separate domain verification this module does not
  implement).
- **A finding here means "this email address appeared in a breach
  HIBP knows about,"** not "this employee's CURRENT password for any
  of this organization's systems is compromised" — the breach could be
  old, could be for an unrelated third-party service, and the exposed
  credential (if any was exposed at all — some breaches expose only
  email addresses, not passwords) may already have been changed. Each
  finding's `deterministic_reasoning` lists exactly which breaches were
  matched so a reviewer can judge relevance themselves.
- **HIBP's database is not exhaustive** — a clean result means "not in
  HIBP's known breach corpus," not "this address has never appeared in
  any breach anywhere."
"""

import http.client
import json
import time
import urllib.parse

from . import storage

_SETTINGS_COLLECTION = "credential_leak_check_settings"
_SETTINGS_KEY = "settings"
_REQUEST_TIMEOUT_S = 20
_API_HOST = "haveibeenpwned.com"
_MIN_INTERVAL_S = 1.6  # conservative -- see module docstring
_MAX_EMPLOYEES_PER_RUN = 25


class CredentialLeakCheckError(Exception):
    pass


# ── settings ─────────────────────────────────────────────────────────

def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    s = _load(user_id)
    return {
        "api_key_configured": bool(s.get("api_key")),
        "employee_emails": s.get("employee_emails", []),
    }


def set_settings(user_id, api_key=None, employee_emails=None):
    s = _load(user_id)
    if api_key is not None:
        s["api_key"] = api_key.strip()
    if employee_emails is not None:
        cleaned = sorted({e.strip().lower() for e in employee_emails if e.strip()})
        s["employee_emails"] = cleaned
    _save(user_id, s)
    return get_settings(user_id)


def _credentials(user_id):
    s = _load(user_id)
    api_key = (s.get("api_key") or "").strip()
    emails = s.get("employee_emails", [])
    if not api_key:
        raise CredentialLeakCheckError("no HaveIBeenPwned API key configured -- set api_key first")
    if not emails:
        raise CredentialLeakCheckError("no employee_emails configured -- add at least one address to check")
    return api_key, emails


# ── HIBP lookup ──────────────────────────────────────────────────────

def _lookup_breaches(email, api_key):
    path = f"/api/v3/breachedaccount/{urllib.parse.quote(email)}?truncateResponse=false"
    conn = http.client.HTTPSConnection(_API_HOST, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", path, headers={
            "hibp-api-key": api_key,
            "User-Agent": "ai-orchestra-security-lab",
        })
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise CredentialLeakCheckError(f"could not reach {_API_HOST}: {e}")
    finally:
        conn.close()

    if resp.status == 404:
        return []  # no known breaches -- see module docstring, this is a normal clean result
    if resp.status == 429:
        raise CredentialLeakCheckError(
            f"HaveIBeenPwned rate-limited this request (HTTP 429) while checking {email} -- "
            f"try again later, or reduce the configured employee_emails list"
        )
    if resp.status != 200:
        raise CredentialLeakCheckError(f"HaveIBeenPwned returned HTTP {resp.status} for {email}: {raw[:400]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise CredentialLeakCheckError(f"unexpected non-JSON response from HaveIBeenPwned for {email}: {e}")


def _finding_for_breaches(email, breaches):
    names = [b.get("Name", "unknown") for b in breaches]
    has_password_class = any("Passwords" in (b.get("DataClasses") or []) for b in breaches)
    severity = "HIGH" if has_password_class else "MEDIUM"
    breach_summaries = "; ".join(
        f"{b.get('Name', 'unknown')} ({b.get('BreachDate', 'unknown date')}, "
        f"exposed: {', '.join(b.get('DataClasses') or []) or 'unspecified'})"
        for b in breaches
    )
    return {
        "title": f"{email} found in {len(breaches)} known data breach(es): {', '.join(names)}",
        "category": "hibp_breached_credential",
        "severity_hint": severity,
        "affected_asset": email,
        "endpoint": "haveibeenpwned.com/api/v3/breachedaccount",
        "deterministic_reasoning": f"HaveIBeenPwned reports {email} appears in: {breach_summaries}. "
                                   f"See this module's docstring for what a match does and does not confirm.",
        "remediation_recommendation": f"Confirm with {email}'s owner whether any password reused across "
                                      f"these breached services is also used for this organization's "
                                      f"systems, and require a password change/MFA enrollment if so.",
    }


def scan_findings(user_id):
    api_key, emails = _credentials(user_id)
    raw = []
    for i, email in enumerate(emails[:_MAX_EMPLOYEES_PER_RUN]):
        if i > 0:
            time.sleep(_MIN_INTERVAL_S)
        breaches = _lookup_breaches(email, api_key)
        if breaches:
            raw.append(_finding_for_breaches(email, breaches))
    return raw
