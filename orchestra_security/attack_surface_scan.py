# -*- coding: utf-8 -*-
"""
orchestra_security/attack_surface_scan.py — v27's live internet
attack-surface visibility via Shodan and/or Censys: what does the
public internet already know about an in-scope host's open ports,
services, and banners, independent of anything this tool's own
port_scanner/nmap_scanner adapters observe directly. A discrepancy
between "what Shodan last saw" and "what our own live scan just saw"
can itself be a useful signal (a service that was exposed recently and
is no longer, or vice versa).

**Why this is NOT a `runner.NETWORK_ADAPTERS`-style adapter, unlike
ct_recon.py/dns_security_check.py/domain_expiry_check.py** (read this
before assuming every OSINT-about-the-target lookup in this codebase
goes through runner.py): those three adapters need NO credentials —
crt.sh, public DNS resolvers, and rdap.org are all free, keyless
services. Shodan and Censys both require a PER-USER API key/secret.
runner.py's `adapter.run()` contract (see adapters/base.py) is not
passed the calling `user_id`, so an adapter has no way to look up a
stored credential for itself, and routing the raw key through
`params` would leak it into `runner.execute_action()`'s own audit-log
`parameters` field (that function logs every param except
`raw_bytes` — never audited or intended to redact a THIRD kind of
secret shape). Rather than widen runner.py's/every existing adapter's
signature to plumb `user_id` through (a change touching ~20 files this
session cannot currently verify — see DEPLOYMENT.md's honest note
about the unverified state of v25-v27), this module follows the SAME
precedent `vuln_platform_import.py` (Tenable/Qualys) and
`container_registry_scan.py` already established for credentialed live
external lookups: it bypasses runner.py's pipeline and is called
directly from its own route.

**What this means for scope enforcement, honestly**: unlike an adapter
run through runner.py (which gets the full approval + rate-limit +
`scope.validate_target()` chokepoint automatically), THIS module's
route handler calls `scope.validate_target()` itself, directly, before
ever calling `scan_findings()` — so a target outside the assessment's
declared scope is still rejected. What it does NOT get is the
two-person-style parameter-bound APPROVAL requirement `ct_recon`/
`dns_security_check` enforce for other passive-recon-about-the-target
lookups. This is a real, documented gap relative to those two adapters
-- see SECURITY_MODEL.md's dedicated limitation entry before treating
this feature as having identical safety guarantees to the adapter-
based OSINT tools.

**Shodan**: `GET https://api.shodan.io/shodan/host/<ip>?key=<key>` —
requires an IP, not a domain name. If the target is a domain rather
than a literal IP, this module resolves it using the assessment's OWN
`scope_snapshot["resolved_ips"]` (already captured at scope-declaration
time — see scope.py) rather than performing a fresh DNS lookup itself,
so it never dials anything beyond the Shodan API host.

**Censys**: `GET https://search.censys.io/api/v2/hosts/<ip>` with HTTP
Basic Auth (API ID as username, API secret as password). Same IP-only
constraint and same `resolved_ips` resolution strategy as Shodan above.

**Read-only, by construction**: both clients only ever issue a `GET`.
Neither queries, triggers, or affects live scanning on Shodan's or
Censys's own infrastructure — this reads THEIR already-collected
data about the target, it does not ask them to scan anything new.

**What this does NOT do** (honesty, not a roadmap): does not perform
DNS resolution itself (relies on the assessment's own captured
`resolved_ips` — a target with none configured cannot be looked up,
see `AttackSurfaceScanError`). Does not cross-reference/deduplicate
against `port_scanner`/`nmap_scanner`'s own findings automatically — a
reviewer comparing the two categories must do so manually for now.
Vulnerability/CVE data from Shodan (`vulns` field) is only present at
all on paid Shodan plans; a free-tier key will simply produce fewer
findings, not an error.
"""

import http.client
import ipaddress
import json

from . import scope as scope_mod
from . import storage

_SETTINGS_COLLECTION = "attack_surface_scan_settings"
_SETTINGS_KEY = "settings"
_REQUEST_TIMEOUT_S = 30
_MAX_FINDINGS_PER_RUN = 50


class AttackSurfaceScanError(Exception):
    pass


# ── settings ─────────────────────────────────────────────────────────

def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    s = _load(user_id)
    return {
        "shodan_key_configured": bool(s.get("shodan_api_key")),
        "censys_api_id": s.get("censys_api_id", ""),
        "censys_secret_configured": bool(s.get("censys_api_secret")),
    }


def set_settings(user_id, shodan_api_key=None, censys_api_id=None, censys_api_secret=None):
    s = _load(user_id)
    if shodan_api_key is not None:
        s["shodan_api_key"] = shodan_api_key.strip()
    if censys_api_id is not None:
        s["censys_api_id"] = censys_api_id.strip()
    if censys_api_secret is not None:
        s["censys_api_secret"] = censys_api_secret.strip()
    _save(user_id, s)
    return get_settings(user_id)


# ── target -> IP resolution (never a fresh DNS lookup, see module docstring) ──

def _resolve_ip(target, scope_snapshot):
    try:
        ipaddress.ip_address(target)
        return target  # already a literal IP
    except ValueError:
        pass
    resolved_ips = (scope_snapshot or {}).get("resolved_ips") or []
    if not resolved_ips:
        raise AttackSurfaceScanError(
            f"{target!r} is not a literal IP and the assessment's scope has no resolved_ips captured -- "
            f"cannot look up a Shodan/Censys host record without a specific IP"
        )
    return resolved_ips[0]


# ── Shodan ───────────────────────────────────────────────────────────

def _shodan_lookup(ip, api_key):
    conn = http.client.HTTPSConnection("api.shodan.io", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", f"/shodan/host/{ip}?key={api_key}")
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise AttackSurfaceScanError(f"could not reach api.shodan.io: {e}")
    finally:
        conn.close()
    if resp.status == 404:
        return {"data": []}  # Shodan has no data for this host -- not an error, just empty
    if resp.status != 200:
        raise AttackSurfaceScanError(f"Shodan host lookup returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise AttackSurfaceScanError(f"unexpected non-JSON response from Shodan: {e}")


def _shodan_findings(target, ip, doc):
    raw = []
    for entry in (doc.get("data") or [])[:_MAX_FINDINGS_PER_RUN]:
        port = entry.get("port")
        transport = entry.get("transport", "tcp")
        product = entry.get("product", "")
        version = entry.get("version", "")
        banner_label = f"{product} {version}".strip() or "(unidentified service)"
        vulns = list((entry.get("vulns") or {}).keys())  # only present on paid Shodan plans
        base_reasoning = (
            f"Shodan's own internet-wide scan data (last seen {entry.get('timestamp', 'unknown date')}) "
            f"shows {target} ({ip}) with {transport}/{port} open, running {banner_label}."
        )
        if vulns:
            for cve in vulns:
                raw.append({
                    "title": f"Shodan-reported {cve} on {target}:{port} ({banner_label})",
                    "category": "shodan_known_vuln",
                    "severity_hint": "HIGH",
                    "affected_asset": target,
                    "endpoint": f"{transport}/{port}",
                    "cve_id": cve if cve.startswith("CVE-") else "",
                    "deterministic_reasoning": base_reasoning + f" Shodan associates this service with {cve}.",
                    "remediation_recommendation": f"Patch or reconfigure the {banner_label} service on {transport}/{port} "
                                                  f"to a version not affected by {cve}, then re-verify with a fresh scan.",
                })
        else:
            raw.append({
                "title": f"Internet-exposed service found via Shodan: {target}:{port} ({banner_label})",
                "category": "shodan_exposed_service",
                "severity_hint": "PROVISIONAL",
                "affected_asset": target,
                "endpoint": f"{transport}/{port}",
                "deterministic_reasoning": base_reasoning,
                "remediation_recommendation": "Confirm this service is intended to be internet-facing; "
                                              "restrict with a firewall/security group if not.",
            })
    return raw


# ── Censys ───────────────────────────────────────────────────────────

def _censys_lookup(ip, api_id, api_secret):
    import base64
    token = base64.b64encode(f"{api_id}:{api_secret}".encode("utf-8")).decode("ascii")
    conn = http.client.HTTPSConnection("search.censys.io", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", f"/api/v2/hosts/{ip}", headers={"Authorization": f"Basic {token}"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise AttackSurfaceScanError(f"could not reach search.censys.io: {e}")
    finally:
        conn.close()
    if resp.status == 404:
        return {"result": {"services": []}}
    if resp.status != 200:
        raise AttackSurfaceScanError(f"Censys host lookup returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise AttackSurfaceScanError(f"unexpected non-JSON response from Censys: {e}")


def _censys_findings(target, ip, doc):
    raw = []
    services = ((doc.get("result") or {}).get("services") or [])[:_MAX_FINDINGS_PER_RUN]
    for svc in services:
        port = svc.get("port")
        service_name = svc.get("service_name", "UNKNOWN")
        raw.append({
            "title": f"Internet-exposed service found via Censys: {target}:{port} ({service_name})",
            "category": "censys_exposed_service",
            "severity_hint": "PROVISIONAL",
            "affected_asset": target,
            "endpoint": f"tcp/{port}",
            "deterministic_reasoning": f"Censys's own internet-wide scan data shows {target} ({ip}) "
                                       f"with tcp/{port} open, identified as {service_name}.",
            "remediation_recommendation": "Confirm this service is intended to be internet-facing; "
                                          "restrict with a firewall/security group if not.",
        })
    return raw


# ── dispatch ─────────────────────────────────────────────────────────

def scan_findings(user_id, target, provider, scope_snapshot):
    """provider must be 'shodan' or 'censys'. Caller (the route) is
    responsible for calling scope.validate_target() on `target` BEFORE
    this -- see module docstring for why that check lives at the route
    level rather than inside this bypass-runner.py module."""
    ip = _resolve_ip(target, scope_snapshot)
    s = _load(user_id)
    if provider == "shodan":
        api_key = (s.get("shodan_api_key") or "").strip()
        if not api_key:
            raise AttackSurfaceScanError("no Shodan API key configured -- set shodan_api_key first")
        doc = _shodan_lookup(ip, api_key)
        return _shodan_findings(target, ip, doc)
    if provider == "censys":
        api_id = (s.get("censys_api_id") or "").strip()
        api_secret = (s.get("censys_api_secret") or "").strip()
        if not api_id or not api_secret:
            raise AttackSurfaceScanError("no Censys API credentials configured -- set censys_api_id and censys_api_secret first")
        doc = _censys_lookup(ip, api_id, api_secret)
        return _censys_findings(target, ip, doc)
    raise AttackSurfaceScanError(f"unknown provider {provider!r} -- only 'shodan' or 'censys' are supported")
