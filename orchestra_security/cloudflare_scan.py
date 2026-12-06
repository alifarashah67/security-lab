# -*- coding: utf-8 -*-
"""
orchestra_security/cloudflare_scan.py — v27's live, read-only
Cloudflare security configuration scanning: SSL/TLS mode, DNSSEC
status, and Cloudflare's own "security level" setting, for every zone
(or one specifically named zone) in the configured Cloudflare account.

**Same "operator-configured infrastructure, not an assessment scope
target" bypass of runner.py's pipeline** as every other live cloud/
SaaS-account scanner in this codebase — an account-level scan (a
Cloudflare account, like an AWS/GCP/Azure account), findings created
directly by the route rather than through an adapter.

**Authentication**: a single Cloudflare API Token (NOT the legacy
Global API Key, which grants far broader access than this feature
needs) with, at minimum, the `Zone -> SSL and Certificates -> Read`,
`Zone -> DNS -> Read`, and `Zone -> Zone Settings -> Read` permissions
scoped to whichever zone(s) you want scanned. Sent as a Bearer token —
Cloudflare's REST API (`api.cloudflare.com`) is entirely stdlib-
reachable, no signing scheme beyond the one HTTP header.

**What "weak SSL/TLS mode" means here**: Cloudflare's per-zone `ssl`
setting has four values -- `off` (no HTTPS termination at all,
CRITICAL), `flexible` (HTTPS to the visitor but PLAINTEXT HTTP from
Cloudflare to the origin server -- a common, easy-to-enable
misconfiguration that still shows a padlock to visitors while leaving
the origin connection unencrypted, HIGH), `full` (HTTPS to the origin
but the origin's certificate is not validated, so a MITM between
Cloudflare and the origin is still possible, MEDIUM), and `strict`/
`full_strict` (HTTPS end-to-end with certificate validation -- no
finding). This module does not attempt to detect the "flexible SSL
padlock" phishing/downgrade pattern beyond flagging the setting itself.

**Read-only, by construction**: every request this module issues is a
`GET`. No code path here can change a zone's SSL mode, enable/disable
DNSSEC, or modify any other zone setting.

**What this does NOT do** (honesty, not a roadmap): does not inspect
actual WAF managed-ruleset rule contents (Cloudflare's modern
`rulesets` API for this is materially more complex than the legacy
`security_level` setting this module checks instead — a coarser but
much simpler proxy: `security_level == "off"` means Cloudflare's
challenge/block heuristics are fully disabled for the zone). Does not
check page rules, rate-limiting rules, Access policies, or Workers.
Capped at `_MAX_ZONES` zones per run, same single-page-of-results
caveat every other live-scan module in this codebase already carries.
"""

import http.client
import json
import urllib.parse

from . import storage

_SETTINGS_COLLECTION = "cloudflare_scan_settings"
_SETTINGS_KEY = "settings"
_REQUEST_TIMEOUT_S = 30
_API_HOST = "api.cloudflare.com"
_MAX_ZONES = 20

_SSL_MODE_SEVERITY = {"off": "CRITICAL", "flexible": "HIGH", "full": "MEDIUM"}
# "strict" / "full_strict" -> no finding, end-to-end validated HTTPS


class CloudflareScanError(Exception):
    pass


# ── settings ─────────────────────────────────────────────────────────

def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    s = _load(user_id)
    return {"api_token_configured": bool(s.get("api_token"))}


def set_settings(user_id, api_token=None):
    s = _load(user_id)
    if api_token is not None:
        s["api_token"] = api_token.strip()
    _save(user_id, s)
    return get_settings(user_id)


def _credentials(user_id):
    s = _load(user_id)
    api_token = (s.get("api_token") or "").strip()
    if not api_token:
        raise CloudflareScanError("no Cloudflare API token configured -- set api_token first")
    return api_token


# ── HTTP ─────────────────────────────────────────────────────────────

def _get(path, api_token):
    conn = http.client.HTTPSConnection(_API_HOST, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", path, headers={"Authorization": f"Bearer {api_token}", "Content-Type": "application/json"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise CloudflareScanError(f"could not reach {_API_HOST}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise CloudflareScanError(f"Cloudflare API returned HTTP {resp.status} from {path}: {raw[:500]!r}")
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        raise CloudflareScanError(f"unexpected non-JSON response from Cloudflare {path}: {e}")
    if not doc.get("success", False):
        errors = doc.get("errors", [])
        raise CloudflareScanError(f"Cloudflare API reported failure for {path}: {errors}")
    return doc


def list_zones(user_id, zone_name=None):
    api_token = _credentials(user_id)
    query = {"per_page": str(_MAX_ZONES)}
    if zone_name:
        query["name"] = zone_name
    doc = _get(f"/client/v4/zones?{urllib.parse.urlencode(query)}", api_token)
    return [{"id": z["id"], "name": z["name"]} for z in doc.get("result", [])]


def _zone_setting(zone_id, setting, api_token):
    doc = _get(f"/client/v4/zones/{zone_id}/settings/{setting}", api_token)
    return (doc.get("result") or {}).get("value")


def _zone_dnssec_status(zone_id, api_token):
    doc = _get(f"/client/v4/zones/{zone_id}/dnssec", api_token)
    return (doc.get("result") or {}).get("status", "unknown")


# ── findings ─────────────────────────────────────────────────────────

def _zone_findings(zone, api_token):
    raw = []
    zone_id, zone_name = zone["id"], zone["name"]

    ssl_mode = _zone_setting(zone_id, "ssl", api_token)
    severity = _SSL_MODE_SEVERITY.get(ssl_mode)
    if severity:
        raw.append({
            "title": f"Cloudflare zone {zone_name} uses SSL/TLS mode '{ssl_mode}'",
            "category": "cloudflare_weak_ssl_mode",
            "severity_hint": severity,
            "affected_asset": zone_name,
            "endpoint": "ssl",
            "deterministic_reasoning": f"Cloudflare zone {zone_name}'s SSL/TLS encryption mode is "
                                       f"{ssl_mode!r}. See this module's docstring for exactly what each "
                                       f"mode means and does not guarantee about end-to-end encryption.",
            "remediation_recommendation": "Set this zone's SSL/TLS mode to 'strict' (Full (strict)) — "
                                          "requires a valid, trusted certificate installed on the origin "
                                          "server.",
        })

    security_level = _zone_setting(zone_id, "security_level", api_token)
    if security_level == "off":
        raw.append({
            "title": f"Cloudflare zone {zone_name} has security level set to 'off'",
            "category": "cloudflare_security_level_off",
            "severity_hint": "HIGH",
            "affected_asset": zone_name,
            "endpoint": "security_level",
            "deterministic_reasoning": f"Cloudflare zone {zone_name}'s security_level setting is 'off', "
                                       f"disabling Cloudflare's challenge/block heuristics for this zone "
                                       f"entirely.",
            "remediation_recommendation": "Raise this zone's security level to at least 'essentially off' "
                                          "or higher, based on this site's actual traffic/threat profile.",
        })

    dnssec_status = _zone_dnssec_status(zone_id, api_token)
    if dnssec_status not in ("active", "pending"):
        raw.append({
            "title": f"DNSSEC is not enabled for Cloudflare zone {zone_name}",
            "category": "cloudflare_dnssec_disabled",
            "severity_hint": "MEDIUM",
            "affected_asset": zone_name,
            "endpoint": "dnssec",
            "deterministic_reasoning": f"Cloudflare zone {zone_name}'s DNSSEC status is {dnssec_status!r} "
                                       f"(not active/pending) -- without DNSSEC, DNS responses for this "
                                       f"zone are not cryptographically signed and can be spoofed by an "
                                       f"attacker able to intercept/inject DNS traffic.",
            "remediation_recommendation": "Enable DNSSEC for this zone in the Cloudflare dashboard (DNS -> "
                                          "Settings), then add the resulting DS record at your domain "
                                          "registrar.",
        })
    return raw


def scan_findings(user_id, zone_name=None):
    api_token = _credentials(user_id)
    zones = list_zones(user_id, zone_name=zone_name)
    raw = []
    for zone in zones:
        raw.extend(_zone_findings(zone, api_token))
    return raw
