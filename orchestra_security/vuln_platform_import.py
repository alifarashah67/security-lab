# -*- coding: utf-8 -*-
"""
orchestra_security/vuln_platform_import.py — v24's live Tenable.io /
Qualys API connection: a read-only pull of scan results the vendor
platform has ALREADY produced, replacing the manual
nessus_importer.py/qualys_importer.py file-upload path for scans that
already exist in the vendor's own account. Same posture as the v22-v24
cloud scanners (aws_scan.py/gcp_scan.py/azure_scan.py/k8s_scan.py) —
operator-configured infrastructure (the vendor account itself), not an
assessment scope target, so this bypasses runner.py's scope pipeline
and creates findings directly from the route handler.

**Relationship to adapters/nessus_importer.py and
adapters/qualys_importer.py**: those adapters are import-only — a
reviewer exports a .nessus/CSV/XML report from the vendor UI and
uploads it here, no network access at all. This module is the live
counterpart: it calls the vendor's own REST API directly and pulls
whatever scan results already exist in that account, rather than
requiring a manual export/upload round-trip. It does NOT launch a new
scan in either platform — only reads results a scan already produced.

**Tenable.io**: authenticates with an API access key + secret key pair
(Tenable's own "API Keys" mechanism, sent as an `X-ApiKeys` header —
this is Tenable's documented auth scheme, not a bespoke one) and calls
the read-only Workbenches aggregate-vulnerabilities endpoint
(`GET /workbenches/vulnerabilities`), which returns one row per
DISTINCT PLUGIN across the account's existing scan results (not one row
per affected host) — the same `plugin_id` numbering space Nessus itself
uses (Tenable.io and Nessus are the same underlying scanning engine),
so findings use the SAME `nessus_{plugin_id}`-shaped convention:
`tenable_{plugin_id}`, a distinct prefix so a reviewer can always tell,
from the category alone, whether a plugin-numbered finding came from a
manually-uploaded .nessus file or a live Tenable.io pull. Because this
is the aggregate (not per-host) endpoint, `affected_asset`/`endpoint`
describe the number of matching assets, not a specific hostname/IP —
see "what this does NOT do" below for the real limit this implies.

**Qualys**: authenticates with a username + password (Qualys's VM API
uses HTTP Basic Auth, not an API-key scheme) and calls the read-only
Host List Detection endpoint
(`GET /api/2.0/fo/asset/host/vm/detection/?action=list`), which returns
XML. **Honest scope note**: Qualys's real Host List Detection XML
schema (`HOST_LIST`/`HOST`/`DETECTION_LIST`/`DETECTION`/`QID`/...) is
more deeply nested than this module implements — this module reuses the
SAME simplified `HOST`/`VULN_INFO` element-shape assumption
`adapters/qualys_importer.py`'s XML upload path already makes (see that
module's own docstring for the same caveat), rather than a full schema
implementation, which is out of scope for this version. Findings use
the SAME `qualys_{qid}` category convention as the existing
qualys_importer.py upload path (Qualys QIDs are the same identifier
regardless of how the result reached this tool), so a live pull and a
manual upload of the same underlying scan produce the identically-
categorized finding — this is deliberate (a QID is a QID) and differs
from the Tenable/nessus_ split above, which exists only because Nessus
and Tenable.io use two DIFFERENT category prefixes already in this
codebase (`nessus_` predates this module; `tenable_` is new).

**Read-only, by construction**: every request either vendor's client
issues is a `GET`. Neither client has a code path capable of starting,
stopping, or modifying a scan, or of writing anything back to the
vendor platform.

**Credential storage**: same "stored in this feature's own per-user
SQLite database, in plaintext, secret never echoed back once set"
convention as every other credential in this codebase. Tenable's
access_key and Qualys's username are shown back in get_settings()
(Tenable's own console treats the access key as a displayable
identifier, same convention as aws_scan.py's access_key_id; Qualys's
username is not a secret); Tenable's secret_key and Qualys's password
are never echoed back.

**What this does NOT do** (honesty, not a roadmap): does not launch,
schedule, or configure a scan in either platform — read-only pull of
EXISTING results only. Tenable: does not call the per-host
`/workbenches/assets/{asset_id}/vulnerabilities` endpoint, so a single
finding here can represent multiple affected hosts collapsed into one
plugin-level row (the aggregate endpoint's own shape) rather than one
finding per affected host the way every other importer in this codebase
produces. Qualys: does not implement Qualys's full Host List Detection
XML schema (see above), does not call the WAS (web app scanning)
product's separate API, does not paginate beyond one page of results
for either vendor (a scan with more results than one API page returns
is not fully covered by this version, same single-page caveat every
other live-scan module in this codebase already carries).
"""

import base64
import http.client
import json
import urllib.parse

from . import storage, xml_safety

_SETTINGS_COLLECTION = "settings"
_TENABLE_SETTINGS_KEY = "tenable_scan"
_QUALYS_SETTINGS_KEY = "qualys_live_scan"
_REQUEST_TIMEOUT_S = 30

_TENABLE_HOST = "cloud.tenable.io"
# Tenable.io's severity is returned as a small integer, same 0-4 scale
# Nessus itself uses (same underlying scanning engine) -- kept as its
# own independent copy here, deliberately not imported from
# nessus_importer.py, same "no cross-module coupling" convention every
# other live-scan module in this codebase already follows for its own
# curated table.
_TENABLE_SEVERITY_MAP = {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}

# Qualys's own 1-5 numeric scale, same independent-copy convention (also
# kept in adapters/qualys_importer.py, deliberately not shared).
_QUALYS_SEVERITY_MAP = {"5": "CRITICAL", "4": "HIGH", "3": "MEDIUM", "2": "LOW", "1": "INFO"}


class VulnPlatformError(Exception):
    pass


# ── settings ──────────────────────────────────────────────────────────

def _load(user_id, key):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(key) or {}


def _save(user_id, key, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(key, settings)


def get_tenable_settings(user_id):
    s = _load(user_id, _TENABLE_SETTINGS_KEY)
    return {
        "access_key": s.get("access_key", ""),
        "secret_configured": bool(s.get("secret_key")),
    }


def set_tenable_settings(user_id, access_key=None, secret_key=None):
    s = _load(user_id, _TENABLE_SETTINGS_KEY)
    if access_key is not None:
        s["access_key"] = access_key.strip()
    if secret_key is not None:
        s["secret_key"] = secret_key.strip()
    _save(user_id, _TENABLE_SETTINGS_KEY, s)
    return get_tenable_settings(user_id)


def _tenable_credentials(user_id):
    s = _load(user_id, _TENABLE_SETTINGS_KEY)
    access_key = (s.get("access_key") or "").strip()
    secret_key = (s.get("secret_key") or "").strip()
    missing = [n for n, v in [("access_key", access_key), ("secret_key", secret_key)] if not v]
    if missing:
        raise VulnPlatformError(f"missing Tenable.io settings: {', '.join(missing)} -- set them first")
    return access_key, secret_key


def get_qualys_settings(user_id):
    s = _load(user_id, _QUALYS_SETTINGS_KEY)
    return {
        "username": s.get("username", ""),
        "password_configured": bool(s.get("password")),
    }


def set_qualys_settings(user_id, username=None, password=None):
    s = _load(user_id, _QUALYS_SETTINGS_KEY)
    if username is not None:
        s["username"] = username.strip()
    if password is not None:
        s["password"] = password.strip()
    _save(user_id, _QUALYS_SETTINGS_KEY, s)
    return get_qualys_settings(user_id)


def _qualys_credentials(user_id):
    s = _load(user_id, _QUALYS_SETTINGS_KEY)
    username = (s.get("username") or "").strip()
    password = (s.get("password") or "").strip()
    missing = [n for n, v in [("username", username), ("password", password)] if not v]
    if missing:
        raise VulnPlatformError(f"missing Qualys settings: {', '.join(missing)} -- set them first")
    return username, password


# ── Tenable.io ──────────────────────────────────────────────────────────

def _tenable_get(path, access_key, secret_key):
    conn = http.client.HTTPSConnection(_TENABLE_HOST, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", path, headers={
            "X-ApiKeys": f"accessKey={access_key};secretKey={secret_key}",
            "Accept": "application/json",
        })
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise VulnPlatformError(f"could not reach {_TENABLE_HOST}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise VulnPlatformError(f"Tenable.io API returned HTTP {resp.status} from {path}: {raw[:500]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise VulnPlatformError(f"unexpected non-JSON response from {path}: {e}")


def fetch_tenable_vulnerabilities(user_id):
    """Returns the raw vulnerability rows from Tenable.io's Workbenches
    aggregate endpoint -- one row per distinct plugin across the
    account's existing scan results (see module docstring for what this
    does and does not mean about per-host granularity)."""
    access_key, secret_key = _tenable_credentials(user_id)
    doc = _tenable_get("/workbenches/vulnerabilities", access_key, secret_key)
    return doc.get("vulnerabilities", []) or []


def _tenable_findings(user_id):
    raw = []
    for vuln in fetch_tenable_vulnerabilities(user_id):
        plugin_id = vuln.get("plugin_id", "unknown")
        plugin_name = vuln.get("plugin_name", f"Tenable.io plugin {plugin_id}")
        severity_raw = vuln.get("severity")
        severity = _TENABLE_SEVERITY_MAP.get(severity_raw, "PROVISIONAL")
        count = vuln.get("count", 0)
        raw.append({
            "title": plugin_name,
            "category": f"tenable_{plugin_id}",
            "severity_hint": severity,
            "affected_asset": f"{count} asset(s)",
            "endpoint": f"plugin {plugin_id}",
            "deterministic_reasoning": (
                f"Live Tenable.io pull (Workbenches vulnerabilities) found plugin {plugin_id} "
                f"({plugin_name!r}) matching {count} asset(s) in this account's existing scan results."
            ),
            "remediation_recommendation": "",
        })
    return raw


# ── Qualys ──────────────────────────────────────────────────────────────

_QUALYS_HOST = "qualysapi.qualys.com"


def _qualys_get(path, username, password):
    conn = http.client.HTTPSConnection(_QUALYS_HOST, timeout=_REQUEST_TIMEOUT_S)
    basic = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    try:
        conn.request("GET", path, headers={
            "Authorization": f"Basic {basic}",
            "X-Requested-With": "orchestra_security vuln_platform_import",
        })
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise VulnPlatformError(f"could not reach {_QUALYS_HOST}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise VulnPlatformError(f"Qualys API returned HTTP {resp.status} from {path}: {raw[:500]!r}")
    return raw


def fetch_qualys_detections(user_id):
    """Returns the raw bytes of Qualys's Host List Detection XML
    response -- parsed by _qualys_findings() below using the SAME
    simplified HOST/VULN_INFO shape adapters/qualys_importer.py's XML
    upload path already assumes (see module docstring)."""
    username, password = _qualys_credentials(user_id)
    return _qualys_get(
        "/api/2.0/fo/asset/host/vm/detection/?action=list", username, password,
    )


def _qualys_findings(user_id):
    raw_bytes = fetch_qualys_detections(user_id)
    try:
        root = xml_safety.safe_fromstring(raw_bytes)
    except xml_safety.UnsafeOrInvalidXML as e:
        raise VulnPlatformError(f"could not parse Qualys detection XML: {e}")

    findings = []
    for host_el in root.findall(".//HOST"):
        ip_el = host_el.find("IP")
        host = (ip_el.text or "").strip() if ip_el is not None else ""
        for vuln in host_el.findall(".//VULN_INFO"):
            def text(tag):
                el = vuln.find(tag)
                return (el.text or "").strip() if el is not None else ""

            qid = text("QID")
            title = text("TITLE")
            if not qid and not title:
                continue
            severity = _QUALYS_SEVERITY_MAP.get(text("SEVERITY"), "PROVISIONAL")
            port = text("PORT")
            findings.append({
                "title": title or f"Qualys QID {qid}",
                "category": f"qualys_{qid or 'unknown'}",
                "severity_hint": severity,
                "affected_asset": host,
                "endpoint": f"{host}:{port}" if port else host,
                "deterministic_reasoning": (
                    f"Live Qualys API pull (Host List Detection) found QID {qid} on host {host}. "
                    + text("DIAGNOSIS")
                )[:1500],
                "remediation_recommendation": text("SOLUTION")[:1500],
            })
    return findings


# ── dispatch ─────────────────────────────────────────────────────────────

def scan_findings(user_id, provider):
    """provider must be 'tenable' or 'qualys'. Runs that vendor's live
    pull and returns a flat list of raw-finding dicts, same shape/
    division-of-labor as every other live-scan module's scan_findings()
    in this codebase -- the caller (security_lab.py's route) turns these
    into real Finding records."""
    if provider == "tenable":
        return _tenable_findings(user_id)
    if provider == "qualys":
        return _qualys_findings(user_id)
    raise VulnPlatformError(f"unknown provider {provider!r} -- only 'tenable' or 'qualys' are supported")
