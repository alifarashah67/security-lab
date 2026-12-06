# -*- coding: utf-8 -*-
"""
orchestra_security/vuln_feed_import.py — v31's unified vulnerability
FEED ingestion: adds a live Snyk pull alongside the EXISTING (v23)
`dependabot_import.py`, exposed together as one "vulnerability feed"
capability with a shared dispatch function, same posture/reasoning as
v24's `vuln_platform_import.py` (Tenable.io/Qualys) pairing two
same-category vendors behind one module.

**Does NOT reimplement Dependabot import.** `dependabot_import.py`'s
existing `fetch_alerts()`/`parse_alerts()` are called AS-IS -- this
module adds zero Dependabot-specific logic of its own and the existing
dedicated `POST /security/api/assessments/<id>/dependabot-import/run`
route from v23 is untouched (see DEPLOYMENT.md's "Not changed" note).
This module's `scan_findings(user_id, "dependabot")` is a thin
pass-through that exists ONLY so both feeds can share one dispatch
function and one dashboard panel -- a genuine convenience, not new
Dependabot capability.

**Snyk (new)**: authenticates with a Snyk API token (`Authorization:
token <api_token>` header, Snyk's own documented auth scheme) and
calls the v1 Aggregated Issues API
(`POST /v1/org/{org_id}/project/{project_id}/aggregated-issues`) for a
single configured org+project. This is Snyk's own read-only issues
listing for a project that has ALREADY been scanned by Snyk (via its
CLI, IDE plugin, or Git integration) -- like every other "vuln
platform" module in this codebase, this does NOT trigger a new Snyk
scan, only reads results a scan already produced.

**Read-only, by construction**: the only Snyk API call this module
issues is `aggregated-issues` (despite the HTTP verb being POST -- Snyk's
own API design for this endpoint accepts a JSON filter body, the same
"POST because of a JSON body, not because it mutates anything" honesty
note `cloud_native_findings.py`'s GuardDuty/Security Hub calls carry).
No code path here can ignore, resolve, or otherwise modify a Snyk issue.

**Credential storage**: same "stored in this feature's own per-user
SQLite database, in plaintext, secret never echoed back once set"
convention as every other credential in this codebase. `org_id` and
`project_id` are shown back in `get_snyk_settings()` (not secrets);
`api_token` is never echoed back.

**What this does NOT do** (honesty, not a roadmap): does not discover
an account's orgs/projects (`GET /v1/orgs`, `GET /v1/org/{id}/projects`)
-- the operator must already know and configure the specific
`org_id`/`project_id` to pull from, one project per configuration (a
account with many Snyk-monitored projects needs this run once per
project it wants imported). Does not call Snyk's newer REST API
(`api.snyk.io/rest/...`) or GraphQL API -- the older, simpler, stable
v1 Aggregated Issues endpoint is used throughout. Does not paginate
(Snyk's aggregated-issues response is not paginated the way a raw
per-vulnerable-path issue list would be, since it is already
DEDUPLICATED per distinct issue -- Snyk's own aggregation, not this
module's).
"""

import http.client
import json

from . import dependabot_import, storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "snyk_import"
_REQUEST_TIMEOUT_S = 20
_SNYK_HOST = "snyk.io"

_SEVERITY_MAP = {"low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}


class VulnFeedImportError(Exception):
    pass


# ── settings ──────────────────────────────────────────────────────────

def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_snyk_settings(user_id):
    s = _load(user_id)
    return {
        "org_id": s.get("org_id", ""),
        "project_id": s.get("project_id", ""),
        "token_configured": bool(s.get("api_token")),
    }


def set_snyk_settings(user_id, org_id=None, project_id=None, api_token=None):
    s = _load(user_id)
    if org_id is not None:
        s["org_id"] = org_id.strip()
    if project_id is not None:
        s["project_id"] = project_id.strip()
    if api_token is not None:
        s["api_token"] = api_token.strip()
    _save(user_id, s)
    return get_snyk_settings(user_id)


def _snyk_credentials(user_id):
    s = _load(user_id)
    org_id = (s.get("org_id") or "").strip()
    project_id = (s.get("project_id") or "").strip()
    api_token = (s.get("api_token") or "").strip()
    missing = [n for n, v in [("org_id", org_id), ("project_id", project_id),
                              ("api_token", api_token)] if not v]
    if missing:
        raise VulnFeedImportError(f"missing Snyk settings: {', '.join(missing)} -- set them first")
    return org_id, project_id, api_token


# ── Snyk ──────────────────────────────────────────────────────────────

def fetch_snyk_issues(user_id):
    """Returns the raw `issues` list from Snyk's v1 Aggregated Issues
    API for the configured org/project."""
    org_id, project_id, api_token = _snyk_credentials(user_id)
    path = f"/api/v1/org/{org_id}/project/{project_id}/aggregated-issues"
    body = json.dumps({"includeDescription": False}).encode("utf-8")
    conn = http.client.HTTPSConnection(_SNYK_HOST, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", path, body=body, headers={
            "Authorization": f"token {api_token}",
            "Content-Type": "application/json",
            "User-Agent": "ai-orchestra-security-lab",
        })
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise VulnFeedImportError(f"could not reach {_SNYK_HOST}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise VulnFeedImportError(f"Snyk API returned HTTP {resp.status} from {path}: {raw[:500]!r}")
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        raise VulnFeedImportError(f"unexpected non-JSON response from Snyk API: {e}")
    return doc.get("issues") or []


def _snyk_shaped_findings(user_id):
    raw = []
    for issue in fetch_snyk_issues(user_id):
        issue_data = issue.get("issueData") or {}
        issue_id = issue_data.get("id") or issue.get("id", "unknown")
        title = issue_data.get("title", f"Snyk issue {issue_id}")
        severity = _SEVERITY_MAP.get((issue_data.get("severity") or "").lower(), "MEDIUM")
        pkg_name = issue.get("pkgName", "unknown-package")
        pkg_versions = issue.get("pkgVersions") or []
        cve_ids = issue_data.get("identifiers", {}).get("CVE") or []
        is_patchable = bool(issue.get("isPatched") is False and issue_data.get("isUpgradable"))
        raw.append({
            "title": f"Snyk issue: {pkg_name} ({title})",
            "category": "snyk_vulnerability",
            "severity_hint": severity,
            "affected_asset": f"{pkg_name}@{','.join(pkg_versions) or 'unknown version'}",
            "endpoint": pkg_name,
            "cve_id": cve_ids[0] if cve_ids else None,
            "deterministic_reasoning": (
                f"Snyk aggregated-issues pull found issue {issue_id} ({title}) affecting package "
                f"{pkg_name} (versions: {', '.join(pkg_versions) or 'unspecified'})."
            ),
            "remediation_recommendation": (
                f"Upgrade {pkg_name} to a non-vulnerable version." if is_patchable else
                f"No upgrade path is currently flagged as available for {pkg_name} per this issue -- "
                f"track upstream for a fix, or evaluate removing/replacing the dependency."
            ),
        })
    return raw


# ── dispatch (Snyk here, Dependabot delegated to dependabot_import.py) ──

def scan_findings(user_id, provider, dependabot_state="open"):
    """provider must be 'snyk' or 'dependabot'. 'dependabot' is a thin
    pass-through to dependabot_import.py's existing, unmodified
    fetch_alerts()/parse_alerts() -- see module docstring for why."""
    if provider == "snyk":
        return _snyk_shaped_findings(user_id)
    if provider == "dependabot":
        alerts = dependabot_import.fetch_alerts(user_id, state=dependabot_state)
        return dependabot_import.parse_alerts(alerts)
    raise VulnFeedImportError(f"unknown provider {provider!r} -- only 'snyk' or 'dependabot' are supported")
