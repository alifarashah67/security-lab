# -*- coding: utf-8 -*-
"""
orchestra_security/slack_workspace_scan.py — v29's live, read-only
Slack WORKSPACE security posture scan: a new credential (a Slack Bot
User OAuth Token, `xoxb-...`), with no existing Slack integration in
this codebase to reuse (v25's `slack_teams_alerts.py` is an OUTBOUND
incoming-webhook poster with no API token and no read access at all —
a completely different credential shape and a completely different
direction of data flow; nothing to share with this module).

Two independent, account-level checks, same "account-level live
scanner bypasses runner.py, called directly from its own route" pattern
as `secrets_manager_scan.py`/`github_org_security_scan.py`/
`credential_leak_check.py` before it (see those modules' docstrings,
and `security_lab.py`'s route for why — a per-user stored credential
can't flow through `runner.execute_action()` without leaking into its
own audit-log call).

**Check 1 — externally-shared channels**: `conversations.list` already
returns `is_ext_shared` (this channel is shared with a Slack Connect
partner) per channel, no separate API call needed. Flagged HIGH —
whatever data flows through an externally-shared channel is visible to
people outside this workspace's own organization by design; this is
not necessarily a MISCONFIGURATION (Slack Connect is a deliberate,
often-desired feature), but it IS worth surfacing as something a
security review should be aware of, same "not proof of wrongdoing,
worth a human look" framing this codebase uses for public S3 buckets,
subdomain takeover candidates, etc.

**Check 2 — installed apps/bots with broad OAuth scopes — HONESTLY
LIMITED, read this before treating an empty result as "no such apps
exist"**: Slack's `admin.apps.approved.list` endpoint is the only Web
API surface that returns an installed app's actual GRANTED OAuth
scopes, and it is an Enterprise Grid ADMIN API — it requires an
org-level token with `admin.apps:read`, which an ordinary
single-workspace bot token (the only credential this module asks for)
can never have. This module CALLS that endpoint anyway (using the SAME
configured bot token) and, if the workspace is not Enterprise Grid or
the token lacks admin scope (Slack returns `missing_scope` or
`not_allowed_token_type`), the app-scope check is SILENTLY SKIPPED —
not flagged, not errored — exactly like `email_security_scan.py`'s
DKIM check skips (not flags) when no selector is configured. Most
workspaces using this feature will see zero findings from this check,
which means "could not be checked with this token," not "no risky
apps." See `SECURITY_MODEL.md` for this limitation stated again next
to the scan's UI panel.

**Read-only, by construction**: only `conversations.list` and
`admin.apps.approved.list` are ever called — no message content is
ever read, no channel is ever joined/archived/modified, no app is ever
approved/removed.
"""

import http.client
import json
import urllib.parse

from . import storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "slack_workspace_scan"
_REQUEST_TIMEOUT_S = 10
_MAX_PAGES = 20  # generous cap -- avoids an unbounded loop against a malformed/malicious cursor response

# See module docstring's Check 2 -- a curated, inevitably incomplete
# set of Slack OAuth scopes considered "broad" (workspace-wide reach,
# write access, or PII access) rather than narrowly scoped to one
# channel/purpose.
_BROAD_SCOPES = {
    "admin", "users:read.email", "channels:manage", "channels:write.invites",
    "groups:write", "files:write", "chat:write.public", "usergroups:write",
    "admin.users:write", "admin.conversations:write",
}


class SlackWorkspaceScanError(Exception):
    pass


def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    s = _load(user_id)
    return {"bot_token_configured": bool(s.get("bot_token"))}


def set_settings(user_id, bot_token=None):
    s = _load(user_id)
    if bot_token is not None:
        s["bot_token"] = bot_token.strip()
    _save(user_id, s)
    return get_settings(user_id)


def _bot_token(user_id):
    token = _load(user_id).get("bot_token", "")
    if not token:
        raise SlackWorkspaceScanError("missing Slack settings -- configure a Bot User OAuth Token first")
    return token


def _slack_get(bot_token, method, params=None):
    """GET against Slack's Web API (`slack.com/api/<method>`). Slack's
    Web API always returns HTTP 200 even on failure, with `ok: false`
    and an `error` string in the body -- checked explicitly below,
    since a raw HTTP-status check (like every other adapter in this
    codebase uses) would silently treat a Slack-level auth/scope
    failure as success."""
    query = ("?" + urllib.parse.urlencode(params)) if params else ""
    conn = http.client.HTTPSConnection("slack.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", f"/api/{method}{query}", headers={"Authorization": f"Bearer {bot_token}"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise SlackWorkspaceScanError(f"could not reach Slack: {e}")
    finally:
        conn.close()
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise SlackWorkspaceScanError("Slack API returned an unparseable response")
    return parsed


# ── Check 1: externally-shared channels ─────────────────────────────

def _list_channels(bot_token):
    channels = []
    cursor = ""
    for _ in range(_MAX_PAGES):
        params = {"types": "public_channel,private_channel", "limit": "200"}
        if cursor:
            params["cursor"] = cursor
        doc = _slack_get(bot_token, "conversations.list", params)
        if not doc.get("ok"):
            raise SlackWorkspaceScanError(f"Slack conversations.list failed: {doc.get('error', 'unknown error')}")
        channels.extend(doc.get("channels", []))
        cursor = (doc.get("response_metadata") or {}).get("next_cursor", "")
        if not cursor:
            break
    return channels


def _external_sharing_findings(bot_token):
    findings = []
    for ch in _list_channels(bot_token):
        if not ch.get("is_ext_shared"):
            continue
        name = ch.get("name", ch.get("id", "?"))
        findings.append({
            "title": f"Slack channel #{name} is shared externally (Slack Connect)",
            "category": "slack_channel_externally_shared",
            "severity_hint": "HIGH",
            "affected_asset": f"#{name}",
            "endpoint": ch.get("id", ""),
            "deterministic_reasoning": f"Slack conversations.list reports is_ext_shared=true for #{name} -- "
                                       f"this channel is accessible to members of at least one external "
                                       f"organization via Slack Connect. Not necessarily a misconfiguration "
                                       f"(Slack Connect is often intentional) -- worth a human review of what "
                                       f"is shared in this channel.",
            "remediation_recommendation": "Confirm this channel's external sharing is intentional and that no "
                                          "sensitive internal information is posted there.",
        })
    return findings


# ── Check 2: installed apps with broad OAuth scopes (honestly limited) ──

def _broad_scope_app_findings(bot_token):
    doc = _slack_get(bot_token, "admin.apps.approved.list", {"limit": "100"})
    if not doc.get("ok"):
        # See module docstring's Check 2 -- missing_scope/not_allowed_token_type
        # on a non-Enterprise-Grid or non-admin token is EXPECTED, not an
        # error -- silently skip this check rather than flag or raise.
        if doc.get("error") in ("missing_scope", "not_allowed_token_type", "org_not_found"):
            return []
        raise SlackWorkspaceScanError(f"Slack admin.apps.approved.list failed: {doc.get('error', 'unknown error')}")
    findings = []
    for entry in doc.get("approved_apps", []):
        app = entry.get("app") or {}
        app_name = app.get("name", app.get("id", "?"))
        scopes = entry.get("scopes") or {}
        granted = set()
        for scope_list in scopes.values():
            if isinstance(scope_list, list):
                granted.update(scope_list)
        broad = sorted(granted & _BROAD_SCOPES)
        if not broad:
            continue
        findings.append({
            "title": f"Slack app '{app_name}' holds broad OAuth scopes: {', '.join(broad)}",
            "category": "slack_app_broad_oauth_scope",
            "severity_hint": "HIGH",
            "affected_asset": app_name,
            "endpoint": app.get("id", ""),
            "deterministic_reasoning": f"Slack admin.apps.approved.list reports app {app_name!r} holds "
                                       f"scope(s) {broad} -- matched against this module's curated 'broad "
                                       f"reach' scope list (workspace-wide, write, or PII-access scopes).",
            "remediation_recommendation": "Review whether this app genuinely needs these scopes; remove or "
                                          "downscope it via Slack's App Directory / admin console if not.",
        })
    return findings


# ── dispatch ─────────────────────────────────────────────────────────

def scan_findings(user_id, check):
    """check must be 'external_sharing' or 'broad_scope_apps'."""
    bot_token = _bot_token(user_id)
    if check == "external_sharing":
        return _external_sharing_findings(bot_token)
    if check == "broad_scope_apps":
        return _broad_scope_app_findings(bot_token)
    raise SlackWorkspaceScanError(f"unknown check {check!r} -- only 'external_sharing' or 'broad_scope_apps'")
