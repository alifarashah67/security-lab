# -*- coding: utf-8 -*-
"""
orchestra_security/incident_alerting.py — v28's dedicated PagerDuty/
Opsgenie incident alerting for new CRITICAL findings, ADDITIVE
alongside v5's generic webhook AND v25's Slack/Teams alerts (not a
replacement for either) — a THIRD independent notification channel
firing from the exact same choke point.

**Fires from the exact same choke point as the existing two**:
`findings._maybe_notify_critical()` calls this module's
`notify_critical_finding_incident()` right alongside its existing
calls to `notifications.notify_critical_finding()` (v5) and
`slack_teams_alerts.notify_critical_finding_slack_teams()` (v25). Same
trigger condition (severity == CRITICAL), same "opt-in, no-op when
nothing is configured, never raises, never blocks" posture. A user can
configure any combination of the generic webhook, Slack/Teams, and
PagerDuty/Opsgenie independently — nothing here disables the others.

**Why PagerDuty reuses `notifications._post_webhook()` but Opsgenie
does not**: PagerDuty's Events API v2 (`POST
https://events.pagerduty.com/v2/enqueue`) authenticates via a
`routing_key` field INSIDE the JSON body — no custom header needed —
so it fits `_post_webhook()`'s existing `(url, payload, secret=None)`
shape exactly, same as Slack/Teams before it. Opsgenie's Alert API
(`POST https://api.opsgenie.com/v2/alerts`) authenticates via an
`Authorization: GenieKey <key>` HTTP header, which `_post_webhook()`
has no parameter for (it only supports this codebase's own HMAC-
signature header) — so this module has its own small, local POST
helper (`_post_opsgenie()`) for that one case, matching the
"module-local signer when the shared helper's shape doesn't fit"
precedent `container_registry_scan.py`/`cloud_cost_monitor.py` already
established for AWS's JSON-POST APIs, just for an HTTP header instead
of a request signature.

**Deduplication**: PagerDuty's `dedup_key` and Opsgenie's `alias` are
both set to `f"security-lab-finding:{finding_id}"` — re-triggering an
alert for the SAME finding_id updates/re-triggers the existing
incident rather than opening a new, duplicate one on each platform's
own side (both platforms' own APIs handle this natively; this module
does not implement its own dedup logic).

**This module NEVER resolves/acknowledges an incident** — only
`event_action: "trigger"` (PagerDuty) / alert creation (Opsgenie) is
ever sent. Resolving an incident once a finding is remediated is a
human/on-call-process decision, not something this codebase should
infer and act on automatically.

**Opsgenie region**: Opsgenie has two separate API hosts depending on
which data-center region an account was created in
(`api.opsgenie.com` for US, `api.eu.opsgenie.com` for EU) — a wrong
region setting produces an auth failure against the correct-looking
key, a real, named gotcha this module's settings surface explicitly
via a `region` field (default `"us"`) rather than hardcoding one host.

**Credential storage**: same plaintext-per-user-SQLite convention as
every other credential in this codebase.
"""

import http.client
import json
import threading

from . import notifications, storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "incident_alerting"
_REQUEST_TIMEOUT_S = 15
_PAGERDUTY_EVENTS_URL = "https://events.pagerduty.com/v2/enqueue"
_OPSGENIE_HOSTS = {"us": "api.opsgenie.com", "eu": "api.eu.opsgenie.com"}


def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    s = _load(user_id)
    return {
        "pagerduty_routing_key_configured": bool(s.get("pagerduty_routing_key")),
        "opsgenie_api_key_configured": bool(s.get("opsgenie_api_key")),
        "opsgenie_region": s.get("opsgenie_region", "us"),
    }


def set_settings(user_id, pagerduty_routing_key=None, opsgenie_api_key=None, opsgenie_region=None):
    s = _load(user_id)
    if pagerduty_routing_key is not None:
        s["pagerduty_routing_key"] = pagerduty_routing_key.strip()
    if opsgenie_api_key is not None:
        s["opsgenie_api_key"] = opsgenie_api_key.strip()
    if opsgenie_region is not None:
        opsgenie_region = opsgenie_region.strip().lower()
        if opsgenie_region not in _OPSGENIE_HOSTS:
            raise ValueError(f"opsgenie_region must be one of {sorted(_OPSGENIE_HOSTS)}")
        s["opsgenie_region"] = opsgenie_region
    _save(user_id, s)
    return get_settings(user_id)


def _pagerduty_payload(routing_key, safe):
    dedup_key = f"security-lab-finding:{safe['finding_id']}"
    return {
        "routing_key": routing_key,
        "event_action": "trigger",
        "dedup_key": dedup_key,
        "payload": {
            "summary": f"CRITICAL finding: {safe['title']}"[:1024],
            "source": safe["assessment_name"] or "AI Orchestra Security Lab",
            "severity": "critical",
            "custom_details": {
                "assessment": safe["assessment_name"],
                "affected_asset": safe["affected_asset"] or "(none)",
                "category": safe["category"],
                "finding_id": safe["finding_id"],
            },
        },
    }


def _opsgenie_payload(safe):
    alias = f"security-lab-finding:{safe['finding_id']}"
    return {
        "message": f"CRITICAL finding: {safe['title']}"[:130],
        "alias": alias,
        "description": f"Assessment: {safe['assessment_name']}\nAsset: {safe['affected_asset'] or '(none)'}\n"
                       f"Category: {safe['category']}\nFinding ID: {safe['finding_id']}",
        "priority": "P1",
        "source": "AI Orchestra Security Lab",
        "tags": ["security-lab", "critical-finding"],
    }


def _post_opsgenie(api_key, region, payload):
    """Local POST helper -- see module docstring for why this isn't
    notifications._post_webhook() (Opsgenie needs a custom
    Authorization header, which that shared helper has no parameter
    for). Swallows all failures, same never-raises posture as
    _post_webhook() -- this always runs in a background thread."""
    host = _OPSGENIE_HOSTS.get(region, _OPSGENIE_HOSTS["us"])
    body = json.dumps(payload).encode("utf-8")
    try:
        conn = http.client.HTTPSConnection(host, timeout=_REQUEST_TIMEOUT_S)
        try:
            conn.request("POST", "/v2/alerts", body=body, headers={
                "Content-Type": "application/json", "Authorization": f"GenieKey {api_key}",
            })
            resp = conn.getresponse()
            resp.read()
        finally:
            conn.close()
    except OSError:
        pass  # fire-and-forget -- never raise into the finding-creation request


def notify_critical_finding_incident(user_id, assessment, finding):
    """See module docstring -- fires alongside the two existing
    CRITICAL-finding notification paths, same trigger condition, same
    never-raises/never-blocks posture."""
    if finding.get("severity") != "CRITICAL":
        return
    settings = get_settings(user_id)
    s = _load(user_id)
    pagerduty_key = (s.get("pagerduty_routing_key") or "").strip()
    opsgenie_key = (s.get("opsgenie_api_key") or "").strip()
    if not pagerduty_key and not opsgenie_key:
        return

    from . import audit
    safe = audit.redact({
        "assessment_name": assessment.get("name"),
        "finding_id": finding.get("id"),
        "title": finding.get("title"),
        "category": finding.get("category"),
        "affected_asset": finding.get("affected_asset"),
    })

    if pagerduty_key:
        threading.Thread(
            target=notifications._post_webhook,
            args=(_PAGERDUTY_EVENTS_URL, _pagerduty_payload(pagerduty_key, safe), None), daemon=True,
        ).start()
    if opsgenie_key:
        threading.Thread(
            target=_post_opsgenie,
            args=(opsgenie_key, settings["opsgenie_region"], _opsgenie_payload(safe)), daemon=True,
        ).start()
