# -*- coding: utf-8 -*-
"""
orchestra_security/slack_teams_alerts.py — v25's dedicated Slack/Teams
incoming-webhook alerting for new CRITICAL findings, ADDITIVE alongside
v5's existing generic webhook (`notifications.get_webhook_url()` /
`notifications.notify_critical_finding()`), not a replacement for it.

**Why this is a separate feature from the existing generic webhook,
not a config option on it**: `notifications.notify_critical_finding()`
already posts a plain `{"text": "..."}` JSON body to whatever URL is
configured, which happens to be accepted as-is by both a real Slack
incoming webhook and a legacy Teams "Office 365 Connector" webhook (both
tolerate a bare `text` field) — so a user who already configured the
v5 webhook with a Slack/Teams URL was, in a limited sense, already
getting alerts. This module exists to send something meaningfully
BETTER for each platform: a proper Slack Block Kit message (a colored
attachment-equivalent with distinct title/asset/category/finding-ID
fields, not one flat text blob) and a proper Teams `MessageCard`
(structured `facts` list, a `themeColor` matching severity/red for
CRITICAL) — richer, more scannable notifications than the v5 webhook's
single text string produces. A user can configure the v5 generic
webhook, this feature's Slack/Teams URLs, both, or neither
independently; nothing here disables or replaces the existing path.

**Fires from the exact same choke point as the existing webhook**:
`findings._maybe_notify_critical()` (the ONLY place any CRITICAL-finding
notification fires from — see findings.py) calls this module's
`notify_critical_finding_slack_teams()` right alongside its existing
call to `notifications.notify_critical_finding()`. Same trigger
condition (severity == CRITICAL, and only on transition into it for the
CVSS-rescore path, never a duplicate re-alert), same "opt-in, no-op
when nothing is configured, never raises, never blocks" posture.

**Delivery mechanics reused, not reinvented**: the actual POST is sent
via `notifications._post_webhook()` (this module's `_post_webhook`
call sites pass `secret=None` — neither Slack's nor Teams' incoming
webhook mechanism uses this codebase's own HMAC-signing scheme, that's
specific to `notifications.py`'s own custom webhook contract) — same
fire-and-forget background thread, same "any send failure is swallowed,
never raised, never retried" discipline, so a broken/unreachable
Slack/Teams URL can never turn a finding-creation request into an
error.

**Credential storage**: both webhook URLs are stored the same
plaintext-per-user-SQLite way every other credential in this codebase
is. Neither is a secret in the traditional sense (an incoming webhook
URL IS the credential, same as `notifications.py`'s existing generic
webhook URL) — shown back in `get_settings()` for the same reason the
existing webhook URL already is.

**What this does NOT do** (honesty, not a roadmap): does not alert on
HIGH/MEDIUM/LOW findings, state transitions, or anything else besides a
new (or newly re-scored to) CRITICAL finding — same narrow scope as v5's
original webhook trigger, not v7's broader opt-in state-change webhook.
Does not verify Slack's/Teams' own webhook signature/retry semantics
beyond a single best-effort POST — a transient failure is not retried.
"""

import threading

from . import notifications, storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "slack_teams_alerts"
_SEVERITY_COLOR = {"CRITICAL": "#D32F2F"}  # only CRITICAL ever triggers this module, kept as a
# dict (not a bare constant) in case a future version widens the trigger condition


def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    s = _load(user_id)
    return {
        "slack_webhook_url": s.get("slack_webhook_url", ""),
        "teams_webhook_url": s.get("teams_webhook_url", ""),
    }


def set_settings(user_id, slack_webhook_url=None, teams_webhook_url=None):
    s = _load(user_id)
    if slack_webhook_url is not None:
        s["slack_webhook_url"] = slack_webhook_url.strip()
    if teams_webhook_url is not None:
        s["teams_webhook_url"] = teams_webhook_url.strip()
    _save(user_id, s)
    return get_settings(user_id)


def _slack_payload(safe):
    return {
        "blocks": [
            {"type": "header", "text": {"type": "plain_text",
                                         "text": f"\U0001F6A8 CRITICAL finding: {safe['title']}"[:150]}},
            {"type": "section", "fields": [
                {"type": "mrkdwn", "text": f"*Assessment:*\n{safe['assessment_name']}"},
                {"type": "mrkdwn", "text": f"*Asset:*\n{safe['affected_asset'] or '(none)'}"},
                {"type": "mrkdwn", "text": f"*Category:*\n{safe['category']}"},
                {"type": "mrkdwn", "text": f"*Finding ID:*\n{safe['finding_id']}"},
            ]},
        ],
        # `text` is also included at the top level -- Slack shows it in
        # notification previews/screen readers even though `blocks`
        # renders the actual message body.
        "text": f"CRITICAL finding: {safe['title']}",
    }


def _teams_payload(safe):
    return {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": _SEVERITY_COLOR.get(safe["severity"], "#D32F2F"),
        "summary": f"CRITICAL finding: {safe['title']}",
        "title": f"\U0001F6A8 CRITICAL finding: {safe['title']}",
        "sections": [{
            "facts": [
                {"name": "Assessment", "value": safe["assessment_name"]},
                {"name": "Asset", "value": safe["affected_asset"] or "(none)"},
                {"name": "Category", "value": safe["category"]},
                {"name": "Finding ID", "value": safe["finding_id"]},
            ],
        }],
    }


def notify_critical_finding_slack_teams(user_id, assessment, finding):
    """See module docstring -- fires alongside
    notifications.notify_critical_finding(), same trigger condition,
    same never-raises/never-blocks posture."""
    if finding.get("severity") != "CRITICAL":
        return
    settings = get_settings(user_id)
    slack_url = settings["slack_webhook_url"]
    teams_url = settings["teams_webhook_url"]
    if not slack_url and not teams_url:
        return

    # Same redaction boundary notifications.notify_critical_finding()
    # already applies -- ordinary metadata, but never assumed safe.
    from . import audit
    safe = audit.redact({
        "assessment_name": assessment.get("name"),
        "finding_id": finding.get("id"),
        "title": finding.get("title"),
        "category": finding.get("category"),
        "affected_asset": finding.get("affected_asset"),
        "severity": finding.get("severity"),
    })

    if slack_url:
        threading.Thread(
            target=notifications._post_webhook, args=(slack_url, _slack_payload(safe), None), daemon=True,
        ).start()
    if teams_url:
        threading.Thread(
            target=notifications._post_webhook, args=(teams_url, _teams_payload(safe), None), daemon=True,
        ).start()
