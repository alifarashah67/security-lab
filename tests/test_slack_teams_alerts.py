# -*- coding: utf-8 -*-
"""tests/test_slack_teams_alerts.py — v25's dedicated Slack/Teams
CRITICAL-finding alerting (orchestra_security/slack_teams_alerts.py):
settings, payload shape for each platform, the trigger condition
(severity == CRITICAL only), and that it fires ADDITIVELY alongside
(not instead of) v5's existing generic webhook via
findings._maybe_notify_critical()."""

import time

import pytest

from orchestra_security import findings as findings_mod
from orchestra_security import notifications, slack_teams_alerts as sta


# ── settings ──────────────────────────────────────────────────────────

def test_default_settings():
    s = sta.get_settings("slkt-user1")
    assert s == {"slack_webhook_url": "", "teams_webhook_url": ""}


def test_set_settings_stores_both_urls():
    s = sta.set_settings("slkt-user2", slack_webhook_url="https://hooks.slack.com/x",
                          teams_webhook_url="https://outlook.office.com/webhook/y")
    assert s["slack_webhook_url"] == "https://hooks.slack.com/x"
    assert s["teams_webhook_url"] == "https://outlook.office.com/webhook/y"


def test_settings_are_independent():
    sta.set_settings("slkt-user3", slack_webhook_url="https://hooks.slack.com/x")
    s = sta.get_settings("slkt-user3")
    assert s["slack_webhook_url"] == "https://hooks.slack.com/x"
    assert s["teams_webhook_url"] == ""


# ── payload shape ────────────────────────────────────────────────────

def test_slack_payload_shape():
    safe = {"assessment_name": "Prod", "finding_id": "fnd_1", "title": "Public bucket",
            "category": "aws_s3_public_acl", "affected_asset": "my-bucket", "severity": "CRITICAL"}
    payload = sta._slack_payload(safe)
    assert "blocks" in payload
    header = payload["blocks"][0]
    assert header["type"] == "header"
    assert "Public bucket" in header["text"]["text"]
    assert "text" in payload  # top-level fallback text for notification previews


def test_teams_payload_shape():
    safe = {"assessment_name": "Prod", "finding_id": "fnd_1", "title": "Public bucket",
            "category": "aws_s3_public_acl", "affected_asset": "my-bucket", "severity": "CRITICAL"}
    payload = sta._teams_payload(safe)
    assert payload["@type"] == "MessageCard"
    assert payload["themeColor"] == "#D32F2F"
    facts = {f["name"]: f["value"] for f in payload["sections"][0]["facts"]}
    assert facts["Finding ID"] == "fnd_1"
    assert facts["Asset"] == "my-bucket"


# ── trigger + delivery ────────────────────────────────────────────────

def test_no_op_when_nothing_configured(monkeypatch):
    fired = []
    monkeypatch.setattr(notifications, "_post_webhook", lambda *a, **k: fired.append(a))
    sta.notify_critical_finding_slack_teams(
        "slkt-user4", {"id": "a1", "name": "Prod"}, {"id": "f1", "severity": "CRITICAL", "title": "x"},
    )
    time.sleep(0.05)
    assert fired == []


def test_no_op_for_non_critical_severity(monkeypatch):
    sta.set_settings("slkt-user5", slack_webhook_url="https://hooks.slack.com/x")
    fired = []
    monkeypatch.setattr(notifications, "_post_webhook", lambda *a, **k: fired.append(a))
    sta.notify_critical_finding_slack_teams(
        "slkt-user5", {"id": "a1", "name": "Prod"}, {"id": "f1", "severity": "HIGH", "title": "x"},
    )
    time.sleep(0.05)
    assert fired == []


def test_fires_slack_only_when_only_slack_configured(monkeypatch):
    sta.set_settings("slkt-user6", slack_webhook_url="https://hooks.slack.com/x")
    fired = []
    monkeypatch.setattr(notifications, "_post_webhook", lambda url, payload, secret=None: fired.append(url))
    sta.notify_critical_finding_slack_teams(
        "slkt-user6", {"id": "a1", "name": "Prod"},
        {"id": "f1", "severity": "CRITICAL", "title": "Public bucket", "category": "aws_s3_public_acl",
         "affected_asset": "my-bucket"},
    )
    time.sleep(0.05)
    assert fired == ["https://hooks.slack.com/x"]


def test_fires_both_when_both_configured(monkeypatch):
    sta.set_settings("slkt-user7", slack_webhook_url="https://hooks.slack.com/x",
                      teams_webhook_url="https://outlook.office.com/webhook/y")
    fired = []
    monkeypatch.setattr(notifications, "_post_webhook", lambda url, payload, secret=None: fired.append(url))
    sta.notify_critical_finding_slack_teams(
        "slkt-user7", {"id": "a1", "name": "Prod"},
        {"id": "f1", "severity": "CRITICAL", "title": "Public bucket", "category": "aws_s3_public_acl",
         "affected_asset": "my-bucket"},
    )
    time.sleep(0.05)
    assert set(fired) == {"https://hooks.slack.com/x", "https://outlook.office.com/webhook/y"}


# ── integration with findings.py's existing notify choke point ─────────

def test_fires_additively_alongside_existing_webhook(monkeypatch):
    """The v5 generic webhook and this v25 feature must both fire from
    the SAME create_finding() call when both are configured -- neither
    should disable or replace the other."""
    import orchestra_security.notifications as notifications_mod
    notifications_mod.set_webhook_url("slkt-user8", "https://example.com/generic-hook")
    sta.set_settings("slkt-user8", slack_webhook_url="https://hooks.slack.com/x")

    posted_urls = []
    monkeypatch.setattr(notifications_mod, "_post_webhook", lambda url, payload, secret=None: posted_urls.append(url))

    findings_mod.create_finding(
        "slkt-user8", "assess-1", title="Public bucket", category="aws_s3_public_acl", severity="CRITICAL",
        affected_asset="my-bucket", endpoint="s3://my-bucket", evidence_ids=[], generated_by_tool="aws_scan",
        deterministic_reasoning="test",
    )
    time.sleep(0.05)
    assert set(posted_urls) == {"https://example.com/generic-hook", "https://hooks.slack.com/x"}


# ── route-level tests ───────────────────────────────────────────────────

def test_settings_route(client):
    from tests.conftest import login
    login(client, "slkt-route-user1")
    r = client.get("/security/api/settings/slack-teams-alerts")
    assert r.status_code == 200
    r = client.post("/security/api/settings/slack-teams-alerts",
                     json={"slack_webhook_url": "https://hooks.slack.com/z"})
    assert r.status_code == 200
    assert r.get_json()["settings"]["slack_webhook_url"] == "https://hooks.slack.com/z"
