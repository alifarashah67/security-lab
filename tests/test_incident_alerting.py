# -*- coding: utf-8 -*-
"""tests/test_incident_alerting.py — v28's dedicated PagerDuty/Opsgenie
CRITICAL-finding incident alerting (orchestra_security/incident_alerting.py):
settings, payload shape for each platform, the trigger condition
(severity == CRITICAL only), and that it fires ADDITIVELY alongside
(not instead of) v5's webhook and v25's Slack/Teams alerts via
findings._maybe_notify_critical(). PagerDuty reuses
notifications._post_webhook() (monkeypatched); Opsgenie uses this
module's own _post_opsgenie() (also monkeypatched) -- neither ever
makes a real network call in these tests."""

import time

import pytest

from orchestra_security import findings as findings_mod
from orchestra_security import incident_alerting as ia
from orchestra_security import notifications


# ── settings ──────────────────────────────────────────────────────────

def test_default_settings():
    s = ia.get_settings("incal-user1")
    assert s == {"pagerduty_routing_key_configured": False, "opsgenie_api_key_configured": False,
                 "opsgenie_region": "us"}


def test_set_settings_stores_both():
    s = ia.set_settings("incal-user2", pagerduty_routing_key="pd-key", opsgenie_api_key="og-key",
                         opsgenie_region="eu")
    assert s == {"pagerduty_routing_key_configured": True, "opsgenie_api_key_configured": True,
                 "opsgenie_region": "eu"}


def test_set_settings_rejects_bad_region():
    with pytest.raises(ValueError, match="opsgenie_region"):
        ia.set_settings("incal-user3", opsgenie_region="asia")


# ── payload shape ────────────────────────────────────────────────────

def test_pagerduty_payload_shape():
    safe = {"assessment_name": "Prod", "finding_id": "fnd_1", "title": "Public bucket",
            "category": "aws_s3_public_acl", "affected_asset": "my-bucket"}
    payload = ia._pagerduty_payload("pd-routing-key", safe)
    assert payload["routing_key"] == "pd-routing-key"
    assert payload["event_action"] == "trigger"
    assert payload["dedup_key"] == "security-lab-finding:fnd_1"
    assert payload["payload"]["severity"] == "critical"
    assert "Public bucket" in payload["payload"]["summary"]


def test_opsgenie_payload_shape():
    safe = {"assessment_name": "Prod", "finding_id": "fnd_1", "title": "Public bucket",
            "category": "aws_s3_public_acl", "affected_asset": "my-bucket"}
    payload = ia._opsgenie_payload(safe)
    assert payload["alias"] == "security-lab-finding:fnd_1"
    assert payload["priority"] == "P1"
    assert "Public bucket" in payload["message"]


# ── trigger + delivery ────────────────────────────────────────────────

def test_no_op_when_nothing_configured(monkeypatch):
    fired = []
    monkeypatch.setattr(notifications, "_post_webhook", lambda *a, **k: fired.append(a))
    monkeypatch.setattr(ia, "_post_opsgenie", lambda *a, **k: fired.append(a))
    ia.notify_critical_finding_incident(
        "incal-user4", {"id": "a1", "name": "Prod"}, {"id": "f1", "severity": "CRITICAL", "title": "x"},
    )
    time.sleep(0.05)
    assert fired == []


def test_no_op_for_non_critical_severity(monkeypatch):
    ia.set_settings("incal-user5", pagerduty_routing_key="pd-key")
    fired = []
    monkeypatch.setattr(notifications, "_post_webhook", lambda *a, **k: fired.append(a))
    ia.notify_critical_finding_incident(
        "incal-user5", {"id": "a1", "name": "Prod"}, {"id": "f1", "severity": "HIGH", "title": "x"},
    )
    time.sleep(0.05)
    assert fired == []


def test_fires_pagerduty_only_when_only_pagerduty_configured(monkeypatch):
    ia.set_settings("incal-user6", pagerduty_routing_key="pd-key")
    fired = []
    monkeypatch.setattr(notifications, "_post_webhook", lambda url, payload, secret=None: fired.append(url))
    ia.notify_critical_finding_incident(
        "incal-user6", {"id": "a1", "name": "Prod"},
        {"id": "f1", "severity": "CRITICAL", "title": "Public bucket", "category": "aws_s3_public_acl",
         "affected_asset": "my-bucket"},
    )
    time.sleep(0.05)
    assert fired == [ia._PAGERDUTY_EVENTS_URL]


def test_fires_opsgenie_only_when_only_opsgenie_configured(monkeypatch):
    ia.set_settings("incal-user7", opsgenie_api_key="og-key")
    fired = []
    monkeypatch.setattr(ia, "_post_opsgenie", lambda api_key, region, payload: fired.append((api_key, region)))
    ia.notify_critical_finding_incident(
        "incal-user7", {"id": "a1", "name": "Prod"},
        {"id": "f1", "severity": "CRITICAL", "title": "Public bucket", "category": "aws_s3_public_acl",
         "affected_asset": "my-bucket"},
    )
    time.sleep(0.05)
    assert fired == [("og-key", "us")]


def test_fires_both_when_both_configured(monkeypatch):
    ia.set_settings("incal-user8", pagerduty_routing_key="pd-key", opsgenie_api_key="og-key")
    pd_fired, og_fired = [], []
    monkeypatch.setattr(notifications, "_post_webhook", lambda url, payload, secret=None: pd_fired.append(url))
    monkeypatch.setattr(ia, "_post_opsgenie", lambda api_key, region, payload: og_fired.append(api_key))
    ia.notify_critical_finding_incident(
        "incal-user8", {"id": "a1", "name": "Prod"},
        {"id": "f1", "severity": "CRITICAL", "title": "Public bucket", "category": "aws_s3_public_acl",
         "affected_asset": "my-bucket"},
    )
    time.sleep(0.05)
    assert pd_fired == [ia._PAGERDUTY_EVENTS_URL]
    assert og_fired == ["og-key"]


# ── integration with findings.py's existing notify choke point ─────────

def test_fires_additively_alongside_slack_teams_and_webhook(monkeypatch):
    """v5's generic webhook, v25's Slack/Teams alerts, and this v28
    feature must ALL fire from the SAME create_finding() call when
    configured -- none should disable or replace another."""
    import orchestra_security.notifications as notifications_mod
    import orchestra_security.slack_teams_alerts as sta

    notifications_mod.set_webhook_url("incal-user9", "https://example.com/generic-hook")
    sta.set_settings("incal-user9", slack_webhook_url="https://hooks.slack.com/x")
    ia.set_settings("incal-user9", pagerduty_routing_key="pd-key")

    posted_urls = []
    monkeypatch.setattr(notifications_mod, "_post_webhook", lambda url, payload, secret=None: posted_urls.append(url))

    findings_mod.create_finding(
        "incal-user9", "assess-1", title="Public bucket", category="aws_s3_public_acl", severity="CRITICAL",
        affected_asset="my-bucket", endpoint="s3://my-bucket", evidence_ids=[], generated_by_tool="aws_scan",
        deterministic_reasoning="test",
    )
    time.sleep(0.05)
    assert set(posted_urls) == {"https://example.com/generic-hook", "https://hooks.slack.com/x",
                                 ia._PAGERDUTY_EVENTS_URL}


# ── route-level tests ───────────────────────────────────────────────────

def test_settings_route(client):
    from tests.conftest import login
    login(client, "incal-route-user1")
    r = client.get("/security/api/settings/incident-alerting")
    assert r.status_code == 200
    r = client.post("/security/api/settings/incident-alerting",
                     json={"pagerduty_routing_key": "pd-key-z", "opsgenie_region": "eu"})
    assert r.status_code == 200
    settings = r.get_json()["settings"]
    assert settings["pagerduty_routing_key_configured"] is True
    assert settings["opsgenie_region"] == "eu"


def test_settings_route_rejects_bad_region(client):
    from tests.conftest import login
    login(client, "incal-route-user2")
    r = client.post("/security/api/settings/incident-alerting", json={"opsgenie_region": "mars"})
    assert r.status_code == 400
