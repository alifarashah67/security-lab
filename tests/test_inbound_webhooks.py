# -*- coding: utf-8 -*-
"""tests/test_inbound_webhooks.py — v18's inbound GitHub/Jira ticket
sync webhooks (orchestra_security/inbound_webhooks.py and the two
receiver routes). No real network calls -- these are inbound HTTP
requests we construct ourselves against the Flask test client."""

import hashlib
import hmac
import json

import pytest

from orchestra_security import findings as findings_mod, inbound_webhooks, storage


def _make_assessment(user_id, aid="a1"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": "Inbound Webhook Test", "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True,
    })


def _make_finding_with_ticket(user_id, aid, provider, ticket_id):
    f = findings_mod.create_finding(
        user_id, aid, title="finding", category="http_misconfiguration", severity="HIGH",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    return findings_mod.attach_ticket(user_id, f["id"], provider=provider, ticket_id=ticket_id,
                                       ticket_url=f"https://example.com/{ticket_id}")


# ── secret storage ───────────────────────────────────────────────────

def test_no_secret_configured_by_default():
    assert inbound_webhooks.get_inbound_webhook_secret("iw-user1", "github") == ""
    assert inbound_webhooks.has_inbound_webhook_secret("iw-user1", "github") is False


def test_set_and_get_secret():
    inbound_webhooks.set_inbound_webhook_secret("iw-user2", "github", "s3cr3t")
    assert inbound_webhooks.get_inbound_webhook_secret("iw-user2", "github") == "s3cr3t"
    assert inbound_webhooks.has_inbound_webhook_secret("iw-user2", "github") is True


def test_set_secret_rejects_unknown_provider():
    with pytest.raises(inbound_webhooks.InboundWebhookError):
        inbound_webhooks.set_inbound_webhook_secret("iw-user3", "bitbucket", "x")


def test_github_and_jira_secrets_are_independent():
    inbound_webhooks.set_inbound_webhook_secret("iw-user4", "github", "gh-secret")
    inbound_webhooks.set_inbound_webhook_secret("iw-user4", "jira", "jira-secret")
    assert inbound_webhooks.get_inbound_webhook_secret("iw-user4", "github") == "gh-secret"
    assert inbound_webhooks.get_inbound_webhook_secret("iw-user4", "jira") == "jira-secret"


# ── signature / token verification ──────────────────────────────────

def test_verify_github_signature_accepts_correct_hmac():
    secret = "mysecret"
    body = b'{"action": "closed"}'
    sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert inbound_webhooks.verify_github_signature(secret, body, sig) is True


def test_verify_github_signature_rejects_wrong_secret():
    body = b'{"action": "closed"}'
    sig = "sha256=" + hmac.new(b"wrong", body, hashlib.sha256).hexdigest()
    assert inbound_webhooks.verify_github_signature("mysecret", body, sig) is False


def test_verify_github_signature_rejects_missing_header():
    assert inbound_webhooks.verify_github_signature("mysecret", b"{}", "") is False


def test_verify_github_signature_rejects_malformed_header():
    assert inbound_webhooks.verify_github_signature("mysecret", b"{}", "not-sha256-prefixed") is False


def test_verify_github_signature_rejects_when_no_secret_configured():
    body = b'{"action": "closed"}'
    sig = "sha256=" + hmac.new(b"anything", body, hashlib.sha256).hexdigest()
    assert inbound_webhooks.verify_github_signature("", body, sig) is False


def test_verify_shared_token_accepts_match():
    assert inbound_webhooks.verify_shared_token("token123", "token123") is True


def test_verify_shared_token_rejects_mismatch():
    assert inbound_webhooks.verify_shared_token("token123", "wrong") is False


def test_verify_shared_token_rejects_empty():
    assert inbound_webhooks.verify_shared_token("", "") is False
    assert inbound_webhooks.verify_shared_token("token123", "") is False


# ── handle_github_event() ────────────────────────────────────────────

def test_github_event_syncs_matching_finding():
    user_id = "iw-user5"
    _make_assessment(user_id)
    _make_finding_with_ticket(user_id, "a1", "github", "42")
    updated = inbound_webhooks.handle_github_event(user_id, {"action": "closed", "issue": {"number": 42, "state": "closed"}})
    assert len(updated) == 1
    assert updated[0]["ticket_status"] == "closed"
    assert updated[0]["ticket_resolved"] is True


def test_github_event_no_match_returns_empty():
    user_id = "iw-user6"
    _make_assessment(user_id)
    updated = inbound_webhooks.handle_github_event(user_id, {"issue": {"number": 999, "state": "closed"}})
    assert updated == []


def test_github_event_non_issue_shape_is_a_noop():
    user_id = "iw-user7"
    _make_assessment(user_id)
    assert inbound_webhooks.handle_github_event(user_id, {"zen": "ping event"}) == []


def test_github_event_updates_all_findings_sharing_same_ticket():
    user_id = "iw-user8"
    _make_assessment(user_id)
    _make_finding_with_ticket(user_id, "a1", "github", "7")
    _make_finding_with_ticket(user_id, "a1", "github", "7")
    updated = inbound_webhooks.handle_github_event(user_id, {"issue": {"number": 7, "state": "closed"}})
    assert len(updated) == 2


# ── handle_jira_event() ───────────────────────────────────────────────

def test_jira_event_syncs_matching_finding():
    user_id = "iw-user9"
    _make_assessment(user_id)
    _make_finding_with_ticket(user_id, "a1", "jira", "PROJ-1")
    payload = {"issue": {"key": "PROJ-1", "fields": {"status": {"name": "Done", "statusCategory": {"key": "done"}}}}}
    updated = inbound_webhooks.handle_jira_event(user_id, payload)
    assert len(updated) == 1
    assert updated[0]["ticket_status"] == "Done"
    assert updated[0]["ticket_resolved"] is True


def test_jira_event_not_done_category_is_unresolved():
    user_id = "iw-user10"
    _make_assessment(user_id)
    _make_finding_with_ticket(user_id, "a1", "jira", "PROJ-2")
    payload = {"issue": {"key": "PROJ-2", "fields": {"status": {"name": "In Progress", "statusCategory": {"key": "indeterminate"}}}}}
    updated = inbound_webhooks.handle_jira_event(user_id, payload)
    assert updated[0]["ticket_resolved"] is False


def test_jira_event_non_issue_shape_is_a_noop():
    user_id = "iw-user11"
    _make_assessment(user_id)
    assert inbound_webhooks.handle_jira_event(user_id, {"webhookEvent": "ping"}) == []


# ── route-level tests ────────────────────────────────────────────────

def test_github_webhook_route_accepts_valid_signature(client):
    from tests.conftest import login
    login(client, "iw-route-user1")
    inbound_webhooks.set_inbound_webhook_secret("iw-route-user1", "github", "route-secret")
    r = client.post("/security/api/assessments", json={"name": "Route Test"})
    aid = r.get_json()["assessment"]["id"]
    _make_finding_with_ticket("iw-route-user1", aid, "github", "10")

    body = json.dumps({"issue": {"number": 10, "state": "closed"}}).encode()
    sig = "sha256=" + hmac.new(b"route-secret", body, hashlib.sha256).hexdigest()
    r = client.post(
        f"/security/api/webhooks/inbound/iw-route-user1/github",
        data=body, content_type="application/json",
        headers={"X-Hub-Signature-256": sig},
    )
    assert r.status_code == 200
    assert r.get_json()["updated_count"] == 1


def test_github_webhook_route_rejects_bad_signature(client):
    from tests.conftest import login
    login(client, "iw-route-user2")
    inbound_webhooks.set_inbound_webhook_secret("iw-route-user2", "github", "route-secret")
    body = json.dumps({"issue": {"number": 10, "state": "closed"}}).encode()
    r = client.post(
        "/security/api/webhooks/inbound/iw-route-user2/github",
        data=body, content_type="application/json",
        headers={"X-Hub-Signature-256": "sha256=deadbeef"},
    )
    assert r.status_code == 401


def test_jira_webhook_route_accepts_valid_token(client):
    from tests.conftest import login
    login(client, "iw-route-user3")
    inbound_webhooks.set_inbound_webhook_secret("iw-route-user3", "jira", "jira-token")
    r = client.post("/security/api/assessments", json={"name": "Route Test"})
    aid = r.get_json()["assessment"]["id"]
    _make_finding_with_ticket("iw-route-user3", aid, "jira", "PROJ-5")

    payload = {"issue": {"key": "PROJ-5", "fields": {"status": {"name": "Done", "statusCategory": {"key": "done"}}}}}
    r = client.post(
        "/security/api/webhooks/inbound/iw-route-user3/jira?token=jira-token",
        json=payload,
    )
    assert r.status_code == 200
    assert r.get_json()["updated_count"] == 1


def test_jira_webhook_route_rejects_missing_token(client):
    from tests.conftest import login
    login(client, "iw-route-user4")
    inbound_webhooks.set_inbound_webhook_secret("iw-route-user4", "jira", "jira-token")
    r = client.post("/security/api/webhooks/inbound/iw-route-user4/jira", json={"issue": {"key": "PROJ-1"}})
    assert r.status_code == 401


def test_inbound_webhook_settings_route(client):
    from tests.conftest import login
    login(client, "iw-route-user5")
    r = client.get("/security/api/settings/inbound-webhook")
    assert r.status_code == 200
    assert r.get_json()["configured"] == {"github": False, "jira": False}

    r = client.post("/security/api/settings/inbound-webhook", json={"provider": "github", "secret": "abc"})
    assert r.status_code == 200
    r = client.get("/security/api/settings/inbound-webhook")
    assert r.get_json()["configured"]["github"] is True
    assert "urls" in r.get_json()
