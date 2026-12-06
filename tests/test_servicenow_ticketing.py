# -*- coding: utf-8 -*-
"""tests/test_servicenow_ticketing.py — v14's ServiceNow ticketing
provider (ticketing._servicenow_create_incident/_servicenow_get_incident,
get_ticket_status()/create_ticket_for_finding() dispatch, and the
settings route).

Same convention as test_ticketing.py/test_ticket_status_sync.py: the
actual outbound HTTP calls are monkeypatched, never real network calls."""

import json

import pytest

from orchestra_security import findings as findings_mod, storage, ticketing


def _make_assessment(user_id, aid, name="ServiceNow Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


def _make(user_id, aid, title="Some finding"):
    return findings_mod.create_finding(
        user_id, aid, title=title, category="http_misconfiguration", severity="HIGH",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason",
    )


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    def read(self):
        return self._body


def _fake_conn(status, body):
    class FakeConn:
        def __init__(self, *a, **k):
            pass

        def request(self, *a, **k):
            pass

        def getresponse(self):
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


# ── _servicenow_create_incident() ──────────────────────────────────────

def test_servicenow_create_requires_all_fields():
    with pytest.raises(ticketing.NotConfigured):
        ticketing._servicenow_create_incident("", "", "", "title", "body")


def test_servicenow_create_incident_success(monkeypatch):
    body = json.dumps({"result": {"sys_id": "abc123", "number": "INC0010001"}}).encode()
    monkeypatch.setattr(ticketing.http.client, "HTTPSConnection", _fake_conn(201, body))
    result = ticketing._servicenow_create_incident("acme", "user", "pass", "title", "body")
    assert result["id"] == "abc123"
    assert result["number"] == "INC0010001"
    assert "abc123" in result["url"]


def test_servicenow_create_incident_raises_on_non_2xx(monkeypatch):
    monkeypatch.setattr(ticketing.http.client, "HTTPSConnection", _fake_conn(401, b"unauthorized"))
    with pytest.raises(ticketing.TicketingError):
        ticketing._servicenow_create_incident("acme", "user", "pass", "title", "body")


# ── _servicenow_get_incident() ──────────────────────────────────────────

def test_servicenow_get_incident_resolved_state(monkeypatch):
    body = json.dumps({"result": {"state": "6", "number": "INC0010001"}}).encode()
    monkeypatch.setattr(ticketing.http.client, "HTTPSConnection", _fake_conn(200, body))
    result = ticketing._servicenow_get_incident("acme", "user", "pass", "abc123")
    assert result == {"status": "6", "resolved": True}


def test_servicenow_get_incident_open_state(monkeypatch):
    body = json.dumps({"result": {"state": "2"}}).encode()
    monkeypatch.setattr(ticketing.http.client, "HTTPSConnection", _fake_conn(200, body))
    result = ticketing._servicenow_get_incident("acme", "user", "pass", "abc123")
    assert result == {"status": "2", "resolved": False}


def test_servicenow_get_incident_canceled_is_not_resolved(monkeypatch):
    """Canceled (state 8) is deliberately NOT treated as resolved -- see
    ticketing.py's _SERVICENOW_RESOLVED_STATES docstring."""
    body = json.dumps({"result": {"state": "8"}}).encode()
    monkeypatch.setattr(ticketing.http.client, "HTTPSConnection", _fake_conn(200, body))
    result = ticketing._servicenow_get_incident("acme", "user", "pass", "abc123")
    assert result["resolved"] is False


def test_servicenow_get_incident_raises_on_non_200(monkeypatch):
    monkeypatch.setattr(ticketing.http.client, "HTTPSConnection", _fake_conn(404, b"not found"))
    with pytest.raises(ticketing.TicketingError):
        ticketing._servicenow_get_incident("acme", "user", "pass", "abc123")


# ── set_config() / get_config() ─────────────────────────────────────────

def test_set_config_servicenow_round_trips():
    user_id = "sn-user1"
    ticketing.set_config(user_id, "servicenow", servicenow_instance="acme",
                          servicenow_username="admin", servicenow_password="secret")
    config = ticketing.get_config(user_id)
    assert config["provider"] == "servicenow"
    assert config["configured"] is True
    assert config["servicenow_instance"] == "acme"
    assert config["servicenow_username"] == "admin"
    assert "servicenow_password" not in config  # never echoed back


def test_set_config_rejects_unknown_provider():
    with pytest.raises(ticketing.TicketingError):
        ticketing.set_config("sn-user2", "unknownprovider")


# ── create_ticket_for_finding() / get_ticket_status() dispatch ─────────

def test_create_ticket_for_finding_dispatches_to_servicenow(monkeypatch):
    user_id = "sn-user3"
    _make_assessment(user_id, "a1")
    f = _make(user_id, "a1")
    a = storage.Collection(user_id, "assessments").load("a1")
    ticketing.set_config(user_id, "servicenow", servicenow_instance="acme",
                          servicenow_username="admin", servicenow_password="secret")
    body = json.dumps({"result": {"sys_id": "abc123", "number": "INC0010001"}}).encode()
    monkeypatch.setattr(ticketing.http.client, "HTTPSConnection", _fake_conn(201, body))
    result = ticketing.create_ticket_for_finding(user_id, f, a)
    assert result["provider"] == "servicenow"
    assert result["id"] == "abc123"


def test_get_ticket_status_dispatches_to_servicenow(monkeypatch):
    user_id = "sn-user4"
    _make_assessment(user_id, "a1")
    f = _make(user_id, "a1")
    f["ticket_provider"] = "servicenow"
    f["ticket_id"] = "abc123"
    ticketing.set_config(user_id, "servicenow", servicenow_instance="acme",
                          servicenow_username="admin", servicenow_password="secret")
    body = json.dumps({"result": {"state": "7"}}).encode()
    monkeypatch.setattr(ticketing.http.client, "HTTPSConnection", _fake_conn(200, body))
    result = ticketing.get_ticket_status(user_id, f)
    assert result["resolved"] is True


# ── route-level test ─────────────────────────────────────────────────

def test_ticketing_settings_route_accepts_servicenow(client):
    from tests.conftest import login
    login(client, "sn-route-user1")
    r = client.post("/security/api/settings/ticketing", json={
        "provider": "servicenow", "servicenow_instance": "acme",
        "servicenow_username": "admin", "servicenow_password": "secret",
    })
    assert r.status_code == 200
    body = r.get_json()["config"]
    assert body["provider"] == "servicenow"
    assert body["servicenow_instance"] == "acme"
