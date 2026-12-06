# -*- coding: utf-8 -*-
"""tests/test_siem_export.py — v13's CEF export + Syslog delivery
(siem_export.py, and the settings/export/send routes).

Same convention as test_notifications.py: the actual outbound network
send (a UDP/TCP socket, in this module's case) is monkeypatched via a
fake socket, never a real network call."""

import pytest

from orchestra_security import findings as findings_mod, siem_export, storage


def _make_assessment(user_id, aid, name="SIEM Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


def _make(user_id, aid, *, title="Some finding", severity="CRITICAL"):
    return findings_mod.create_finding(
        user_id, aid, title=title, category="http_misconfiguration", severity=severity,
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason",
    )


# ── CEF line format ───────────────────────────────────────────────────

def test_cef_line_has_expected_header_shape():
    user_id = "siem-user1"
    _make_assessment(user_id, "a1")
    _make(user_id, "a1", title="Critical RCE", severity="CRITICAL")
    lines = siem_export.cef_lines(user_id, "a1", assessment_name="My Assessment")
    assert len(lines) == 1
    line = lines[0]
    assert line.startswith("CEF:0|AIOrchestraSecurityLab|SecurityLab|")
    assert "|Critical RCE|10|" in line  # CRITICAL -> CEF severity 10
    assert "src=10.0.0.1" in line
    assert "cs2=My Assessment" in line


def test_cef_severity_mapping():
    user_id = "siem-user2"
    _make_assessment(user_id, "a1")
    _make(user_id, "a1", title="f1", severity="LOW")
    line = siem_export.cef_lines(user_id, "a1")[0]
    assert "|f1|3|" in line  # LOW -> CEF severity 3


def test_cef_escapes_pipes_and_backslashes_in_title():
    user_id = "siem-user3"
    _make_assessment(user_id, "a1")
    _make(user_id, "a1", title="Weird | Title \\ Here")
    line = siem_export.cef_lines(user_id, "a1")[0]
    assert "Weird \\| Title \\\\ Here" in line


def test_cef_export_joins_lines_with_newline():
    user_id = "siem-user4"
    _make_assessment(user_id, "a1")
    _make(user_id, "a1", title="f1")
    _make(user_id, "a1", title="f2")
    text = siem_export.cef_export(user_id, "a1")
    assert len(text.split("\n")) == 2


def test_cef_export_empty_assessment_is_empty_string():
    user_id = "siem-user5"
    _make_assessment(user_id, "a1")
    assert siem_export.cef_export(user_id, "a1") == ""


# ── settings ──────────────────────────────────────────────────────────

def test_siem_config_defaults():
    config = siem_export.get_siem_config("siem-user6")
    assert config["configured"] is False
    assert config["protocol"] == "udp"
    assert config["port"] == 514


def test_set_siem_config_round_trips():
    user_id = "siem-user7"
    config = siem_export.set_siem_config(user_id, host="collector.example.com", port=6514, protocol="tcp")
    assert config["configured"] is True
    assert config["host"] == "collector.example.com"
    assert config["port"] == 6514
    assert config["protocol"] == "tcp"


def test_set_siem_config_rejects_bad_protocol():
    with pytest.raises(ValueError):
        siem_export.set_siem_config("siem-user8", protocol="ftp")


# ── send_syslog() ─────────────────────────────────────────────────────

def test_send_syslog_raises_when_not_configured():
    user_id = "siem-user9"
    _make_assessment(user_id, "a1")
    _make(user_id, "a1")
    with pytest.raises(siem_export.SiemExportError):
        siem_export.send_syslog(user_id, "a1")


def test_send_syslog_udp_sends_one_message_per_finding(monkeypatch):
    user_id = "siem-user10"
    _make_assessment(user_id, "a1")
    _make(user_id, "a1", title="f1")
    _make(user_id, "a1", title="f2")
    siem_export.set_siem_config(user_id, host="127.0.0.1", port=5514, protocol="udp")

    sent = []

    class FakeSocket:
        def __init__(self, *a, **k):
            pass

        def settimeout(self, t):
            pass

        def sendto(self, payload, addr):
            sent.append((payload, addr))

        def close(self):
            pass

    monkeypatch.setattr(siem_export.socket, "socket", lambda *a, **k: FakeSocket())
    count = siem_export.send_syslog(user_id, "a1")
    assert count == 2
    assert len(sent) == 2
    assert sent[0][1] == ("127.0.0.1", 5514)


def test_send_syslog_tcp_raises_on_connect_failure(monkeypatch):
    user_id = "siem-user11"
    _make_assessment(user_id, "a1")
    _make(user_id, "a1")
    siem_export.set_siem_config(user_id, host="127.0.0.1", port=5514, protocol="tcp")

    class FakeSocket:
        def __init__(self, *a, **k):
            pass

        def settimeout(self, t):
            pass

        def connect(self, addr):
            raise OSError("connection refused")

        def close(self):
            pass

    monkeypatch.setattr(siem_export.socket, "socket", lambda *a, **k: FakeSocket())
    with pytest.raises(siem_export.SiemExportError):
        siem_export.send_syslog(user_id, "a1")


def test_send_syslog_empty_assessment_sends_nothing(monkeypatch):
    user_id = "siem-user12"
    _make_assessment(user_id, "a1")
    siem_export.set_siem_config(user_id, host="127.0.0.1", port=5514, protocol="udp")

    def _boom(*a, **k):
        raise AssertionError("should not open a socket when there's nothing to send")
    monkeypatch.setattr(siem_export.socket, "socket", _boom)
    count = siem_export.send_syslog(user_id, "a1")
    assert count == 0


# ── route-level tests ─────────────────────────────────────────────────

def test_siem_settings_and_cef_export_routes(client):
    from tests.conftest import login
    login(client, "siem-route-user1")
    r = client.post("/security/api/assessments", json={"name": "SIEM Route Test"})
    aid = r.get_json()["assessment"]["id"]
    _make("siem-route-user1", aid, title="Route finding")

    r = client.post("/security/api/settings/siem", json={"host": "collector.local", "port": 514, "protocol": "udp"})
    assert r.status_code == 200
    assert r.get_json()["config"]["configured"] is True

    r = client.get("/security/api/settings/siem")
    assert r.status_code == 200

    r = client.get(f"/security/api/assessments/{aid}/export/cef")
    assert r.status_code == 200
    assert "Route finding" in r.get_data(as_text=True)


def test_send_cef_route_requires_configured_collector(client):
    from tests.conftest import login
    login(client, "siem-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Unsent SIEM Route Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/export/cef/send", json={})
    assert r.status_code == 400
