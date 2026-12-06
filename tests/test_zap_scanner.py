# -*- coding: utf-8 -*-
"""
tests/test_zap_scanner.py — ZAP isn't running in the CI/dev sandbox (and
is confirmed not running on the production server either), so these
tests mock http.client.HTTPConnection rather than requiring a real ZAP
daemon. The thing worth testing here is THIS adapter's own logic: scope
gating, the passive-only structural guarantee, response parsing, and
graceful unavailability -- not ZAP itself.
"""

import glob
import json
import os

import pytest

from orchestra_security.adapters.zap_scanner import ZapScannerAdapter, _parse_zap_alerts

SCOPE = {
    "target_host": "127.0.0.1",
    "allowed_ports": [80, 443],
    "allowed_protocols": ["http", "https"],
    "allowed_paths": [], "excluded_targets": [],
    "max_request_rate_per_min": 30, "start_time": 0, "end_time": 0,
    "mode": "active_approved", "ownership_confirmation": True, "scope_note": "lab",
    "user_confirmed": True, "allow_private_ips": True, "resolved_ips": ["127.0.0.1"],
}

SAMPLE_ALERTS = [
    {"alert": "X-Frame-Options Header Not Set", "risk": "Medium", "pluginId": "10020",
     "description": "Clickjacking protection missing.", "solution": "Set X-Frame-Options.",
     "url": "http://127.0.0.1/"},
    {"alert": "Information Disclosure - Suspicious Comments", "risk": "Informational", "pluginId": "10027",
     "description": "A comment was found.", "solution": "Remove comments.",
     "url": "http://127.0.0.1/about"},
]


class _FakeResponse:
    def __init__(self, status, payload):
        self.status = status
        self._payload = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._payload


class _FakeConn:
    """Records every request path+query it receives and returns a
    scripted response per call, driven by a queue the test sets up."""
    calls = []
    responses = []

    def __init__(self, host, port, timeout=None):
        pass

    def request(self, method, full_path):
        _FakeConn.calls.append((method, full_path))

    def getresponse(self):
        return _FakeConn.responses.pop(0)

    def close(self):
        pass


@pytest.fixture(autouse=True)
def _reset_fake_conn():
    _FakeConn.calls = []
    _FakeConn.responses = []
    yield


def _queue(status, payload):
    _FakeConn.responses.append(_FakeResponse(status, payload))


def test_is_available_true_when_api_responds(monkeypatch):
    monkeypatch.setattr("http.client.HTTPConnection", _FakeConn)
    _queue(200, {"version": "2.14.0"})
    assert ZapScannerAdapter.is_available() is True


def test_is_available_false_when_api_unreachable(monkeypatch):
    def raise_conn(*a, **kw):
        raise OSError("connection refused")
    monkeypatch.setattr("http.client.HTTPConnection", raise_conn)
    assert ZapScannerAdapter.is_available() is False


def test_is_available_false_on_non_200(monkeypatch):
    monkeypatch.setattr("http.client.HTTPConnection", _FakeConn)
    _queue(500, {})
    assert ZapScannerAdapter.is_available() is False


def test_run_parses_alerts_and_returns_ok(monkeypatch):
    monkeypatch.setattr("http.client.HTTPConnection", _FakeConn)
    # sequence: is_available() version check, accessUrl, recordsToScan (drains immediately), alerts
    _queue(200, {"version": "2.14.0"})
    _queue(200, {})  # accessUrl response
    _queue(200, {"recordsToScan": "0"})
    _queue(200, {"alerts": SAMPLE_ALERTS})

    adapter = ZapScannerAdapter()
    result = adapter.run(target="127.0.0.1", params={"protocol": "http", "port": 80, "path": "/"},
                          scope_snapshot=SCOPE, timeout_s=10)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 2
    titles = {f["title"] for f in result.normalized_findings}
    assert "X-Frame-Options Header Not Set" in titles


def test_run_blocks_out_of_scope_target(monkeypatch):
    monkeypatch.setattr("http.client.HTTPConnection", _FakeConn)
    adapter = ZapScannerAdapter()
    result = adapter.run(target="attacker.example.net", params={"protocol": "http", "port": 80},
                          scope_snapshot=SCOPE, timeout_s=10)
    assert result.exit_status == "blocked"


def test_run_reports_unavailable_when_api_unreachable(monkeypatch):
    def raise_conn(*a, **kw):
        raise OSError("connection refused")
    monkeypatch.setattr("http.client.HTTPConnection", raise_conn)
    adapter = ZapScannerAdapter()
    result = adapter.run(target="127.0.0.1", params={"protocol": "http", "port": 80},
                          scope_snapshot=SCOPE, timeout_s=10)
    assert result.exit_status == "unavailable"


def test_parse_zap_alerts_maps_risk_correctly():
    findings = _parse_zap_alerts(SAMPLE_ALERTS, "http://127.0.0.1/")
    assert findings[0]["severity_hint"] == "MEDIUM"
    assert findings[1]["severity_hint"] == "INFO"


def test_parse_zap_alerts_unknown_risk_is_provisional():
    findings = _parse_zap_alerts([{"alert": "x", "risk": "Weird", "pluginId": "1"}], "http://x/")
    assert findings[0]["severity_hint"] == "PROVISIONAL"


def test_parse_zap_alerts_handles_empty_list():
    assert _parse_zap_alerts([], "http://x/") == []


def test_source_never_calls_active_scan_endpoints():
    """The actual safety boundary for this adapter: it must never
    reference ZAP's active-scan API namespace anywhere in its source,
    not just avoid calling it at runtime under test."""
    path = os.path.join(os.path.dirname(__file__), "..", "orchestra_security",
                         "adapters", "zap_scanner.py")
    with open(path, encoding="utf-8") as f:
        src = f.read()
    assert "/JSON/ascan" not in src
    assert "ascan/action" not in src


def test_no_adapter_uses_shell_execution_still_covers_zap_scanner():
    """zap_scanner.py doesn't invoke a subprocess at all (HTTP API
    calls only), but confirm it's still covered by the shared
    structural check rather than silently excluded from it."""
    adapters_dir = os.path.join(os.path.dirname(__file__), "..", "orchestra_security", "adapters")
    paths = glob.glob(os.path.join(adapters_dir, "*.py"))
    assert any(p.endswith("zap_scanner.py") for p in paths)
    for path in paths:
        if path.endswith("zap_scanner.py"):
            with open(path, encoding="utf-8") as f:
                src = f.read()
            assert "shell=True" not in src
            assert "os.system(" not in src
            assert "os.popen(" not in src
            assert "subprocess" not in src  # doesn't even import it


def test_registered_in_runner_network_adapters():
    from orchestra_security.runner import NETWORK_ADAPTERS
    assert "zap_scanner" in NETWORK_ADAPTERS


def test_registered_in_adapters_dict():
    from orchestra_security.adapters import ADAPTERS
    assert ADAPTERS["zap_scanner"] is ZapScannerAdapter


def test_category_is_in_allowed_tool_categories():
    from orchestra_security import policy
    assert ZapScannerAdapter.category in policy.ALLOWED_TOOL_CATEGORIES
