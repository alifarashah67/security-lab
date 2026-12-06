# -*- coding: utf-8 -*-
"""tests/test_db_exposure_probe.py — v31's live public database exposure
probe (orchestra_security/adapters/db_exposure_probe.py): the Redis
(confirmed via a real RESP PING) and MongoDB (reachability-only
candidate) half of the "RDS/Cloud SQL/Redis/MongoDB open to the
internet" feature. Same runner.py NETWORK_ADAPTERS/policy wiring
pattern as test_domain_expiry_check.py; every socket call is
monkeypatched, never a real network connection."""

import socket

import pytest

from orchestra_security import policy, runner
from orchestra_security.adapters import ADAPTERS
from orchestra_security.adapters.db_exposure_probe import DbExposureProbeAdapter, _probe_redis, _tcp_reachable

LAB_SCOPE = {
    "target_host": "example.com",
    "allowed_ports": [], "allowed_protocols": ["http", "https"], "allowed_paths": [],
    "excluded_targets": [], "max_request_rate_per_min": 30, "start_time": 0, "end_time": 0,
    "mode": "active", "ownership_confirmation": True, "scope_note": "db exposure test",
    "user_confirmed": True, "allow_private_ips": True, "resolved_ips": [],
}


class _FakeSocket:
    def __init__(self, recv_value=b"", raise_on_connect=None):
        self._recv_value = recv_value
        self._raise_on_connect = raise_on_connect
        self.sent = None

    def settimeout(self, t):
        pass

    def sendall(self, data):
        self.sent = data

    def recv(self, n):
        return self._recv_value

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _patch_create_connection(monkeypatch, module, *, recv_value=b"", raise_error=False):
    def fake_create_connection(addr, timeout=None):
        if raise_error:
            raise OSError("connection refused")
        return _FakeSocket(recv_value=recv_value)
    monkeypatch.setattr(module.socket, "create_connection", fake_create_connection)


# ── policy / runner wiring ───────────────────────────────────────────

def test_registered_in_adapters():
    assert "db_exposure_probe" in ADAPTERS
    assert ADAPTERS["db_exposure_probe"].category == "port_discovery"


def test_reuses_existing_port_discovery_category_not_a_new_one():
    """See module docstring: no new policy.ALLOWED_TOOL_CATEGORIES entry
    was added for this adapter -- it reuses port_scanner.py's own."""
    assert ADAPTERS["db_exposure_probe"].category in policy.ALLOWED_TOOL_CATEGORIES


def test_is_a_network_adapter():
    assert "db_exposure_probe" in runner.NETWORK_ADAPTERS


def test_without_approval_rejected():
    assessment = {"id": "asm_1", "state": "RECON_RUNNING", "scope_snapshot": LAB_SCOPE, "demo_mode": False}
    with pytest.raises(runner.ActionNotAllowed):
        runner.execute_action("u1", assessment, actor_user_id="u1", tool_name="db_exposure_probe",
                               target="example.com", params={}, approval_id=None)


# ── _probe_redis() / _tcp_reachable() ─────────────────────────────────

def test_probe_redis_confirms_unauthenticated(monkeypatch):
    import orchestra_security.adapters.db_exposure_probe as mod
    _patch_create_connection(monkeypatch, mod, recv_value=b"+PONG\r\n")
    result = _probe_redis("example.com", 6379, 1.0)
    assert result["status"] == "unauthenticated_access_confirmed"


def test_probe_redis_detects_auth_required(monkeypatch):
    import orchestra_security.adapters.db_exposure_probe as mod
    _patch_create_connection(monkeypatch, mod, recv_value=b"-NOAUTH Authentication required.\r\n")
    result = _probe_redis("example.com", 6379, 1.0)
    assert result["status"] == "authentication_required"


def test_probe_redis_closed_on_connect_failure(monkeypatch):
    import orchestra_security.adapters.db_exposure_probe as mod
    _patch_create_connection(monkeypatch, mod, raise_error=True)
    result = _probe_redis("example.com", 6379, 1.0)
    assert result["status"] == "closed_or_filtered"


def test_probe_redis_unrecognized_response(monkeypatch):
    import orchestra_security.adapters.db_exposure_probe as mod
    _patch_create_connection(monkeypatch, mod, recv_value=b"not-resp-at-all")
    result = _probe_redis("example.com", 6379, 1.0)
    assert result["status"] == "unrecognized_response"


def test_tcp_reachable_true_and_false(monkeypatch):
    import orchestra_security.adapters.db_exposure_probe as mod
    _patch_create_connection(monkeypatch, mod)
    assert _tcp_reachable("example.com", 27017, 1.0) is True
    _patch_create_connection(monkeypatch, mod, raise_error=True)
    assert _tcp_reachable("example.com", 27017, 1.0) is False


# ── adapter.run() ─────────────────────────────────────────────────────

def test_run_confirms_redis_unauthenticated_and_mongo_candidate(monkeypatch):
    import orchestra_security.adapters.db_exposure_probe as mod

    def fake_create_connection(addr, timeout=None):
        host, port = addr
        if port == 6379:
            return _FakeSocket(recv_value=b"+PONG\r\n")
        return _FakeSocket(recv_value=b"")  # mongodb: just needs to connect successfully

    monkeypatch.setattr(mod.socket, "create_connection", fake_create_connection)
    adapter = DbExposureProbeAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "ok"
    categories = {f["category"] for f in result.normalized_findings}
    assert categories == {"redis_unauthenticated_access", "mongodb_open_port_candidate"}
    redis_f = next(f for f in result.normalized_findings if f["category"] == "redis_unauthenticated_access")
    assert redis_f["severity_hint"] == "CRITICAL"
    mongo_f = next(f for f in result.normalized_findings if f["category"] == "mongodb_open_port_candidate")
    assert mongo_f["severity_hint"] == "MEDIUM"


def test_run_no_findings_when_both_require_auth_or_closed(monkeypatch):
    import orchestra_security.adapters.db_exposure_probe as mod

    def fake_create_connection(addr, timeout=None):
        raise OSError("connection refused")

    monkeypatch.setattr(mod.socket, "create_connection", fake_create_connection)
    adapter = DbExposureProbeAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "ok"
    assert result.normalized_findings == []


def test_run_can_disable_either_check(monkeypatch):
    import orchestra_security.adapters.db_exposure_probe as mod
    monkeypatch.setattr(mod.socket, "create_connection",
                         lambda addr, timeout=None: _FakeSocket(recv_value=b"+PONG\r\n"))
    adapter = DbExposureProbeAdapter()
    result = adapter.run(target="example.com", params={"check_mongodb": False}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "ok"
    categories = {f["category"] for f in result.normalized_findings}
    assert categories == {"redis_unauthenticated_access"}


def test_run_blocks_out_of_scope_target(monkeypatch):
    import orchestra_security.adapters.db_exposure_probe as mod
    monkeypatch.setattr(mod.socket, "create_connection",
                         lambda addr, timeout=None: _FakeSocket(recv_value=b"+PONG\r\n"))
    adapter = DbExposureProbeAdapter()
    result = adapter.run(target="not-in-scope.net", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "blocked"


def test_run_respects_custom_ports(monkeypatch):
    import orchestra_security.adapters.db_exposure_probe as mod
    seen_ports = []

    def fake_create_connection(addr, timeout=None):
        seen_ports.append(addr[1])
        return _FakeSocket(recv_value=b"")
    monkeypatch.setattr(mod.socket, "create_connection", fake_create_connection)
    adapter = DbExposureProbeAdapter()
    adapter.run(target="example.com", params={"redis_port": 16379, "mongodb_port": 37017},
                scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert set(seen_ports) == {16379, 37017}


def test_run_respects_scope_port_restriction(monkeypatch):
    import orchestra_security.adapters.db_exposure_probe as mod
    monkeypatch.setattr(mod.socket, "create_connection",
                         lambda addr, timeout=None: _FakeSocket(recv_value=b""))
    restricted_scope = dict(LAB_SCOPE, allowed_ports=[443])
    adapter = DbExposureProbeAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=restricted_scope, timeout_s=5)
    assert result.exit_status == "blocked"
