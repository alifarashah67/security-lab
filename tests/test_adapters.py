# -*- coding: utf-8 -*-
import glob
import os
import socket
import time

import pytest

from orchestra_security import runner, scope as scope_mod
from orchestra_security.adapters import ADAPTERS
from orchestra_security.adapters.port_scanner import PortScannerAdapter


LAB_SCOPE = {
    "target_host": "127.0.0.1",
    "allowed_ports": [1, 2, 3],  # ports almost certainly closed on any test box
    "allowed_protocols": ["http", "https"],
    "allowed_paths": [],
    "excluded_targets": [],
    "max_request_rate_per_min": 30,
    "start_time": 0,
    "end_time": 0,
    "mode": "active_approved",
    "ownership_confirmation": True,
    "scope_note": "local lab",
    "user_confirmed": True,
    "allow_private_ips": True,
    "resolved_ips": ["127.0.0.1"],
}


def test_no_adapter_uses_shell_execution():
    """Structural command-injection defense check: no adapter source
    file may invoke subprocess with shell=True or os.system/os.popen —
    every adapter must use stdlib network calls or argument arrays."""
    adapters_dir = os.path.join(os.path.dirname(__file__), "..", "orchestra_security", "adapters")
    for path in glob.glob(os.path.join(adapters_dir, "*.py")):
        with open(path, encoding="utf-8") as f:
            src = f.read()
        assert "shell=True" not in src, f"{path} uses shell=True"
        assert "os.system(" not in src, f"{path} uses os.system"
        assert "os.popen(" not in src, f"{path} uses os.popen"


def test_port_scanner_stays_within_timeout_budget():
    adapter = PortScannerAdapter()
    started = time.time()
    result = adapter.run(target="127.0.0.1", params={"ports": [1, 2], "connect_timeout_s": 0.5},
                          scope_snapshot=LAB_SCOPE, timeout_s=5)
    elapsed = time.time() - started
    assert result.exit_status == "ok"
    # 2 ports * (<=0.5s connect attempt + rate-limit sleep) should stay well under 5s
    assert elapsed < 5.0


def test_port_scanner_blocks_out_of_scope_target():
    adapter = PortScannerAdapter()
    result = adapter.run(target="1.2.3.4", params={"ports": [80]}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "blocked"


def test_missing_tool_rejected_by_runner(monkeypatch):
    class FakeUnavailableAdapter:
        name = "fake_tool"
        version = "0.0"
        category = "http_inspection"

        @classmethod
        def is_available(cls):
            return False

    monkeypatch.setitem(ADAPTERS, "fake_tool", FakeUnavailableAdapter)
    assessment = {"id": "asm_1", "state": "RECON_RUNNING", "scope_snapshot": LAB_SCOPE, "demo_mode": False}
    with pytest.raises(runner.ActionNotAllowed):
        runner.execute_action("u1", assessment, actor_user_id="u1", tool_name="fake_tool",
                               target="127.0.0.1", params={}, approval_id=None)


def test_unknown_tool_rejected():
    assessment = {"id": "asm_1", "state": "RECON_RUNNING", "scope_snapshot": LAB_SCOPE, "demo_mode": False}
    with pytest.raises(runner.ActionNotAllowed):
        runner.execute_action("u1", assessment, actor_user_id="u1", tool_name="nonexistent_tool",
                               target="127.0.0.1", params={}, approval_id=None)


def test_network_action_without_approval_rejected():
    assessment = {"id": "asm_1", "state": "RECON_RUNNING", "scope_snapshot": LAB_SCOPE, "demo_mode": False}
    with pytest.raises(runner.ActionNotAllowed):
        runner.execute_action("u1", assessment, actor_user_id="u1", tool_name="port_scanner",
                               target="127.0.0.1", params={"ports": [1]}, approval_id=None)


def test_network_action_wrong_state_rejected():
    assessment = {"id": "asm_1", "state": "DRAFT", "scope_snapshot": LAB_SCOPE, "demo_mode": False}
    with pytest.raises(runner.ActionNotAllowed):
        runner.execute_action("u1", assessment, actor_user_id="u1", tool_name="port_scanner",
                               target="127.0.0.1", params={"ports": [1]}, approval_id="whatever")


def test_demo_mode_blocks_non_local_target():
    assessment = {"id": "asm_1", "state": "RECON_RUNNING",
                  "scope_snapshot": dict(LAB_SCOPE, target_host="example.com", resolved_ips=["93.184.216.34"]),
                  "demo_mode": True}
    with pytest.raises(runner.ActionNotAllowed):
        runner.execute_action("u1", assessment, actor_user_id="u1", tool_name="port_scanner",
                               target="example.com", params={"ports": [1]}, approval_id="whatever")
