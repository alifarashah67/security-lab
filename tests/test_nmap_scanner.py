# -*- coding: utf-8 -*-
"""
tests/test_nmap_scanner.py — nmap isn't installed in the CI/dev sandbox
(confirmed, same as the production server this feature targets), so
these tests mock shutil.which and subprocess.run rather than requiring
a real binary. That's an intentional choice, not a gap: the thing worth
testing here is THIS adapter's own logic (scope gating, argument-array
construction, timeout/error handling, XML parsing), not nmap itself.
"""

import subprocess

import pytest

from orchestra_security.adapters.nmap_scanner import NmapScannerAdapter, _parse_nmap_xml

SAMPLE_NMAP_XML = b"""<?xml version="1.0"?>
<nmaprun>
<host><address addr="127.0.0.1" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="closed"/></port>
<port protocol="tcp" portid="80"><state state="open"/></port>
<port protocol="tcp" portid="443"><state state="open"/></port>
</ports>
</host>
</nmaprun>
"""

XXE_NMAP_XML = b"""<?xml version="1.0"?>
<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<nmaprun>&xxe;</nmaprun>
"""

SCOPE = {
    "target_host": "127.0.0.1",
    "allowed_ports": [22, 80, 443],
    "allowed_protocols": ["http", "https"],
    "allowed_paths": [], "excluded_targets": [],
    "max_request_rate_per_min": 30, "start_time": 0, "end_time": 0,
    "mode": "active_approved", "ownership_confirmation": True, "scope_note": "lab",
    "user_confirmed": True, "allow_private_ips": True, "resolved_ips": ["127.0.0.1"],
}


def test_parse_nmap_xml_extracts_open_ports():
    open_ports, all_ports = _parse_nmap_xml(SAMPLE_NMAP_XML)
    assert open_ports == [80, 443]
    assert all_ports == [22, 80, 443]


def test_parse_nmap_xml_rejects_xxe_payload():
    from orchestra_security import xml_safety
    with pytest.raises(xml_safety.UnsafeOrInvalidXML):
        _parse_nmap_xml(XXE_NMAP_XML)


def test_unavailable_when_binary_missing(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: None)
    assert NmapScannerAdapter.is_available() is False


def test_available_when_binary_present(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nmap")
    assert NmapScannerAdapter.is_available() is True


def test_run_uses_argument_array_never_shell(monkeypatch):
    captured = {}

    def fake_run(args, capture_output, timeout, check):
        captured["args"] = args
        captured["capture_output"] = capture_output
        captured["timeout"] = timeout
        assert check is False
        return subprocess.CompletedProcess(args, 0, stdout=SAMPLE_NMAP_XML, stderr=b"")

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nmap")
    monkeypatch.setattr("subprocess.run", fake_run)

    adapter = NmapScannerAdapter()
    result = adapter.run(target="127.0.0.1", params={"ports": [22, 80, 443]},
                          scope_snapshot=SCOPE, timeout_s=10)

    assert result.exit_status == "ok"
    assert isinstance(captured["args"], list)  # never a shell string
    assert captured["args"][0] == "/usr/bin/nmap"
    assert "-sT" in captured["args"]
    assert "-sS" not in captured["args"]   # never a privileged SYN scan
    assert "-A" not in captured["args"]    # never aggressive/OS-detect/scripts
    assert "--script" not in captured["args"]
    assert "-oX" in captured["args"]
    # target must be the LAST argument, not interpolated into an option string
    assert captured["args"][-1] == "127.0.0.1"


def test_scanning_a_port_outside_allowed_ports_is_blocked_not_scanned(monkeypatch):
    """Documents actual (and correct/safer) behavior: since every
    requested port is checked against scope.allowed_ports BEFORE nmap
    ever runs (scope_mod.check_port_protocol), a port outside that list
    can never reach the "open port outside expected allowlist" finding
    logic -- it's rejected at the scope gate first, the same as
    port_scanner.py's identical design. See SECURITY_MODEL.md."""
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nmap")
    scope = dict(SCOPE, allowed_ports=[22, 80, 443])
    adapter = NmapScannerAdapter()
    result = adapter.run(target="127.0.0.1", params={"ports": [8080]}, scope_snapshot=scope, timeout_s=10)
    assert result.exit_status == "blocked"


def test_open_ports_within_allowlist_produce_no_unexpected_findings(monkeypatch):
    def fake_run(args, capture_output, timeout, check):
        return subprocess.CompletedProcess(args, 0, stdout=SAMPLE_NMAP_XML, stderr=b"")

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nmap")
    monkeypatch.setattr("subprocess.run", fake_run)

    adapter = NmapScannerAdapter()
    result = adapter.run(target="127.0.0.1", params={"ports": [22, 80, 443]},
                          scope_snapshot=SCOPE, timeout_s=10)
    assert result.exit_status == "ok"
    assert result.normalized_findings == []


def test_run_blocks_out_of_scope_target(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nmap")
    adapter = NmapScannerAdapter()
    result = adapter.run(target="attacker.example.net", params={"ports": [80]},
                          scope_snapshot=SCOPE, timeout_s=10)
    assert result.exit_status == "blocked"


def test_run_reports_timeout(monkeypatch):
    def fake_run(args, capture_output, timeout, check):
        raise subprocess.TimeoutExpired(cmd=args, timeout=timeout)

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nmap")
    monkeypatch.setattr("subprocess.run", fake_run)

    adapter = NmapScannerAdapter()
    result = adapter.run(target="127.0.0.1", params={"ports": [80]}, scope_snapshot=SCOPE, timeout_s=1)
    assert result.exit_status == "timeout"


def test_run_reports_unavailable_when_binary_disappears_between_check_and_run(monkeypatch):
    # is_available() said yes, but the run() method re-checks shutil.which
    # itself right before invoking -- covers a TOCTOU-ish edge case
    calls = {"n": 0}

    def flaky_which(name):
        calls["n"] += 1
        return "/usr/bin/nmap" if calls["n"] == 1 else None

    monkeypatch.setattr("shutil.which", flaky_which)
    adapter = NmapScannerAdapter()
    assert NmapScannerAdapter.is_available() is True
    result = adapter.run(target="127.0.0.1", params={"ports": [80]}, scope_snapshot=SCOPE, timeout_s=10)
    assert result.exit_status == "unavailable"


def test_registered_in_runner_network_adapters():
    from orchestra_security.runner import NETWORK_ADAPTERS
    assert "nmap_scanner" in NETWORK_ADAPTERS


def test_registered_in_adapters_dict():
    from orchestra_security.adapters import ADAPTERS
    assert ADAPTERS["nmap_scanner"] is NmapScannerAdapter
