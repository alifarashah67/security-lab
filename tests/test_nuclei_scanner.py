# -*- coding: utf-8 -*-
"""
tests/test_nuclei_scanner.py — nuclei isn't installed in the CI/dev
sandbox (same as nmap, confirmed also not installed on the production
server this feature targets), so these tests mock shutil.which and
subprocess.run rather than requiring a real binary. The thing worth
testing here is THIS adapter's own logic: scope gating, tag
allowlist/denylist enforcement, argument-array construction, and
timeout/error handling -- not nuclei itself.
"""

import subprocess

import pytest

from orchestra_security import policy
from orchestra_security.adapters.nuclei_scanner import NucleiScannerAdapter

SAMPLE_NUCLEI_JSONL = (
    b'{"template-id":"tech-detect","info":{"name":"Tech Fingerprint","severity":"info",'
    b'"description":"Detected technology"},"host":"127.0.0.1","matched-at":"http://127.0.0.1/"}\n'
    b'{"template-id":"exposed-panel","info":{"name":"Exposed Admin Panel","severity":"medium",'
    b'"description":"Admin panel reachable"},"host":"127.0.0.1","matched-at":"http://127.0.0.1/admin"}\n'
)

SCOPE = {
    "target_host": "127.0.0.1",
    "allowed_ports": [80, 443],
    "allowed_protocols": ["http", "https"],
    "allowed_paths": [], "excluded_targets": [],
    "max_request_rate_per_min": 30, "start_time": 0, "end_time": 0,
    "mode": "active_approved", "ownership_confirmation": True, "scope_note": "lab",
    "user_confirmed": True, "allow_private_ips": True, "resolved_ips": ["127.0.0.1"],
}


def test_unavailable_when_binary_missing(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: None)
    assert NucleiScannerAdapter.is_available() is False


def test_available_when_binary_present(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nuclei")
    assert NucleiScannerAdapter.is_available() is True


def test_run_uses_argument_array_never_shell_and_restricts_tags(monkeypatch):
    captured = {}

    def fake_run(args, capture_output, timeout, check):
        captured["args"] = args
        return subprocess.CompletedProcess(args, 0, stdout=SAMPLE_NUCLEI_JSONL, stderr=b"")

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nuclei")
    monkeypatch.setattr("subprocess.run", fake_run)

    adapter = NucleiScannerAdapter()
    result = adapter.run(target="127.0.0.1", params={}, scope_snapshot=SCOPE, timeout_s=10)

    assert result.exit_status == "ok"
    args = captured["args"]
    assert isinstance(args, list)  # never a shell string
    assert args[0] == "/usr/bin/nuclei"
    assert "-u" in args and args[args.index("-u") + 1] == "127.0.0.1"
    # tag allowlist and denylist must both be present, sourced from policy.py
    tags_value = args[args.index("-tags") + 1]
    etags_value = args[args.index("-etags") + 1]
    for t in policy.NUCLEI_ALLOWED_TAGS:
        assert t in tags_value
    for t in policy.NUCLEI_EXCLUDED_TAGS:
        assert t in etags_value
    for forbidden in ("rce", "sqli", "exploit", "bruteforce"):
        assert forbidden not in tags_value
    assert "-ni" in args        # interactsh (out-of-band) disabled
    assert "-duc" in args       # no auto-update network calls
    assert "-jsonl" in args


def test_run_caps_rate_limit_at_policy_max(monkeypatch):
    captured = {}

    def fake_run(args, capture_output, timeout, check):
        captured["args"] = args
        return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nuclei")
    monkeypatch.setattr("subprocess.run", fake_run)

    adapter = NucleiScannerAdapter()
    adapter.run(target="127.0.0.1", params={"rate_limit": 99999}, scope_snapshot=SCOPE, timeout_s=10)
    rate_value = int(captured["args"][captured["args"].index("-rate-limit") + 1])
    assert rate_value == policy.NUCLEI_MAX_RATE_LIMIT_PER_SEC


def test_run_parses_findings_via_shared_parser(monkeypatch):
    def fake_run(args, capture_output, timeout, check):
        return subprocess.CompletedProcess(args, 0, stdout=SAMPLE_NUCLEI_JSONL, stderr=b"")

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nuclei")
    monkeypatch.setattr("subprocess.run", fake_run)

    adapter = NucleiScannerAdapter()
    result = adapter.run(target="127.0.0.1", params={}, scope_snapshot=SCOPE, timeout_s=10)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 2
    titles = {f["title"] for f in result.normalized_findings}
    assert "Tech Fingerprint" in titles
    assert "Exposed Admin Panel" in titles


def test_run_blocks_out_of_scope_target(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nuclei")
    adapter = NucleiScannerAdapter()
    result = adapter.run(target="attacker.example.net", params={}, scope_snapshot=SCOPE, timeout_s=10)
    assert result.exit_status == "blocked"


def test_run_reports_timeout(monkeypatch):
    def fake_run(args, capture_output, timeout, check):
        raise subprocess.TimeoutExpired(cmd=args, timeout=timeout)

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nuclei")
    monkeypatch.setattr("subprocess.run", fake_run)

    adapter = NucleiScannerAdapter()
    result = adapter.run(target="127.0.0.1", params={}, scope_snapshot=SCOPE, timeout_s=1)
    assert result.exit_status == "timeout"


def test_run_reports_unavailable_when_binary_disappears_between_check_and_run(monkeypatch):
    calls = {"n": 0}

    def flaky_which(name):
        calls["n"] += 1
        return "/usr/bin/nuclei" if calls["n"] == 1 else None

    monkeypatch.setattr("shutil.which", flaky_which)
    adapter = NucleiScannerAdapter()
    assert NucleiScannerAdapter.is_available() is True
    result = adapter.run(target="127.0.0.1", params={}, scope_snapshot=SCOPE, timeout_s=10)
    assert result.exit_status == "unavailable"


def test_run_treats_nonzero_exit_with_no_output_as_error(monkeypatch):
    def fake_run(args, capture_output, timeout, check):
        return subprocess.CompletedProcess(args, 1, stdout=b"", stderr=b"fatal: could not resolve target")

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nuclei")
    monkeypatch.setattr("subprocess.run", fake_run)

    adapter = NucleiScannerAdapter()
    result = adapter.run(target="127.0.0.1", params={}, scope_snapshot=SCOPE, timeout_s=10)
    assert result.exit_status == "error"


def test_run_treats_nonzero_exit_with_no_matches_as_ok(monkeypatch):
    """nuclei can exit nonzero simply because no templates matched --
    that must not be reported as an error when there's no stderr
    content explaining a real failure."""
    def fake_run(args, capture_output, timeout, check):
        return subprocess.CompletedProcess(args, 1, stdout=b"", stderr=b"")

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nuclei")
    monkeypatch.setattr("subprocess.run", fake_run)

    adapter = NucleiScannerAdapter()
    result = adapter.run(target="127.0.0.1", params={}, scope_snapshot=SCOPE, timeout_s=10)
    assert result.exit_status == "ok"
    assert result.normalized_findings == []


def test_registered_in_runner_network_adapters():
    from orchestra_security.runner import NETWORK_ADAPTERS
    assert "nuclei_scanner" in NETWORK_ADAPTERS


def test_registered_in_adapters_dict():
    from orchestra_security.adapters import ADAPTERS
    assert ADAPTERS["nuclei_scanner"] is NucleiScannerAdapter


def test_category_is_in_allowed_tool_categories():
    assert NucleiScannerAdapter.category in policy.ALLOWED_TOOL_CATEGORIES


def test_nuclei_importer_and_scanner_share_one_parser_implementation():
    """Guards against the parsing logic drifting into two copies --
    both adapters must import the same function, not each define their
    own version of it."""
    from orchestra_security.adapters import nuclei_importer, nuclei_scanner
    assert nuclei_scanner.parse_nuclei_jsonl is nuclei_importer.parse_nuclei_jsonl
