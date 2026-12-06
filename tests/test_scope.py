# -*- coding: utf-8 -*-
import pytest

from orchestra_security import scope as scope_mod


BASE_SCOPE = {
    "target_host": "example.com",
    "allowed_ports": [80, 443],
    "allowed_protocols": ["http", "https"],
    "allowed_paths": [],
    "excluded_targets": [],
    "max_request_rate_per_min": 30,
    "start_time": 0,
    "end_time": 0,
    "mode": "passive",
    "ownership_confirmation": True,
    "scope_note": "test",
    "user_confirmed": True,
    "allow_private_ips": False,
}


def test_exact_host_match():
    assert scope_mod.check_host_allowed(BASE_SCOPE, "example.com")


def test_subdomain_match_allowed():
    assert scope_mod.check_host_allowed(BASE_SCOPE, "api.example.com")


def test_subdomain_boundary_rejects_lookalike():
    # These must NOT match "example.com" via naive substring/suffix checks
    assert not scope_mod.check_host_allowed(BASE_SCOPE, "notexample.com")
    assert not scope_mod.check_host_allowed(BASE_SCOPE, "example.com.evil.com")
    assert not scope_mod.check_host_allowed(BASE_SCOPE, "evilexample.com")


def test_excluded_target_beats_allowed_subdomain():
    scope = dict(BASE_SCOPE, excluded_targets=["internal.example.com"])
    assert scope_mod.check_excluded(scope, "internal.example.com")
    assert scope_mod.check_excluded(scope, "sub.internal.example.com")
    assert not scope_mod.check_excluded(scope, "api.example.com")


def test_ipv4_normalization():
    assert scope_mod.normalize_host("EXAMPLE.com") == "example.com"
    assert scope_mod.normalize_host("http://example.com/path") == "example.com"
    assert scope_mod.normalize_host("  example.com  ") == "example.com"
    assert scope_mod.normalize_host("192.168.1.1") == "192.168.1.1"


def test_ipv6_normalization():
    assert scope_mod.normalize_host("[::1]") == "::1"
    assert scope_mod.normalize_host("https://[2001:db8::1]/x") == "2001:db8::1"


def test_userinfo_stripped_defensively():
    # host@evil-lookalike tricks must not smuggle a different target through
    host = scope_mod.normalize_host("user@example.com")
    assert host == "example.com"


def test_private_ip_blocked_by_default():
    with pytest.raises(scope_mod.ScopeViolation):
        scope_mod.check_ip_allowed(BASE_SCOPE, "10.0.0.5")
    with pytest.raises(scope_mod.ScopeViolation):
        scope_mod.check_ip_allowed(BASE_SCOPE, "127.0.0.1")


def test_private_ip_allowed_when_scope_opts_in():
    scope = dict(BASE_SCOPE, allow_private_ips=True)
    assert scope_mod.check_ip_allowed(scope, "127.0.0.1")


def test_cloud_metadata_always_blocked_even_with_allow_private_ips():
    scope = dict(BASE_SCOPE, allow_private_ips=True)
    with pytest.raises(scope_mod.ScopeViolation):
        scope_mod.check_ip_allowed(scope, "169.254.169.254")


def test_port_protocol_enforcement():
    with pytest.raises(scope_mod.ScopeViolation):
        scope_mod.check_port_protocol(BASE_SCOPE, port=22)
    scope_mod.check_port_protocol(BASE_SCOPE, port=443)  # should not raise
    with pytest.raises(scope_mod.ScopeViolation):
        scope_mod.check_port_protocol(BASE_SCOPE, protocol="ftp")


def test_path_allowlist():
    scope = dict(BASE_SCOPE, allowed_paths=["/api/"])
    assert scope_mod.check_path_allowed(scope, "/api/v1/users")
    assert not scope_mod.check_path_allowed(scope, "/admin/")


def test_time_window_enforced():
    import time
    scope = dict(BASE_SCOPE, start_time=time.time() + 3600, end_time=time.time() + 7200)
    with pytest.raises(scope_mod.ScopeViolation):
        scope_mod.check_time_window(scope)


def test_validate_redirect_hop_rejects_out_of_scope_target():
    scope = dict(BASE_SCOPE, target_host="example.com")
    with pytest.raises(scope_mod.ScopeViolation):
        scope_mod.validate_redirect_hop(scope, "https://attacker.example.net/", 1)


def test_validate_redirect_hop_rejects_metadata_endpoint():
    scope = dict(BASE_SCOPE, target_host="169.254.169.254", allow_private_ips=True)
    with pytest.raises(scope_mod.ScopeViolation):
        scope_mod.validate_redirect_hop(scope, "http://169.254.169.254/latest/meta-data/", 1)


def test_max_redirect_hops_enforced():
    scope = dict(BASE_SCOPE, target_host="example.com")
    with pytest.raises(scope_mod.ScopeViolation):
        scope_mod.validate_redirect_hop(scope, "https://example.com/", 999)


def test_command_injection_style_hostname_rejected():
    injections = [
        "example.com; rm -rf /",
        "example.com`whoami`",
        "example.com$(whoami)",
        "example.com && cat /etc/passwd",
        "../../etc/passwd",
    ]
    for bad in injections:
        with pytest.raises(scope_mod.ScopeViolation):
            scope_mod.normalize_host(bad)


def test_no_scope_snapshot_rejected():
    with pytest.raises(scope_mod.ScopeViolation):
        scope_mod.validate_target({}, "example.com", recheck_dns=False, expected_ips=["1.2.3.4"])


def test_unconfirmed_scope_rejected():
    scope = dict(BASE_SCOPE, user_confirmed=False)
    with pytest.raises(scope_mod.ScopeViolation):
        scope_mod.validate_target(scope, "example.com", recheck_dns=False, expected_ips=["1.2.3.4"])


def test_dns_rebinding_detected(monkeypatch):
    """Simulates DNS rebinding: scope was confirmed when example.com
    resolved to 93.184.216.34, but by the time an action runs, the
    hostname now resolves somewhere else entirely (e.g. an internal
    address an attacker pointed DNS at after scope confirmation)."""
    monkeypatch.setattr(scope_mod, "resolve_all_ips", lambda host, timeout_s=5: ["10.0.0.99"])
    scope = dict(BASE_SCOPE, allow_private_ips=True, resolved_ips=["93.184.216.34"])
    with pytest.raises(scope_mod.ScopeViolation, match="rebinding"):
        scope_mod.validate_target(scope, "example.com", recheck_dns=True,
                                   expected_ips=["93.184.216.34"])


def test_dns_unchanged_passes(monkeypatch):
    monkeypatch.setattr(scope_mod, "resolve_all_ips", lambda host, timeout_s=5: ["93.184.216.34"])
    scope = dict(BASE_SCOPE, resolved_ips=["93.184.216.34"])
    # should not raise
    scope_mod.validate_target(scope, "example.com", recheck_dns=True, expected_ips=["93.184.216.34"])


def test_dns_resolution_failure_is_scope_violation(monkeypatch):
    def _fail(host, timeout_s=5):
        raise scope_mod.ScopeViolation("DNS resolution failed")
    monkeypatch.setattr(scope_mod, "resolve_all_ips", _fail)
    with pytest.raises(scope_mod.ScopeViolation):
        scope_mod.validate_target(BASE_SCOPE, "example.com", recheck_dns=True)
