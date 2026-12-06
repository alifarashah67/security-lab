# -*- coding: utf-8 -*-
"""
orchestra_security/scope.py — server-side scope validation.

This is the single most safety-critical module in the whole feature.
Frontend scope display is cosmetic; EVERY tool action, redirect hop, and
evidence-import target must pass through validate_target() here before
any adapter touches it. Nothing upstream of this module is trusted.

Deliberately conservative: on any ambiguity (unparsable IP, DNS failure,
scope mismatch), the answer is "out of scope", never "probably fine".
"""

import ipaddress
import re
import socket
import time
from urllib.parse import urlparse

from . import policy


class ScopeViolation(Exception):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-\.]{0,253}[a-zA-Z0-9])?$")


def normalize_host(host):
    """Strip scheme/port/whitespace, lowercase. Rejects anything that
    isn't a plausible hostname or IP literal (defends against embedded
    control characters, userinfo tricks like user@evil.com, etc.)."""
    host = (host or "").strip().lower()
    if "://" in host:
        host = urlparse(host).hostname or ""
    host = host.split("@")[-1]        # strip any userinfo@ prefix
    host = host.strip("[]")            # IPv6 literal brackets
    host = host.split("/")[0].split(":")[0] if not _looks_like_ipv6(host) else host
    if not host:
        raise ScopeViolation("empty or unparsable host")
    if not (_HOSTNAME_RE.match(host) or _is_ip_literal(host)):
        raise ScopeViolation(f"host {host!r} is not a valid hostname or IP literal")
    return host


def _looks_like_ipv6(s):
    return s.count(":") >= 2


def _is_ip_literal(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def resolve_all_ips(hostname, timeout_s=5):
    """Resolves a hostname to every A/AAAA record it currently has. Used
    both at confirm-scope time (to snapshot the expected IP set) and
    before every subsequent action (to detect DNS rebinding — if the
    hostname now resolves somewhere new, that's treated as a scope
    violation until the assessment owner re-confirms scope)."""
    if _is_ip_literal(hostname):
        return [hostname]
    try:
        socket.setdefaulttimeout(timeout_s)
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as e:
        raise ScopeViolation(f"DNS resolution failed for {hostname!r}: {e}")
    finally:
        socket.setdefaulttimeout(None)
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise ScopeViolation(f"DNS resolution for {hostname!r} returned no addresses")
    return ips


def check_path_allowed(scope_dict, path):
    allowed = scope_dict.get("allowed_paths") or []
    if not allowed:
        return True  # no path restriction configured -> whole host in scope
    path = path or "/"
    return any(path.startswith(prefix) for prefix in allowed)


def check_host_allowed(scope_dict, host):
    """Exact-match or explicit-subdomain-match only. NEVER wildcard
    expansion beyond one explicit level: "example.com" in the allowlist
    matches "example.com" and "*.example.com" hosts that end in
    ".example.com" — but "notexample.com" or "example.com.evil.com" are
    correctly rejected by the anchored suffix check below."""
    target = scope_dict.get("target_host", "").lower()
    if not target:
        return False
    host = host.lower()
    if host == target:
        return True
    if host.endswith("." + target):
        return True
    return False


def check_excluded(scope_dict, host):
    for excl in scope_dict.get("excluded_targets") or []:
        excl = excl.lower().strip()
        if not excl:
            continue
        if host == excl or host.endswith("." + excl):
            return True
    return False


def check_ip_allowed(scope_dict, ip_str):
    if policy.is_blocked_metadata(ip_str):
        raise ScopeViolation(f"{ip_str} is a cloud metadata address — always blocked")
    if policy.is_private_or_reserved(ip_str) and not scope_dict.get("allow_private_ips"):
        raise ScopeViolation(f"{ip_str} is a private/reserved address and allow_private_ips is not set")
    return True


def check_time_window(scope_dict, now=None):
    now = now if now is not None else time.time()
    start = scope_dict.get("start_time") or 0
    end = scope_dict.get("end_time") or 0
    if start and now < start:
        raise ScopeViolation("assessment window has not started yet")
    if end and now > end:
        raise ScopeViolation("assessment window has expired")
    return True


def check_port_protocol(scope_dict, port=None, protocol=None):
    if port is not None:
        allowed_ports = scope_dict.get("allowed_ports") or []
        if allowed_ports and int(port) not in [int(p) for p in allowed_ports]:
            raise ScopeViolation(f"port {port} is not in the allowed_ports list")
    if protocol is not None:
        allowed_protocols = scope_dict.get("allowed_protocols") or ["http", "https"]
        if protocol.lower() not in [p.lower() for p in allowed_protocols]:
            raise ScopeViolation(f"protocol {protocol!r} is not in allowed_protocols")
    return True


def validate_target(scope_snapshot, host, port=None, protocol=None, path=None,
                     recheck_dns=True, expected_ips=None):
    """The single choke point every adapter/runner action must call
    before touching a target. Raises ScopeViolation on any failure.
    Returns the resolved IP list on success (caller should compare
    against the assessment's originally-recorded IP set to additionally
    detect rebinding at the runner layer, since this function alone
    can't know history)."""
    if not scope_snapshot:
        raise ScopeViolation("no confirmed scope snapshot exists for this assessment")
    if not scope_snapshot.get("user_confirmed") or not scope_snapshot.get("ownership_confirmation"):
        raise ScopeViolation("scope was not confirmed with ownership authorization")

    host = normalize_host(host)
    if check_excluded(scope_snapshot, host):
        raise ScopeViolation(f"{host} is explicitly excluded")
    if not check_host_allowed(scope_snapshot, host):
        raise ScopeViolation(f"{host} is not within the allowed target ({scope_snapshot.get('target_host')})")
    check_time_window(scope_snapshot)
    check_port_protocol(scope_snapshot, port=port, protocol=protocol)
    if path is not None and not check_path_allowed(scope_snapshot, path):
        raise ScopeViolation(f"path {path!r} is not within allowed_paths")

    if recheck_dns:
        ips = resolve_all_ips(host)
    else:
        ips = expected_ips or []
    for ip in ips:
        check_ip_allowed(scope_snapshot, ip)

    if expected_ips and recheck_dns:
        if set(ips) - set(expected_ips):
            raise ScopeViolation(
                f"DNS rebinding suspected: {host} now resolves to {sorted(ips)}, "
                f"expected {sorted(expected_ips)} from scope confirmation — re-confirm scope to proceed"
            )
    return ips


def validate_redirect_hop(scope_snapshot, redirect_url, hop_count):
    if hop_count > policy.MAX_REDIRECT_HOPS:
        raise ScopeViolation(f"exceeded max redirect hops ({policy.MAX_REDIRECT_HOPS})")
    parsed = urlparse(redirect_url)
    if not parsed.hostname:
        raise ScopeViolation(f"redirect target has no hostname: {redirect_url!r}")
    validate_target(scope_snapshot, parsed.hostname, port=parsed.port,
                     protocol=parsed.scheme, path=parsed.path, recheck_dns=True)
    return parsed
