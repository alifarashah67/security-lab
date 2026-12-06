# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/port_scanner.py — conservative port/service
discovery.

Deliberately NOT an nmap wrapper in v1 (nmap isn't assumed installed,
and the spec asks for "conservative settings" over broad automation).
Pure-stdlib TCP connect-scan against an explicit, scope-approved port
list, rate-limited with an inter-connection sleep, hard-capped at
policy.DEFAULT_PORT_SCAN_MAX_PORTS ports per run. This is passive-safe
(a TCP connect + immediate close is the same as any normal client
connecting), never a SYN scan, never a service-exploit probe.
"""

import socket
import time

from .. import policy, scope as scope_mod
from .base import AdapterResult, BaseAdapter

VERSION = "1.0-stdlib-connect-scan"

_COMMON_PORTS_HINT = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
                       80: "http", 110: "pop3", 143: "imap", 443: "https",
                       465: "smtps", 587: "submission", 993: "imaps", 995: "pop3s",
                       3306: "mysql", 5432: "postgresql", 6379: "redis", 8080: "http-alt",
                       8443: "https-alt", 27017: "mongodb"}


class PortScannerAdapter(BaseAdapter):
    name = "port_scanner"
    version = VERSION
    category = "port_discovery"

    @classmethod
    def is_available(cls):
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        host = target
        expected_ips = scope_snapshot.get("resolved_ips") or []
        requested_ports = params.get("ports") or scope_snapshot.get("allowed_ports") or []
        requested_ports = [int(p) for p in requested_ports][:policy.DEFAULT_PORT_SCAN_MAX_PORTS]
        connect_timeout = min(float(params.get("connect_timeout_s", 2.0)), timeout_s)
        delay_between_s = max(0.05, 60.0 / max(1, params.get("rate_limit_per_min",
                                                               policy.DEFAULT_MAX_REQUEST_RATE_PER_MIN)))

        try:
            scope_mod.validate_target(scope_snapshot, host, recheck_dns=True, expected_ips=expected_ips)
            if not requested_ports:
                raise ValueError("no ports supplied and scope has no allowed_ports configured")

            open_ports = []
            lines = []
            for i, port in enumerate(requested_ports):
                scope_mod.check_port_protocol(scope_snapshot, port=port)
                is_open = _tcp_connect(host, port, connect_timeout)
                lines.append(f"{host}:{port} {'open' if is_open else 'closed/filtered'}")
                if is_open:
                    open_ports.append(port)
                # Rate-limit BETWEEN connection attempts only -- sleeping
                # after the last port too adds pure tail latency with no
                # rate-limiting purpose (nothing follows it to space out).
                if i < len(requested_ports) - 1:
                    time.sleep(delay_between_s)

            findings = []
            expected = set(scope_snapshot.get("allowed_ports") or [])
            for port in open_ports:
                if expected and port not in expected:
                    findings.append({
                        "title": f"Open port outside expected allowlist: {port} ({_COMMON_PORTS_HINT.get(port, 'unknown')})",
                        "category": "open_port_unexpected",
                        "affected_asset": host, "endpoint": f"{host}:{port}",
                        "deterministic_reasoning": f"TCP connect succeeded on port {port}, which is "
                                                    f"in allowed_ports (scanned) but flagged for review.",
                    })

            return AdapterResult(
                exit_status="ok", tool_name=self.name, tool_version=self.version,
                raw_stdout="\n".join(lines).encode("utf-8"),
                normalized_findings=findings,
                started_at=started, finished_at=time.time(),
            )
        except scope_mod.ScopeViolation as e:
            return AdapterResult(exit_status="blocked", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())
        except (OSError, ValueError) as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())


def _tcp_connect(host, port, timeout_s):
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            return True
    except OSError:
        return False
