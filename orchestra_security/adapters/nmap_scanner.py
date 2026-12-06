# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/nmap_scanner.py — optional real nmap-backed
port/service discovery (v3).

Detected, never assumed: is_available() checks `shutil.which("nmap")`
at call time (not import time, so a container that gets nmap installed
later picks it up on the next request without a code change). When
nmap isn't installed — confirmed to be the case on the current
production server — this adapter reports unavailable and
`port_scanner.py`'s pure-Python connect-scan remains the only port
adapter offered, exactly as in v1/v2.

Deliberately conservative invocation, matching the spec's "conservative
settings" instruction and this package's existing exclusions (no OS
detection, no aggressive/script scanning, no privileged scan types):

  nmap -Pn -sT --host-timeout <Ns> -p <ports> -oX - <target>

  -Pn        skip host-discovery ping (the scope's own DNS-resolved IP
             is already the source of truth for "is this in scope", not
             whether the host answers ICMP)
  -sT        TCP connect scan -- the same fundamental technique
             port_scanner.py already uses, just via nmap's faster/more
             correct implementation. Does NOT require root/raw sockets,
             unlike -sS (SYN scan), which this adapter never uses.
  -oX -      XML output to stdout, parsed via xml_safety.py (the same
             XXE-safe parser burp_importer.py uses)

No -sV (service/version detection), no -O (OS fingerprinting), no -A
(aggressive), no --script (NSE is explicitly out of scope — script
categories include things far outside "safe reconnaissance").

Argument-array invocation only (subprocess.run with a list, no shell
interpreter involved) — see tests/test_adapters.py's structural
no-shell-execution check, which covers this file too.
"""

import shutil
import subprocess
import time

from .. import policy, scope as scope_mod, xml_safety
from .base import AdapterResult, BaseAdapter

VERSION = "1.0-nmap-connect-scan"
_COMMON_PORTS_HINT = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
                       80: "http", 110: "pop3", 143: "imap", 443: "https",
                       465: "smtps", 587: "submission", 993: "imaps", 995: "pop3s",
                       3306: "mysql", 5432: "postgresql", 6379: "redis", 8080: "http-alt",
                       8443: "https-alt", 27017: "mongodb"}


class NmapScannerAdapter(BaseAdapter):
    name = "nmap_scanner"
    version = VERSION
    category = "port_discovery"

    @classmethod
    def is_available(cls):
        return shutil.which("nmap") is not None

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        host = target
        expected_ips = scope_snapshot.get("resolved_ips") or []
        requested_ports = params.get("ports") or scope_snapshot.get("allowed_ports") or []
        requested_ports = [int(p) for p in requested_ports][:policy.DEFAULT_PORT_SCAN_MAX_PORTS]

        try:
            scope_mod.validate_target(scope_snapshot, host, recheck_dns=True, expected_ips=expected_ips)
            if not requested_ports:
                raise ValueError("no ports supplied and scope has no allowed_ports configured")
            for port in requested_ports:
                scope_mod.check_port_protocol(scope_snapshot, port=port)

            nmap_path = shutil.which("nmap")
            if not nmap_path:
                return AdapterResult(exit_status="unavailable", tool_name=self.name,
                                      tool_version=self.version, error_message="nmap binary not found",
                                      started_at=started, finished_at=time.time())

            port_arg = ",".join(str(p) for p in requested_ports)
            args = [nmap_path, "-Pn", "-sT", "--host-timeout", f"{int(timeout_s)}s",
                    "-p", port_arg, "-oX", "-", host]

            proc = subprocess.run(args, capture_output=True, timeout=timeout_s + 5, check=False)
            if proc.returncode != 0 and not proc.stdout:
                return AdapterResult(
                    exit_status="error", tool_name=self.name, tool_version=self.version,
                    raw_stdout=proc.stdout, raw_stderr=proc.stderr,
                    error_message=f"nmap exited {proc.returncode}: {proc.stderr.decode(errors='replace')[:500]}",
                    started_at=started, finished_at=time.time(),
                )

            open_ports, all_ports_seen = _parse_nmap_xml(proc.stdout)
            findings = []
            expected = set(scope_snapshot.get("allowed_ports") or [])
            for port in open_ports:
                if expected and port not in expected:
                    findings.append({
                        "title": f"Open port outside expected allowlist: {port} ({_COMMON_PORTS_HINT.get(port, 'unknown')})",
                        "category": "open_port_unexpected",
                        "affected_asset": host, "endpoint": f"{host}:{port}",
                        "deterministic_reasoning": f"nmap -sT reported port {port} open "
                                                    f"(scanned via allowed_ports, flagged for review).",
                    })

            return AdapterResult(
                exit_status="ok", tool_name=self.name, tool_version=self.version,
                raw_stdout=proc.stdout, raw_stderr=proc.stderr,
                normalized_findings=findings,
                started_at=started, finished_at=time.time(),
            )
        except scope_mod.ScopeViolation as e:
            return AdapterResult(exit_status="blocked", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())
        except subprocess.TimeoutExpired:
            return AdapterResult(exit_status="timeout", tool_name=self.name, tool_version=self.version,
                                  error_message=f"nmap did not complete within {timeout_s}s",
                                  started_at=started, finished_at=time.time())
        except (OSError, ValueError, xml_safety.UnsafeOrInvalidXML) as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())


def _parse_nmap_xml(raw_stdout):
    """Deterministic parsing of nmap's -oX output. Returns
    (open_ports: list[int], all_ports_seen: list[int])."""
    if not raw_stdout:
        return [], []
    root = xml_safety.safe_fromstring(raw_stdout)
    open_ports = []
    all_ports = []
    for port_el in root.findall(".//port"):
        try:
            portid = int(port_el.get("portid"))
        except (TypeError, ValueError):
            continue
        all_ports.append(portid)
        state_el = port_el.find("state")
        if state_el is not None and state_el.get("state") == "open":
            open_ports.append(portid)
    return open_ports, all_ports
