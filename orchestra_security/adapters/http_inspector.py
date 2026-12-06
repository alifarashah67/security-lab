# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/http_inspector.py — safe HTTP metadata/header
inspection.

Stdlib-only (http.client), no shell, no external process. Redirects are
NOT followed automatically by the HTTP layer — this adapter manually
inspects each Location header and re-validates it against scope via
scope.validate_redirect_hop() before ever connecting to it, which is the
actual point: automatic redirect-following is exactly how naive scanners
get SSRF'd into an out-of-scope or internal target.
"""

import http.client
import ssl
import time

from .. import scope as scope_mod
from .base import AdapterResult, BaseAdapter

VERSION = "1.0-stdlib"


class HttpInspectorAdapter(BaseAdapter):
    name = "http_inspector"
    version = VERSION
    category = "http_inspection"

    @classmethod
    def is_available(cls):
        return True  # pure stdlib, always available

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        host = target
        port = int(params.get("port") or (443 if params.get("protocol", "https") == "https" else 80))
        protocol = params.get("protocol", "https")
        path = params.get("path", "/")
        method = params.get("method", "HEAD")
        hop = 0
        visited = []
        stdout_lines = []

        expected_ips = scope_snapshot.get("resolved_ips") or []
        try:
            while True:
                scope_mod.validate_target(scope_snapshot, host, port=port, protocol=protocol,
                                           path=path, recheck_dns=True, expected_ips=expected_ips)
                visited.append(f"{protocol}://{host}:{port}{path}")

                if protocol == "https":
                    ctx = ssl.create_default_context()
                    conn = http.client.HTTPSConnection(host, port, timeout=timeout_s, context=ctx)
                else:
                    conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
                try:
                    conn.request(method, path, headers={"User-Agent": "AI-Orchestra-SecurityLab/1.0 (authorized-scan)"})
                    resp = conn.getresponse()
                    status = resp.status
                    headers = dict(resp.getheaders())
                    body = resp.read(65536)  # cap body read regardless of Content-Length
                finally:
                    conn.close()

                stdout_lines.append(f"{method} {protocol}://{host}:{port}{path} -> {status}")
                for k, v in headers.items():
                    stdout_lines.append(f"  {k}: {v}")

                if status in (301, 302, 303, 307, 308) and "location" in {k.lower() for k in headers}:
                    location = next(v for k, v in headers.items() if k.lower() == "location")
                    hop += 1
                    parsed = scope_mod.validate_redirect_hop(scope_snapshot, location, hop)
                    host = parsed.hostname
                    port = parsed.port or (443 if parsed.scheme == "https" else 80)
                    protocol = parsed.scheme
                    path = parsed.path or "/"
                    continue
                break

            result = AdapterResult(
                exit_status="ok", tool_name=self.name, tool_version=self.version,
                raw_stdout="\n".join(stdout_lines).encode("utf-8"),
                started_at=started, finished_at=time.time(),
            )
            result.normalized_findings = _classify_headers(headers, status, visited[-1])
            return result
        except scope_mod.ScopeViolation as e:
            return AdapterResult(exit_status="blocked", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())
        except (OSError, http.client.HTTPException) as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())


_SECURITY_HEADERS = {
    "strict-transport-security": "missing_hsts",
    "content-security-policy": "missing_csp",
    "x-content-type-options": "missing_x_content_type_options",
    "x-frame-options": "missing_x_frame_options",
}


def _classify_headers(headers, status, url):
    """Deterministic parsing of raw evidence into candidate findings —
    NOT an LLM step. This is exactly the "real tools produce raw
    evidence; deterministic code classifies it" boundary the spec
    requires. Findings created from this are OBSERVED, never VERIFIED."""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    findings = []
    for header, category in _SECURITY_HEADERS.items():
        if header not in lower_headers:
            findings.append({
                "title": f"Missing security header: {header}",
                "category": "missing_security_headers",
                "affected_asset": url,
                "endpoint": url,
                "deterministic_reasoning": f"HTTP response (status {status}) did not include the "
                                           f"'{header}' header.",
            })
    server = lower_headers.get("server")
    if server:
        findings.append({
            "title": f"Server header discloses software: {server}",
            "category": "information_disclosure",
            "affected_asset": url,
            "endpoint": url,
            "deterministic_reasoning": f"Server header value {server!r} was present in the response.",
        })
    return findings
