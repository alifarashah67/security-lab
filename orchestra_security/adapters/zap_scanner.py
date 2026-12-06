# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/zap_scanner.py — optional real OWASP ZAP
passive-scan integration (v5).

Architecturally different from nmap_scanner.py/nuclei_scanner.py: ZAP
isn't a CLI binary invoked per-run, it's a long-running local daemon
exposing a REST API (default http://127.0.0.1:8080). So "detected,
never assumed" here means probing that API at call time
(`is_available()` does a short GET to `/JSON/core/view/version/`), not
`shutil.which()`. Host/port/API key are read from environment variables
(`ZAP_API_HOST`, `ZAP_API_PORT`, `ZAP_API_KEY`) at call time, never
hardcoded, and default to no API key at all (ZAP running with
`-config api.disablekey=true`, the common local-dev setup) since this
package can't assume how the operator configured their ZAP instance.

Passive scanning ONLY -- this is the actual safety boundary, and it is
structural, not just documented: this file must never reference ZAP's
active-scan REST API namespace (the "ascan" endpoint group) anywhere in
its source, enforced by
`tests/test_zap_scanner.py::test_source_never_calls_active_scan_endpoints`,
the same defense-in-depth pattern as the no-shell-execution check for
CLI adapters. The workflow is: ask ZAP to fetch the target through its
own proxy (`/JSON/core/action/accessUrl/`), which triggers ZAP's
passive scan rules against the traffic it observes -- no attack
payloads are ever sent, only what's already listed in v1's exclusion
list would be (fuzzing, injection attempts, etc., which live
exclusively behind that active-scan endpoint group). Then poll
`/JSON/pscan/view/recordsToScan/` until ZAP's passive-scan queue drains
(bounded by `policy.ZAP_PASSIVE_SCAN_MAX_WAIT_S`), then read back
whatever alerts ZAP recorded via `/JSON/core/view/alerts/`.

Uses stdlib `http.client` for the API calls, matching
http_inspector.py's convention -- no `requests` dependency added.
"""

import http.client
import json
import os
import time
import urllib.parse

from .. import policy, scope as scope_mod
from .base import AdapterResult, BaseAdapter

VERSION = "1.0-zap-passive-only"

# Live REST API alert shape uses a plain "risk" string ("High"/"Medium"/
# "Low"/"Informational"), distinct from the imported-JSON-export shape
# zap_importer.py parses (a "riskdesc" string like "High (Medium)") --
# these are genuinely two different ZAP output formats, not one shape
# with cosmetic differences, so this is a separate map rather than a
# force-shared one (compare nuclei_scanner.py/nuclei_importer.py, whose
# JSONL shape actually IS identical and does share one parser).
_RISK_MAP = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "informational": "INFO"}

_POLL_INTERVAL_S = 1.0


def _zap_config():
    return {
        "host": os.environ.get("ZAP_API_HOST", "127.0.0.1"),
        "port": int(os.environ.get("ZAP_API_PORT", "8080")),
        "api_key": os.environ.get("ZAP_API_KEY", ""),
    }


def _zap_get(host, port, path, query, timeout_s):
    """GET against ZAP's local REST API. Returns the parsed JSON dict.
    Raises OSError/http.client.HTTPException/ValueError on any failure
    -- callers are responsible for catching and translating."""
    conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
    try:
        qs = urllib.parse.urlencode(query)
        conn.request("GET", f"{path}?{qs}")
        resp = conn.getresponse()
        body = resp.read()
        if resp.status != 200:
            raise ValueError(f"ZAP API {path} returned HTTP {resp.status}")
        return json.loads(body.decode("utf-8", errors="replace"))
    finally:
        conn.close()


class ZapScannerAdapter(BaseAdapter):
    name = "zap_scanner"
    version = VERSION
    category = "vulnerability_scan_passive"

    @classmethod
    def is_available(cls):
        cfg = _zap_config()
        try:
            data = _zap_get(cfg["host"], cfg["port"], "/JSON/core/view/version/", {},
                             policy.ZAP_API_PROBE_TIMEOUT_S)
            return "version" in data
        except Exception:
            return False

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        cfg = _zap_config()
        protocol = params.get("protocol", "https")
        port = int(params.get("port") or (443 if protocol == "https" else 80))
        path = params.get("path", "/")
        expected_ips = scope_snapshot.get("resolved_ips") or []

        try:
            scope_mod.validate_target(scope_snapshot, target, port=port, protocol=protocol,
                                       path=path, recheck_dns=True, expected_ips=expected_ips)

            if not self.is_available():
                return AdapterResult(exit_status="unavailable", tool_name=self.name,
                                      tool_version=self.version,
                                      error_message="ZAP API not reachable", started_at=started,
                                      finished_at=time.time())

            url = f"{protocol}://{target}:{port}{path}"
            query = {"url": url}
            if cfg["api_key"]:
                query["apikey"] = cfg["api_key"]

            # Ask ZAP to fetch the target through its own proxy -- this
            # is what triggers passive scan rules against the observed
            # traffic. No attack payload is sent; this is functionally
            # equivalent to a normal GET, just routed through ZAP so its
            # passive analyzers see it.
            _zap_get(cfg["host"], cfg["port"], "/JSON/core/action/accessUrl/", query, timeout_s)

            # Bounded wait for ZAP's passive-scan queue to drain, so
            # results below reflect a finished analysis, not a
            # still-in-progress one.
            deadline = time.time() + min(timeout_s, policy.ZAP_PASSIVE_SCAN_MAX_WAIT_S)
            records_left = None
            while time.time() < deadline:
                rts = _zap_get(cfg["host"], cfg["port"], "/JSON/pscan/view/recordsToScan/", {},
                                policy.ZAP_API_PROBE_TIMEOUT_S)
                records_left = int(rts.get("recordsToScan", 0))
                if records_left == 0:
                    break
                time.sleep(_POLL_INTERVAL_S)

            alerts_query = {"baseurl": url}
            if cfg["api_key"]:
                alerts_query["apikey"] = cfg["api_key"]
            alerts_resp = _zap_get(cfg["host"], cfg["port"], "/JSON/core/view/alerts/",
                                    alerts_query, timeout_s)
            findings = _parse_zap_alerts(alerts_resp.get("alerts", []), url)

            return AdapterResult(
                exit_status="ok", tool_name=self.name, tool_version=self.version,
                raw_stdout=json.dumps(alerts_resp, ensure_ascii=False).encode("utf-8"),
                normalized_findings=findings,
                error_message=(f"passive scan queue did not fully drain ({records_left} left) "
                                f"within the wait budget" if records_left else ""),
                started_at=started, finished_at=time.time(),
            )
        except scope_mod.ScopeViolation as e:
            return AdapterResult(exit_status="blocked", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())
        except (OSError, http.client.HTTPException, ValueError, json.JSONDecodeError) as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())


def _parse_zap_alerts(alerts, default_url):
    """Deterministic parsing of ZAP's live REST API alert shape (list of
    dicts with plain 'risk'/'alert'/'description'/'solution'/'url'
    fields) into finding-shaped dicts."""
    findings = []
    for alert in alerts:
        risk = str(alert.get("risk", "")).lower()
        findings.append({
            "title": alert.get("alert", "ZAP finding"),
            "category": "zap_" + str(alert.get("pluginId", "unknown")),
            "severity_hint": _RISK_MAP.get(risk, "PROVISIONAL"),
            "affected_asset": alert.get("url", default_url),
            "endpoint": alert.get("url", default_url),
            "deterministic_reasoning": (alert.get("description") or "")[:1000],
            "remediation_recommendation": (alert.get("solution") or "")[:1000],
        })
    return findings
