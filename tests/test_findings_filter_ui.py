# -*- coding: utf-8 -*-
"""tests/test_findings_filter_ui.py — v4's client-side findings
search/filter bar. This feature is deliberately client-side JS only (no
new API route -- GET .../findings already returns the full list, and
filtering a page's worth of findings client-side needs no round-trip),
so what's actually testable from Python is: (1) the filter markup and
the JS functions that drive it are present in the rendered dashboard
page, and (2) the extracted JS is syntactically valid (via `node
--check`, skipped if node isn't available in the environment running
the tests)."""

import re
import shutil
import subprocess
import tempfile

import pytest


def _extract_dashboard_js():
    import security_lab
    m = re.search(r'_PAGE_HTML = r"""(.*)"""', open(security_lab.__file__, encoding="utf-8").read(), re.DOTALL)
    html = m.group(1)
    m2 = re.search(r"<script>(.*)</script>", html, re.DOTALL)
    return m2.group(1)


def test_findings_page_includes_filter_controls(client):
    from tests.conftest import login
    login(client)
    r = client.get("/security")
    assert r.status_code == 200
    js = _extract_dashboard_js()
    assert 'id="f_search"' in js
    assert 'id="f_severity"' in js
    assert 'id="f_status"' in js
    assert 'id="f_category"' in js
    assert "renderRows" in js


def test_findings_filter_matches_on_title_asset_or_endpoint():
    """The filter's own matching logic, re-implemented in Python from
    the JS source, as a documentation-level sanity check that the
    substring-match semantics are what's intended (case-insensitive,
    matches any of title/asset/endpoint)."""
    findings = [
        {"title": "Missing CSP header", "affected_asset": "10.0.0.5", "endpoint": "10.0.0.5:80",
         "severity": "MEDIUM", "status": "OBSERVED", "category": "http_misconfiguration"},
        {"title": "Weak TLS", "affected_asset": "10.0.0.6", "endpoint": "10.0.0.6:443",
         "severity": "HIGH", "status": "OBSERVED", "category": "tls_misconfiguration"},
    ]

    def matches(f, search):
        hay = f"{f['title']} {f['affected_asset']} {f['endpoint']}".lower()
        return search.lower() in hay

    assert [f for f in findings if matches(f, "csp")] == [findings[0]]
    assert [f for f in findings if matches(f, "10.0.0.6")] == [findings[1]]
    assert [f for f in findings if matches(f, "nonexistent")] == []


@pytest.mark.skipif(shutil.which("node") is None, reason="node not available in this environment")
def test_dashboard_js_is_syntactically_valid():
    js = _extract_dashboard_js()
    with tempfile.NamedTemporaryFile(mode="w", suffix=".js", delete=True, encoding="utf-8") as f:
        f.write(js)
        f.flush()
        proc = subprocess.run(["node", "--check", f.name], capture_output=True, timeout=10)
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
