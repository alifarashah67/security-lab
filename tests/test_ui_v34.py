# -*- coding: utf-8 -*-
"""tests/test_ui_v34.py — v34's dashboard UI: shared design tokens (with a
standalone fallback), the charset fix, and the Reports view grouped into
collapsible domains. Pure markup/CSS/JS-structure checks plus the served
page; the JS syntax itself is covered by test_findings_filter_ui.py's
node --check."""

import os
import re
import subprocess
import sys
import textwrap

import security_lab

EXPECTED_GROUPS = ["reports", "cloud", "identity", "containers", "network", "code", "vulnfeeds", "alerts"]


def _reports_template():
    src = open(security_lab.__file__, encoding="utf-8").read()
    a = src.index("function renderReports(body) {")
    t0 = src.index("body.innerHTML = `", a)
    t1 = src.index("`;\n  wirePublicLinks();", t0)
    return src[t0:t1]


def _used_vars(html):
    """var(--x) references WITHOUT a fallback value -- each must be defined."""
    return set(re.findall(r"var\((--[a-z0-9-]+)\)", html))


def _defined_vars(css):
    return set(re.findall(r"(--[a-z0-9-]+)\s*:", css))


# ── served page ──────────────────────────────────────────────────────────

def test_page_served_as_utf8_without_double_encoded_text(client):
    from tests.conftest import login
    login(client)
    r = client.get("/security")
    assert r.status_code == 200
    assert r.headers["Content-Type"] == "text/html; charset=utf-8"
    body = r.get_data(as_text=True)
    assert "/*@@UI_TOKENS@@*/" not in body
    # v1-v33 shipped 8 literally double-encoded "Â·" (shown as "A-circumflex + middle dot")
    assert "Â" not in body
    assert "' · demo'" in body


def test_roboto_and_old_sub_variable_gone():
    html = security_lab._PAGE_HTML
    style = html[html.index("<style>"):html.index("</style>")]
    assert "Roboto" not in style.replace(security_lab._LEGACY_UI_TOKENS, "")
    assert "var(--sub)" not in html


# ── tokens: every variable the page uses is defined, in BOTH modes ─────────

def test_legacy_fallback_defines_every_variable_the_page_uses():
    # the test environment has no ui_tokens.py on the path -> legacy mode
    assert security_lab.UI_TOKENS_SOURCE == "legacy"
    missing = _used_vars(security_lab._PAGE_HTML) - _defined_vars(security_lab._LEGACY_UI_TOKENS)
    assert not missing, missing


def test_shared_tokens_are_used_when_ui_tokens_is_installed(tmp_path):
    """Runs a fresh interpreter with a ui_tokens module on the path (as on the
    real deployment, where it ships with the main app in /app)."""
    (tmp_path / "ui_tokens.css").write_text(":root{--probe-token:#123456}\n", encoding="utf-8")
    (tmp_path / "ui_tokens.py").write_text(textwrap.dedent('''
        from pathlib import Path
        PLACEHOLDER = "/*@@UI_TOKENS@@*/"
        def inject(html):
            assert html.count(PLACEHOLDER) == 1
            return html.replace(PLACEHOLDER, Path(__file__).with_name("ui_tokens.css").read_text())
    '''), encoding="utf-8")
    pkg_root = os.path.dirname(os.path.abspath(security_lab.__file__))
    code = ("import security_lab as s; "
            "print(s.UI_TOKENS_SOURCE, '--probe-token:#123456' in s._PAGE_HTML, '/*@@UI_TOKENS@@*/' in s._PAGE_HTML)")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(tmp_path), pkg_root]))
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, cwd=pkg_root, timeout=120)
    assert out.returncode == 0, out.stderr[-2000:]
    assert out.stdout.strip().splitlines()[-1] == "shared True False"


# ── Reports view grouping ────────────────────────────────────────────────

def test_reports_sections_grouped_into_eight_collapsible_domains():
    tpl = _reports_template()
    assert re.findall(r'<details class="rgroup" data-group="([a-z]+)">', tpl) == EXPECTED_GROUPS
    assert tpl.count('<div class="rsection"') == 51  # 35 in v34, +4 v35, +1 v36, +2 v37, +3 v38, +3 v39, +3 v40
    # every integration panel still sits inside a group, none left loose
    loose = tpl[:tpl.index('<div class="rgroups-bar">')]
    assert '<div class="sechead"' not in loose
    for title in ("Live AWS account scan", "Live Kubernetes RBAC over-permission audit",
                  "Live look-alike / phishing domain monitoring", "Public share links",
                  "Automatic ticket creation for new findings"):
        assert title.lower() in tpl.lower()


def test_reports_ids_unique_and_wiring_targets_exist():
    tpl = _reports_template()
    ids = re.findall(r'id="([^"]+)"', tpl)
    assert len(ids) == len(set(ids))
    assert len(ids) == 322  # v34: 212; v35 +27; v36 +13; v37 +13; v38 +19; v39 +20; v40 +18
    # every $("...") the Reports wiring functions look up exists in the template
    src = open(security_lab.__file__, encoding="utf-8").read()
    start = src.index("function wireReportGroups() {")
    wiring = src[start:src.index("\nfunction ", start + 10)]
    for ref in re.findall(r'\$\("([a-z_]+)"\)', wiring):
        assert ref in ids, ref


def test_group_counts_match_their_sections():
    tpl = _reports_template()
    for m in re.finditer(r'<details class="rgroup"[^>]*>(.*?)</details>', tpl, re.S):
        body = m.group(1)
        count = int(re.search(r'<span class="rcount">(\d+)</span>', body).group(1))
        assert count == body.count('<div class="rsection"')


def test_report_groups_are_wired():
    src = open(security_lab.__file__, encoding="utf-8").read()
    # the group wiring runs once, AFTER every panel's own wire*() call
    calls = src[src.index("  wirePublicLinks();\n"):src.index("  wireReportGroups();\n")]
    for w in ("wireDockerHubExposure();", "wireCicdAudit();", "wireEmailPolicy();", "wireCtMonitor();",
              "wireK8sNetpol();", "wireDmarcReports();", "wireCloudLoggingAudit();", "wireThirdpartyApps();",
              "wireResourceTagging();", "wireServerlessAudit();", "wireCredentialAge();",
              "wireMailForwarding();", "wireSnapshotExposure();", "wireGitHistorySecrets();",
              "wireWafAudit();", "wireBackupDr();", "wireVpnAudit();"):
        assert w in calls, w
    assert src.count("  wireReportGroups();\n") == 1
    body = src[src.index("function wireReportGroups() {"):]
    body = body[:body.index("\nfunction ")]
    assert "try { localStorage" in body  # storage is optional, never required
    assert 'g.open = saved.includes(g.dataset.group)' in body
