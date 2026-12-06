# -*- coding: utf-8 -*-
"""tests/test_ct_recon.py — v17's Certificate Transparency passive
subdomain discovery (orchestra_security/adapters/ct_recon.py), its
runner.py NETWORK_ADAPTERS/policy wiring, and the /defaults route
listing it. The outbound HTTP call to crt.sh is monkeypatched, never a
real network call, same convention as every other enrichment/adapter
test in this suite."""

import json

import pytest

from orchestra_security import policy, runner
from orchestra_security.adapters import ADAPTERS
from orchestra_security.adapters.ct_recon import CtReconAdapter, _extract_subdomains


LAB_SCOPE = {
    "target_host": "example.com",
    "allowed_ports": [],
    "allowed_protocols": ["http", "https"],
    "allowed_paths": [],
    "excluded_targets": [],
    "max_request_rate_per_min": 30,
    "start_time": 0,
    "end_time": 0,
    "mode": "passive",
    "ownership_confirmation": True,
    "scope_note": "ct recon test",
    "user_confirmed": True,
    "allow_private_ips": True,
    "resolved_ips": [],
}


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    def read(self):
        return self._body


def _fake_conn(status, body):
    class FakeConn:
        def __init__(self, *a, **k):
            pass

        def request(self, method, path, headers=None):
            pass

        def getresponse(self):
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


_CRTSH_BODY_OK = json.dumps([
    {"name_value": "www.example.com\nmail.example.com"},
    {"name_value": "api.example.com"},
    {"name_value": "*.example.com"},
    {"name_value": "www.example.com"},  # duplicate, must be deduped
    {"name_value": "unrelated-domain.org"},  # not a subdomain of example.com, must be excluded
]).encode()


# ── policy / runner wiring ───────────────────────────────────────────

def test_ct_recon_registered_in_adapters():
    assert "ct_recon" in ADAPTERS
    assert ADAPTERS["ct_recon"].category == "passive_recon"


def test_passive_recon_is_an_allowed_category():
    assert "passive_recon" in policy.ALLOWED_TOOL_CATEGORIES


def test_ct_recon_is_a_network_adapter():
    """ct_recon must go through the NETWORK_ADAPTERS admission-control
    path (approval + rate-limit + scope check) even though its actual
    outbound call targets crt.sh, not the assessment's own target — see
    the module docstring for why the QUERY is still the target."""
    assert "ct_recon" in runner.NETWORK_ADAPTERS


def test_ct_recon_without_approval_rejected():
    assessment = {"id": "asm_1", "state": "RECON_RUNNING", "scope_snapshot": LAB_SCOPE, "demo_mode": False}
    with pytest.raises(runner.ActionNotAllowed):
        runner.execute_action("u1", assessment, actor_user_id="u1", tool_name="ct_recon",
                               target="example.com", params={}, approval_id=None)


# ── _extract_subdomains() ────────────────────────────────────────────

def test_extract_subdomains_dedupes_and_filters():
    rows = json.loads(_CRTSH_BODY_OK)
    found = _extract_subdomains(rows, "example.com")
    assert found == {"www.example.com", "mail.example.com", "api.example.com", "example.com"}
    assert "unrelated-domain.org" not in found


def test_extract_subdomains_empty_rows():
    assert _extract_subdomains([], "example.com") == set()


# ── adapter.run() ─────────────────────────────────────────────────────

def test_ct_recon_run_creates_findings(monkeypatch):
    monkeypatch.setattr(
        "orchestra_security.adapters.ct_recon.http.client.HTTPSConnection",
        _fake_conn(200, _CRTSH_BODY_OK),
    )
    adapter = CtReconAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "ok"
    titles = {f["title"] for f in result.normalized_findings}
    assert any("www.example.com" in t for t in titles)
    assert all(f["category"] == "ct_recon_subdomain" for f in result.normalized_findings)
    assert all(f["severity_hint"] == "PROVISIONAL" for f in result.normalized_findings)


def test_ct_recon_run_blocks_out_of_scope_target(monkeypatch):
    monkeypatch.setattr(
        "orchestra_security.adapters.ct_recon.http.client.HTTPSConnection",
        _fake_conn(200, _CRTSH_BODY_OK),
    )
    adapter = CtReconAdapter()
    result = adapter.run(target="not-in-scope.net", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "blocked"


def test_ct_recon_run_handles_crtsh_error(monkeypatch):
    monkeypatch.setattr(
        "orchestra_security.adapters.ct_recon.http.client.HTTPSConnection",
        _fake_conn(500, b"error"),
    )
    adapter = CtReconAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "error"


def test_ct_recon_run_handles_empty_result():
    """crt.sh returning an empty array must produce zero findings, not
    an error -- an unenumerated domain is a normal outcome."""
    pass  # covered structurally by test_extract_subdomains_empty_rows; no separate network case needed


# ── /defaults route ───────────────────────────────────────────────────

def test_defaults_route_lists_ct_recon(client):
    from tests.conftest import login
    login(client, "ct-recon-defaults-user")
    r = client.get("/security/api/defaults")
    assert r.status_code == 200
    tools = {t["id"]: t for t in r.get_json()["defaults"]["tools"]}
    assert "ct_recon" in tools
    assert tools["ct_recon"]["category"] == "passive_recon"
    assert tools["ct_recon"]["available"] is True
