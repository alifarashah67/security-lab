# -*- coding: utf-8 -*-
import time

from tests.conftest import login, _attach_csrf_autoheader


def _scope(**overrides):
    scope = dict(
        target_host="127.0.0.1", mode="passive", allowed_ports=[80, 443],
        allowed_protocols=["http", "https"], allowed_paths=[], excluded_targets=[],
        max_request_rate_per_min=30, allow_private_ips=True,
        start_time=time.time() - 10, end_time=time.time() + 86400,
        scope_note="authorized local lab test", ownership_confirmation=True, user_confirmed=True,
    )
    scope.update(overrides)
    return scope


def test_page_renders(client):
    login(client)
    r = client.get("/security")
    assert r.status_code == 200
    assert b"AI Orchestra Security Lab" in r.data
    assert b"Authorized defensive testing only" in r.data or b"security/api/defaults" in r.data


def test_unauthenticated_access_still_reachable_at_blueprint_level(client):
    # The real gate is app.py's global before_request guard(), which this
    # isolated test app doesn't include -- so this just confirms the
    # blueprint itself doesn't crash without a session, and that
    # current_user_id() falls back to "shared" rather than raising.
    r = client.get("/security/api/assessments")
    assert r.status_code == 200
    assert r.get_json()["ok"] is True


def test_create_list_get_assessment(client):
    login(client, "alice")
    r = client.post("/security/api/assessments", json={"name": "site review", "demo_mode": True})
    assert r.status_code == 200
    aid = r.get_json()["assessment"]["id"]

    r = client.get("/security/api/assessments")
    assert any(a["id"] == aid for a in r.get_json()["assessments"])

    r = client.get(f"/security/api/assessments/{aid}")
    assert r.get_json()["assessment"]["state"] == "DRAFT"


def test_per_user_isolation_at_route_level(client, app):
    c1 = _attach_csrf_autoheader(app.test_client())
    c2 = _attach_csrf_autoheader(app.test_client())
    login(c1, "alice")
    login(c2, "bob")
    r = c1.post("/security/api/assessments", json={"name": "alice-only", "demo_mode": True})
    aid = r.get_json()["assessment"]["id"]

    r = c2.get(f"/security/api/assessments/{aid}")
    assert r.status_code == 404  # bob cannot see alice's assessment

    r = c2.get("/security/api/assessments")
    assert all(a["id"] != aid for a in r.get_json()["assessments"])


def test_confirm_scope_rejects_incomplete_scope(client):
    login(client)
    r = client.post("/security/api/assessments", json={"name": "t"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/confirm-scope", json={"target_host": "example.com"})
    assert r.status_code == 400
    assert r.get_json()["ok"] is False


def test_confirm_scope_success(client):
    login(client)
    r = client.post("/security/api/assessments", json={"name": "t"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/confirm-scope", json=_scope())
    assert r.status_code == 200
    assert r.get_json()["assessment"]["state"] == "SCOPE_CONFIRMED"


def test_run_action_rejected_when_out_of_scope_target_requested(client):
    login(client)
    r = client.post("/security/api/assessments", json={"name": "t", "demo_mode": False})
    aid = r.get_json()["assessment"]["id"]
    client.post(f"/security/api/assessments/{aid}/confirm-scope", json=_scope())
    client.post(f"/security/api/assessments/{aid}/transition", json={"to_state": "RECON_APPROVAL_REQUIRED"})
    client.post(f"/security/api/assessments/{aid}/transition", json={"to_state": "RECON_RUNNING"})

    # declare an action against a target NOT in scope
    r = client.post(f"/security/api/assessments/{aid}/actions",
                     json={"tool_name": "port_scanner", "target": "evil-out-of-scope.com",
                           "params": {"ports": [80]}})
    act_id = r.get_json()["action"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/approvals", json={"action_id": act_id})
    apr_id = r.get_json()["approval"]["id"]
    client.post(f"/security/api/approvals/{apr_id}/decide", json={"approve": True})

    r = client.post(f"/security/api/assessments/{aid}/actions/{act_id}/run", json={"approval_id": apr_id})
    assert r.status_code == 403
    assert r.get_json()["ok"] is False


def test_illegal_state_transition_returns_409(client):
    login(client)
    r = client.post("/security/api/assessments", json={"name": "t"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/transition", json={"to_state": "REPORT_READY"})
    assert r.status_code == 409


def test_finding_review_route_rejects_ai_verification(client):
    login(client, "shared")  # match the "shared" bucket the finding is created under below
    from orchestra_security import findings as findings_mod
    f = findings_mod.create_finding(
        "shared", "asm_x", title="t", category="c", severity="LOW", affected_asset="a",
        endpoint="e", evidence_ids=["ev_1"], generated_by_tool="tool", deterministic_reasoning="r",
    )
    r = client.post(f"/security/api/findings/{f['id']}/review", json={"status": "VERIFIED", "actor": "ai"})
    assert r.status_code == 409


def test_report_export_smoke(client):
    login(client)
    r = client.post("/security/api/assessments", json={"name": "t"})
    aid = r.get_json()["assessment"]["id"]
    r = client.get(f"/security/api/assessments/{aid}/report?type=technical")
    assert r.status_code == 200
    r = client.get(f"/security/api/assessments/{aid}/report?type=csv")
    assert r.status_code == 200
    assert r.mimetype == "text/csv"


def test_defaults_route_lists_tools(client):
    r = client.get("/security/api/defaults")
    tools = r.get_json()["defaults"]["tools"]
    tool_ids = {t["id"] for t in tools}
    assert {"http_inspector", "tls_inspector", "port_scanner",
            "zap_importer", "burp_importer", "nuclei_importer"} <= tool_ids


def test_audit_endpoint_reports_verified_chain(client):
    login(client)
    r = client.post("/security/api/assessments", json={"name": "t"})
    aid = r.get_json()["assessment"]["id"]
    r = client.get(f"/security/api/assessments/{aid}/audit")
    assert r.get_json()["chain_verified"] is True
