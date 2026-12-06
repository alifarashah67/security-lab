# -*- coding: utf-8 -*-
"""tests/test_build_gate.py — v15's CI/CD build gate
(orchestra_security/build_gate.py) and its route."""

import pytest

from orchestra_security import build_gate, findings as findings_mod, risk_acceptance, storage


def _make_assessment(user_id, aid="a-gate-1"):
    a = {"id": aid, "owner_user_id": user_id, "name": "Gate Test", "state": "REPORT_READY",
         "scope_snapshot": {}, "demo_mode": True}
    storage.Collection(user_id, "assessments").save(aid, a)
    return a


def _finding(user_id, aid, severity, **overrides):
    f = findings_mod.create_finding(
        user_id, aid, title=overrides.pop("title", f"{severity} finding"), category="http_misconfiguration",
        severity=severity, affected_asset="10.0.0.1", endpoint="10.0.0.1:80",
        evidence_ids=[], generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    if overrides:
        coll = storage.Collection(user_id, "findings")
        f.update(overrides)
        coll.save(f["id"], f)
    return f


def test_gate_passes_with_no_findings():
    user_id = "gate-user1"
    _make_assessment(user_id)
    result = build_gate.evaluate_gate(user_id, "a-gate-1")
    assert result["pass"] is True
    assert result["blocking_count"] == 0


def test_gate_fails_on_open_critical():
    user_id = "gate-user2"
    _make_assessment(user_id, aid="a-gate-2")
    _finding(user_id, "a-gate-2", "CRITICAL")
    result = build_gate.evaluate_gate(user_id, "a-gate-2")
    assert result["pass"] is False
    assert result["blocking_count"] == 1


def test_gate_passes_when_only_low_severity_present_default_threshold():
    user_id = "gate-user3"
    _make_assessment(user_id, aid="a-gate-3")
    _finding(user_id, "a-gate-3", "LOW")
    result = build_gate.evaluate_gate(user_id, "a-gate-3")
    assert result["pass"] is True


def test_gate_fail_on_lower_threshold_catches_medium():
    user_id = "gate-user4"
    _make_assessment(user_id, aid="a-gate-4")
    _finding(user_id, "a-gate-4", "MEDIUM")
    result = build_gate.evaluate_gate(user_id, "a-gate-4", fail_on="MEDIUM")
    assert result["pass"] is False


def test_gate_ignores_resolved_findings():
    user_id = "gate-user5"
    _make_assessment(user_id, aid="a-gate-5")
    _finding(user_id, "a-gate-5", "CRITICAL", status="REMEDIATED")
    result = build_gate.evaluate_gate(user_id, "a-gate-5")
    assert result["pass"] is True


def test_gate_ignores_duplicate_findings():
    user_id = "gate-user6"
    _make_assessment(user_id, aid="a-gate-6")
    _finding(user_id, "a-gate-6", "CRITICAL", duplicate_of="fnd_other")
    result = build_gate.evaluate_gate(user_id, "a-gate-6")
    assert result["pass"] is True


def test_gate_ignores_risk_accepted_findings():
    user_id = "gate-user7"
    _make_assessment(user_id, aid="a-gate-7")
    f = _finding(user_id, "a-gate-7", "CRITICAL")
    risk_acceptance.accept_risk(user_id, f["id"], justification="accepted for test", accepted_by="tester")
    result = build_gate.evaluate_gate(user_id, "a-gate-7")
    assert result["pass"] is True


def test_gate_expired_risk_acceptance_no_longer_protects():
    import time
    user_id = "gate-user8"
    _make_assessment(user_id, aid="a-gate-8")
    f = _finding(user_id, "a-gate-8", "CRITICAL")
    risk_acceptance.accept_risk(user_id, f["id"], justification="temp", accepted_by="tester",
                                expires_at=time.time() + 10)
    result = build_gate.evaluate_gate(user_id, "a-gate-8", now=time.time() + 20)
    assert result["pass"] is False


def test_gate_max_open_cap():
    user_id = "gate-user9"
    _make_assessment(user_id, aid="a-gate-9")
    for _ in range(3):
        _finding(user_id, "a-gate-9", "LOW")
    result = build_gate.evaluate_gate(user_id, "a-gate-9", fail_on="CRITICAL", max_open=2)
    assert result["pass"] is False
    assert "max_open" in result["reasons"][0]


def test_gate_invalid_fail_on_raises():
    user_id = "gate-user10"
    _make_assessment(user_id, aid="a-gate-10")
    with pytest.raises(build_gate.BuildGateError):
        build_gate.evaluate_gate(user_id, "a-gate-10", fail_on="NOT_A_SEVERITY")


def test_gate_negative_max_open_raises():
    user_id = "gate-user11"
    _make_assessment(user_id, aid="a-gate-11")
    with pytest.raises(build_gate.BuildGateError):
        build_gate.evaluate_gate(user_id, "a-gate-11", max_open=-1)


def test_gate_blocking_findings_capped():
    user_id = "gate-user12"
    _make_assessment(user_id, aid="a-gate-12")
    for i in range(60):
        _finding(user_id, "a-gate-12", "CRITICAL", title=f"finding {i}")
    result = build_gate.evaluate_gate(user_id, "a-gate-12")
    assert result["blocking_count"] == 60
    assert len(result["blocking_findings"]) == build_gate._MAX_BLOCKING_LISTED


# ── route-level tests ─────────────────────────────────────────────────

def test_build_gate_route_pass_returns_200(client):
    from tests.conftest import login
    login(client, "route-gate-user1")
    r = client.post("/security/api/assessments", json={"name": "Gate Route Pass"})
    aid = r.get_json()["assessment"]["id"]
    r = client.get(f"/security/api/assessments/{aid}/build-gate")
    assert r.status_code == 200
    assert r.get_json()["gate"]["pass"] is True


def test_build_gate_route_fail_returns_412(client):
    from tests.conftest import login
    login(client, "route-gate-user2")
    r = client.post("/security/api/assessments", json={"name": "Gate Route Fail"})
    aid = r.get_json()["assessment"]["id"]
    findings_mod.create_finding(
        "route-gate-user2", aid, title="critical", category="http_misconfiguration",
        severity="CRITICAL", affected_asset="10.0.0.1", endpoint="10.0.0.1:80",
        evidence_ids=[], generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    r = client.get(f"/security/api/assessments/{aid}/build-gate?fail_on=CRITICAL")
    assert r.status_code == 412
    assert r.get_json()["gate"]["pass"] is False


def test_build_gate_route_404_for_unknown_assessment(client):
    from tests.conftest import login
    login(client, "route-gate-user3")
    r = client.get("/security/api/assessments/does-not-exist/build-gate")
    assert r.status_code == 404


def test_build_gate_route_bad_fail_on_400(client):
    from tests.conftest import login
    login(client, "route-gate-user4")
    r = client.post("/security/api/assessments", json={"name": "Gate Route Bad Param"})
    aid = r.get_json()["assessment"]["id"]
    r = client.get(f"/security/api/assessments/{aid}/build-gate?fail_on=NOT_REAL")
    assert r.status_code == 400
