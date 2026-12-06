# -*- coding: utf-8 -*-
"""tests/test_attack_surface_drift.py — v23's attack surface drift
tracking (orchestra_security/attack_surface_drift.py), its wiring into
v20's internal scheduler, and its routes."""

from orchestra_security import (
    attack_surface_drift, findings as findings_mod, scheduler, storage,
)


def _make_assessment(user_id, aid, name="Drift Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })


def _add_finding(user_id, aid, asset, endpoint, category="missing_security_headers"):
    return findings_mod.create_finding(
        user_id, aid, title=f"finding on {asset}", category=category,
        severity="MEDIUM", affected_asset=asset, endpoint=endpoint, evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )


# ── compute_surface() / compute_drift() (pure) ────────────────────────

def test_compute_surface_groups_by_asset():
    _make_assessment("asd-user1", "a1")
    _add_finding("asd-user1", "a1", "host1", "host1:80")
    _add_finding("asd-user1", "a1", "host1", "host1:443")
    _add_finding("asd-user1", "a1", "host2", "host2:22")
    surface = attack_surface_drift.compute_surface("asd-user1", "a1")
    assert surface == {"host1": ["host1:443", "host1:80"], "host2": ["host2:22"]}


def test_compute_drift_detects_new_asset():
    baseline = {"host1": ["host1:80"]}
    current = {"host1": ["host1:80"], "host2": ["host2:22"]}
    drift = attack_surface_drift.compute_drift(baseline, current)
    assert drift["new_assets"] == ["host2"]
    assert drift["removed_assets"] == []
    assert drift["has_drift"] is True


def test_compute_drift_detects_removed_asset():
    baseline = {"host1": ["host1:80"], "host2": ["host2:22"]}
    current = {"host1": ["host1:80"]}
    drift = attack_surface_drift.compute_drift(baseline, current)
    assert drift["removed_assets"] == ["host2"]
    assert drift["has_drift"] is True


def test_compute_drift_detects_new_and_removed_endpoints():
    baseline = {"host1": ["host1:80"]}
    current = {"host1": ["host1:443"]}
    drift = attack_surface_drift.compute_drift(baseline, current)
    assert drift["new_endpoints"] == {"host1": ["host1:443"]}
    assert drift["removed_endpoints"] == {"host1": ["host1:80"]}
    assert drift["has_drift"] is True


def test_compute_drift_no_change_means_no_drift():
    baseline = {"host1": ["host1:80"]}
    current = {"host1": ["host1:80"]}
    drift = attack_surface_drift.compute_drift(baseline, current)
    assert drift["has_drift"] is False


# ── save_baseline() / get_baseline() ──────────────────────────────────

def test_save_and_get_baseline_roundtrip():
    _make_assessment("asd-user2", "a1")
    _add_finding("asd-user2", "a1", "host1", "host1:80")
    surface = attack_surface_drift.save_baseline("asd-user2", "a1")
    assert attack_surface_drift.get_baseline("asd-user2", "a1") == surface


def test_get_baseline_none_when_never_saved():
    assert attack_surface_drift.get_baseline("asd-user3", "never-saved") is None


# ── check_and_flag_drift() ────────────────────────────────────────────

def test_first_check_establishes_baseline_without_flagging():
    _make_assessment("asd-user4", "a1")
    _add_finding("asd-user4", "a1", "host1", "host1:80")
    result = attack_surface_drift.check_and_flag_drift("asd-user4", "a1")
    assert result is None
    assert attack_surface_drift.get_baseline("asd-user4", "a1") == {"host1": ["host1:80"]}


def test_second_check_flags_new_asset_and_advances_baseline():
    _make_assessment("asd-user5", "a1")
    _add_finding("asd-user5", "a1", "host1", "host1:80")
    attack_surface_drift.check_and_flag_drift("asd-user5", "a1")  # establishes baseline

    _add_finding("asd-user5", "a1", "host2", "host2:22")  # new asset appears
    finding = attack_surface_drift.check_and_flag_drift("asd-user5", "a1")
    assert finding is not None
    assert finding["category"] == "attack_surface_drift"
    assert "host2" in finding["title"]

    # baseline should now include host2 -- a third check with no further changes must not re-flag
    finding2 = attack_surface_drift.check_and_flag_drift("asd-user5", "a1")
    assert finding2 is None


def test_check_with_no_findings_change_returns_none():
    _make_assessment("asd-user6", "a1")
    _add_finding("asd-user6", "a1", "host1", "host1:80")
    attack_surface_drift.check_and_flag_drift("asd-user6", "a1")
    result = attack_surface_drift.check_and_flag_drift("asd-user6", "a1")
    assert result is None


# ── check_all_assessments_if_due() / scheduler wiring ─────────────────

def test_check_all_assessments_if_due_across_multiple_assessments():
    _make_assessment("asd-user7", "a1")
    _make_assessment("asd-user7", "a2")
    _add_finding("asd-user7", "a1", "host1", "host1:80")
    _add_finding("asd-user7", "a2", "host2", "host2:80")
    # first call establishes baselines for both -- no drift yet
    assert attack_surface_drift.check_all_assessments_if_due("asd-user7") is False

    _add_finding("asd-user7", "a1", "host9", "host9:80")  # drift on a1 only
    assert attack_surface_drift.check_all_assessments_if_due("asd-user7") is True


def test_scheduler_registers_attack_surface_drift_tick():
    names = [name for name, _ in scheduler._default_tick_funcs()]
    assert "attack_surface_drift.check_all_assessments_if_due" in names


def test_scheduler_run_tick_once_invokes_drift_check(monkeypatch):
    _make_assessment("asd-user8", "a1")
    _add_finding("asd-user8", "a1", "host1", "host1:80")
    calls = []
    monkeypatch.setattr(storage, "list_all_users", lambda: ["asd-user8"])

    def fake_tick(user_id, now):
        calls.append(user_id)
        return attack_surface_drift.check_all_assessments_if_due(user_id, now=now)

    results = scheduler.run_tick_once(tick_funcs=[("attack_surface_drift.check_all_assessments_if_due", fake_tick)])
    assert calls == ["asd-user8"]
    assert "attack_surface_drift.check_all_assessments_if_due" in results


# ── route-level tests ──────────────────────────────────────────────────

def test_baseline_route(client):
    from tests.conftest import login
    login(client, "asd-route-user1")
    r = client.post("/security/api/assessments", json={"name": "Drift Route Test"})
    aid = r.get_json()["assessment"]["id"]
    _add_finding("asd-route-user1", aid, "host1", "host1:80")

    r = client.post(f"/security/api/assessments/{aid}/attack-surface/baseline", json={})
    assert r.status_code == 200
    assert r.get_json()["baseline"] == {"host1": ["host1:80"]}


def test_drift_preview_route_no_baseline(client):
    from tests.conftest import login
    login(client, "asd-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Drift Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    r = client.get(f"/security/api/assessments/{aid}/attack-surface/drift")
    assert r.status_code == 200
    assert r.get_json()["has_baseline"] is False


def test_drift_preview_route_with_drift(client):
    from tests.conftest import login
    login(client, "asd-route-user3")
    r = client.post("/security/api/assessments", json={"name": "Drift Route Test 3"})
    aid = r.get_json()["assessment"]["id"]
    _add_finding("asd-route-user3", aid, "host1", "host1:80")
    client.post(f"/security/api/assessments/{aid}/attack-surface/baseline", json={})
    _add_finding("asd-route-user3", aid, "host2", "host2:22")

    r = client.get(f"/security/api/assessments/{aid}/attack-surface/drift")
    assert r.status_code == 200
    body = r.get_json()
    assert body["has_baseline"] is True
    assert body["drift"]["new_assets"] == ["host2"]
    assert body["drift"]["has_drift"] is True


def test_drift_check_route_creates_finding(client):
    from tests.conftest import login
    login(client, "asd-route-user4")
    r = client.post("/security/api/assessments", json={"name": "Drift Route Test 4"})
    aid = r.get_json()["assessment"]["id"]
    _add_finding("asd-route-user4", aid, "host1", "host1:80")
    client.post(f"/security/api/assessments/{aid}/attack-surface/baseline", json={})
    _add_finding("asd-route-user4", aid, "host2", "host2:22")

    r = client.post(f"/security/api/assessments/{aid}/attack-surface/drift/check", json={})
    assert r.status_code == 200
    body = r.get_json()
    assert body["drift_detected"] is True
    assert body["finding"]["category"] == "attack_surface_drift"

    # re-checking with no further change must not re-flag
    r2 = client.post(f"/security/api/assessments/{aid}/attack-surface/drift/check", json={})
    assert r2.get_json()["drift_detected"] is False
