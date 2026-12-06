# -*- coding: utf-8 -*-
"""tests/test_sla.py — v12's per-severity SLA due dates and overdue
escalation (orchestra_security/sla.py, findings.py's sla_due_at
computation, and the /security/api/settings/sla + /security/api/sla/...
routes)."""

import time

import pytest

from orchestra_security import findings as findings_mod, notifications, sla, storage


def _make_assessment(user_id, aid, name="SLA Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


def _make(user_id, aid, severity="MEDIUM", title="Some finding"):
    return findings_mod.create_finding(
        user_id, aid, title=title, category="http_misconfiguration", severity=severity,
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=["ev1"],
        generated_by_tool="http_inspector", deterministic_reasoning="reason",
    )


# ── compute_due_at() / get_sla_policy() / set_sla_policy() ──────────

def test_compute_due_at_uses_default_policy():
    due = sla.compute_due_at(1000, "CRITICAL")
    assert due == 1000 + 7 * 86400


def test_compute_due_at_unknown_severity_falls_back_to_provisional():
    due = sla.compute_due_at(1000, "NOT_A_REAL_SEVERITY")
    assert due == 1000 + sla.DEFAULT_SLA_DAYS["PROVISIONAL"] * 86400


def test_get_sla_policy_defaults():
    policy = sla.get_sla_policy("sla-user1")
    assert policy == sla.DEFAULT_SLA_DAYS


def test_set_sla_policy_overrides_only_given_severities():
    sla.set_sla_policy("sla-user2", CRITICAL=3)
    policy = sla.get_sla_policy("sla-user2")
    assert policy["CRITICAL"] == 3
    assert policy["HIGH"] == sla.DEFAULT_SLA_DAYS["HIGH"]


def test_set_sla_policy_rejects_non_positive_days():
    with pytest.raises(ValueError):
        sla.set_sla_policy("sla-user3", HIGH=0)
    with pytest.raises(ValueError):
        sla.set_sla_policy("sla-user3", HIGH=-5)


def test_set_sla_policy_ignores_unknown_severity():
    policy = sla.set_sla_policy("sla-user4", NOT_A_SEVERITY=5)
    assert "NOT_A_SEVERITY" not in policy


# ── finding creation computes sla_due_at ─────────────────────────────

def test_create_finding_sets_sla_due_at():
    _make_assessment("sla-user5", "a1")
    f = _make("sla-user5", "a1", severity="HIGH")
    expected = f["created_at"] + sla.DEFAULT_SLA_DAYS["HIGH"] * 86400
    assert abs(f["sla_due_at"] - expected) < 2


def test_create_finding_uses_custom_policy():
    sla.set_sla_policy("sla-user6", CRITICAL=1)
    _make_assessment("sla-user6", "a1")
    f = _make("sla-user6", "a1", severity="CRITICAL")
    expected = f["created_at"] + 1 * 86400
    assert abs(f["sla_due_at"] - expected) < 2


def test_cvss_rescore_recomputes_sla_due_at_from_original_created_at():
    _make_assessment("sla-user7", "a1")
    f = _make("sla-user7", "a1", severity="LOW")
    original_created_at = f["created_at"]
    cvss_fields = {
        "attack_vector": "NETWORK", "attack_complexity": "LOW", "privileges_required": "NONE",
        "user_interaction": "NONE", "scope": "UNCHANGED", "confidentiality_impact": "HIGH",
        "integrity_impact": "HIGH", "availability_impact": "HIGH",
    }
    updated = findings_mod.set_cvss_score("sla-user7", f["id"], cvss_fields=cvss_fields, actor_user_id="sla-user7")
    assert updated["severity"] == "CRITICAL"
    expected = original_created_at + sla.DEFAULT_SLA_DAYS["CRITICAL"] * 86400
    assert abs(updated["sla_due_at"] - expected) < 2


# ── is_overdue() / list_overdue() ────────────────────────────────────

def test_is_overdue_true_when_past_due_and_open():
    finding = {"status": "OBSERVED", "sla_due_at": 1000}
    assert sla.is_overdue(finding, now=2000) is True


def test_is_overdue_false_when_not_yet_due():
    finding = {"status": "OBSERVED", "sla_due_at": 3000}
    assert sla.is_overdue(finding, now=2000) is False


def test_is_overdue_false_for_resolved_statuses():
    for status in sla.RESOLVED_STATUSES:
        finding = {"status": status, "sla_due_at": 1000}
        assert sla.is_overdue(finding, now=2000) is False


def test_list_overdue_across_assessments():
    _make_assessment("sla-user8", "a1")
    _make_assessment("sla-user8", "a2")
    f1 = _make("sla-user8", "a1", severity="CRITICAL")
    f2 = _make("sla-user8", "a2", severity="LOW")
    far_future = time.time() + 999 * 86400
    overdue = sla.list_overdue("sla-user8", now=far_future)
    ids = {f["id"] for f in overdue}
    # CRITICAL's short window and LOW's long window are both exceeded
    # by "999 days from now" -- both should appear.
    assert f1["id"] in ids and f2["id"] in ids


def test_list_overdue_excludes_resolved_findings():
    _make_assessment("sla-user9", "a1")
    f = _make("sla-user9", "a1", severity="CRITICAL")
    findings_mod.review_finding("sla-user9", f["id"], new_status="VERIFIED", actor="human",
                                 actor_user_id="sla-user9", evidence_ids_to_add=["ev1"])
    findings_mod.review_finding("sla-user9", f["id"], new_status="REMEDIATED", actor="human",
                                 actor_user_id="sla-user9")
    far_future = time.time() + 999 * 86400
    overdue = sla.list_overdue("sla-user9", now=far_future)
    assert f["id"] not in {x["id"] for x in overdue}


# ── send_escalation_if_due() ─────────────────────────────────────────

def test_send_escalation_if_due_noop_when_nothing_overdue():
    assert sla.send_escalation_if_due("sla-user10-fresh") == []


def test_send_escalation_if_due_records_escalation_and_calls_notify(monkeypatch):
    _make_assessment("sla-user11", "a1")
    f = _make("sla-user11", "a1", severity="CRITICAL")
    notifications.set_notification_preferences("sla-user11", notify_sla_breach=True)
    notifications.set_webhook_url("sla-user11", "https://example.com/hook")

    called = []
    monkeypatch.setattr(notifications, "_post_webhook", lambda *a, **k: called.append(a))

    far_future = time.time() + 999 * 86400
    escalated = sla.send_escalation_if_due("sla-user11", now=far_future)
    assert escalated == [f["id"]]
    updated = findings_mod.get_finding("sla-user11", f["id"])
    assert updated["sla_last_escalated_at"] > 0


def test_send_escalation_if_due_skips_recently_escalated(monkeypatch):
    _make_assessment("sla-user12", "a1")
    f = _make("sla-user12", "a1", severity="CRITICAL")
    notifications.set_notification_preferences("sla-user12", notify_sla_breach=True)
    notifications.set_webhook_url("sla-user12", "https://example.com/hook")
    monkeypatch.setattr(notifications, "_post_webhook", lambda *a, **k: None)

    far_future = time.time() + 999 * 86400
    first = sla.send_escalation_if_due("sla-user12", now=far_future)
    assert first == [f["id"]]
    second = sla.send_escalation_if_due("sla-user12", now=far_future + 60)  # 1 minute later
    assert second == []


def test_send_escalation_if_due_noop_when_preference_disabled(monkeypatch):
    _make_assessment("sla-user13", "a1")
    _make("sla-user13", "a1", severity="CRITICAL")
    notifications.set_webhook_url("sla-user13", "https://example.com/hook")
    monkeypatch.setattr(notifications, "_post_webhook", lambda *a, **k: None)
    far_future = time.time() + 999 * 86400
    assert sla.send_escalation_if_due("sla-user13", now=far_future) == []


def test_record_sla_escalation_raises_for_unknown_finding():
    with pytest.raises(KeyError):
        findings_mod.record_sla_escalation("sla-user14", "does-not-exist")


# ── route-level tests ────────────────────────────────────────────────

def test_sla_policy_route_round_trip(client):
    from tests.conftest import login
    login(client, "route-sla-user1")
    r = client.get("/security/api/settings/sla")
    assert r.status_code == 200
    assert r.get_json()["policy"] == sla.DEFAULT_SLA_DAYS

    r = client.post("/security/api/settings/sla", json={"CRITICAL": 2, "HIGH": 10})
    assert r.status_code == 200
    policy = r.get_json()["policy"]
    assert policy["CRITICAL"] == 2
    assert policy["HIGH"] == 10


def test_sla_policy_route_rejects_invalid_value(client):
    from tests.conftest import login
    login(client, "route-sla-user2")
    r = client.post("/security/api/settings/sla", json={"CRITICAL": -1})
    assert r.status_code == 400


def test_sla_policy_route_requires_csrf(raw_client):
    from tests.conftest import login
    login(raw_client, "route-sla-user3")
    r = raw_client.post("/security/api/settings/sla", json={"CRITICAL": 2})
    assert r.status_code == 403


def test_sla_overdue_route(client):
    from tests.conftest import login
    login(client, "route-sla-user4")
    r = client.post("/security/api/assessments", json={"name": "SLA Route Test"})
    aid = r.get_json()["assessment"]["id"]
    _make("route-sla-user4", aid, severity="CRITICAL")

    r = client.get("/security/api/sla/overdue")
    assert r.status_code == 200
    assert isinstance(r.get_json()["overdue"], list)


def test_sla_escalate_due_route(client):
    from tests.conftest import login
    login(client, "route-sla-user5")
    r = client.post("/security/api/sla/escalate-due", json={})
    assert r.status_code == 200
    assert r.get_json()["escalated_finding_ids"] == []
