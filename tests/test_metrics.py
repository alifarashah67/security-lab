# -*- coding: utf-8 -*-
"""tests/test_metrics.py — v13's MTTR and SLA-compliance metrics
(metrics.py, and the three metrics routes)."""

import time

from orchestra_security import findings as findings_mod, metrics, sla, storage


def _make_assessment(user_id, aid, name="Metrics Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


def _make(user_id, aid, *, severity="HIGH", title="Some finding"):
    return findings_mod.create_finding(
        user_id, aid, title=title, category="http_misconfiguration", severity=severity,
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason",
    )


# ── mttr_by_severity() ────────────────────────────────────────────────

def test_mttr_excludes_never_remediated_findings():
    user_id = "metrics-user1"
    _make_assessment(user_id, "a1")
    _make(user_id, "a1")
    assert metrics.mttr_by_severity(user_id, "a1") == {}


def test_mttr_computes_days_between_creation_and_first_remediation():
    user_id = "metrics-user2"
    _make_assessment(user_id, "a1")
    f = _make(user_id, "a1", severity="HIGH")
    # created_at defaults to time.time(); force a known creation time so
    # the MTTR delta is exactly predictable.
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(f["id"])
    finding["created_at"] = 1000.0
    coll.save(f["id"], finding)

    findings_mod.review_finding(user_id, f["id"], new_status="VERIFIED", actor="human",
                                 actor_user_id="u", evidence_ids_to_add=["ev1"])
    remediated_at = 1000.0 + 5 * 86400  # exactly 5 days later
    findings_mod.review_finding(user_id, f["id"], new_status="REMEDIATED", actor="human",
                                 actor_user_id="u", reason="fixed")
    # Force the status_history entry's timestamp to the known value so
    # the test doesn't depend on wall-clock timing.
    finding = coll.load(f["id"])
    finding["status_history"][-1]["at"] = remediated_at
    coll.save(f["id"], finding)

    result = metrics.mttr_by_severity(user_id, "a1")
    assert result["HIGH"]["count"] == 1
    assert result["HIGH"]["mttr_days"] == 5.0


def test_mttr_uses_first_remediation_not_latest():
    user_id = "metrics-user3"
    _make_assessment(user_id, "a1")
    f = _make(user_id, "a1")
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(f["id"])
    finding["created_at"] = 0.0
    coll.save(f["id"], finding)

    findings_mod.review_finding(user_id, f["id"], new_status="VERIFIED", actor="human",
                                 actor_user_id="u", evidence_ids_to_add=["ev1"])
    findings_mod.review_finding(user_id, f["id"], new_status="REMEDIATED", actor="human", actor_user_id="u")
    finding = coll.load(f["id"])
    finding["status_history"][-1]["at"] = 1 * 86400  # first remediation: day 1
    coll.save(f["id"], finding)

    # Regression: reopened, then remediated again much later.
    findings_mod.review_finding(user_id, f["id"], new_status="VERIFIED", actor="human",
                                 actor_user_id="u", reason="regressed")
    findings_mod.review_finding(user_id, f["id"], new_status="REMEDIATED", actor="human", actor_user_id="u")
    finding = coll.load(f["id"])
    finding["status_history"][-1]["at"] = 30 * 86400  # second remediation: day 30
    coll.save(f["id"], finding)

    result = metrics.mttr_by_severity(user_id, "a1")
    # Must reflect the FIRST remediation (day 1), not the second (day 30).
    assert result["HIGH"]["mttr_days"] == 1.0


# ── sla_compliance() ──────────────────────────────────────────────────

def test_sla_compliance_buckets_open_within_sla():
    user_id = "metrics-user4"
    _make_assessment(user_id, "a1")
    _make(user_id, "a1", severity="LOW")  # 180-day default SLA, freshly created -> within SLA
    result = metrics.sla_compliance(user_id, "a1")
    assert result["open_within_sla"] == 1
    assert result["total"] == 1
    assert result["compliance_pct"] == 100.0


def test_sla_compliance_buckets_open_overdue():
    user_id = "metrics-user5"
    _make_assessment(user_id, "a1")
    f = _make(user_id, "a1", severity="CRITICAL")
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(f["id"])
    finding["sla_due_at"] = time.time() - 100  # already past due
    coll.save(f["id"], finding)
    result = metrics.sla_compliance(user_id, "a1")
    assert result["open_overdue"] == 1
    assert result["compliance_pct"] == 0.0


def test_sla_compliance_buckets_resolved_on_time_and_late():
    user_id = "metrics-user6"
    _make_assessment(user_id, "a1")

    f_ontime = _make(user_id, "a1", severity="HIGH", title="fixed on time")
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(f_ontime["id"])
    finding["sla_due_at"] = time.time() + 10000  # generous future due date
    coll.save(f_ontime["id"], finding)
    findings_mod.review_finding(user_id, f_ontime["id"], new_status="VERIFIED", actor="human",
                                 actor_user_id="u", evidence_ids_to_add=["ev1"])
    findings_mod.review_finding(user_id, f_ontime["id"], new_status="REMEDIATED", actor="human", actor_user_id="u")

    f_late = _make(user_id, "a1", severity="HIGH", title="fixed late")
    finding = coll.load(f_late["id"])
    finding["sla_due_at"] = time.time() - 10000  # already overdue before it was ever fixed
    coll.save(f_late["id"], finding)
    findings_mod.review_finding(user_id, f_late["id"], new_status="VERIFIED", actor="human",
                                 actor_user_id="u", evidence_ids_to_add=["ev1"])
    findings_mod.review_finding(user_id, f_late["id"], new_status="REMEDIATED", actor="human", actor_user_id="u")

    result = metrics.sla_compliance(user_id, "a1")
    assert result["resolved_on_time"] == 1
    assert result["resolved_late"] == 1
    assert result["total"] == 2


def test_sla_compliance_excludes_findings_without_due_date():
    user_id = "metrics-user7"
    _make_assessment(user_id, "a1")
    f = _make(user_id, "a1")
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(f["id"])
    finding["sla_due_at"] = 0.0
    coll.save(f["id"], finding)
    result = metrics.sla_compliance(user_id, "a1")
    assert result["total"] == 0
    assert result["compliance_pct"] is None


# ── monthly_burndown() ────────────────────────────────────────────────

def test_monthly_burndown_returns_requested_month_count():
    user_id = "metrics-user8"
    _make_assessment(user_id, "a1")
    _make(user_id, "a1")
    rows = metrics.monthly_burndown(user_id, "a1", months=3)
    assert len(rows) == 3
    assert rows[-1]["opened"] == 1  # created just now -> falls in the current (last) month


def test_monthly_burndown_counts_remediations_in_their_own_month():
    user_id = "metrics-user9"
    f_month_key = None
    _make_assessment(user_id, "a1")
    f = _make(user_id, "a1")
    findings_mod.review_finding(user_id, f["id"], new_status="VERIFIED", actor="human",
                                 actor_user_id="u", evidence_ids_to_add=["ev1"])
    findings_mod.review_finding(user_id, f["id"], new_status="REMEDIATED", actor="human", actor_user_id="u")
    rows = metrics.monthly_burndown(user_id, "a1", months=2)
    assert rows[-1]["closed"] == 1


# ── route-level tests ─────────────────────────────────────────────────

def test_metrics_routes_return_200(client):
    from tests.conftest import login
    login(client, "metrics-route-user1")
    r = client.post("/security/api/assessments", json={"name": "Metrics Route Test"})
    aid = r.get_json()["assessment"]["id"]
    _make("metrics-route-user1", aid)

    r = client.get(f"/security/api/metrics/mttr?assessment_id={aid}")
    assert r.status_code == 200
    r = client.get(f"/security/api/metrics/sla-compliance?assessment_id={aid}")
    assert r.status_code == 200
    body = r.get_json()["compliance"]
    assert "compliance_pct" in body
    r = client.get(f"/security/api/metrics/burndown?assessment_id={aid}&months=3")
    assert r.status_code == 200
    assert len(r.get_json()["burndown"]) == 3
