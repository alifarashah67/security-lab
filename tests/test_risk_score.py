# -*- coding: utf-8 -*-
"""tests/test_risk_score.py — v8's composite 0-100 workspace risk score
(orchestra_security/risk_score.py, reporting.all_findings_for_user,
and GET /security/api/risk-score)."""

from orchestra_security import findings as findings_mod, reporting, risk_score, storage


def _make_assessment(user_id, aid, name="Score Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })


def _add_finding(user_id, aid, title, severity, status="OBSERVED"):
    f = findings_mod.create_finding(
        user_id, aid, title=title, category="http_misconfiguration", severity=severity,
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="test",
    )
    if status != "OBSERVED":
        findings_mod.review_finding(user_id, f["id"], new_status=status, actor="human",
                                     actor_user_id=user_id, evidence_ids_to_add=[])
    return f


# ── risk_score.compute_score() ──────────────────────────────────────

def test_empty_findings_scores_100():
    result = risk_score.compute_score([])
    assert result["score"] == 100
    assert result["total_findings"] == 0


def test_critical_verified_finding_has_full_penalty():
    findings = [{"severity": "CRITICAL", "status": "VERIFIED"}]
    result = risk_score.compute_score(findings)
    assert result["score"] == 100 - 15


def test_observed_finding_has_reduced_penalty_vs_verified():
    verified = risk_score.compute_score([{"severity": "HIGH", "status": "VERIFIED"}])
    observed = risk_score.compute_score([{"severity": "HIGH", "status": "OBSERVED"}])
    assert observed["score"] > verified["score"]


def test_false_positive_has_zero_penalty():
    result = risk_score.compute_score([{"severity": "CRITICAL", "status": "FALSE_POSITIVE"}])
    assert result["score"] == 100


def test_remediated_has_small_residual_penalty():
    result = risk_score.compute_score([{"severity": "CRITICAL", "status": "REMEDIATED"}])
    # 15 * 0.1 = 1.5 -> rounds to 2 penalty -> score 98
    assert result["score"] == 98


def test_score_floors_at_zero_never_negative():
    findings = [{"severity": "CRITICAL", "status": "VERIFIED"} for _ in range(20)]
    result = risk_score.compute_score(findings)
    assert result["score"] == 0


def test_score_never_exceeds_100():
    # a made-up negative-penalty severity should never push score above 100
    findings = [{"severity": "INFO", "status": "FALSE_POSITIVE"}]
    result = risk_score.compute_score(findings)
    assert result["score"] == 100


def test_by_severity_breakdown():
    findings = [
        {"severity": "CRITICAL", "status": "VERIFIED"},
        {"severity": "CRITICAL", "status": "VERIFIED"},
        {"severity": "LOW", "status": "VERIFIED"},
    ]
    result = risk_score.compute_score(findings)
    assert result["by_severity"] == {"CRITICAL": 2, "LOW": 1}


def test_provisional_severity_penalized_between_low_and_medium():
    low = risk_score.compute_score([{"severity": "LOW", "status": "VERIFIED"}])
    provisional = risk_score.compute_score([{"severity": "PROVISIONAL", "status": "VERIFIED"}])
    medium = risk_score.compute_score([{"severity": "MEDIUM", "status": "VERIFIED"}])
    assert low["score"] > provisional["score"] > medium["score"]


# ── history (record_snapshot / get_history) ─────────────────────────

def test_record_snapshot_and_get_history():
    risk_score.record_snapshot("score-user1", 85, now=1000)
    history = risk_score.get_history("score-user1")
    assert len(history) == 1
    assert history[0]["score"] == 85


def test_record_snapshot_dedups_within_same_day():
    # two snapshots on the same UTC day -- second overwrites first,
    # history stays at one entry for that day
    risk_score.record_snapshot("score-user2", 90, now=1000)
    risk_score.record_snapshot("score-user2", 70, now=2000)
    history = risk_score.get_history("score-user2")
    assert len(history) == 1
    assert history[0]["score"] == 70


def test_get_history_sorted_oldest_first():
    risk_score.record_snapshot("score-user3", 50, now=1000)
    risk_score.record_snapshot("score-user3", 60, now=1000 + 2 * 24 * 60 * 60)
    history = risk_score.get_history("score-user3")
    assert [h["score"] for h in history] == [50, 60]


def test_get_history_isolated_per_user():
    risk_score.record_snapshot("score-user4", 42, now=1000)
    assert risk_score.get_history("score-user5") == []


# ── reporting.all_findings_for_user() ───────────────────────────────

def test_all_findings_for_user_flattens_across_assessments():
    uid = "score-user6"
    _make_assessment(uid, "a1", "Run 1")
    _make_assessment(uid, "a2", "Run 2")
    _add_finding(uid, "a1", "F1", "LOW")
    _add_finding(uid, "a2", "F2", "HIGH")
    _add_finding(uid, "a2", "F3", "MEDIUM")
    all_findings = reporting.all_findings_for_user(uid)
    assert len(all_findings) == 3


def test_all_findings_for_user_empty_for_new_user():
    assert reporting.all_findings_for_user("score-user7") == []


# ── route-level tests ─────────────────────────────────────────────────

def test_risk_score_route(client):
    from tests.conftest import login
    login(client, "route-score-user1")
    r = client.post("/security/api/assessments", json={"name": "Route Score Test"})
    aid = r.get_json()["assessment"]["id"]
    _add_finding("route-score-user1", aid, "Critical issue", "CRITICAL")

    r = client.get("/security/api/risk-score")
    assert r.status_code == 200
    body = r.get_json()["risk_score"]
    # create_finding() always starts a finding at OBSERVED (weight 0.6)
    # -- penalty = 15 * 0.6 = 9, score = 91.
    assert body["score"] == 91
    assert body["total_findings"] == 1
    assert len(body["history"]) == 1


def test_risk_score_route_no_findings_scores_100(client):
    from tests.conftest import login
    login(client, "route-score-user2")
    r = client.get("/security/api/risk-score")
    assert r.status_code == 200
    assert r.get_json()["risk_score"]["score"] == 100
