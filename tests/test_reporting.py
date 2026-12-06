# -*- coding: utf-8 -*-
from orchestra_security import findings as findings_mod, reporting
from orchestra_security.models import FindingStatus as FS


def _seed(user, assessment_id):
    f1 = findings_mod.create_finding(
        user, assessment_id, title="Missing HSTS", category="missing_security_headers",
        severity="LOW", affected_asset="a.com", endpoint="https://a.com/",
        evidence_ids=["ev_1"], generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    findings_mod.review_finding(user, f1["id"], new_status=FS.VERIFIED, actor="human", actor_user_id=user)
    f2 = findings_mod.create_finding(
        user, assessment_id, title="Outdated TLS", category="weak_tls_config",
        severity="HIGH", affected_asset="a.com:443", endpoint="a.com:443",
        evidence_ids=["ev_2"], generated_by_tool="tls_inspector", deterministic_reasoning="r2",
    )
    findings_mod.review_finding(user, f2["id"], new_status=FS.VERIFIED, actor="human", actor_user_id=user)
    return [f1, f2]


def test_technical_report_includes_all_findings_and_scope():
    _seed("u1", "asm_1")
    assessment = {"id": "asm_1", "name": "test", "state": "REPORT_READY",
                  "scope_snapshot": {"target_host": "a.com"}}
    report = reporting.technical_report("u1", assessment)
    assert len(report["findings"]) == 2
    assert report["assessment"]["scope_snapshot"]["target_host"] == "a.com"


def test_executive_summary_counts_verified_high_risk():
    _seed("u1", "asm_1")
    assessment = {"id": "asm_1", "name": "test", "scope_snapshot": {"target_host": "a.com"}}
    summary = reporting.executive_summary("u1", assessment)
    assert summary["total_findings"] == 2
    assert summary["verified_high_risk_count"] == 1
    assert "Outdated TLS" in summary["verified_high_risk_titles"]


def test_csv_export_has_header_and_rows():
    _seed("u1", "asm_1")
    assessment = {"id": "asm_1", "name": "test", "scope_snapshot": {"target_host": "a.com"}}
    csv_text = reporting.findings_csv("u1", assessment)
    lines = csv_text.strip().splitlines()
    assert lines[0].startswith("id,title,category")
    assert len(lines) == 3  # header + 2 findings


def test_report_only_includes_requesting_users_findings():
    _seed("alice", "asm_1")
    assessment = {"id": "asm_1", "name": "test", "scope_snapshot": {}}
    report_bob = reporting.technical_report("bob", assessment)
    assert report_bob["findings"] == []
