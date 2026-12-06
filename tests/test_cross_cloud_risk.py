# -*- coding: utf-8 -*-
"""tests/test_cross_cloud_risk.py — v25's cross-cloud risk score
(orchestra_security/cross_cloud_risk.py): category filtering (which
findings count as "cross-cloud" and which are deliberately excluded),
score computation reuse of risk_score.compute_score(), and snapshot
history."""

from orchestra_security import cross_cloud_risk as ccr
from orchestra_security import findings as findings_mod
from orchestra_security import storage

_SEEDED_ASSESSMENTS = set()


def _mk(user_id, category, severity="HIGH", asset="asset1"):
    # reporting.all_findings_for_user() (which gather_cloud_findings()
    # is built on) only walks a user's ACTUAL assessments, so a finding
    # attached to an assessment id that was never created is invisible
    # to it -- same convention test_risk_score.py's _make_assessment()
    # establishes -- ensure "assess-1" exists (once per user) before
    # attaching findings to it.
    if (user_id, "assess-1") not in _SEEDED_ASSESSMENTS:
        storage.Collection(user_id, "assessments").save("assess-1", {
            "id": "assess-1", "owner_user_id": user_id, "name": "Cross-Cloud Risk Test",
            "state": "REPORT_READY", "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
        })
        _SEEDED_ASSESSMENTS.add((user_id, "assess-1"))
    return findings_mod.create_finding(
        user_id, "assess-1", title=f"{category} finding", category=category, severity=severity,
        affected_asset=asset, endpoint=asset, evidence_ids=[], generated_by_tool="test",
        deterministic_reasoning="test",
    )


# ── category filtering ──────────────────────────────────────────────

def test_is_cloud_finding_true_for_expected_prefixes():
    for category in ("aws_s3_public_acl", "gcp_storage_public_bucket", "azure_nsg_open_to_internet",
                      "k8s_live_pod_elevated_access", "container_ecr_vuln", "container_gcr_vuln"):
        assert ccr.is_cloud_finding({"category": category}) is True


def test_is_cloud_finding_false_for_excluded_categories():
    for category in ("tenable_12345", "qualys_86000", "container_vuln", "k8s_cis_1.1.1",
                      "http_missing_security_headers", "dns_spf_missing"):
        assert ccr.is_cloud_finding({"category": category}) is False


def test_gather_cloud_findings_filters_correctly():
    _mk("ccr-user1", "aws_s3_public_acl")
    _mk("ccr-user1", "tenable_12345")
    _mk("ccr-user1", "container_ecr_vuln")
    _mk("ccr-user1", "http_missing_security_headers")
    gathered = ccr.gather_cloud_findings("ccr-user1")
    categories = {f["category"] for f in gathered}
    assert categories == {"aws_s3_public_acl", "container_ecr_vuln"}


# ── score computation ────────────────────────────────────────────────

def test_score_is_100_with_no_cloud_findings():
    result = ccr.compute_cross_cloud_score("ccr-user2")
    assert result["score"] == 100
    assert result["total_findings"] == 0
    assert result["providers_with_findings"] == []


def test_score_drops_with_critical_cloud_finding():
    _mk("ccr-user3", "azure_nsg_open_to_internet", severity="CRITICAL")
    result = ccr.compute_cross_cloud_score("ccr-user3")
    assert result["score"] < 100
    assert result["providers_with_findings"] == ["azure"]


def test_non_cloud_findings_do_not_affect_score():
    _mk("ccr-user4", "http_missing_security_headers", severity="CRITICAL")
    result = ccr.compute_cross_cloud_score("ccr-user4")
    assert result["score"] == 100  # non-cloud CRITICAL is excluded entirely


def test_providers_with_findings_covers_all_four():
    _mk("ccr-user5", "aws_s3_public_acl")
    _mk("ccr-user5", "gcp_storage_public_bucket")
    _mk("ccr-user5", "azure_nsg_open_to_internet")
    _mk("ccr-user5", "k8s_live_pod_elevated_access")
    result = ccr.compute_cross_cloud_score("ccr-user5")
    assert result["providers_with_findings"] == ["aws", "azure", "gcp", "k8s"]


def test_container_registry_findings_map_to_correct_provider():
    _mk("ccr-user6", "container_ecr_vuln")
    _mk("ccr-user6", "container_gcr_vuln")
    result = ccr.compute_cross_cloud_score("ccr-user6")
    assert result["providers_with_findings"] == ["aws", "gcp"]


# ── snapshot history ──────────────────────────────────────────────────

def test_record_and_get_history():
    ccr.record_snapshot("ccr-user7", 87, now=1_700_000_000)
    history = ccr.get_history("ccr-user7")
    assert len(history) == 1
    assert history[0]["score"] == 87


def test_same_day_snapshot_dedups():
    ccr.record_snapshot("ccr-user8", 90, now=1_700_000_000)
    ccr.record_snapshot("ccr-user8", 70, now=1_700_000_100)  # same UTC day, a few minutes later
    history = ccr.get_history("ccr-user8")
    assert len(history) == 1
    assert history[0]["score"] == 70  # the later value for that day wins


def test_compute_cross_cloud_score_records_snapshot():
    _mk("ccr-user9", "aws_s3_public_acl", severity="LOW")
    result = ccr.compute_cross_cloud_score("ccr-user9")
    history = ccr.get_history("ccr-user9")
    assert len(history) == 1
    assert history[0]["score"] == result["score"]


# ── route-level tests ───────────────────────────────────────────────────

def test_route(client):
    from tests.conftest import login
    login(client, "ccr-route-user1")
    r = client.post("/security/api/assessments", json={"name": "Cross Cloud Risk Route Test"})
    aid = r.get_json()["assessment"]["id"]
    findings_mod.create_finding(
        "ccr-route-user1", aid, title="Public NSG", category="azure_nsg_open_to_internet", severity="CRITICAL",
        affected_asset="nsg1", endpoint="nsg1", evidence_ids=[], generated_by_tool="test",
        deterministic_reasoning="test",
    )
    r = client.get("/security/api/cross-cloud-risk-score")
    assert r.status_code == 200
    body = r.get_json()["cross_cloud_risk_score"]
    assert body["total_findings"] == 1
    assert body["score"] < 100
