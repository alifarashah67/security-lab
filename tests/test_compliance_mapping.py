# -*- coding: utf-8 -*-
"""tests/test_compliance_mapping.py — v7's OWASP Top 10 / CIS Controls
mapping (orchestra_security/compliance.py + reporting.compliance_mapping
+ GET .../report?type=compliance)."""

from orchestra_security import compliance, findings as findings_mod, reporting, storage


def _make_assessment(user_id, aid, name="Compliance Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })


def _add_finding(user_id, aid, title, category, severity="MEDIUM"):
    return findings_mod.create_finding(
        user_id, aid, title=title, category=category, severity=severity,
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="test",
    )


# ── compliance.map_finding_category() ───────────────────────────────

def test_exact_rule_match():
    owasp, cis, nist, iso, basis = compliance.map_finding_category("missing_security_headers")
    assert owasp == "A05"
    assert cis == "CIS-4"
    assert nist == "CM-6"
    assert iso == "A.8.9"
    assert basis == "exact"


def test_keyword_rule_match_for_dynamic_category():
    owasp, cis, nist, iso, basis = compliance.map_finding_category("nuclei_cve-2023-xxxx-sql-injection")
    assert owasp == "A03"
    assert nist == "SI-10"
    assert iso == "A.8.28"
    assert basis == "keyword"


def test_prefix_fallback_for_unrecognized_scanner_category():
    owasp, cis, nist, iso, basis = compliance.map_finding_category("zap_10202")
    assert owasp == "A06"
    assert cis == "CIS-7"
    assert nist == "RA-5"
    assert iso == "A.8.8"
    assert basis == "prefix_fallback"


# ── (v30 fix) aws_ prefix fallback -- see SECURITY_MODEL.md's v30
# section: an `aws_` prefix fallback was referenced by a comment since
# v23 but never actually added, so every aws_-prefixed finding fell
# through to "unmapped" in every compliance report until this fix. ──

def test_aws_prefix_fallback_maps_s3_public_acl():
    owasp, cis, nist, iso, basis = compliance.map_finding_category("aws_s3_public_acl")
    assert owasp == "A05"
    assert cis == "CIS-4"
    assert basis == "prefix_fallback"


def test_aws_prefix_fallback_maps_sg_open_to_internet():
    owasp, cis, nist, iso, basis = compliance.map_finding_category("aws_sg_open_to_internet")
    assert basis == "prefix_fallback"


def test_aws_prefix_fallback_maps_new_v30_egress_category():
    owasp, cis, nist, iso, basis = compliance.map_finding_category("aws_sg_open_egress_to_internet")
    assert basis == "prefix_fallback"
    assert owasp == "A05"


def test_gcp_and_azure_egress_categories_map_via_existing_prefix():
    for category in ("gcp_firewall_open_egress_to_internet", "azure_nsg_open_egress_to_internet"):
        _, _, _, _, basis = compliance.map_finding_category(category)
        assert basis == "prefix_fallback"


def test_v31_cloud_native_and_db_exposure_categories_map_via_existing_prefixes():
    """cloud_native_findings.py / public_db_exposure_scan.py need NO new
    compliance.py entries at all -- see compliance.py's own v31 comment."""
    for category in ("aws_guardduty_finding", "aws_securityhub_finding",
                      "aws_rds_publicly_accessible"):
        _, _, _, _, basis = compliance.map_finding_category(category)
        assert basis == "prefix_fallback"
        owasp, *_ = compliance.map_finding_category(category)
        assert owasp == "A05"
    for category in ("azure_defender_finding",):
        owasp, _, _, _, basis = compliance.map_finding_category(category)
        assert basis == "prefix_fallback" and owasp == "A05"
    for category in ("gcp_scc_finding", "gcp_cloudsql_public_network"):
        owasp, _, _, _, basis = compliance.map_finding_category(category)
        assert basis == "prefix_fallback" and owasp == "A05"


def test_v31_db_exposure_probe_categories_map_via_existing_keywords():
    owasp, _, _, _, basis = compliance.map_finding_category("redis_unauthenticated_access")
    assert basis == "keyword" and owasp == "A07"  # "auth" substring
    owasp, _, _, _, basis = compliance.map_finding_category("mongodb_open_port_candidate")
    assert basis == "keyword" and owasp == "A05"  # "port" substring


def test_v31_snyk_prefix_fallback():
    owasp, cis, nist, iso, basis = compliance.map_finding_category("snyk_vulnerability")
    assert basis == "prefix_fallback"
    assert owasp == "A06"


def test_unmapped_for_unrecognized_category():
    owasp, cis, nist, iso, basis = compliance.map_finding_category("some_totally_novel_category")
    assert owasp is None
    assert cis is None
    assert nist is None
    assert iso is None
    assert basis == "unmapped"


def test_unmapped_for_empty_category():
    owasp, cis, nist, iso, basis = compliance.map_finding_category("")
    assert basis == "unmapped"


def test_case_insensitive_matching():
    owasp, cis, nist, iso, basis = compliance.map_finding_category("MISSING_SECURITY_HEADERS")
    assert owasp == "A05"
    assert nist == "CM-6"
    assert basis == "exact"


# ── compliance.compliance_report() ──────────────────────────────────

def test_compliance_report_groups_by_owasp_and_cis():
    findings = [
        {"id": "f1", "title": "No CSP header", "category": "missing_security_headers", "severity": "LOW"},
        {"id": "f2", "title": "Weak cipher", "category": "weak_tls_config", "severity": "MEDIUM"},
        {"id": "f3", "title": "Another missing header", "category": "missing_security_headers", "severity": "LOW"},
    ]
    report = compliance.compliance_report(findings)
    assert report["total_findings"] == 3
    owasp_a05 = next(b for b in report["by_owasp"] if b["id"] == "A05")
    assert owasp_a05["count"] == 2
    owasp_a02 = next(b for b in report["by_owasp"] if b["id"] == "A02")
    assert owasp_a02["count"] == 1
    assert report["coverage"]["mapped_count"] == 3
    assert report["coverage"]["unmapped_count"] == 0


def test_compliance_report_tracks_unmapped_findings():
    findings = [
        {"id": "f1", "title": "Weird thing", "category": "totally_unknown_category", "severity": "INFO"},
    ]
    report = compliance.compliance_report(findings)
    assert report["coverage"]["unmapped_count"] == 1
    assert report["coverage"]["mapped_count"] == 0
    assert report["coverage"]["mapped_fraction"] == 0.0
    assert len(report["unmapped_findings"]) == 1
    assert report["unmapped_findings"][0]["title"] == "Weird thing"


def test_compliance_report_empty_findings():
    report = compliance.compliance_report([])
    assert report["total_findings"] == 0
    assert report["by_owasp"] == []
    assert report["by_cis"] == []
    assert report["by_nist"] == []
    assert report["by_iso"] == []
    assert report["coverage"]["mapped_fraction"] is None


# ── v19: NIST 800-53 / ISO 27001 ──────────────────────────────────────

def test_compliance_report_groups_by_nist_and_iso():
    findings = [
        {"id": "f1", "title": "No CSP header", "category": "missing_security_headers", "severity": "LOW"},
        {"id": "f2", "title": "Weak cipher", "category": "weak_tls_config", "severity": "MEDIUM"},
    ]
    report = compliance.compliance_report(findings)
    nist_cm6 = next(b for b in report["by_nist"] if b["id"] == "CM-6")
    assert nist_cm6["count"] == 1
    iso_824 = next(b for b in report["by_iso"] if b["id"] == "A.8.24")
    assert iso_824["count"] == 1


def test_nist_and_iso_names_are_populated():
    assert compliance.NIST_800_53["CM-6"] == "Configuration Settings"
    assert compliance.ISO_27001_2022["A.8.24"] == "Use of cryptography"


def test_secret_prefix_maps_to_sc28_and_a812():
    owasp, cis, nist, iso, basis = compliance.map_finding_category("secret_aws_key")
    assert nist == "SC-28"
    assert iso == "A.8.12"
    assert basis == "prefix_fallback"


def test_compliance_report_coverage_basis_breakdown():
    findings = [
        {"id": "f1", "title": "A", "category": "missing_security_headers", "severity": "LOW"},   # exact
        {"id": "f2", "title": "B", "category": "nuclei_some-xss-template", "severity": "MEDIUM"},  # keyword
        {"id": "f3", "title": "C", "category": "zap_99999", "severity": "MEDIUM"},                # prefix_fallback
        {"id": "f4", "title": "D", "category": "brand_new_thing", "severity": "INFO"},            # unmapped
    ]
    report = compliance.compliance_report(findings)
    cov = report["coverage"]
    assert cov["exact_match_count"] == 1
    assert cov["keyword_match_count"] == 1
    assert cov["coarse_fallback_count"] == 1
    assert cov["unmapped_count"] == 1


# ── reporting.compliance_mapping() + route ──────────────────────────

def test_reporting_compliance_mapping_wraps_assessment_metadata():
    uid = "compliance-user1"
    _make_assessment(uid, "a1", "My Assessment")
    _add_finding(uid, "a1", "No CSP", "missing_security_headers")
    a = storage.Collection(uid, "assessments").load("a1")
    report = reporting.compliance_mapping(uid, a)
    assert report["report_type"] == "compliance_mapping"
    assert report["assessment_name"] == "My Assessment"
    assert report["total_findings"] == 1


def test_compliance_report_route(client):
    from tests.conftest import login
    login(client, "route-compliance-user")
    token = client.get("/security/api/defaults").get_json()["defaults"]["csrf_token"]
    r = client.post("/security/api/assessments", json={"name": "Route Compliance Test"},
                     headers={"X-CSRF-Token": token})
    aid = r.get_json()["assessment"]["id"]
    _add_finding("route-compliance-user", aid, "Weak TLS", "weak_tls_config")

    r = client.get(f"/security/api/assessments/{aid}/report?type=compliance")
    assert r.status_code == 200
    body = r.get_json()["report"]
    assert body["total_findings"] == 1
    assert any(b["id"] == "A02" for b in body["by_owasp"])
    assert any(b["id"] == "SC-8" for b in body["by_nist"])
    assert any(b["id"] == "A.8.24" for b in body["by_iso"])
