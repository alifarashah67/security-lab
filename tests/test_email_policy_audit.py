# -*- coding: utf-8 -*-
"""tests/test_email_policy_audit.py — v35's DMARC/SPF policy STRENGTH audit
(orchestra_security/email_policy_audit.py). DNS is faked at dns_lite.query
-- never a real lookup."""

import pytest

from orchestra_security import compliance, dns_lite, email_policy_audit as epa, storage

GOOD_DMARC = "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
GOOD_SPF = "v=spf1 include:_spf.mail.example ip4:192.0.2.0/24 -all"


def _dns(monkeypatch, txt):
    """txt: {name: [TXT strings]}"""
    def query(name, rtype, resolver=None, timeout_s=None):
        assert rtype == dns_lite.TYPE_TXT
        return list(txt.get(name, []))
    monkeypatch.setattr(dns_lite, "query", query)


def _cats(findings):
    return sorted(f["category"] for f in findings)


def test_enforced_domain_has_no_findings(monkeypatch):
    _dns(monkeypatch, {"_dmarc.example.com": [GOOD_DMARC], "example.com": [GOOD_SPF, "google-site-verification=x"],
                       "_spf.mail.example": ["v=spf1 ip4:198.51.100.0/24 -all"]})
    findings, verdict = epa.audit_domain("example.com")
    assert findings == []
    assert verdict == {"domain": "example.com", "dmarc_policy": "reject", "dmarc_enforced": True,
                       "spf_records": 1, "spf_lookups": 1}


def test_missing_everything(monkeypatch):
    _dns(monkeypatch, {})
    findings, verdict = epa.audit_domain("example.com")
    assert _cats(findings) == ["email_policy_dmarc_missing", "email_policy_spf_missing"]
    assert verdict["dmarc_enforced"] is False


def test_monitor_only_without_rua_and_softfail_is_medium_when_not_enforced(monkeypatch):
    _dns(monkeypatch, {"_dmarc.example.com": ["v=DMARC1; p=none"], "example.com": ["v=spf1 mx ~all"]})
    findings, _ = epa.audit_domain("example.com")
    by = {f["category"]: f["severity_hint"] for f in findings}
    assert by == {"email_policy_dmarc_monitor_only": "MEDIUM", "email_policy_dmarc_no_rua": "LOW",
                  "email_policy_spf_softfail": "MEDIUM"}


def test_softfail_is_low_when_dmarc_enforces(monkeypatch):
    _dns(monkeypatch, {"_dmarc.example.com": [GOOD_DMARC], "example.com": ["v=spf1 mx ~all"]})
    findings, _ = epa.audit_domain("example.com")
    assert [(f["category"], f["severity_hint"]) for f in findings] == [("email_policy_spf_softfail", "LOW")]


def test_multiple_and_invalid_dmarc(monkeypatch):
    _dns(monkeypatch, {"_dmarc.a.com": [GOOD_DMARC, "v=DMARC1; p=none"], "a.com": [GOOD_SPF],
                       "_dmarc.b.com": ["v=DMARC1; rua=mailto:x@b.com"], "b.com": [GOOD_SPF]})
    fa, va = epa.audit_domain("a.com")
    fb, vb = epa.audit_domain("b.com")
    assert "email_policy_dmarc_multiple_records" in _cats(fa) and va["dmarc_enforced"] is False
    assert "email_policy_dmarc_invalid" in _cats(fb) and vb["dmarc_enforced"] is False


def test_partial_pct_and_unprotected_subdomains(monkeypatch):
    _dns(monkeypatch, {"_dmarc.example.com": ["v=DMARC1; p=quarantine; pct=25; sp=none; rua=mailto:r@example.com"],
                       "example.com": ["v=spf1 -all"]})
    findings, verdict = epa.audit_domain("example.com")
    assert _cats(findings) == ["email_policy_dmarc_partial_pct", "email_policy_dmarc_subdomains_unprotected"]
    assert verdict["dmarc_enforced"] is False  # pct < 100 is not full enforcement


@pytest.mark.parametrize("spf, category", [
    ("v=spf1 +all", "email_policy_spf_allows_any_sender"),
    ("v=spf1 ip4:192.0.2.1 ?all", "email_policy_spf_neutral"),
    ("v=spf1 ip4:192.0.2.1", "email_policy_spf_neutral"),
    ("v=spf1 ptr -all", "email_policy_spf_ptr_mechanism"),
])
def test_spf_qualifiers(monkeypatch, spf, category):
    _dns(monkeypatch, {"_dmarc.example.com": [GOOD_DMARC], "example.com": [spf]})
    findings, _ = epa.audit_domain("example.com")
    assert _cats(findings) == [category]


def test_spf_redirect_without_all_is_not_neutral(monkeypatch):
    _dns(monkeypatch, {"_dmarc.example.com": [GOOD_DMARC], "example.com": ["v=spf1 redirect=_spf.example.com"],
                       "_spf.example.com": ["v=spf1 ip4:192.0.2.0/24 -all"]})
    findings, verdict = epa.audit_domain("example.com")
    assert findings == [] and verdict["spf_lookups"] == 1


def test_multiple_spf_records_is_permerror(monkeypatch):
    _dns(monkeypatch, {"_dmarc.example.com": [GOOD_DMARC], "example.com": ["v=spf1 -all", "v=spf1 mx -all"]})
    findings, _ = epa.audit_domain("example.com")
    assert _cats(findings) == ["email_policy_spf_multiple_records"]


def test_ten_lookup_limit_counted_recursively_through_includes(monkeypatch):
    txt = {"_dmarc.example.com": [GOOD_DMARC],
           "example.com": ["v=spf1 include:a.example include:b.example mx a -all"]}
    txt["a.example"] = ["v=spf1 include:c.example include:d.example a mx -all"]  # 4 + nested
    txt["b.example"] = ["v=spf1 exists:x.example a mx -all"]                       # 3
    txt["c.example"] = ["v=spf1 a mx -all"]                                         # 2
    txt["d.example"] = ["v=spf1 ip4:192.0.2.1 -all"]                                # 0
    _dns(monkeypatch, txt)
    lookups, _ = epa.count_spf_lookups("example.com", txt["example.com"][0])
    assert lookups == 4 + 4 + 3 + 2  # 13
    findings, verdict = epa.audit_domain("example.com")
    assert _cats(findings) == ["email_policy_spf_too_many_lookups"] and verdict["spf_lookups"] == 13


def test_include_loop_does_not_recurse_forever(monkeypatch):
    txt = {"x.example": ["v=spf1 include:y.example -all"], "y.example": ["v=spf1 include:x.example -all"]}
    _dns(monkeypatch, txt)
    count, notes = epa.count_spf_lookups("x.example", txt["x.example"][0])
    assert count <= 3 and any("loop" in n for n in notes)


def test_settings_validation():
    s = epa.set_settings("epa-s1", domains="Example.com, example.io ,example.com")
    assert s == {"domains": ["example.com", "example.io"]}
    with pytest.raises(epa.EmailPolicyAuditError, match="not a valid"):
        epa.set_settings("epa-s1", domains="not a domain")
    with pytest.raises(epa.EmailPolicyAuditError, match="no domains"):
        epa.scan_findings("epa-s2")


def test_all_dns_failures_is_an_error(monkeypatch):
    epa.set_settings("epa-s3", domains="example.com")
    def boom(*a, **k):
        raise dns_lite.DnsQueryError("timeout")
    monkeypatch.setattr(dns_lite, "query", boom)
    with pytest.raises(epa.EmailPolicyAuditError, match="every DNS lookup failed"):
        epa.scan_findings("epa-s3")


@pytest.mark.parametrize("category", [
    "email_policy_dmarc_missing", "email_policy_dmarc_multiple_records", "email_policy_dmarc_invalid",
    "email_policy_dmarc_monitor_only", "email_policy_dmarc_partial_pct", "email_policy_dmarc_subdomains_unprotected",
    "email_policy_dmarc_no_rua", "email_policy_spf_missing", "email_policy_spf_multiple_records",
    "email_policy_spf_allows_any_sender", "email_policy_spf_neutral", "email_policy_spf_softfail",
    "email_policy_spf_ptr_mechanism", "email_policy_spf_too_many_lookups"])
def test_categories_map_by_prefix_not_by_accidental_keyword(category):
    assert compliance.map_finding_category(category) == ("A05", "CIS-4", "CM-6", "A.8.9", "prefix_fallback")


def test_route_settings_and_run(client, monkeypatch):
    from tests.conftest import login
    login(client, "epa-route")
    assert client.post("/security/api/settings/email-policy", json={"domains": "bad domain"}).status_code == 400
    assert client.post("/security/api/settings/email-policy", json={"domains": "example.com"}).status_code == 200
    aid = client.post("/security/api/assessments", json={"name": "Mail"}).get_json()["assessment"]["id"]
    coll = storage.Collection("epa-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    _dns(monkeypatch, {"_dmarc.example.com": ["v=DMARC1; p=none; rua=mailto:r@example.com"], "example.com": [GOOD_SPF]})
    r = client.post(f"/security/api/assessments/{aid}/email-policy/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    j = r.get_json()
    assert [f["category"] for f in j["findings"]] == ["email_policy_dmarc_monitor_only"]
    assert j["summary"]["domains"][0]["dmarc_enforced"] is False
