# -*- coding: utf-8 -*-
"""tests/test_lookalike_domain_monitor.py — v33's live look-alike /
phishing domain monitoring (orchestra_security/lookalike_domain_monitor.py).
DNS (dns_lite.query) and RDAP (domain_expiry_check._rdap_lookup) are
faked -- never a real network call."""

import datetime

import pytest

from orchestra_security import compliance, dns_lite, lookalike_domain_monitor as look, storage
from orchestra_security.adapters import domain_expiry_check


def _iso(days_ago):
    dt = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days_ago)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _fake_network(monkeypatch, dns, rdap, dns_error=None):
    """dns: {domain: {"A": [...], "MX": [...]}}; rdap: {domain: days_ago or None}."""
    def query(name, rtype, resolver=None, timeout_s=None):
        if dns_error:
            raise dns_lite.DnsQueryError(dns_error)
        rec = dns.get(name, {})
        return rec.get("A", []) if rtype == dns_lite.TYPE_A else rec.get("MX", [])

    def rdap_lookup(domain, timeout_s):
        if domain not in rdap:
            raise domain_expiry_check.DomainExpiryLookupError("404")
        days = rdap[domain]
        events = [] if days is None else [{"eventAction": "registration", "eventDate": _iso(days)}]
        return {"events": events}, b"{}"

    monkeypatch.setattr(dns_lite, "query", query)
    monkeypatch.setattr(domain_expiry_check, "_rdap_lookup", rdap_lookup)


# ── settings ───────────────────────────────────────────────────────────

def test_settings_defaults_and_roundtrip():
    assert look.get_settings("look-s1") == {"brand_domains": [], "owned_domains": [], "newly_registered_window_days": 30}
    s = look.set_settings("look-s1", brand_domains="Acme.com, acme.io ,acme.com", owned_domains=["acme-login.com"],
                          newly_registered_window_days=14)
    assert s == {"brand_domains": ["acme.com", "acme.io"], "owned_domains": ["acme-login.com"],
                 "newly_registered_window_days": 14}


@pytest.mark.parametrize("kwargs, match", [
    ({"brand_domains": "not a domain!"}, "not a valid domain"),
    ({"brand_domains": [f"brand{i}.com" for i in range(look.MAX_BRAND_DOMAINS + 1)]}, "at most"),
    ({"newly_registered_window_days": 0}, "between 1 and 365"),
    ({"newly_registered_window_days": "x"}, "integer"),
])
def test_settings_validation(kwargs, match):
    with pytest.raises(look.LookalikeDomainError, match=match):
        look.set_settings("look-s2", **kwargs)


# ── candidate generation ────────────────────────────────────────────────

def test_candidates_cover_techniques_beyond_email_typosquat():
    cands = dict(look.generate_candidates("google.com"))
    assert cands["g0ogle.com"] == "homoglyph" and cands["go0gle.com"] == "homoglyph"
    assert cands["google.net"] == "tld_swap"
    assert cands["google-login.com"] == "phishing_affix"
    assert "google.com" not in cands
    assert len(cands) <= look.MAX_CANDIDATES_PER_DOMAIN


def test_candidates_are_valid_dns_labels_and_capped():
    cands = look.generate_candidates("modernwidgetcompany.com")
    assert len(cands) == look.MAX_CANDIDATES_PER_DOMAIN
    for c, _ in cands:
        label = c.split(".")[0]
        assert not label.startswith("-") and not label.endswith("-") and len(label) <= 63
    assert ("modernwidgetcornpany.com", "homoglyph") in cands  # m -> rn


# ── scan ─────────────────────────────────────────────────────────────────

def test_newly_registered_with_mx_is_high_older_is_low_owned_skipped(monkeypatch):
    look.set_settings("look-u1", brand_domains=["acme.com"], owned_domains=["acme.net"], newly_registered_window_days=30)
    _fake_network(monkeypatch, dns={
        "acme-login.com": {"A": ["203.0.113.5"], "MX": ["10 mail.acme-login.com"]},
        "acrne.com": {"A": ["203.0.113.6"]},
        "acme.io": {"A": ["198.51.100.1"]},
        "acme.net": {"A": ["192.0.2.1"]},  # the brand's own -- never reported
        "acme.xyz": {"MX": ["10 mx.acme.xyz"]},  # mail-only look-alike still counts as live
    }, rdap={"acme-login.com": 3, "acrne.com": 12, "acme.io": 2000, "acme.xyz": None})
    findings, summary = look.scan_findings("look-u1")
    by = {f["affected_asset"]: f for f in findings}
    assert set(by) == {"acme-login.com", "acrne.com", "acme.io", "acme.xyz"}
    assert (by["acme-login.com"]["category"], by["acme-login.com"]["severity_hint"]) == \
        ("lookalike_domain_newly_registered", "HIGH")
    assert (by["acrne.com"]["category"], by["acrne.com"]["severity_hint"]) == \
        ("lookalike_domain_newly_registered", "MEDIUM")
    assert (by["acme.io"]["category"], by["acme.io"]["severity_hint"]) == ("lookalike_domain_registered", "LOW")
    assert "registration date unknown" in by["acme.xyz"]["title"]
    assert "LEAD" in by["acme-login.com"]["deterministic_reasoning"]
    assert summary["live_candidates"] == 4 and summary["dns_errors"] == 0


def test_rdap_lookups_are_capped(monkeypatch):
    look.set_settings("look-u2", brand_domains=["example.com"])
    live = {c: {"A": ["192.0.2.1"]} for c, _ in look.generate_candidates("example.com")}
    calls = []
    _fake_network(monkeypatch, dns=live, rdap={})
    original = domain_expiry_check._rdap_lookup
    monkeypatch.setattr(domain_expiry_check, "_rdap_lookup", lambda d, t: calls.append(d) or original(d, t))
    findings, summary = look.scan_findings("look-u2")
    assert len(calls) == look.MAX_RDAP_LOOKUPS
    assert summary["rdap_truncated"] is True and len(findings) == len(live)


def test_all_dns_failing_is_an_error_not_a_clean_result(monkeypatch):
    look.set_settings("look-u3", brand_domains=["acme.com"])
    _fake_network(monkeypatch, dns={}, rdap={}, dns_error="timed out")
    with pytest.raises(look.LookalikeDomainError, match="every DNS lookup failed"):
        look.scan_findings("look-u3")


def test_requires_brand_domains():
    with pytest.raises(look.LookalikeDomainError, match="no brand domains"):
        look.scan_findings("look-u4")


@pytest.mark.parametrize("category", ["lookalike_domain_newly_registered", "lookalike_domain_registered"])
def test_lookalike_categories_mapped(category):
    assert compliance.map_finding_category(category) == ("A05", "CIS-4", "CM-6", "A.8.9", "prefix_fallback")


# ── routes ───────────────────────────────────────────────────────────────

def test_settings_and_run_routes(client, monkeypatch):
    from tests.conftest import login
    login(client, "look-route-1")
    r = client.post("/security/api/settings/lookalike-domains", json={"brand_domains": "bad domain"})
    assert r.status_code == 400
    r = client.post("/security/api/settings/lookalike-domains", json={"brand_domains": "acme.com"})
    assert r.get_json()["settings"]["brand_domains"] == ["acme.com"]
    assert client.get("/security/api/settings/lookalike-domains").get_json()["settings"]["brand_domains"] == ["acme.com"]

    aid = client.post("/security/api/assessments", json={"name": "Look"}).get_json()["assessment"]["id"]
    coll = storage.Collection("look-route-1", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)
    _fake_network(monkeypatch, dns={"acme-login.com": {"A": ["203.0.113.5"]}}, rdap={"acme-login.com": 1})
    r = client.post(f"/security/api/assessments/{aid}/lookalike-domains/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    j = r.get_json()
    assert [f["category"] for f in j["findings"]] == ["lookalike_domain_newly_registered"]
    assert j["summary"]["live_candidates"] == 1
