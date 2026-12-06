# -*- coding: utf-8 -*-
"""tests/test_cve_enrichment.py — v13's NVD/EPSS CVE enrichment
(cve_enrichment.py, findings.set_cve_id()/record_cve_enrichment(), and
the three enrichment routes).

Same convention as test_ticket_status_sync.py: the actual outbound
HTTP calls (to NVD and EPSS) are monkeypatched, never real network
calls."""

import json

import pytest

from orchestra_security import cve_enrichment, findings as findings_mod, storage


def _make_assessment(user_id, aid, name="CVE Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


def _make(user_id, aid, title="Some finding"):
    return findings_mod.create_finding(
        user_id, aid, title=title, category="http_misconfiguration", severity="HIGH",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason",
    )


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    def read(self):
        return self._body


def _fake_conn_factory(body_by_host):
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, headers=None):
            self._path = path

        def getresponse(self):
            status, body = body_by_host[self._host]
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


_NVD_BODY_OK = json.dumps({
    "vulnerabilities": [{
        "cve": {
            "descriptions": [{"lang": "en", "value": "A critical remote code execution flaw."}],
            "metrics": {
                "cvssMetricV31": [{
                    "cvssData": {"baseScore": 9.8, "version": "3.1"},
                    "baseSeverity": "CRITICAL",
                }]
            },
        }
    }]
}).encode()

_NVD_BODY_EMPTY = json.dumps({"vulnerabilities": []}).encode()

_EPSS_BODY_OK = json.dumps({"data": [{"epss": "0.55", "percentile": "0.91"}]}).encode()
_EPSS_BODY_EMPTY = json.dumps({"data": []}).encode()


# ── is_valid_cve_id ───────────────────────────────────────────────────

def test_is_valid_cve_id_accepts_well_formed():
    assert cve_enrichment.is_valid_cve_id("CVE-2023-12345")
    assert cve_enrichment.is_valid_cve_id("cve-2021-1234")


def test_is_valid_cve_id_rejects_garbage():
    assert not cve_enrichment.is_valid_cve_id("not-a-cve")
    assert not cve_enrichment.is_valid_cve_id("")
    assert not cve_enrichment.is_valid_cve_id(None)


# ── fetch_enrichment() ────────────────────────────────────────────────

def test_fetch_enrichment_rejects_malformed_cve_id():
    with pytest.raises(cve_enrichment.EnrichmentError):
        cve_enrichment.fetch_enrichment("garbage")


def test_fetch_enrichment_combines_nvd_and_epss(monkeypatch):
    FakeConn = _fake_conn_factory({
        "services.nvd.nist.gov": (200, _NVD_BODY_OK),
        "api.first.org": (200, _EPSS_BODY_OK),
    })
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", FakeConn)
    result = cve_enrichment.fetch_enrichment("CVE-2023-12345")
    assert result["cve_id"] == "CVE-2023-12345"
    assert result["cve_cvss_score"] == 9.8
    assert result["cve_cvss_severity"] == "CRITICAL"
    assert result["epss_score"] == 0.55
    assert result["epss_percentile"] == 0.91
    assert "remote code execution" in result["cve_description"]


def test_fetch_enrichment_raises_when_nvd_has_no_record(monkeypatch):
    FakeConn = _fake_conn_factory({
        "services.nvd.nist.gov": (200, _NVD_BODY_EMPTY),
        "api.first.org": (200, _EPSS_BODY_OK),
    })
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(cve_enrichment.EnrichmentError):
        cve_enrichment.fetch_enrichment("CVE-2023-99999")


def test_fetch_enrichment_degrades_gracefully_when_epss_has_no_record(monkeypatch):
    FakeConn = _fake_conn_factory({
        "services.nvd.nist.gov": (200, _NVD_BODY_OK),
        "api.first.org": (200, _EPSS_BODY_EMPTY),
    })
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", FakeConn)
    result = cve_enrichment.fetch_enrichment("CVE-2023-12345")
    assert result["epss_score"] == 0.0
    assert result["epss_percentile"] == 0.0


def test_fetch_enrichment_degrades_gracefully_when_epss_unreachable(monkeypatch):
    FakeConn = _fake_conn_factory({
        "services.nvd.nist.gov": (200, _NVD_BODY_OK),
        "api.first.org": (500, b"error"),
    })
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", FakeConn)
    result = cve_enrichment.fetch_enrichment("CVE-2023-12345")
    assert result["epss_score"] == 0.0


# ── findings.set_cve_id() ─────────────────────────────────────────────

def test_set_cve_id_stores_and_normalizes():
    _make_assessment("cve-user1", "a1")
    f = _make("cve-user1", "a1")
    updated = findings_mod.set_cve_id("cve-user1", f["id"], "cve-2023-12345", actor_user_id="u")
    assert updated["cve_id"] == "CVE-2023-12345"


def test_set_cve_id_rejects_malformed():
    _make_assessment("cve-user2", "a1")
    f = _make("cve-user2", "a1")
    with pytest.raises(ValueError):
        findings_mod.set_cve_id("cve-user2", f["id"], "not-a-cve", actor_user_id="u")


def test_set_cve_id_change_wipes_old_enrichment():
    _make_assessment("cve-user3", "a1")
    f = _make("cve-user3", "a1")
    findings_mod.set_cve_id("cve-user3", f["id"], "CVE-2023-1001", actor_user_id="u")
    findings_mod.record_cve_enrichment("cve-user3", f["id"], {
        "cve_description": "desc", "cve_cvss_score": 9.0, "cve_cvss_version": "3.1",
        "cve_cvss_severity": "CRITICAL", "epss_score": 0.5, "epss_percentile": 0.9,
        "enriched_at": 123.0,
    })
    updated = findings_mod.set_cve_id("cve-user3", f["id"], "CVE-2023-1002", actor_user_id="u")
    assert updated["cve_id"] == "CVE-2023-1002"
    assert updated["cve_description"] == ""
    assert updated["cve_cvss_score"] is None
    assert updated["cve_enriched_at"] == 0.0


def test_set_cve_id_raises_for_unknown_finding():
    with pytest.raises(KeyError):
        findings_mod.set_cve_id("cve-user4", "does-not-exist", "CVE-2023-1", actor_user_id="u")


# ── enrich_finding() / needs_enrichment() / enrich_due() ──────────────

def test_enrich_finding_requires_cve_id_first():
    _make_assessment("cve-user5", "a1")
    f = _make("cve-user5", "a1")
    with pytest.raises(cve_enrichment.EnrichmentError):
        cve_enrichment.enrich_finding("cve-user5", f["id"])


def test_enrich_finding_populates_fields(monkeypatch):
    FakeConn = _fake_conn_factory({
        "services.nvd.nist.gov": (200, _NVD_BODY_OK),
        "api.first.org": (200, _EPSS_BODY_OK),
    })
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", FakeConn)
    _make_assessment("cve-user6", "a1")
    f = _make("cve-user6", "a1")
    findings_mod.set_cve_id("cve-user6", f["id"], "CVE-2023-12345", actor_user_id="u")
    updated = cve_enrichment.enrich_finding("cve-user6", f["id"])
    assert updated["cve_cvss_score"] == 9.8
    assert updated["epss_score"] == 0.55
    assert updated["cve_enriched_at"] > 0


def test_needs_enrichment_false_without_cve_id():
    assert cve_enrichment.needs_enrichment({"cve_id": ""}) is False


def test_needs_enrichment_true_when_never_enriched():
    assert cve_enrichment.needs_enrichment({"cve_id": "CVE-2023-1", "cve_enriched_at": 0}) is True


def test_needs_enrichment_false_when_recently_enriched():
    now = 1000000.0
    finding = {"cve_id": "CVE-2023-1", "cve_enriched_at": now - 10}
    assert cve_enrichment.needs_enrichment(finding, now=now) is False


def test_enrich_finding_is_a_noop_when_fresh(monkeypatch):
    """A second call without force=True, while still within the cache
    TTL, must NOT make another network call -- verified here by making
    the fake connection raise if constructed a second time."""
    calls = {"n": 0}

    class FakeConn:
        def __init__(self, *a, **k):
            calls["n"] += 1

        def request(self, *a, **k):
            pass

        def getresponse(self):
            host = None
            return _FakeResp(200, _NVD_BODY_OK)

        def close(self):
            pass

    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection",
                         _fake_conn_factory({
                             "services.nvd.nist.gov": (200, _NVD_BODY_OK),
                             "api.first.org": (200, _EPSS_BODY_OK),
                         }))
    _make_assessment("cve-user7", "a1")
    f = _make("cve-user7", "a1")
    findings_mod.set_cve_id("cve-user7", f["id"], "CVE-2023-12345", actor_user_id="u")
    cve_enrichment.enrich_finding("cve-user7", f["id"])

    def _boom(*a, **k):
        raise AssertionError("should not make another network call while still fresh")
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", _boom)
    result = cve_enrichment.enrich_finding("cve-user7", f["id"])  # no force -- should be a no-op
    assert result["cve_id"] == "CVE-2023-12345"


def test_enrich_due_reports_per_finding_results(monkeypatch):
    FakeConn = _fake_conn_factory({
        "services.nvd.nist.gov": (200, _NVD_BODY_OK),
        "api.first.org": (200, _EPSS_BODY_OK),
    })
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", FakeConn)
    _make_assessment("cve-user8", "a1")
    f1 = _make("cve-user8", "a1", title="f1")
    f2 = _make("cve-user8", "a1", title="f2")
    findings_mod.set_cve_id("cve-user8", f1["id"], "CVE-2023-1001", actor_user_id="u")
    findings_mod.set_cve_id("cve-user8", f2["id"], "CVE-2023-1002", actor_user_id="u")
    results = cve_enrichment.enrich_due("cve-user8", "a1")
    assert len(results) == 2
    assert all(r["ok"] for r in results)


def test_enrich_due_skips_findings_without_cve_id():
    _make_assessment("cve-user9", "a1")
    _make("cve-user9", "a1")
    results = cve_enrichment.enrich_due("cve-user9", "a1")
    assert results == []


# ── route-level tests ─────────────────────────────────────────────────

def test_set_and_enrich_cve_routes(client, monkeypatch):
    from tests.conftest import login
    FakeConn = _fake_conn_factory({
        "services.nvd.nist.gov": (200, _NVD_BODY_OK),
        "api.first.org": (200, _EPSS_BODY_OK),
    })
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", FakeConn)
    login(client, "cve-route-user1")
    r = client.post("/security/api/assessments", json={"name": "CVE Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("cve-route-user1", aid)

    r = client.post(f"/security/api/findings/{f['id']}/cve", json={"cve_id": "CVE-2023-12345"})
    assert r.status_code == 200
    assert r.get_json()["finding"]["cve_id"] == "CVE-2023-12345"

    r = client.post(f"/security/api/findings/{f['id']}/cve/enrich", json={})
    assert r.status_code == 200
    body = r.get_json()["finding"]
    assert body["cve_cvss_score"] == 9.8

    r = client.post(f"/security/api/assessments/{aid}/cve/enrich-due", json={})
    assert r.status_code == 200


def test_set_cve_route_rejects_malformed(client):
    from tests.conftest import login
    login(client, "cve-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Bad CVE Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("cve-route-user2", aid)
    r = client.post(f"/security/api/findings/{f['id']}/cve", json={"cve_id": "not-a-cve"})
    assert r.status_code == 400
