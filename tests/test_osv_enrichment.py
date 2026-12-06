# -*- coding: utf-8 -*-
"""tests/test_osv_enrichment.py — v18's OSV.dev vulnerability enrichment
(osv_enrichment.py, findings.set_osv_id()/record_osv_enrichment(), and
the three enrichment routes). The outbound HTTP call to api.osv.dev is
monkeypatched, never a real network call, same convention as
test_cve_enrichment.py/test_ghsa_enrichment.py."""

import json

import pytest

from orchestra_security import findings as findings_mod, osv_enrichment, storage


def _make_assessment(user_id, aid, name="OSV Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


def _make(user_id, aid, title="Some finding"):
    return findings_mod.create_finding(
        user_id, aid, title=title, category="sbom_PYSEC-2023-123", severity="HIGH",
        affected_asset="requests@2.25.0", endpoint="requests@2.25.0", evidence_ids=[],
        generated_by_tool="sbom_importer", deterministic_reasoning="reason",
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


_OSV_BODY_OK = json.dumps({
    "id": "PYSEC-2023-123",
    "summary": "A critical remote code execution flaw in requests.",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "aliases": ["CVE-2023-9999", "GHSA-x7cp-3wcp-fq43"],
}).encode()

_OSV_BODY_NO_SEVERITY = json.dumps({
    "id": "GO-2023-1234",
    "details": "A moderate DoS issue, no CVSS published.",
    "aliases": [],
}).encode()


# ── is_valid_osv_id ──────────────────────────────────────────────────

def test_is_valid_osv_id_accepts_various_source_formats():
    assert osv_enrichment.is_valid_osv_id("PYSEC-2023-123")
    assert osv_enrichment.is_valid_osv_id("GO-2023-1234")
    assert osv_enrichment.is_valid_osv_id("RUSTSEC-2023-0001")
    assert osv_enrichment.is_valid_osv_id("GHSA-x7cp-3wcp-fq43")
    assert osv_enrichment.is_valid_osv_id("OSV-2023-1234")


def test_is_valid_osv_id_rejects_garbage():
    assert not osv_enrichment.is_valid_osv_id("")
    assert not osv_enrichment.is_valid_osv_id(None)
    assert not osv_enrichment.is_valid_osv_id("no_hyphen_here")
    assert not osv_enrichment.is_valid_osv_id("a-b")  # too short overall (< 3 chars after leading char per regex)


# ── fetch_enrichment() ───────────────────────────────────────────────

def test_fetch_enrichment_rejects_malformed_osv_id():
    with pytest.raises(osv_enrichment.EnrichmentError):
        osv_enrichment.fetch_enrichment("no_hyphen")


def test_fetch_enrichment_returns_summary_severity_and_aliases(monkeypatch):
    FakeConn = _fake_conn_factory({"api.osv.dev": (200, _OSV_BODY_OK)})
    monkeypatch.setattr(osv_enrichment.http.client, "HTTPSConnection", FakeConn)
    result = osv_enrichment.fetch_enrichment("PYSEC-2023-123")
    assert result["osv_id"] == "PYSEC-2023-123"
    assert "CVSS_V3" in result["osv_severity"]
    assert "CVE-2023-9999" in result["osv_aliases"]
    assert "remote code execution" in result["osv_summary"]


def test_fetch_enrichment_handles_missing_severity(monkeypatch):
    FakeConn = _fake_conn_factory({"api.osv.dev": (200, _OSV_BODY_NO_SEVERITY)})
    monkeypatch.setattr(osv_enrichment.http.client, "HTTPSConnection", FakeConn)
    result = osv_enrichment.fetch_enrichment("GO-2023-1234")
    assert result["osv_severity"] == ""
    assert result["osv_aliases"] == []
    assert "moderate DoS" in result["osv_summary"]


def test_fetch_enrichment_raises_on_404(monkeypatch):
    FakeConn = _fake_conn_factory({"api.osv.dev": (404, b"{}")})
    monkeypatch.setattr(osv_enrichment.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(osv_enrichment.EnrichmentError):
        osv_enrichment.fetch_enrichment("PYSEC-2023-123")


def test_fetch_enrichment_raises_on_unreachable(monkeypatch):
    class BoomConn:
        def __init__(self, *a, **k):
            pass

        def request(self, *a, **k):
            raise OSError("no route to host")

        def close(self):
            pass

    monkeypatch.setattr(osv_enrichment.http.client, "HTTPSConnection", BoomConn)
    with pytest.raises(osv_enrichment.EnrichmentError):
        osv_enrichment.fetch_enrichment("PYSEC-2023-123")


# ── findings.set_osv_id() ────────────────────────────────────────────

def test_set_osv_id_stores():
    _make_assessment("osv-user1", "a1")
    f = _make("osv-user1", "a1")
    updated = findings_mod.set_osv_id("osv-user1", f["id"], "PYSEC-2023-123", actor_user_id="u")
    assert updated["osv_id"] == "PYSEC-2023-123"


def test_set_osv_id_rejects_malformed():
    _make_assessment("osv-user2", "a1")
    f = _make("osv-user2", "a1")
    with pytest.raises(ValueError):
        findings_mod.set_osv_id("osv-user2", f["id"], "no_hyphen", actor_user_id="u")


def test_set_osv_id_change_wipes_old_enrichment():
    _make_assessment("osv-user3", "a1")
    f = _make("osv-user3", "a1")
    findings_mod.set_osv_id("osv-user3", f["id"], "PYSEC-2023-123", actor_user_id="u")
    findings_mod.record_osv_enrichment("osv-user3", f["id"], {
        "osv_summary": "desc", "osv_severity": "CVSS_V3: ...", "osv_aliases": ["CVE-2023-1"],
        "enriched_at": 123.0,
    })
    updated = findings_mod.set_osv_id("osv-user3", f["id"], "GO-2023-1234", actor_user_id="u")
    assert updated["osv_id"] == "GO-2023-1234"
    assert updated["osv_summary"] == ""
    assert updated["osv_severity"] == ""
    assert updated["osv_aliases"] == []
    assert updated["osv_enriched_at"] == 0.0


def test_set_osv_id_raises_for_unknown_finding():
    with pytest.raises(KeyError):
        findings_mod.set_osv_id("osv-user4", "does-not-exist", "PYSEC-2023-123", actor_user_id="u")


def test_set_osv_id_independent_of_cve_and_ghsa_id():
    _make_assessment("osv-user5", "a1")
    f = _make("osv-user5", "a1")
    findings_mod.set_cve_id("osv-user5", f["id"], "CVE-2023-1234", actor_user_id="u")
    findings_mod.set_ghsa_id("osv-user5", f["id"], "GHSA-x7cp-3wcp-fq43", actor_user_id="u")
    updated = findings_mod.set_osv_id("osv-user5", f["id"], "PYSEC-2023-123", actor_user_id="u")
    assert updated["cve_id"] == "CVE-2023-1234"
    assert updated["ghsa_id"] == "GHSA-X7CP-3WCP-FQ43"
    assert updated["osv_id"] == "PYSEC-2023-123"


# ── enrich_finding() / needs_enrichment() / enrich_due() ────────────

def test_enrich_finding_requires_osv_id_first():
    _make_assessment("osv-user6", "a1")
    f = _make("osv-user6", "a1")
    with pytest.raises(osv_enrichment.EnrichmentError):
        osv_enrichment.enrich_finding("osv-user6", f["id"])


def test_enrich_finding_populates_fields(monkeypatch):
    FakeConn = _fake_conn_factory({"api.osv.dev": (200, _OSV_BODY_OK)})
    monkeypatch.setattr(osv_enrichment.http.client, "HTTPSConnection", FakeConn)
    _make_assessment("osv-user7", "a1")
    f = _make("osv-user7", "a1")
    findings_mod.set_osv_id("osv-user7", f["id"], "PYSEC-2023-123", actor_user_id="u")
    updated = osv_enrichment.enrich_finding("osv-user7", f["id"])
    assert "CVSS_V3" in updated["osv_severity"]
    assert updated["osv_enriched_at"] > 0


def test_needs_enrichment_false_without_osv_id():
    assert osv_enrichment.needs_enrichment({"osv_id": ""}) is False


def test_needs_enrichment_true_when_never_enriched():
    assert osv_enrichment.needs_enrichment({"osv_id": "PYSEC-2023-123", "osv_enriched_at": 0}) is True


def test_enrich_due_reports_per_finding_results(monkeypatch):
    FakeConn = _fake_conn_factory({"api.osv.dev": (200, _OSV_BODY_OK)})
    monkeypatch.setattr(osv_enrichment.http.client, "HTTPSConnection", FakeConn)
    _make_assessment("osv-user8", "a1")
    f1 = _make("osv-user8", "a1", title="f1")
    f2 = _make("osv-user8", "a1", title="f2")
    findings_mod.set_osv_id("osv-user8", f1["id"], "PYSEC-2023-123", actor_user_id="u")
    findings_mod.set_osv_id("osv-user8", f2["id"], "GO-2023-1234", actor_user_id="u")
    results = osv_enrichment.enrich_due("osv-user8", "a1")
    assert len(results) == 2
    assert all(r["ok"] for r in results)


def test_enrich_due_skips_findings_without_osv_id():
    _make_assessment("osv-user9", "a1")
    _make("osv-user9", "a1")
    results = osv_enrichment.enrich_due("osv-user9", "a1")
    assert results == []


# ── route-level tests ────────────────────────────────────────────────

def test_set_and_enrich_osv_routes(client, monkeypatch):
    from tests.conftest import login
    FakeConn = _fake_conn_factory({"api.osv.dev": (200, _OSV_BODY_OK)})
    monkeypatch.setattr(osv_enrichment.http.client, "HTTPSConnection", FakeConn)
    login(client, "osv-route-user1")
    r = client.post("/security/api/assessments", json={"name": "OSV Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("osv-route-user1", aid)

    r = client.post(f"/security/api/findings/{f['id']}/osv", json={"osv_id": "PYSEC-2023-123"})
    assert r.status_code == 200
    assert r.get_json()["finding"]["osv_id"] == "PYSEC-2023-123"

    r = client.post(f"/security/api/findings/{f['id']}/osv/enrich", json={})
    assert r.status_code == 200
    body = r.get_json()["finding"]
    assert "CVSS_V3" in body["osv_severity"]

    r = client.post(f"/security/api/assessments/{aid}/osv/enrich-due", json={})
    assert r.status_code == 200


def test_set_osv_route_rejects_malformed(client):
    from tests.conftest import login
    login(client, "osv-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Bad OSV Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("osv-route-user2", aid)
    r = client.post(f"/security/api/findings/{f['id']}/osv", json={"osv_id": "no_hyphen"})
    assert r.status_code == 400
