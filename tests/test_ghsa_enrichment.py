# -*- coding: utf-8 -*-
"""tests/test_ghsa_enrichment.py — v17's GHSA advisory enrichment
(ghsa_enrichment.py, findings.set_ghsa_id()/record_ghsa_enrichment(),
and the three enrichment routes).

Same convention as test_cve_enrichment.py: the outbound HTTP call (to
GitHub's Advisory API) is monkeypatched, never a real network call."""

import json

import pytest

from orchestra_security import findings as findings_mod, ghsa_enrichment, storage


def _make_assessment(user_id, aid, name="GHSA Test"):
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


_GHSA_BODY_OK = json.dumps({
    "summary": "A critical remote code execution flaw in some-package.",
    "severity": "critical",
    "cve_id": "CVE-2023-12345",
}).encode()

_GHSA_BODY_NO_CVE = json.dumps({
    "summary": "A moderate DoS issue, no CVE assigned yet.",
    "severity": "moderate",
    "cve_id": None,
}).encode()


# ── is_valid_ghsa_id ────────────────────────────────────────────────────

def test_is_valid_ghsa_id_accepts_well_formed():
    assert ghsa_enrichment.is_valid_ghsa_id("GHSA-x7cp-3wcp-fq43")
    assert ghsa_enrichment.is_valid_ghsa_id("ghsa-2j2x-2gwm-wj65")


def test_is_valid_ghsa_id_rejects_garbage():
    assert not ghsa_enrichment.is_valid_ghsa_id("not-a-ghsa")
    assert not ghsa_enrichment.is_valid_ghsa_id("CVE-2023-12345")
    assert not ghsa_enrichment.is_valid_ghsa_id("")
    assert not ghsa_enrichment.is_valid_ghsa_id(None)


# ── fetch_enrichment() ───────────────────────────────────────────────────

def test_fetch_enrichment_rejects_malformed_ghsa_id():
    with pytest.raises(ghsa_enrichment.EnrichmentError):
        ghsa_enrichment.fetch_enrichment("garbage")


def test_fetch_enrichment_returns_summary_severity_and_cve(monkeypatch):
    FakeConn = _fake_conn_factory({"api.github.com": (200, _GHSA_BODY_OK)})
    monkeypatch.setattr(ghsa_enrichment.http.client, "HTTPSConnection", FakeConn)
    result = ghsa_enrichment.fetch_enrichment("GHSA-x7cp-3wcp-fq43")
    assert result["ghsa_id"] == "GHSA-X7CP-3WCP-FQ43"
    assert result["ghsa_severity"] == "CRITICAL"
    assert result["ghsa_cve_id"] == "CVE-2023-12345"
    assert "remote code execution" in result["ghsa_summary"]


def test_fetch_enrichment_handles_advisory_with_no_linked_cve(monkeypatch):
    FakeConn = _fake_conn_factory({"api.github.com": (200, _GHSA_BODY_NO_CVE)})
    monkeypatch.setattr(ghsa_enrichment.http.client, "HTTPSConnection", FakeConn)
    result = ghsa_enrichment.fetch_enrichment("GHSA-2j2x-2gwm-wj65")
    assert result["ghsa_cve_id"] == ""
    assert result["ghsa_severity"] == "MODERATE"


def test_fetch_enrichment_raises_on_404(monkeypatch):
    FakeConn = _fake_conn_factory({"api.github.com": (404, b"{}")})
    monkeypatch.setattr(ghsa_enrichment.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(ghsa_enrichment.EnrichmentError):
        ghsa_enrichment.fetch_enrichment("GHSA-x7cp-3wcp-fq43")


def test_fetch_enrichment_raises_on_unreachable(monkeypatch):
    class BoomConn:
        def __init__(self, *a, **k):
            pass

        def request(self, *a, **k):
            raise OSError("no route to host")

        def close(self):
            pass

    monkeypatch.setattr(ghsa_enrichment.http.client, "HTTPSConnection", BoomConn)
    with pytest.raises(ghsa_enrichment.EnrichmentError):
        ghsa_enrichment.fetch_enrichment("GHSA-x7cp-3wcp-fq43")


# ── findings.set_ghsa_id() ────────────────────────────────────────────────

def test_set_ghsa_id_stores_and_normalizes():
    _make_assessment("ghsa-user1", "a1")
    f = _make("ghsa-user1", "a1")
    updated = findings_mod.set_ghsa_id("ghsa-user1", f["id"], "ghsa-x7cp-3wcp-fq43", actor_user_id="u")
    assert updated["ghsa_id"] == "GHSA-X7CP-3WCP-FQ43"


def test_set_ghsa_id_rejects_malformed():
    _make_assessment("ghsa-user2", "a1")
    f = _make("ghsa-user2", "a1")
    with pytest.raises(ValueError):
        findings_mod.set_ghsa_id("ghsa-user2", f["id"], "not-a-ghsa", actor_user_id="u")


def test_set_ghsa_id_change_wipes_old_enrichment():
    _make_assessment("ghsa-user3", "a1")
    f = _make("ghsa-user3", "a1")
    findings_mod.set_ghsa_id("ghsa-user3", f["id"], "GHSA-x7cp-3wcp-fq43", actor_user_id="u")
    findings_mod.record_ghsa_enrichment("ghsa-user3", f["id"], {
        "ghsa_summary": "desc", "ghsa_severity": "CRITICAL", "ghsa_cve_id": "CVE-2023-1",
        "enriched_at": 123.0,
    })
    updated = findings_mod.set_ghsa_id("ghsa-user3", f["id"], "GHSA-2j2x-2gwm-wj65", actor_user_id="u")
    assert updated["ghsa_id"] == "GHSA-2J2X-2GWM-WJ65"
    assert updated["ghsa_summary"] == ""
    assert updated["ghsa_severity"] == ""
    assert updated["ghsa_cve_id"] == ""
    assert updated["ghsa_enriched_at"] == 0.0


def test_set_ghsa_id_raises_for_unknown_finding():
    with pytest.raises(KeyError):
        findings_mod.set_ghsa_id("ghsa-user4", "does-not-exist", "GHSA-x7cp-3wcp-fq43", actor_user_id="u")


def test_set_ghsa_id_independent_of_cve_id():
    """A finding can carry both a GHSA ID and a CVE ID at once, or
    either alone -- the two are deliberately separate field groups."""
    _make_assessment("ghsa-user5", "a1")
    f = _make("ghsa-user5", "a1")
    findings_mod.set_cve_id("ghsa-user5", f["id"], "CVE-2023-1234", actor_user_id="u")
    updated = findings_mod.set_ghsa_id("ghsa-user5", f["id"], "GHSA-x7cp-3wcp-fq43", actor_user_id="u")
    assert updated["cve_id"] == "CVE-2023-1234"
    assert updated["ghsa_id"] == "GHSA-X7CP-3WCP-FQ43"


# ── enrich_finding() / needs_enrichment() / enrich_due() ────────────────

def test_enrich_finding_requires_ghsa_id_first():
    _make_assessment("ghsa-user6", "a1")
    f = _make("ghsa-user6", "a1")
    with pytest.raises(ghsa_enrichment.EnrichmentError):
        ghsa_enrichment.enrich_finding("ghsa-user6", f["id"])


def test_enrich_finding_populates_fields(monkeypatch):
    FakeConn = _fake_conn_factory({"api.github.com": (200, _GHSA_BODY_OK)})
    monkeypatch.setattr(ghsa_enrichment.http.client, "HTTPSConnection", FakeConn)
    _make_assessment("ghsa-user7", "a1")
    f = _make("ghsa-user7", "a1")
    findings_mod.set_ghsa_id("ghsa-user7", f["id"], "GHSA-x7cp-3wcp-fq43", actor_user_id="u")
    updated = ghsa_enrichment.enrich_finding("ghsa-user7", f["id"])
    assert updated["ghsa_severity"] == "CRITICAL"
    assert updated["ghsa_cve_id"] == "CVE-2023-12345"
    assert updated["ghsa_enriched_at"] > 0


def test_needs_enrichment_false_without_ghsa_id():
    assert ghsa_enrichment.needs_enrichment({"ghsa_id": ""}) is False


def test_needs_enrichment_true_when_never_enriched():
    assert ghsa_enrichment.needs_enrichment({"ghsa_id": "GHSA-x7cp-3wcp-fq43", "ghsa_enriched_at": 0}) is True


def test_needs_enrichment_false_when_recently_enriched():
    now = 1000000.0
    finding = {"ghsa_id": "GHSA-x7cp-3wcp-fq43", "ghsa_enriched_at": now - 10}
    assert ghsa_enrichment.needs_enrichment(finding, now=now) is False


def test_enrich_finding_is_a_noop_when_fresh(monkeypatch):
    monkeypatch.setattr(ghsa_enrichment.http.client, "HTTPSConnection",
                         _fake_conn_factory({"api.github.com": (200, _GHSA_BODY_OK)}))
    _make_assessment("ghsa-user8", "a1")
    f = _make("ghsa-user8", "a1")
    findings_mod.set_ghsa_id("ghsa-user8", f["id"], "GHSA-x7cp-3wcp-fq43", actor_user_id="u")
    ghsa_enrichment.enrich_finding("ghsa-user8", f["id"])

    def _boom(*a, **k):
        raise AssertionError("should not make another network call while still fresh")
    monkeypatch.setattr(ghsa_enrichment.http.client, "HTTPSConnection", _boom)
    result = ghsa_enrichment.enrich_finding("ghsa-user8", f["id"])  # no force -- should be a no-op
    assert result["ghsa_id"] == "GHSA-X7CP-3WCP-FQ43"


def test_enrich_due_reports_per_finding_results(monkeypatch):
    FakeConn = _fake_conn_factory({"api.github.com": (200, _GHSA_BODY_OK)})
    monkeypatch.setattr(ghsa_enrichment.http.client, "HTTPSConnection", FakeConn)
    _make_assessment("ghsa-user9", "a1")
    f1 = _make("ghsa-user9", "a1", title="f1")
    f2 = _make("ghsa-user9", "a1", title="f2")
    findings_mod.set_ghsa_id("ghsa-user9", f1["id"], "GHSA-x7cp-3wcp-fq43", actor_user_id="u")
    findings_mod.set_ghsa_id("ghsa-user9", f2["id"], "GHSA-2j2x-2gwm-wj65", actor_user_id="u")
    results = ghsa_enrichment.enrich_due("ghsa-user9", "a1")
    assert len(results) == 2
    assert all(r["ok"] for r in results)


def test_enrich_due_skips_findings_without_ghsa_id():
    _make_assessment("ghsa-user10", "a1")
    _make("ghsa-user10", "a1")
    results = ghsa_enrichment.enrich_due("ghsa-user10", "a1")
    assert results == []


# ── route-level tests ────────────────────────────────────────────────────

def test_set_and_enrich_ghsa_routes(client, monkeypatch):
    from tests.conftest import login
    FakeConn = _fake_conn_factory({"api.github.com": (200, _GHSA_BODY_OK)})
    monkeypatch.setattr(ghsa_enrichment.http.client, "HTTPSConnection", FakeConn)
    login(client, "ghsa-route-user1")
    r = client.post("/security/api/assessments", json={"name": "GHSA Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("ghsa-route-user1", aid)

    r = client.post(f"/security/api/findings/{f['id']}/ghsa", json={"ghsa_id": "GHSA-x7cp-3wcp-fq43"})
    assert r.status_code == 200
    assert r.get_json()["finding"]["ghsa_id"] == "GHSA-X7CP-3WCP-FQ43"

    r = client.post(f"/security/api/findings/{f['id']}/ghsa/enrich", json={})
    assert r.status_code == 200
    body = r.get_json()["finding"]
    assert body["ghsa_severity"] == "CRITICAL"

    r = client.post(f"/security/api/assessments/{aid}/ghsa/enrich-due", json={})
    assert r.status_code == 200


def test_set_ghsa_route_rejects_malformed(client):
    from tests.conftest import login
    login(client, "ghsa-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Bad GHSA Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("ghsa-route-user2", aid)
    r = client.post(f"/security/api/findings/{f['id']}/ghsa", json={"ghsa_id": "not-a-ghsa"})
    assert r.status_code == 400
