# -*- coding: utf-8 -*-
"""tests/test_kev.py — v16's CISA KEV (Known Exploited Vulnerabilities)
catalog check (cve_enrichment.check_kev()/_fetch_kev_catalog()), its
integration into fetch_enrichment()/record_cve_enrichment(), and the
GET /security/api/kev/check route.

Same monkeypatch convention as test_cve_enrichment.py: outbound HTTP
is always faked, never a real network call."""

import json
import time

import pytest

from orchestra_security import cve_enrichment, findings as findings_mod, storage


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


_KEV_BODY_WITH_ENTRY = json.dumps({
    "vulnerabilities": [
        {"cveID": "CVE-2023-12345", "dateAdded": "2023-06-01"},
        {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"},
    ]
}).encode()

_KEV_BODY_EMPTY = json.dumps({"vulnerabilities": []}).encode()


@pytest.fixture(autouse=True)
def _reset_kev_cache():
    """The KEV catalog is cached at module level -- reset it before/after
    every test so tests don't leak cache state into each other."""
    cve_enrichment._kev_cache["data"] = None
    cve_enrichment._kev_cache["fetched_at"] = 0.0
    yield
    cve_enrichment._kev_cache["data"] = None
    cve_enrichment._kev_cache["fetched_at"] = 0.0


# ── check_kev() ───────────────────────────────────────────────────────

def test_check_kev_true_for_listed_cve(monkeypatch):
    FakeConn = _fake_conn_factory({"www.cisa.gov": (200, _KEV_BODY_WITH_ENTRY)})
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", FakeConn)
    is_kev, date_added = cve_enrichment.check_kev("CVE-2023-12345")
    assert is_kev is True
    assert date_added == "2023-06-01"


def test_check_kev_false_for_unlisted_cve(monkeypatch):
    FakeConn = _fake_conn_factory({"www.cisa.gov": (200, _KEV_BODY_WITH_ENTRY)})
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", FakeConn)
    is_kev, date_added = cve_enrichment.check_kev("CVE-9999-99999")
    assert is_kev is False
    assert date_added == ""


def test_check_kev_degrades_gracefully_on_network_error(monkeypatch):
    class BoomConn:
        def __init__(self, *a, **k):
            raise OSError("network unreachable")
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", BoomConn)
    is_kev, date_added = cve_enrichment.check_kev("CVE-2023-12345")
    assert is_kev is False
    assert date_added == ""


def test_check_kev_degrades_gracefully_on_bad_status(monkeypatch):
    FakeConn = _fake_conn_factory({"www.cisa.gov": (503, b"unavailable")})
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", FakeConn)
    is_kev, date_added = cve_enrichment.check_kev("CVE-2023-12345")
    assert is_kev is False


def test_check_kev_degrades_gracefully_on_unparseable_json(monkeypatch):
    FakeConn = _fake_conn_factory({"www.cisa.gov": (200, b"not json")})
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", FakeConn)
    is_kev, date_added = cve_enrichment.check_kev("CVE-2023-12345")
    assert is_kev is False


def test_check_kev_case_insensitive(monkeypatch):
    FakeConn = _fake_conn_factory({"www.cisa.gov": (200, _KEV_BODY_WITH_ENTRY)})
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", FakeConn)
    is_kev, _ = cve_enrichment.check_kev("cve-2023-12345")
    assert is_kev is True


# ── catalog caching ──────────────────────────────────────────────────

def test_kev_catalog_is_cached_between_calls(monkeypatch):
    call_count = {"n": 0}

    class CountingConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, headers=None):
            call_count["n"] += 1

        def getresponse(self):
            return _FakeResp(200, _KEV_BODY_WITH_ENTRY)

        def close(self):
            pass

    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", CountingConn)
    now = time.time()
    cve_enrichment.check_kev("CVE-2023-12345", now=now)
    cve_enrichment.check_kev("CVE-2021-44228", now=now + 10)
    assert call_count["n"] == 1  # second call served from cache


def test_kev_catalog_refetches_after_ttl(monkeypatch):
    call_count = {"n": 0}

    class CountingConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, headers=None):
            call_count["n"] += 1

        def getresponse(self):
            return _FakeResp(200, _KEV_BODY_WITH_ENTRY)

        def close(self):
            pass

    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", CountingConn)
    now = time.time()
    cve_enrichment.check_kev("CVE-2023-12345", now=now)
    cve_enrichment.check_kev("CVE-2023-12345", now=now + cve_enrichment._KEV_CATALOG_TTL_S + 10)
    assert call_count["n"] == 2


# ── fetch_enrichment() integration ──────────────────────────────────

_NVD_BODY_OK = json.dumps({
    "vulnerabilities": [{
        "cve": {
            "descriptions": [{"lang": "en", "value": "desc"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "version": "3.1"}, "baseSeverity": "CRITICAL"}]},
        }
    }]
}).encode()
_EPSS_BODY_OK = json.dumps({"data": [{"epss": "0.5", "percentile": "0.9"}]}).encode()


def test_fetch_enrichment_includes_kev_fields(monkeypatch):
    FakeConn = _fake_conn_factory({
        "services.nvd.nist.gov": (200, _NVD_BODY_OK),
        "api.first.org": (200, _EPSS_BODY_OK),
        "www.cisa.gov": (200, _KEV_BODY_WITH_ENTRY),
    })
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", FakeConn)
    result = cve_enrichment.fetch_enrichment("CVE-2023-12345")
    assert result["cve_kev"] is True
    assert result["cve_kev_date_added"] == "2023-06-01"


def test_record_cve_enrichment_saves_kev_fields():
    user_id = "kev-user1"
    aid = "a-kev-1"
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": "KEV Test", "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True,
    })
    f = findings_mod.create_finding(
        user_id, aid, title="f1", category="http_misconfiguration", severity="HIGH",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    updated = findings_mod.record_cve_enrichment(user_id, f["id"], {
        "cve_description": "d", "cve_cvss_score": 9.8, "cve_cvss_version": "3.1",
        "cve_cvss_severity": "CRITICAL", "epss_score": 0.5, "epss_percentile": 0.9,
        "cve_kev": True, "cve_kev_date_added": "2023-06-01", "enriched_at": time.time(),
    })
    assert updated["cve_kev"] is True
    assert updated["cve_kev_date_added"] == "2023-06-01"


def test_set_cve_id_clears_kev_fields_on_change():
    user_id = "kev-user2"
    aid = "a-kev-2"
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": "KEV Clear Test", "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True,
    })
    f = findings_mod.create_finding(
        user_id, aid, title="f1", category="http_misconfiguration", severity="HIGH",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    findings_mod.set_cve_id(user_id, f["id"], "CVE-2023-12345", actor_user_id=user_id)
    findings_mod.record_cve_enrichment(user_id, f["id"], {"cve_kev": True, "cve_kev_date_added": "2023-06-01"})
    updated = findings_mod.set_cve_id(user_id, f["id"], "CVE-2024-99999", actor_user_id=user_id)
    assert updated["cve_kev"] is False
    assert updated["cve_kev_date_added"] == ""


# ── route-level tests ─────────────────────────────────────────────────

def test_kev_check_route(client, monkeypatch):
    from tests.conftest import login
    login(client, "route-kev-user1")
    FakeConn = _fake_conn_factory({"www.cisa.gov": (200, _KEV_BODY_WITH_ENTRY)})
    monkeypatch.setattr(cve_enrichment.http.client, "HTTPSConnection", FakeConn)
    r = client.get("/security/api/kev/check?cve_id=CVE-2023-12345")
    assert r.status_code == 200
    body = r.get_json()
    assert body["is_kev"] is True
    assert body["date_added"] == "2023-06-01"


def test_kev_check_route_rejects_invalid_cve(client):
    from tests.conftest import login
    login(client, "route-kev-user2")
    r = client.get("/security/api/kev/check?cve_id=not-a-cve")
    assert r.status_code == 400
