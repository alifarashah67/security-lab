# -*- coding: utf-8 -*-
"""tests/test_supply_chain_risk.py — v29's software supply chain risk
score (orchestra_security/supply_chain_risk.py): re-parses the SAME
SBOM evidence v14's sbom_importer.py already stored, checking
component names for typosquat leads against a curated popular-package
list. No network calls at all in this module -- nothing to
monkeypatch, just evidence.store_raw()/load_raw() against this
codebase's own storage."""

import json

import pytest

from orchestra_security import evidence as evidence_mod, storage, supply_chain_risk


def _make_assessment(user_id, aid, name="Supply Chain Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "SCOPING",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


def _import_sbom(user_id, aid, component_names, purls=None):
    purls = purls or {}
    components = []
    for n in component_names:
        comp = {"name": n, "version": "1.0.0"}
        if n in purls:
            comp["purl"] = purls[n]
        components.append(comp)
    doc = {"bomFormat": "CycloneDX", "components": components, "vulnerabilities": []}
    raw = json.dumps(doc).encode("utf-8")
    return evidence_mod.store_raw(user_id, aid, raw, source_tool="sbom_importer",
                                   content_type="raw_stdout", summary="test SBOM")


# ── _levenshtein() ───────────────────────────────────────────────────

def test_levenshtein_identical_strings():
    assert supply_chain_risk._levenshtein("react", "react") == 0


def test_levenshtein_one_substitution():
    assert supply_chain_risk._levenshtein("reqct", "react") == 1


def test_levenshtein_one_adjacent_transposition():
    # per the module docstring, one adjacent pair transposed counts as
    # a single edit (Damerau-Levenshtein/OSA), same as an insertion,
    # deletion, or substitution -- "raect" is "react" with the 'a'/'e'
    # pair swapped.
    assert supply_chain_risk._levenshtein("raect", "react") == 1


def test_levenshtein_one_insertion():
    assert supply_chain_risk._levenshtein("reactt", "react") == 1


def test_levenshtein_empty_string():
    assert supply_chain_risk._levenshtein("", "react") == 5


# ── _typosquat_matches() ─────────────────────────────────────────────

def test_typosquat_matches_flags_close_name():
    matches = supply_chain_risk._typosquat_matches("reqct")  # 1 substitution from "react"
    assert "react" in matches


def test_typosquat_matches_ignores_exact_popular_name():
    assert supply_chain_risk._typosquat_matches("react") == []


def test_typosquat_matches_ignores_unrelated_name():
    assert supply_chain_risk._typosquat_matches("my-internal-utils-package") == []


# ── scan_findings() ──────────────────────────────────────────────────

def test_scan_raises_when_no_sbom_imported():
    _make_assessment("scrisk-user1", "a1")
    with pytest.raises(supply_chain_risk.SupplyChainRiskError, match="no SBOM"):
        supply_chain_risk.scan_findings("scrisk-user1", "a1")


def test_scan_flags_typosquat_component(monkeypatch):
    _make_assessment("scrisk-user2", "a1")
    _import_sbom("scrisk-user2", "a1", ["reqct", "totally-unrelated-package", "axios"])
    findings = supply_chain_risk.scan_findings("scrisk-user2", "a1")
    categories = [f["category"] for f in findings]
    assert categories == ["supply_chain_typosquat_dependency"]
    assert "reqct" in findings[0]["title"]
    assert "react" in findings[0]["title"]


def test_scan_uses_most_recently_imported_sbom(monkeypatch):
    user_id = "scrisk-user3"
    _make_assessment(user_id, "a1")
    _import_sbom(user_id, "a1", ["axios"])  # first import, no typosquat
    import time as real_time
    real_time.sleep(0.01)
    _import_sbom(user_id, "a1", ["reqct"])  # second, later import, has a typosquat
    findings = supply_chain_risk.scan_findings(user_id, "a1")
    assert len(findings) == 1
    assert "reqct" in findings[0]["title"]


def test_scan_no_findings_for_clean_sbom():
    _make_assessment("scrisk-user4", "a1")
    _import_sbom("scrisk-user4", "a1", ["axios", "react", "totally-unrelated-package"])
    findings = supply_chain_risk.scan_findings("scrisk-user4", "a1")
    assert findings == []


# ── compute_risk_score() ────────────────────────────────────────────

def test_compute_risk_score_caps_at_100():
    user_id = "scrisk-user5"
    _make_assessment(user_id, "a1")
    # 6 distinct typosquat-flagged component names -> would be 120, capped at 100
    names = ["reqct", "lodahs", "expres", "axio", "flassk", "djang"]
    _import_sbom(user_id, "a1", names)
    score = supply_chain_risk.compute_risk_score(user_id, "a1")
    assert score["score"] == 100
    assert score["flagged_component_count"] == len(names)


def test_compute_risk_score_zero_for_clean_sbom():
    _make_assessment("scrisk-user6", "a1")
    _import_sbom("scrisk-user6", "a1", ["axios", "react"])
    score = supply_chain_risk.compute_risk_score("scrisk-user6", "a1")
    assert score["score"] == 0
    assert score["flagged_components"] == []


# ── route-level tests ───────────────────────────────────────────────

def test_score_route_no_sbom_yet(client):
    from tests.conftest import login
    login(client, "route-scrisk-user1")
    r = client.post("/security/api/assessments", json={"name": "Route Supply Chain Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.get(f"/security/api/assessments/{aid}/supply-chain-risk/score")
    assert r.status_code == 400


def test_scan_route_creates_findings(client):
    from tests.conftest import login
    login(client, "route-scrisk-user2")
    r = client.post("/security/api/assessments", json={"name": "Route Supply Chain Scan Test"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("route-scrisk-user2", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)
    _import_sbom("route-scrisk-user2", aid, ["reqct"])
    r = client.post(f"/security/api/assessments/{aid}/supply-chain-risk/scan", json={})
    assert r.status_code == 200
    findings = r.get_json()["findings"]
    assert len(findings) == 1
    assert findings[0]["category"] == "supply_chain_typosquat_dependency"

    r = client.get(f"/security/api/assessments/{aid}/supply-chain-risk/score")
    assert r.status_code == 200
    assert r.get_json()["supply_chain_risk_score"]["score"] == 20


# ── v30: live npm/PyPI registry-existence check ─────────────────────

class _FakeRegistryResp:
    def __init__(self, status):
        self.status = status

    def read(self):
        return b"{}"


def _fake_registry_conn(status):
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            self._path = path

        def getresponse(self):
            return _FakeRegistryResp(status)

        def close(self):
            pass

    return FakeConn


def test_purl_ecosystem_npm():
    assert supply_chain_risk._purl_ecosystem("pkg:npm/reqct@1.0.0") == "npm"


def test_purl_ecosystem_pypi():
    assert supply_chain_risk._purl_ecosystem("pkg:pypi/reqct@1.0.0") == "pypi"


def test_purl_ecosystem_unrecognized():
    assert supply_chain_risk._purl_ecosystem("pkg:cargo/reqct@1.0.0") is None


def test_purl_ecosystem_missing():
    assert supply_chain_risk._purl_ecosystem("") is None
    assert supply_chain_risk._purl_ecosystem(None) is None


def test_registry_exists_true_on_200(monkeypatch):
    monkeypatch.setattr(supply_chain_risk.http.client, "HTTPSConnection", _fake_registry_conn(200))
    assert supply_chain_risk._registry_exists("npm", "reqct") is True


def test_registry_exists_false_on_404(monkeypatch):
    monkeypatch.setattr(supply_chain_risk.http.client, "HTTPSConnection", _fake_registry_conn(404))
    assert supply_chain_risk._registry_exists("npm", "reqct") is False


def test_registry_exists_none_on_other_status(monkeypatch):
    monkeypatch.setattr(supply_chain_risk.http.client, "HTTPSConnection", _fake_registry_conn(429))
    assert supply_chain_risk._registry_exists("npm", "reqct") is None


def test_registry_exists_none_on_network_error(monkeypatch):
    class FailingConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, *a, **k):
            raise OSError("boom")

        def close(self):
            pass

    monkeypatch.setattr(supply_chain_risk.http.client, "HTTPSConnection", FailingConn)
    assert supply_chain_risk._registry_exists("npm", "reqct") is None


def test_scan_live_check_upgrades_severity_when_published(monkeypatch):
    user_id = "scrisk-user7"
    _make_assessment(user_id, "a1")
    _import_sbom(user_id, "a1", ["reqct"], purls={"reqct": "pkg:npm/reqct@1.0.0"})
    monkeypatch.setattr(supply_chain_risk.http.client, "HTTPSConnection", _fake_registry_conn(200))
    findings = supply_chain_risk.scan_findings(user_id, "a1", live_registry_check=True)
    assert len(findings) == 1
    assert findings[0]["severity_hint"] == "HIGH"
    assert "CONFIRMED" in findings[0]["deterministic_reasoning"]


def test_scan_live_check_keeps_medium_when_not_published(monkeypatch):
    user_id = "scrisk-user8"
    _make_assessment(user_id, "a1")
    _import_sbom(user_id, "a1", ["reqct"], purls={"reqct": "pkg:npm/reqct@1.0.0"})
    monkeypatch.setattr(supply_chain_risk.http.client, "HTTPSConnection", _fake_registry_conn(404))
    findings = supply_chain_risk.scan_findings(user_id, "a1", live_registry_check=True)
    assert findings[0]["severity_hint"] == "MEDIUM"
    assert "NOT currently published" in findings[0]["deterministic_reasoning"]


def test_scan_live_check_skips_when_no_purl():
    user_id = "scrisk-user9"
    _make_assessment(user_id, "a1")
    _import_sbom(user_id, "a1", ["reqct"])  # no purl supplied
    findings = supply_chain_risk.scan_findings(user_id, "a1", live_registry_check=True)
    assert findings[0]["severity_hint"] == "MEDIUM"
    assert "SKIPPED" in findings[0]["deterministic_reasoning"]


def test_scan_default_does_not_make_network_call(monkeypatch):
    """live_registry_check defaults to False -- must not touch the
    network at all, preserving v29's original behavior exactly."""
    user_id = "scrisk-user10"
    _make_assessment(user_id, "a1")
    _import_sbom(user_id, "a1", ["reqct"], purls={"reqct": "pkg:npm/reqct@1.0.0"})

    def fail_if_called(host, *a, **k):
        raise AssertionError("must not open a connection when live_registry_check=False")

    monkeypatch.setattr(supply_chain_risk.http.client, "HTTPSConnection", fail_if_called)
    findings = supply_chain_risk.scan_findings(user_id, "a1")
    assert findings[0]["severity_hint"] == "MEDIUM"


def test_compute_risk_score_weights_high_severity_double(monkeypatch):
    user_id = "scrisk-user11"
    _make_assessment(user_id, "a1")
    _import_sbom(user_id, "a1", ["reqct"], purls={"reqct": "pkg:npm/reqct@1.0.0"})
    monkeypatch.setattr(supply_chain_risk.http.client, "HTTPSConnection", _fake_registry_conn(200))
    score = supply_chain_risk.compute_risk_score(user_id, "a1", live_registry_check=True)
    assert score["score"] == 40  # HIGH -> 40 points, vs. 20 for an unconfirmed MEDIUM lead


def test_score_route_live_registry_check_query_param(client, monkeypatch):
    from tests.conftest import login
    login(client, "route-scrisk-user3")
    r = client.post("/security/api/assessments", json={"name": "Route Live Check Test"})
    aid = r.get_json()["assessment"]["id"]
    _import_sbom("route-scrisk-user3", aid, ["reqct"], purls={"reqct": "pkg:npm/reqct@1.0.0"})
    monkeypatch.setattr(supply_chain_risk.http.client, "HTTPSConnection", _fake_registry_conn(200))
    r = client.get(f"/security/api/assessments/{aid}/supply-chain-risk/score?live_registry_check=true")
    assert r.status_code == 200
    assert r.get_json()["supply_chain_risk_score"]["score"] == 40
