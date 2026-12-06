# -*- coding: utf-8 -*-
"""tests/test_dockerhub_exposure_scan.py — v33's live Docker Hub public
image exposure scan (orchestra_security/dockerhub_exposure_scan.py).
Docker Hub is faked with a FakeConn keyed by request path -- never a
real network call."""

import json

import pytest

from orchestra_security import compliance, dockerhub_exposure_scan as dh, storage


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn(by_path, seen=None):
    class FakeConn:
        def __init__(self, host, *a, **k):
            assert host == "hub.docker.com"
            self.path = None

        def request(self, method, path, body=None, headers=None):
            assert method == "GET"
            assert "Authorization" not in (headers or {})  # anonymous by design
            self.path = path
            if seen is not None:
                seen.append(path)

        def getresponse(self):
            return _FakeResp(*by_path.get(self.path, (404, {"message": "not found"})))

        def close(self):
            pass
    return FakeConn


def _repo(name, pulls=10, private=False):
    return {"name": name, "namespace": "acme", "is_private": private, "pull_count": pulls,
            "last_updated": "2026-09-01T00:00:00Z"}


NS_PATH = "/v2/namespaces/acme/repositories?page_size=100&ordering=last_updated"
LEGACY_PATH = "/v2/repositories/acme/?page_size=100&ordering=last_updated"
DIRECT = "/v2/namespaces/acme/repositories/"
CAP_403 = (403, {"message": "pagination offset too large for anonymous requests; sign in to page further"})


# ── settings ───────────────────────────────────────────────────────────

def test_settings_roundtrip_and_validation():
    assert dh.get_settings("dh-s1") == {"namespace": "", "expected_private_repos": [], "allowed_public_repos": []}
    s = dh.set_settings("dh-s1", namespace="Acme", expected_private_repos="api, Internal-*",
                        allowed_public_repos=["cli"])
    assert s == {"namespace": "acme", "expected_private_repos": ["api", "internal-*"], "allowed_public_repos": ["cli"]}
    with pytest.raises(dh.DockerHubExposureError, match="not a valid"):
        dh.set_settings("dh-s1", namespace="bad/ns")


# ── listing ──────────────────────────────────────────────────────────────

def test_namespace_longer_than_30_chars_rejected():
    with pytest.raises(dh.DockerHubExposureError, match="not a valid"):
        dh.set_settings("dh-s2", namespace="a" * 31)


def test_lists_public_repos_following_next_on_same_host_only(monkeypatch):
    page2 = "/v2/namespaces/acme/repositories?page=2&page_size=100"
    monkeypatch.setattr(dh.http.client, "HTTPSConnection", _fake_conn({
        NS_PATH: (200, {"count": 2, "results": [_repo("cli"), _repo("hidden", private=True)],
                        "next": "https://hub.docker.com" + page2}),
        page2: (200, {"results": [_repo("sdk")], "next": "https://evil.example/v2/x"}),
    }))
    repos, total, truncated = dh.list_public_repositories("acme")
    assert [r["name"] for r in repos] == ["cli", "sdk"]
    assert total == 2 and truncated is False


def test_anonymous_offset_cap_is_a_known_limit_not_an_error(monkeypatch):
    # verified live 2026-09-30: page 2 at page_size=100 answers 403 for anonymous callers
    page2 = "/v2/namespaces/acme/repositories?ordering=last_updated&page=2&page_size=100"
    monkeypatch.setattr(dh.http.client, "HTTPSConnection", _fake_conn({
        NS_PATH: (200, {"count": 419, "results": [_repo(f"r{i}") for i in range(100)],
                        "next": "https://hub.docker.com" + page2}),
        page2: CAP_403,
    }))
    repos, total, truncated = dh.list_public_repositories("acme")
    assert len(repos) == 100 and total == 419 and truncated is True


def test_falls_back_to_legacy_endpoint(monkeypatch):
    seen = []
    monkeypatch.setattr(dh.http.client, "HTTPSConnection", _fake_conn({
        NS_PATH: (401, {"message": "auth required"}),
        LEGACY_PATH: (200, {"results": [_repo("web")], "next": None}),
    }, seen))
    repos, _total, _ = dh.list_public_repositories("acme")
    assert [r["name"] for r in repos] == ["web"] and seen == [NS_PATH, LEGACY_PATH]


def test_invalid_namespace_400_is_an_error_without_pointless_fallback(monkeypatch):
    seen = []
    monkeypatch.setattr(dh.http.client, "HTTPSConnection", _fake_conn({
        NS_PATH: (400, {"message": "invalid namespace"})}, seen))
    with pytest.raises(dh.DockerHubExposureError, match="HTTP 400"):
        dh.list_public_repositories("acme")
    assert seen == [NS_PATH]


def test_pagination_is_capped(monkeypatch):
    class Endless:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, body=None, headers=None):
            pass

        def getresponse(self):
            return _FakeResp(200, {"results": [_repo("r")], "next": "https://hub.docker.com/v2/x?page=2"})

        def close(self):
            pass
    monkeypatch.setattr(dh.http.client, "HTTPSConnection", Endless)
    repos, _total, truncated = dh.list_public_repositories("acme")
    assert truncated is True and len(repos) == dh.MAX_PAGES


def test_direct_lookup_public_private_missing(monkeypatch):
    monkeypatch.setattr(dh.http.client, "HTTPSConnection", _fake_conn({
        DIRECT + "api": (200, _repo("api", pulls=7)),
        DIRECT + "vault": (200, _repo("vault", private=True)),
    }))
    assert dh.lookup_public_repository("acme", "api")["pull_count"] == 7
    assert dh.lookup_public_repository("acme", "vault") is None
    assert dh.lookup_public_repository("acme", "nope") is None  # 404


def test_exact_private_names_checked_directly_beyond_listing_cap(monkeypatch):
    dh.set_settings("dh-cap", namespace="acme", expected_private_repos="billing-api, internal-*",
                    allowed_public_repos="*")
    seen = []
    monkeypatch.setattr(dh.http.client, "HTTPSConnection", _fake_conn({
        NS_PATH: (200, {"count": 419, "results": [_repo(f"r{i}") for i in range(100)],
                        "next": "https://hub.docker.com/v2/namespaces/acme/repositories?page=2&page_size=100"}),
        "/v2/namespaces/acme/repositories?page=2&page_size=100": CAP_403,
        DIRECT + "billing-api": (200, _repo("billing-api", pulls=3)),
    }, seen))
    findings, summary = dh.scan_findings("dh-cap")
    assert [f["affected_asset"] for f in findings] == ["acme/billing-api"]
    assert findings[0]["category"] == "dockerhub_expected_private_repo_public"
    assert summary["listing_truncated"] is True and summary["public_repositories_total"] == 419
    assert summary["directly_checked_private_names"] == ["billing-api"]  # the pattern is never probed
    assert "419 public" in summary["note"]
    assert not any("internal-" in p for p in seen)


def test_empty_namespace_summary_states_the_ambiguity(monkeypatch):
    dh.set_settings("dh-empty", namespace="zzq9x7nonexist")
    monkeypatch.setattr(dh.http.client, "HTTPSConnection", _fake_conn({
        "/v2/namespaces/zzq9x7nonexist/repositories?page_size=100&ordering=last_updated":
            (200, {"count": 0, "next": None, "results": []})}))
    findings, summary = dh.scan_findings("dh-empty")
    assert findings == [] and "does not exist" in summary["note"]


# ── classification ───────────────────────────────────────────────────────

def test_classify_severity_ladder():
    repos = [_repo("api"), _repo("internal-billing"), _repo("prod-worker"), _repo("cli"), _repo("demo")]
    findings = dh.classify("acme", repos, expected_private=["api", "internal-*"], allowed_public=["cli"])
    by = {f["affected_asset"]: (f["category"], f["severity_hint"]) for f in findings}
    assert by == {
        "acme/api": ("dockerhub_expected_private_repo_public", "HIGH"),
        "acme/internal-billing": ("dockerhub_expected_private_repo_public", "HIGH"),
        "acme/prod-worker": ("dockerhub_sensitive_named_repo_public", "MEDIUM"),
        "acme/demo": ("dockerhub_unreviewed_public_repo", "LOW"),
    }
    api = next(f for f in findings if f["affected_asset"] == "acme/api")
    assert "docker pull acme/api" in api["deterministic_reasoning"] and "rotate" in api["remediation_recommendation"]


def test_expected_private_wins_over_allowlist():
    findings = dh.classify("acme", [_repo("api")], expected_private=["api"], allowed_public=["*"])
    assert findings[0]["category"] == "dockerhub_expected_private_repo_public"


@pytest.mark.parametrize("category", ["dockerhub_expected_private_repo_public",
                                      "dockerhub_sensitive_named_repo_public", "dockerhub_unreviewed_public_repo"])
def test_dockerhub_categories_mapped_to_data_protection(category):
    assert compliance.map_finding_category(category) == ("A05", "CIS-3", "AC-3", "A.8.12", "prefix_fallback")


def test_scan_requires_namespace():
    with pytest.raises(dh.DockerHubExposureError, match="no Docker Hub namespace"):
        dh.scan_findings("dh-u1")


# ── routes ───────────────────────────────────────────────────────────────

def test_settings_and_run_routes(client, monkeypatch):
    from tests.conftest import login
    login(client, "dh-route-1")
    assert client.post("/security/api/settings/dockerhub-exposure", json={"namespace": "bad/ns"}).status_code == 400
    r = client.post("/security/api/settings/dockerhub-exposure",
                    json={"namespace": "acme", "expected_private_repos": "api", "allowed_public_repos": "cli"})
    assert r.get_json()["settings"]["namespace"] == "acme"

    aid = client.post("/security/api/assessments", json={"name": "DH"}).get_json()["assessment"]["id"]
    coll = storage.Collection("dh-route-1", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)
    monkeypatch.setattr(dh.http.client, "HTTPSConnection", _fake_conn({
        NS_PATH: (200, {"results": [_repo("api"), _repo("cli")], "next": None})}))
    r = client.post(f"/security/api/assessments/{aid}/dockerhub-exposure/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    j = r.get_json()
    assert [f["category"] for f in j["findings"]] == ["dockerhub_expected_private_repo_public"]
    assert j["summary"]["public_repositories"] == 2
