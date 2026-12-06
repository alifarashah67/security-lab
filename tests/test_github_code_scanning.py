# -*- coding: utf-8 -*-
"""tests/test_github_code_scanning.py — v21's push-to-GitHub-Code-
Scanning feature (orchestra_security/github_code_scanning.py) and its
settings/push routes. Same convention as test_ghsa_enrichment.py: the
outbound HTTP call is monkeypatched, never a real network call."""

import base64
import gzip
import json

import pytest

from orchestra_security import findings as findings_mod, github_code_scanning, storage


def _make_assessment(user_id, aid, name="GHCS Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    def read(self):
        return self._body


def _fake_conn_factory(status, body, capture=None):
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            if capture is not None:
                capture["method"] = method
                capture["path"] = path
                capture["body"] = body
                capture["headers"] = headers

        def getresponse(self):
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


# ── settings ──────────────────────────────────────────────────────────

def test_default_settings_empty():
    s = github_code_scanning.get_settings("ghcs-user1")
    assert s == {"repo": "", "token_configured": False}


def test_set_settings_repo_and_token():
    github_code_scanning.set_settings("ghcs-user2", repo="acme/webapp", token="ghp_secret")
    s = github_code_scanning.get_settings("ghcs-user2")
    assert s["repo"] == "acme/webapp"
    assert s["token_configured"] is True


def test_set_settings_rejects_repo_without_slash():
    with pytest.raises(github_code_scanning.GithubCodeScanningError):
        github_code_scanning.set_settings("ghcs-user3", repo="not-owner-slash-name")


def test_settings_never_echo_token_back():
    github_code_scanning.set_settings("ghcs-user4", repo="acme/x", token="supersecret")
    s = github_code_scanning.get_settings("ghcs-user4")
    assert "supersecret" not in json.dumps(s)
    assert "token" not in s


def test_set_settings_partial_update_preserves_repo():
    github_code_scanning.set_settings("ghcs-user5", repo="acme/y", token="t1")
    github_code_scanning.set_settings("ghcs-user5", token="t2")
    s = github_code_scanning.get_settings("ghcs-user5")
    assert s["repo"] == "acme/y"
    assert s["token_configured"] is True


# ── encode_sarif() ────────────────────────────────────────────────────

def test_encode_sarif_roundtrips():
    doc = {"a": 1, "b": [1, 2, 3]}
    encoded = github_code_scanning.encode_sarif(doc)
    decoded = json.loads(gzip.decompress(base64.b64decode(encoded)))
    assert decoded == doc


# ── push_sarif() ──────────────────────────────────────────────────────

def test_push_sarif_requires_repo():
    with pytest.raises(github_code_scanning.GithubCodeScanningError):
        github_code_scanning.push_sarif("ghcs-user6", {}, commit_sha="abc", ref="refs/heads/main")


def test_push_sarif_requires_token():
    github_code_scanning.set_settings("ghcs-user7", repo="acme/z")
    with pytest.raises(github_code_scanning.GithubCodeScanningError):
        github_code_scanning.push_sarif("ghcs-user7", {}, commit_sha="abc", ref="refs/heads/main")


def test_push_sarif_requires_commit_sha_and_ref():
    github_code_scanning.set_settings("ghcs-user8", repo="acme/z", token="t")
    with pytest.raises(github_code_scanning.GithubCodeScanningError):
        github_code_scanning.push_sarif("ghcs-user8", {}, commit_sha="", ref="refs/heads/main")
    with pytest.raises(github_code_scanning.GithubCodeScanningError):
        github_code_scanning.push_sarif("ghcs-user8", {}, commit_sha="abc", ref="")


def test_push_sarif_success(monkeypatch):
    github_code_scanning.set_settings("ghcs-user9", repo="acme/webapp", token="ghp_tok")
    capture = {}
    FakeConn = _fake_conn_factory(202, json.dumps({"id": "abc123", "url": "https://x"}).encode(), capture)
    monkeypatch.setattr(github_code_scanning.http.client, "HTTPSConnection", FakeConn)

    result = github_code_scanning.push_sarif(
        "ghcs-user9", {"runs": []}, commit_sha="deadbeef", ref="refs/heads/main")
    assert result["id"] == "abc123"
    assert capture["method"] == "POST"
    assert capture["path"] == "/repos/acme/webapp/code-scanning/sarifs"
    assert capture["headers"]["Authorization"] == "Bearer ghp_tok"
    sent_body = json.loads(capture["body"])
    assert sent_body["commit_sha"] == "deadbeef"
    assert sent_body["ref"] == "refs/heads/main"
    decoded = json.loads(gzip.decompress(base64.b64decode(sent_body["sarif"])))
    assert decoded == {"runs": []}


def test_push_sarif_raises_on_non_202(monkeypatch):
    github_code_scanning.set_settings("ghcs-user10", repo="acme/webapp", token="ghp_tok")
    FakeConn = _fake_conn_factory(403, b'{"message": "Resource not accessible"}')
    monkeypatch.setattr(github_code_scanning.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(github_code_scanning.GithubCodeScanningError):
        github_code_scanning.push_sarif("ghcs-user10", {}, commit_sha="abc", ref="refs/heads/main")


def test_push_sarif_raises_on_unreachable(monkeypatch):
    github_code_scanning.set_settings("ghcs-user11", repo="acme/webapp", token="ghp_tok")

    class BoomConn:
        def __init__(self, *a, **k):
            pass

        def request(self, *a, **k):
            raise OSError("no route to host")

        def close(self):
            pass

    monkeypatch.setattr(github_code_scanning.http.client, "HTTPSConnection", BoomConn)
    with pytest.raises(github_code_scanning.GithubCodeScanningError):
        github_code_scanning.push_sarif("ghcs-user11", {}, commit_sha="abc", ref="refs/heads/main")


# ── route-level tests ──────────────────────────────────────────────────

def test_settings_routes(client):
    from tests.conftest import login
    login(client, "ghcs-route-user1")
    r = client.get("/security/api/settings/github-code-scanning")
    assert r.status_code == 200
    assert r.get_json()["settings"]["repo"] == ""

    r = client.post("/security/api/settings/github-code-scanning",
                     json={"repo": "acme/webapp", "token": "ghp_x"})
    assert r.status_code == 200
    assert r.get_json()["settings"]["repo"] == "acme/webapp"
    assert r.get_json()["settings"]["token_configured"] is True


def test_push_route(client, monkeypatch):
    from tests.conftest import login
    login(client, "ghcs-route-user2")
    client.post("/security/api/settings/github-code-scanning",
                json={"repo": "acme/webapp", "token": "ghp_x"})

    r = client.post("/security/api/assessments", json={"name": "GHCS Route Test"})
    aid = r.get_json()["assessment"]["id"]
    findings_mod.create_finding(
        "ghcs-route-user2", aid, title="f", category="http_misconfiguration", severity="HIGH",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )

    FakeConn = _fake_conn_factory(202, json.dumps({"id": "xyz"}).encode())
    monkeypatch.setattr(github_code_scanning.http.client, "HTTPSConnection", FakeConn)

    r = client.post(f"/security/api/assessments/{aid}/github-code-scanning/push",
                     json={"commit_sha": "deadbeef", "ref": "refs/heads/main"})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()["result"]["id"] == "xyz"


def test_push_route_fails_without_settings(client):
    from tests.conftest import login
    login(client, "ghcs-route-user3")
    r = client.post("/security/api/assessments", json={"name": "GHCS Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/github-code-scanning/push",
                     json={"commit_sha": "abc", "ref": "refs/heads/main"})
    assert r.status_code == 400
