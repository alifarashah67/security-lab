# -*- coding: utf-8 -*-
"""tests/test_github_actions_scan.py — v30's live, read-only GitHub
Actions workflow security scan (orchestra_security/github_actions_scan.py):
unpinned-action detection, permissions checks, and the
pull_request_target + untrusted-checkout pattern. HTTP is always
monkeypatched via a FakeConn keyed by path suffix, never a real
network call. No YAML library is used or needed -- these are plain
text fixtures exercising the module's regex heuristics."""

import base64
import json

import pytest

from orchestra_security import github_actions_scan, github_code_scanning, storage


def _mark_evidence_ready(user_id, aid):
    coll = storage.Collection(user_id, "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn_router(routes):
    """routes: {path_suffix: (status, body)} -- matched by whether the
    requested path ENDS WITH the given suffix, same convention
    test_github_org_security_scan.py already established."""
    class FakeConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, body=None, headers=None):
            self._path = path

        def getresponse(self):
            for suffix, (status, body) in routes.items():
                if self._path.endswith(suffix):
                    return _FakeResp(status, body)
            raise AssertionError(f"no route configured for path {self._path}")

        def close(self):
            pass

    return FakeConn


def _configure_repo(user_id, repo="acme/webapp", token="ghp_fake"):
    github_code_scanning.set_settings(user_id, repo=repo, token=token)


def _b64(text):
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _content_response(text):
    return (200, {"content": _b64(text), "encoding": "base64"})


# ── settings/config error handling ──────────────────────────────────

def test_scan_raises_when_not_configured():
    with pytest.raises(github_actions_scan.GithubActionsScanError, match="no GitHub repo/token"):
        github_actions_scan.scan_findings("ghact-user1-noconfig")


def test_scan_returns_empty_when_no_workflows_directory(monkeypatch):
    _configure_repo("ghact-user2")
    FakeConn = _fake_conn_router({"/contents/.github/workflows": (404, b"{}")})
    monkeypatch.setattr(github_actions_scan.http.client, "HTTPSConnection", FakeConn)
    assert github_actions_scan.scan_findings("ghact-user2") == []


# ── Check 1: unpinned third-party actions ───────────────────────────

_UNPINNED_WORKFLOW = """
name: CI
on: [push]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: some-org/some-action@main
      - uses: ./local-action
      - run: echo hi
"""

_PINNED_WORKFLOW = """
name: CI
on: [push]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@8f4b7f84864484a7bf31766abe9204da3cbe65b3
      - run: echo hi
"""


def test_unpinned_action_flagged(monkeypatch):
    _configure_repo("ghact-user3")
    FakeConn = _fake_conn_router({
        "/contents/.github/workflows": (200, [{"name": "ci.yml", "type": "file"}]),
        "/workflows/ci.yml": _content_response(_UNPINNED_WORKFLOW),
    })
    monkeypatch.setattr(github_actions_scan.http.client, "HTTPSConnection", FakeConn)
    findings = github_actions_scan.scan_findings("ghact-user3")
    unpinned = [f for f in findings if f["category"] == "github_actions_unpinned_action"]
    assert len(unpinned) == 2  # actions/checkout@v4 and some-org/some-action@main
    endpoints = {f["endpoint"] for f in unpinned}
    assert "ci.yml:actions/checkout@v4" in endpoints
    assert "ci.yml:some-org/some-action@main" in endpoints


def test_local_action_and_sha_pinned_action_not_flagged(monkeypatch):
    _configure_repo("ghact-user4")
    FakeConn = _fake_conn_router({
        "/contents/.github/workflows": (200, [{"name": "ci.yml", "type": "file"}]),
        "/workflows/ci.yml": _content_response(_PINNED_WORKFLOW),
    })
    monkeypatch.setattr(github_actions_scan.http.client, "HTTPSConnection", FakeConn)
    findings = github_actions_scan.scan_findings("ghact-user4")
    assert not any(f["category"] == "github_actions_unpinned_action" for f in findings)


def test_local_action_not_flagged_from_unpinned_workflow(monkeypatch):
    _configure_repo("ghact-user5")
    FakeConn = _fake_conn_router({
        "/contents/.github/workflows": (200, [{"name": "ci.yml", "type": "file"}]),
        "/workflows/ci.yml": _content_response(_UNPINNED_WORKFLOW),
    })
    monkeypatch.setattr(github_actions_scan.http.client, "HTTPSConnection", FakeConn)
    findings = github_actions_scan.scan_findings("ghact-user5")
    endpoints = " ".join(f["endpoint"] for f in findings if f["category"] == "github_actions_unpinned_action")
    assert "local-action" not in endpoints


# ── Check 2: permissions ─────────────────────────────────────────────

_NO_PERMISSIONS_WORKFLOW = """
name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"""

_WRITE_ALL_WORKFLOW = """
name: CI
on: [push]
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"""


def test_no_permissions_block_flagged_medium(monkeypatch):
    _configure_repo("ghact-user6")
    FakeConn = _fake_conn_router({
        "/contents/.github/workflows": (200, [{"name": "ci.yml", "type": "file"}]),
        "/workflows/ci.yml": _content_response(_NO_PERMISSIONS_WORKFLOW),
    })
    monkeypatch.setattr(github_actions_scan.http.client, "HTTPSConnection", FakeConn)
    findings = github_actions_scan.scan_findings("ghact-user6")
    perm_findings = [f for f in findings if f["category"] == "github_actions_no_explicit_permissions"]
    assert len(perm_findings) == 1
    assert perm_findings[0]["severity_hint"] == "MEDIUM"


def test_write_all_flagged_high(monkeypatch):
    _configure_repo("ghact-user7")
    FakeConn = _fake_conn_router({
        "/contents/.github/workflows": (200, [{"name": "ci.yml", "type": "file"}]),
        "/workflows/ci.yml": _content_response(_WRITE_ALL_WORKFLOW),
    })
    monkeypatch.setattr(github_actions_scan.http.client, "HTTPSConnection", FakeConn)
    findings = github_actions_scan.scan_findings("ghact-user7")
    perm_findings = [f for f in findings if f["category"] == "github_actions_broad_permissions"]
    assert len(perm_findings) == 1
    assert perm_findings[0]["severity_hint"] == "HIGH"


def test_explicit_scoped_permissions_not_flagged(monkeypatch):
    _configure_repo("ghact-user8")
    FakeConn = _fake_conn_router({
        "/contents/.github/workflows": (200, [{"name": "ci.yml", "type": "file"}]),
        "/workflows/ci.yml": _content_response(_PINNED_WORKFLOW),  # has "permissions:\n  contents: read"
    })
    monkeypatch.setattr(github_actions_scan.http.client, "HTTPSConnection", FakeConn)
    findings = github_actions_scan.scan_findings("ghact-user8")
    assert not any(f["category"] in ("github_actions_no_explicit_permissions", "github_actions_broad_permissions")
                   for f in findings)


# ── Check 3: pull_request_target + untrusted checkout ───────────────

_DANGEROUS_PRT_WORKFLOW = """
name: PR Build
on:
  pull_request_target:
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@8f4b7f84864484a7bf31766abe9204da3cbe65b3
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm install && npm test
"""

_SAFE_PRT_WORKFLOW = """
name: PR Label
on:
  pull_request_target:
permissions:
  contents: read
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - run: echo "just labeling, no checkout of PR code"
"""

_PLAIN_PULL_REQUEST_WORKFLOW = """
name: PR Build
on: [pull_request]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@8f4b7f84864484a7bf31766abe9204da3cbe65b3
      - run: npm test
"""


def test_pull_request_target_with_untrusted_checkout_flagged_critical(monkeypatch):
    _configure_repo("ghact-user9")
    FakeConn = _fake_conn_router({
        "/contents/.github/workflows": (200, [{"name": "pr.yml", "type": "file"}]),
        "/workflows/pr.yml": _content_response(_DANGEROUS_PRT_WORKFLOW),
    })
    monkeypatch.setattr(github_actions_scan.http.client, "HTTPSConnection", FakeConn)
    findings = github_actions_scan.scan_findings("ghact-user9")
    critical = [f for f in findings if f["category"] == "github_actions_pull_request_target_untrusted_checkout"]
    assert len(critical) == 1
    assert critical[0]["severity_hint"] == "CRITICAL"


def test_pull_request_target_without_checkout_flagged_medium_review(monkeypatch):
    _configure_repo("ghact-user10")
    FakeConn = _fake_conn_router({
        "/contents/.github/workflows": (200, [{"name": "pr.yml", "type": "file"}]),
        "/workflows/pr.yml": _content_response(_SAFE_PRT_WORKFLOW),
    })
    monkeypatch.setattr(github_actions_scan.http.client, "HTTPSConnection", FakeConn)
    findings = github_actions_scan.scan_findings("ghact-user10")
    review = [f for f in findings if f["category"] == "github_actions_pull_request_target_review"]
    assert len(review) == 1
    assert review[0]["severity_hint"] == "MEDIUM"
    assert not any(f["category"] == "github_actions_pull_request_target_untrusted_checkout" for f in findings)


def test_plain_pull_request_trigger_not_flagged(monkeypatch):
    _configure_repo("ghact-user11")
    FakeConn = _fake_conn_router({
        "/contents/.github/workflows": (200, [{"name": "pr.yml", "type": "file"}]),
        "/workflows/pr.yml": _content_response(_PLAIN_PULL_REQUEST_WORKFLOW),
    })
    monkeypatch.setattr(github_actions_scan.http.client, "HTTPSConnection", FakeConn)
    findings = github_actions_scan.scan_findings("ghact-user11")
    assert not any("pull_request_target" in f["category"] for f in findings)


# ── unreadable single file must not abort the whole scan ────────────

def test_unreadable_workflow_file_skipped_not_fatal(monkeypatch):
    _configure_repo("ghact-user12")
    FakeConn = _fake_conn_router({
        "/contents/.github/workflows": (200, [
            {"name": "broken.yml", "type": "file"}, {"name": "ci.yml", "type": "file"},
        ]),
        "/workflows/broken.yml": (403, b"{}"),
        "/workflows/ci.yml": _content_response(_PINNED_WORKFLOW),
    })
    monkeypatch.setattr(github_actions_scan.http.client, "HTTPSConnection", FakeConn)
    findings = github_actions_scan.scan_findings("ghact-user12")  # must not raise
    assert findings == []  # ci.yml is fully pinned and scoped -- no findings expected


def test_non_yaml_files_in_workflows_dir_are_ignored(monkeypatch):
    _configure_repo("ghact-user13")
    FakeConn = _fake_conn_router({
        "/contents/.github/workflows": (200, [
            {"name": "README.md", "type": "file"}, {"name": "ci.yml", "type": "file"},
        ]),
        "/workflows/ci.yml": _content_response(_PINNED_WORKFLOW),
    })
    monkeypatch.setattr(github_actions_scan.http.client, "HTTPSConnection", FakeConn)
    findings = github_actions_scan.scan_findings("ghact-user13")  # must not try to fetch README.md
    assert findings == []


# ── route-level tests ───────────────────────────────────────────────

def test_run_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "ghact-route-user1")
    client.post("/security/api/settings/github-code-scanning",
                json={"repo": "acme/webapp", "token": "ghp_fake"})
    r = client.post("/security/api/assessments", json={"name": "GH Actions Route Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("ghact-route-user1", aid)
    FakeConn = _fake_conn_router({
        "/contents/.github/workflows": (200, [{"name": "ci.yml", "type": "file"}]),
        "/workflows/ci.yml": _content_response(_UNPINNED_WORKFLOW),
    })
    monkeypatch.setattr(github_actions_scan.http.client, "HTTPSConnection", FakeConn)
    r = client.post(f"/security/api/assessments/{aid}/github-actions-scan/run", json={})
    assert r.status_code == 200
    findings = r.get_json()["findings"]
    assert len(findings) >= 2  # at least the two unpinned actions


def test_run_route_400_when_not_configured(client):
    from tests.conftest import login
    login(client, "ghact-route-user2")
    r = client.post("/security/api/assessments", json={"name": "GH Actions Route No Config"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("ghact-route-user2", aid)
    r = client.post(f"/security/api/assessments/{aid}/github-actions-scan/run", json={})
    assert r.status_code == 400
