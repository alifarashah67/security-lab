# -*- coding: utf-8 -*-
"""tests/test_github_org_security_scan.py — v28's live GitHub org/repo
security posture scan (orchestra_security/github_org_security_scan.py):
2FA-enforcement check (including the personal-account 404 skip),
branch protection, and secret scanning status. Reuses the SAME repo/
token settings as github_code_scanning.py. HTTP is always
monkeypatched via a FakeConn, never a real network call."""

import json

import pytest

from orchestra_security import github_code_scanning, github_org_security_scan, storage


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn_router(responses_by_path_suffix):
    """responses_by_path_suffix: {suffix: (status, body)} -- routes
    based on the FIRST matching suffix of the request path (checked in
    dict insertion order)."""
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, headers=None):
            self._path = path

        def getresponse(self):
            for suffix, (status, body) in responses_by_path_suffix.items():
                if self._path.endswith(suffix):
                    return _FakeResp(status, body)
            return _FakeResp(500, b'{"message":"unexpected path"}')

        def close(self):
            pass

    return FakeConn


def _set_creds(user_id, repo="my-org/my-repo", token="ghp_test"):
    github_code_scanning.set_settings(user_id, repo=repo, token=token)


def _mark_evidence_ready(user_id, aid):
    coll = storage.Collection(user_id, "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)


_REPO_DOC_FULLY_ENABLED = {
    "default_branch": "main",
    "security_and_analysis": {
        "secret_scanning": {"status": "enabled"},
        "secret_scanning_push_protection": {"status": "enabled"},
    },
}
_REPO_DOC_SECRET_SCANNING_DISABLED = {
    "default_branch": "main",
    "security_and_analysis": {"secret_scanning": {"status": "disabled"}},
}
_PROTECTION_DOC_WITH_REVIEWS = {"required_pull_request_reviews": {"required_approving_review_count": 1}}
_PROTECTION_DOC_NO_REVIEWS = {"required_status_checks": {"strict": True}}


# ── settings reuse ───────────────────────────────────────────────────

def test_no_credentials_raises():
    with pytest.raises(github_org_security_scan.GithubOrgSecurityScanError, match="no GitHub repo/token"):
        github_org_security_scan.scan_findings("ghorg-user1-nocreds")


def test_bad_repo_format_raises():
    """github_code_scanning.set_settings() already rejects a malformed
    repo string at write time (see test_github_code_scanning.py), so a
    bad value can never reach storage through the normal settings
    route -- this test instead writes one directly, bypassing that
    validation, to exercise scan_findings()'s own defense-in-depth
    "/" check on the value it reads back."""
    _set_creds("ghorg-user2")
    coll = storage.Collection("ghorg-user2", "settings")
    s = coll.load("github_code_scanning")
    s["repo"] = "not-a-valid-repo"
    coll.save("github_code_scanning", s)
    with pytest.raises(github_org_security_scan.GithubOrgSecurityScanError, match="owner/name"):
        github_org_security_scan.scan_findings("ghorg-user2")


# ── 2FA check ────────────────────────────────────────────────────────

def test_2fa_not_enforced_flagged(monkeypatch):
    _set_creds("ghorg-user3")
    monkeypatch.setattr(github_org_security_scan.http.client, "HTTPSConnection", _fake_conn_router({
        "/orgs/my-org": (200, {"two_factor_requirement_enabled": False}),
        "/my-org/my-repo": (200, _REPO_DOC_FULLY_ENABLED),
        "/protection": (404, b""),
    }))
    findings = github_org_security_scan.scan_findings("ghorg-user3")
    categories = {f["category"] for f in findings}
    assert "github_org_2fa_not_enforced" in categories


def test_2fa_enforced_no_finding(monkeypatch):
    _set_creds("ghorg-user4")
    monkeypatch.setattr(github_org_security_scan.http.client, "HTTPSConnection", _fake_conn_router({
        "/orgs/my-org": (200, {"two_factor_requirement_enabled": True}),
        "/my-org/my-repo": (200, _REPO_DOC_FULLY_ENABLED),
        "/protection": (200, _PROTECTION_DOC_WITH_REVIEWS),
    }))
    findings = github_org_security_scan.scan_findings("ghorg-user4")
    categories = {f["category"] for f in findings}
    assert "github_org_2fa_not_enforced" not in categories


def test_personal_account_2fa_check_skipped_not_errored(monkeypatch):
    """GET /orgs/{owner} 404s for a personal account -- must not raise,
    must just skip that one check."""
    _set_creds("ghorg-user5")
    monkeypatch.setattr(github_org_security_scan.http.client, "HTTPSConnection", _fake_conn_router({
        "/orgs/my-org": (404, b""),
        "/my-org/my-repo": (200, _REPO_DOC_FULLY_ENABLED),
        "/protection": (200, _PROTECTION_DOC_WITH_REVIEWS),
    }))
    findings = github_org_security_scan.scan_findings("ghorg-user5")  # must not raise
    assert all(f["category"] != "github_org_2fa_not_enforced" for f in findings)


# ── branch protection ────────────────────────────────────────────────

def test_no_branch_protection_flagged(monkeypatch):
    _set_creds("ghorg-user6")
    monkeypatch.setattr(github_org_security_scan.http.client, "HTTPSConnection", _fake_conn_router({
        "/orgs/my-org": (404, b""),
        "/my-org/my-repo": (200, _REPO_DOC_FULLY_ENABLED),
        "/protection": (404, b""),
    }))
    findings = github_org_security_scan.scan_findings("ghorg-user6")
    categories = {f["category"] for f in findings}
    assert "github_branch_protection_disabled" in categories


def test_branch_protection_without_pr_review_flagged(monkeypatch):
    _set_creds("ghorg-user7")
    monkeypatch.setattr(github_org_security_scan.http.client, "HTTPSConnection", _fake_conn_router({
        "/orgs/my-org": (404, b""),
        "/my-org/my-repo": (200, _REPO_DOC_FULLY_ENABLED),
        "/protection": (200, _PROTECTION_DOC_NO_REVIEWS),
    }))
    findings = github_org_security_scan.scan_findings("ghorg-user7")
    categories = {f["category"] for f in findings}
    assert "github_branch_protection_weak" in categories


# ── secret scanning ──────────────────────────────────────────────────

def test_secret_scanning_disabled_flagged(monkeypatch):
    _set_creds("ghorg-user8")
    monkeypatch.setattr(github_org_security_scan.http.client, "HTTPSConnection", _fake_conn_router({
        "/orgs/my-org": (404, b""),
        "/my-org/my-repo": (200, _REPO_DOC_SECRET_SCANNING_DISABLED),
        "/protection": (200, _PROTECTION_DOC_WITH_REVIEWS),
    }))
    findings = github_org_security_scan.scan_findings("ghorg-user8")
    categories = {f["category"] for f in findings}
    assert "github_secret_scanning_disabled" in categories


def test_fully_secure_repo_produces_no_findings(monkeypatch):
    _set_creds("ghorg-user9")
    monkeypatch.setattr(github_org_security_scan.http.client, "HTTPSConnection", _fake_conn_router({
        "/orgs/my-org": (200, {"two_factor_requirement_enabled": True}),
        "/my-org/my-repo": (200, _REPO_DOC_FULLY_ENABLED),
        "/protection": (200, _PROTECTION_DOC_WITH_REVIEWS),
    }))
    findings = github_org_security_scan.scan_findings("ghorg-user9")
    assert findings == []


def test_repo_read_failure_raises(monkeypatch):
    _set_creds("ghorg-user10")
    monkeypatch.setattr(github_org_security_scan.http.client, "HTTPSConnection", _fake_conn_router({
        "/orgs/my-org": (404, b""),
        "/my-org/my-repo": (403, b'{"message":"forbidden"}'),
    }))
    with pytest.raises(github_org_security_scan.GithubOrgSecurityScanError, match="HTTP 403"):
        github_org_security_scan.scan_findings("ghorg-user10")


# ── route-level tests ───────────────────────────────────────────────────

def test_run_route_surfaces_credential_error(client):
    from tests.conftest import login
    login(client, "ghorg-route-user1")
    r = client.post("/security/api/assessments", json={"name": "GitHub Org Route Creds Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("ghorg-route-user1", aid)
    r = client.post(f"/security/api/assessments/{aid}/github-org-security-scan/run", json={})
    assert r.status_code == 400


def test_run_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "ghorg-route-user2")
    _set_creds("ghorg-route-user2")
    r = client.post("/security/api/assessments", json={"name": "GitHub Org Route Findings Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("ghorg-route-user2", aid)
    monkeypatch.setattr(github_org_security_scan.http.client, "HTTPSConnection", _fake_conn_router({
        "/orgs/my-org": (200, {"two_factor_requirement_enabled": False}),
        "/my-org/my-repo": (200, _REPO_DOC_FULLY_ENABLED),
        "/protection": (200, _PROTECTION_DOC_WITH_REVIEWS),
    }))
    r = client.post(f"/security/api/assessments/{aid}/github-org-security-scan/run", json={})
    assert r.status_code == 200
    findings = r.get_json()["findings"]
    assert any(f["category"] == "github_org_2fa_not_enforced" for f in findings)
