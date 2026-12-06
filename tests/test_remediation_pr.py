# -*- coding: utf-8 -*-
"""tests/test_remediation_pr.py — v22's automated remediation
suggestion PR (orchestra_security/remediation_pr.py): the four-call
GitHub sequence (read base ref -> create branch -> create file ->
open PR), and its route. Same convention as test_github_code_scanning.py
and test_aws_scan.py: every outbound call is monkeypatched via a
FakeConn that routes by path, never a real network call."""

import json

import pytest

from orchestra_security import (
    findings as findings_mod, github_code_scanning, remediation_pr, storage,
)


def _finding(id_="fnd_1", **overrides):
    base = {
        "id": id_, "title": "Missing security headers", "severity": "MEDIUM",
        "category": "missing_security_headers", "affected_asset": "example.com",
        "status": "OBSERVED", "deterministic_reasoning": "HTTP response lacked CSP header.",
        "remediation_recommendation": "Add a Content-Security-Policy header.",
        "severity_is_provisional": True,
    }
    base.update(overrides)
    return base


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn_by_method_path(responses):
    """responses: list of (status, body) consumed in call order,
    regardless of path -- matches the fixed 4-call sequence
    open_remediation_pr always issues."""
    calls = []

    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            calls.append({"method": method, "path": path, "body": body, "headers": headers})

        def getresponse(self):
            status, body = responses[len(calls) - 1]
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn, calls


def _configure(user_id, repo="acme/webapp", token="ghp_tok"):
    github_code_scanning.set_settings(user_id, repo=repo, token=token)


# ── render_markdown() / naming helpers ────────────────────────────────

def test_branch_and_file_naming_are_deterministic_per_finding():
    assert remediation_pr.branch_name_for("fnd_abc") == "seclab-fix/fnd_abc"
    assert remediation_pr.file_path_for("fnd_abc") == "security-remediation/fnd_abc.md"


def test_render_markdown_includes_key_fields():
    md = remediation_pr.render_markdown(_finding())
    assert "Missing security headers" in md
    assert "MEDIUM" in md
    assert "missing_security_headers" in md
    assert "Add a Content-Security-Policy header." in md
    assert "has not made\nany code change" in md or "has not made" in md


# ── open_remediation_pr() — success path ──────────────────────────────

def test_open_remediation_pr_success(monkeypatch):
    _configure("rem-user1")
    FakeConn, calls = _fake_conn_by_method_path([
        (200, {"object": {"sha": "base-sha-123"}}),                          # (1) get base ref
        (201, {"ref": "refs/heads/seclab-fix/fnd_1"}),                       # (2) create branch
        (201, {"content": {"sha": "file-sha"}}),                             # (3) create file
        (201, {"number": 42, "html_url": "https://github.com/acme/webapp/pull/42"}),  # (4) open PR
    ])
    monkeypatch.setattr(remediation_pr.http.client, "HTTPSConnection", FakeConn)

    result = remediation_pr.open_remediation_pr("rem-user1", _finding())
    assert result["pr_number"] == 42
    assert result["pr_url"] == "https://github.com/acme/webapp/pull/42"
    assert result["branch"] == "seclab-fix/fnd_1"
    assert result["file_path"] == "security-remediation/fnd_1.md"

    assert calls[0]["method"] == "GET"
    assert calls[0]["path"] == "/repos/acme/webapp/git/ref/heads/main"
    assert calls[1]["method"] == "POST"
    assert calls[1]["path"] == "/repos/acme/webapp/git/refs"
    sent_ref_body = json.loads(calls[1]["body"])
    assert sent_ref_body["ref"] == "refs/heads/seclab-fix/fnd_1"
    assert sent_ref_body["sha"] == "base-sha-123"
    assert calls[2]["method"] == "PUT"
    assert calls[2]["path"] == "/repos/acme/webapp/contents/security-remediation/fnd_1.md"
    assert calls[3]["method"] == "POST"
    assert calls[3]["path"] == "/repos/acme/webapp/pulls"
    pr_body = json.loads(calls[3]["body"])
    assert pr_body["head"] == "seclab-fix/fnd_1"
    assert pr_body["base"] == "main"


def test_open_remediation_pr_uses_custom_base_branch(monkeypatch):
    _configure("rem-user2")
    FakeConn, calls = _fake_conn_by_method_path([
        (200, {"object": {"sha": "sha"}}),
        (201, {}), (201, {}), (201, {"number": 1, "html_url": "https://x"}),
    ])
    monkeypatch.setattr(remediation_pr.http.client, "HTTPSConnection", FakeConn)
    remediation_pr.open_remediation_pr("rem-user2", _finding(), base_branch="develop")
    assert calls[0]["path"] == "/repos/acme/webapp/git/ref/heads/develop"
    pr_body = json.loads(calls[3]["body"])
    assert pr_body["base"] == "develop"


# ── failure paths -- each step's failure is surfaced distinctly ───────

def test_requires_repo_configured():
    with pytest.raises(remediation_pr.RemediationPRError, match="repository"):
        remediation_pr.open_remediation_pr("rem-user3", _finding())


def test_requires_token_configured():
    github_code_scanning.set_settings("rem-user4", repo="acme/webapp")
    with pytest.raises(remediation_pr.RemediationPRError, match="token"):
        remediation_pr.open_remediation_pr("rem-user4", _finding())


def test_fails_when_base_ref_not_found(monkeypatch):
    _configure("rem-user5")
    FakeConn, calls = _fake_conn_by_method_path([(404, {"message": "Not Found"})])
    monkeypatch.setattr(remediation_pr.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(remediation_pr.RemediationPRError, match="base branch"):
        remediation_pr.open_remediation_pr("rem-user5", _finding())


def test_fails_when_branch_already_exists(monkeypatch):
    _configure("rem-user6")
    FakeConn, calls = _fake_conn_by_method_path([
        (200, {"object": {"sha": "sha"}}),
        (422, {"message": "Reference already exists"}),
    ])
    monkeypatch.setattr(remediation_pr.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(remediation_pr.RemediationPRError, match="create branch"):
        remediation_pr.open_remediation_pr("rem-user6", _finding())


def test_fails_when_file_write_fails(monkeypatch):
    _configure("rem-user7")
    FakeConn, calls = _fake_conn_by_method_path([
        (200, {"object": {"sha": "sha"}}),
        (201, {}),
        (403, {"message": "Resource not accessible"}),
    ])
    monkeypatch.setattr(remediation_pr.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(remediation_pr.RemediationPRError, match="writing"):
        remediation_pr.open_remediation_pr("rem-user7", _finding())


def test_fails_when_pr_creation_fails(monkeypatch):
    _configure("rem-user8")
    FakeConn, calls = _fake_conn_by_method_path([
        (200, {"object": {"sha": "sha"}}),
        (201, {}), (201, {}),
        (422, {"message": "A pull request already exists"}),
    ])
    monkeypatch.setattr(remediation_pr.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(remediation_pr.RemediationPRError, match="pull request"):
        remediation_pr.open_remediation_pr("rem-user8", _finding())


def test_fails_on_unreachable(monkeypatch):
    _configure("rem-user9")

    class BoomConn:
        def __init__(self, *a, **k):
            pass

        def request(self, *a, **k):
            raise OSError("no route to host")

        def close(self):
            pass

    monkeypatch.setattr(remediation_pr.http.client, "HTTPSConnection", BoomConn)
    with pytest.raises(remediation_pr.RemediationPRError, match="could not reach"):
        remediation_pr.open_remediation_pr("rem-user9", _finding())


# ── route-level tests ──────────────────────────────────────────────────

def test_route_success(client, monkeypatch):
    from tests.conftest import login
    login(client, "rem-route-user1")
    client.post("/security/api/settings/github-code-scanning",
                json={"repo": "acme/webapp", "token": "ghp_x"})
    r = client.post("/security/api/assessments", json={"name": "Remediation PR Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = findings_mod.create_finding(
        "rem-route-user1", aid, title="Missing CSP header", category="missing_security_headers",
        severity="MEDIUM", affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )

    FakeConn, calls = _fake_conn_by_method_path([
        (200, {"object": {"sha": "sha"}}),
        (201, {}), (201, {}),
        (201, {"number": 7, "html_url": "https://github.com/acme/webapp/pull/7"}),
    ])
    monkeypatch.setattr(remediation_pr.http.client, "HTTPSConnection", FakeConn)

    r = client.post(f"/security/api/assessments/{aid}/findings/{f['id']}/remediation-pr", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    pr = r.get_json()["pr"]
    assert pr["pr_number"] == 7
    assert pr["branch"] == f"seclab-fix/{f['id']}"


def test_route_fails_without_settings(client):
    from tests.conftest import login
    login(client, "rem-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Remediation PR Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    f = findings_mod.create_finding(
        "rem-route-user2", aid, title="f", category="missing_security_headers", severity="MEDIUM",
        affected_asset="a", endpoint="a", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    r = client.post(f"/security/api/assessments/{aid}/findings/{f['id']}/remediation-pr", json={})
    assert r.status_code == 400


def test_route_404_for_finding_from_another_assessment(client):
    from tests.conftest import login
    login(client, "rem-route-user3")
    client.post("/security/api/settings/github-code-scanning",
                json={"repo": "acme/webapp", "token": "ghp_x"})
    r1 = client.post("/security/api/assessments", json={"name": "Assessment A"})
    aid_a = r1.get_json()["assessment"]["id"]
    r2 = client.post("/security/api/assessments", json={"name": "Assessment B"})
    aid_b = r2.get_json()["assessment"]["id"]
    finding_b = findings_mod.create_finding(
        "rem-route-user3", aid_b, title="f", category="missing_security_headers", severity="MEDIUM",
        affected_asset="a", endpoint="a", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    r = client.post(f"/security/api/assessments/{aid_a}/findings/{finding_b['id']}/remediation-pr", json={})
    assert r.status_code == 404
