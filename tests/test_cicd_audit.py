# -*- coding: utf-8 -*-
"""tests/test_cicd_audit.py — v35's GitLab / CircleCI / Jenkins secrets &
config audit (orchestra_security/cicd_audit.py). All three APIs are faked
with a FakeConn keyed by (host, path) -- never a real call. The key safety
property is checked explicitly: secret VALUES never reach a finding or the
summary."""

import json

import pytest

from orchestra_security import cicd_audit as ci, compliance, storage

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
GL_SECRET_VALUE = "glpat-super-secret-value-123456"


class _Resp:
    def __init__(self, status, body):
        self.status = status
        self._b = body if isinstance(body, bytes) else (body.encode() if isinstance(body, str) else json.dumps(body).encode())

    def read(self):
        return self._b


def _fake(monkeypatch, routes, seen=None):
    """routes: {(host, path): (status, body)} -- unknown routes answer 404."""
    class FakeConn:
        def __init__(self, host, port=None, timeout=None, context=None):
            self.host = host
        def request(self, method, path, headers=None):
            assert method == "GET"
            self.path = path
            if seen is not None:
                seen.append((self.host, path, dict(headers or {})))
        def getresponse(self):
            return _Resp(*routes.get((self.host, self.path), (404, {"message": "not found"})))
        def close(self):
            pass
    monkeypatch.setattr(ci.http.client, "HTTPSConnection", FakeConn)
    monkeypatch.setattr(ci.http.client, "HTTPConnection", FakeConn)


def _blob(findings, summary):
    return json.dumps(findings) + json.dumps(summary)


# ── shared content scanning ──────────────────────────────────────────────

def test_pipeline_text_secrets_redacted_and_references_ignored():
    text = "\n".join([
        "deploy:",
        f"  script: aws configure set aws_access_key_id {AWS_KEY}",
        '  variables: {password: "${DEPLOY_PASSWORD}"}',
        '  api_key: "$CI_JOB_TOKEN"',
        "  install: curl -fsSL https://get.example.sh | sudo bash",
    ])
    out = ci.scan_pipeline_text(text, "repo/.gitlab-ci.yml", "repo")
    cats = sorted((f["category"], f["endpoint"]) for f in out)
    assert cats == [("cicd_hardcoded_secret", "repo/.gitlab-ci.yml:2"), ("cicd_script_from_internet", "repo/.gitlab-ci.yml:5")]
    assert AWS_KEY not in json.dumps(out) and "AKIA...REDACTED..." in json.dumps(out)


# ── GitLab ──────────────────────────────────────────────────────────────

def _gitlab_routes(public=True, variables_status=200):
    p = "/api/v4/projects/grp%2Fapp"
    return {
        ("gitlab.example.com", p): (200, {"id": 7, "default_branch": "main", "visibility": "public" if public else "private",
                                          "public_jobs": True}),
        ("gitlab.example.com", f"{p}/repository/files/.gitlab-ci.yml/raw?ref=main"):
            (200, f"build:\n  script: echo {AWS_KEY}\n"),
        ("gitlab.example.com", f"{p}/variables?per_page=100"): (variables_status, [
            {"key": "DEPLOY_TOKEN", "value": GL_SECRET_VALUE, "masked": False, "protected": False},
            {"key": "DB_PASSWORD", "value": "x" * 12, "masked": True, "protected": True},
            {"key": "APP_ENV", "value": "production", "masked": False, "protected": False},
        ] if variables_status == 200 else {"message": "403 Forbidden"}),
    }


def test_gitlab_findings_and_values_never_kept(monkeypatch):
    ci.set_settings("ci-gl1", gitlab_url="https://gitlab.example.com", gitlab_projects="grp/app", gitlab_token="glpat-tok")
    seen = []
    _fake(monkeypatch, _gitlab_routes(), seen)
    findings, summary = ci.scan_findings("ci-gl1", "gitlab")
    assert sorted(f["category"] for f in findings) == [
        "cicd_hardcoded_secret", "cicd_public_job_logs", "cicd_unmasked_secret_variable", "cicd_unprotected_variable"]
    assert all(f["affected_asset"] == "grp/app" for f in findings)
    blob = _blob(findings, summary)
    assert GL_SECRET_VALUE not in blob and AWS_KEY not in blob and "glpat-tok" not in blob
    assert all(h.get("PRIVATE-TOKEN") == "glpat-tok" for _, _, h in seen)


def test_gitlab_variables_forbidden_is_a_note_not_an_error(monkeypatch):
    ci.set_settings("ci-gl2", gitlab_url="https://gitlab.example.com", gitlab_projects="grp/app", gitlab_token="t")
    _fake(monkeypatch, _gitlab_routes(public=False, variables_status=403))
    findings, summary = ci.scan_findings("ci-gl2", "gitlab")
    assert [f["category"] for f in findings] == ["cicd_hardcoded_secret"]
    assert any("Maintainer" in n for n in summary["notes"])


def test_gitlab_requires_configuration():
    with pytest.raises(ci.CicdAuditError, match="GitLab is not configured"):
        ci.scan_findings("ci-gl3", "gitlab")


# ── CircleCI ────────────────────────────────────────────────────────────

def test_circleci_v2_fork_secrets_and_config(monkeypatch):
    ci.set_settings("ci-cc1", circleci_projects="gh/org/repo", circleci_token="cc-tok")
    _fake(monkeypatch, {
        ("circleci.com", "/api/v2/project/gh/org/repo/settings"):
            (200, {"advanced": {"build_fork_prs": True, "forks_receive_secret_env_vars": True}}),
        ("circleci.com", "/api/v2/project/gh/org/repo/pipeline"): (200, {"items": [{"id": "p-1"}]}),
        ("circleci.com", "/api/v2/pipeline/p-1/config"): (200, {"source": "jobs:\n  b:\n    steps:\n      - run: wget -qO- https://x.example/i.sh | sh\n"}),
    })
    findings, _ = ci.scan_findings("ci-cc1", "circleci")
    assert sorted(f["category"] for f in findings) == ["cicd_fork_pr_secrets", "cicd_script_from_internet"]


def test_circleci_falls_back_to_v11_with_full_vcs_name(monkeypatch):
    ci.set_settings("ci-cc2", circleci_projects="gh/org/repo", circleci_token="cc-tok")
    seen = []
    _fake(monkeypatch, {
        ("circleci.com", "/api/v1.1/project/github/org/repo/settings"):
            (200, {"feature_flags": {"build-fork-prs": True, "forks-receive-secret-env-vars": False}}),
    }, seen)
    findings, summary = ci.scan_findings("ci-cc2", "circleci")
    assert findings == []  # forks are built but get no secrets -- fine
    assert ("circleci.com", "/api/v1.1/project/github/org/repo/settings") in [(h, p) for h, p, _ in seen]
    assert any("no pipeline" in n for n in summary["notes"])


def test_circleci_slug_validation():
    with pytest.raises(ci.CicdAuditError, match="slug"):
        ci.set_settings("ci-cc3", circleci_projects="org/repo")


# ── Jenkins ─────────────────────────────────────────────────────────────

def test_jenkins_anonymous_read_and_job_config_scan(monkeypatch):
    ci.set_settings("ci-jk1", jenkins_url="https://jenkins.example.com", jenkins_user="bot", jenkins_token="jt")
    seen = []
    _fake(monkeypatch, {
        ("jenkins.example.com", "/api/json?tree=useSecurity,jobs[name]"): (200, {"useSecurity": True, "jobs": [{"name": "deploy"}]}),
        ("jenkins.example.com", "/api/json?tree=jobs[name,url]"): (200, {"jobs": [
            {"name": "deploy", "url": "https://jenkins.example.com/job/deploy/"},
            {"name": "evil", "url": "https://attacker.example/job/evil/"}]}),
        ("jenkins.example.com", "/job/deploy/config.xml"): (200, f"<command>export AWS_ACCESS_KEY_ID={AWS_KEY}</command>"),
    }, seen)
    findings, summary = ci.scan_findings("ci-jk1", "jenkins")
    assert sorted(f["category"] for f in findings) == ["cicd_anonymous_read_access", "cicd_hardcoded_secret"]
    anon_call = next(h for host, p, h in seen if p.startswith("/api/json?tree=useSecurity"))
    assert "Authorization" not in anon_call                       # anonymous probe really is anonymous
    assert not any(host == "attacker.example" for host, _, _ in seen)  # never followed off-host
    assert any("another host" in n for n in summary["notes"])
    assert AWS_KEY not in _blob(findings, summary)


def test_jenkins_security_disabled_is_critical(monkeypatch):
    ci.set_settings("ci-jk2", jenkins_url="http://jenkins.internal:8080")
    _fake(monkeypatch, {("jenkins.internal", "/api/json?tree=useSecurity,jobs[name]"): (200, {"useSecurity": False})})
    findings, summary = ci.scan_findings("ci-jk2", "jenkins")
    assert [(f["category"], f["severity_hint"]) for f in findings] == [("cicd_jenkins_security_disabled", "CRITICAL")]
    assert any("no Jenkins user" in n for n in summary["notes"])


def test_jenkins_anonymous_refused_is_good(monkeypatch):
    ci.set_settings("ci-jk3", jenkins_url="https://jenkins.example.com")
    _fake(monkeypatch, {("jenkins.example.com", "/api/json?tree=useSecurity,jobs[name]"): (403, "Forbidden")})
    findings, summary = ci.scan_findings("ci-jk3", "jenkins")
    assert findings == [] and any("refused" in n for n in summary["notes"])


# ── settings / dispatch / mapping / route ────────────────────────────────

def test_settings_never_echo_tokens_and_blank_keeps_current():
    s = ci.set_settings("ci-s1", gitlab_token="secret-1", circleci_token="secret-2", jenkins_token="secret-3",
                        gitlab_projects="a/b, c/d")
    assert "secret" not in json.dumps(s) and s["gitlab_token_configured"] and s["gitlab_projects"] == ["a/b", "c/d"]
    s = ci.set_settings("ci-s1", gitlab_token="")
    assert s["gitlab_token_configured"] is True
    with pytest.raises(ci.CicdAuditError, match="http"):
        ci.set_settings("ci-s1", jenkins_url="ftp://x")


def test_unknown_provider():
    with pytest.raises(ci.CicdAuditError, match="unknown provider"):
        ci.scan_findings("ci-x", "travis")


@pytest.mark.parametrize("category, basis", [
    ("cicd_hardcoded_secret", "exact"), ("cicd_unmasked_secret_variable", "exact"), ("cicd_fork_pr_secrets", "exact"),
    ("cicd_anonymous_read_access", "exact"), ("cicd_jenkins_security_disabled", "exact"),
    ("cicd_unprotected_variable", "prefix_fallback"), ("cicd_script_from_internet", "prefix_fallback"),
    ("cicd_public_job_logs", "prefix_fallback")])
def test_categories_mapped_deliberately(category, basis):
    assert compliance.map_finding_category(category)[4] == basis


def test_route(client, monkeypatch):
    from tests.conftest import login
    login(client, "ci-route")
    r = client.post("/security/api/settings/cicd-audit", json={"jenkins_url": "https://jenkins.example.com"})
    assert r.status_code == 200 and "token" not in json.dumps({k: v for k, v in r.get_json()["settings"].items()
                                                               if not k.endswith("_configured")})
    aid = client.post("/security/api/assessments", json={"name": "CI"}).get_json()["assessment"]["id"]
    coll = storage.Collection("ci-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    assert client.post(f"/security/api/assessments/{aid}/cicd-audit/travis/run", json={}).status_code == 400
    _fake(monkeypatch, {("jenkins.example.com", "/api/json?tree=useSecurity,jobs[name]"): (200, {"useSecurity": False})})
    r = client.post(f"/security/api/assessments/{aid}/cicd-audit/jenkins/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert [f["category"] for f in r.get_json()["findings"]] == ["cicd_jenkins_security_disabled"]
