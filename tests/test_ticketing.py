# -*- coding: utf-8 -*-
"""tests/test_ticketing.py — v8's per-finding ticket creation
(orchestra_security/ticketing.py, findings.attach_ticket(), and the
settings/ticket-creation routes).

The actual outbound HTTP calls (_github_create_issue/_jira_create_issue)
are monkeypatched at the module level in every test that exercises
create_ticket_for_finding() -- this suite never makes a real network
call to GitHub or Jira, matching this codebase's existing convention of
never hitting real third-party services in tests (see notifications.py's
tests, which never POST to a real webhook receiver either)."""

import pytest

from orchestra_security import findings as findings_mod, storage, ticketing


def _make_assessment(user_id, aid, name="Ticket Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


def _add_finding(user_id, aid, title="Some finding", severity="HIGH"):
    return findings_mod.create_finding(
        user_id, aid, title=title, category="http_misconfiguration", severity=severity,
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason text",
        remediation_recommendation="fix it",
    )


# ── config get/set ───────────────────────────────────────────────────

def test_get_config_default_not_configured():
    cfg = ticketing.get_config("tix-user1")
    assert cfg["configured"] is False
    assert cfg["provider"] == ""


def test_set_config_github_never_echoes_token_back():
    ticketing.set_config("tix-user2", "github", github_repo="me/repo", github_token="secret-token-value")
    cfg = ticketing.get_config("tix-user2")
    assert cfg["configured"] is True
    assert cfg["provider"] == "github"
    assert cfg["github_repo"] == "me/repo"
    assert "github_token" not in cfg
    assert "secret-token-value" not in str(cfg)


def test_set_config_jira_never_echoes_api_token_back():
    ticketing.set_config("tix-user3", "jira", jira_base_url="https://x.atlassian.net",
                          jira_project_key="SEC", jira_email="a@b.com", jira_api_token="secret-jira-token")
    cfg = ticketing.get_config("tix-user3")
    assert cfg["provider"] == "jira"
    assert cfg["jira_project_key"] == "SEC"
    assert "jira_api_token" not in cfg
    assert "secret-jira-token" not in str(cfg)


def test_set_config_rejects_unknown_provider():
    with pytest.raises(ticketing.TicketingError):
        ticketing.set_config("tix-user4", "bitbucket")


def test_set_config_empty_provider_disables():
    ticketing.set_config("tix-user5", "github", github_repo="me/repo", github_token="t")
    ticketing.set_config("tix-user5", "")
    cfg = ticketing.get_config("tix-user5")
    assert cfg["configured"] is False


# ── build_ticket_content() (pure function) ──────────────────────────

def test_build_ticket_content_includes_key_fields():
    finding = {
        "id": "fnd_1", "title": "SQL Injection", "category": "sqli", "severity": "CRITICAL",
        "affected_asset": "10.0.0.5", "endpoint": "10.0.0.5:443",
        "deterministic_reasoning": "found via scan", "remediation_recommendation": "sanitize input",
    }
    assessment = {"id": "asm_1", "name": "Prod Review"}
    title, body = ticketing.build_ticket_content(finding, assessment)
    assert "CRITICAL" in title
    assert "SQL Injection" in title
    assert "Prod Review" in body
    assert "10.0.0.5" in body
    assert "sanitize input" in body


# ── create_ticket_for_finding() ──────────────────────────────────────

def test_create_ticket_raises_not_configured_when_no_provider():
    finding = _add_finding("tix-user6", "a1")
    assessment = _make_assessment("tix-user6", "a1")
    with pytest.raises(ticketing.NotConfigured):
        ticketing.create_ticket_for_finding("tix-user6", finding, assessment)


def test_create_ticket_github_success(monkeypatch):
    ticketing.set_config("tix-user7", "github", github_repo="me/repo", github_token="t")
    finding = _add_finding("tix-user7", "a1")
    assessment = _make_assessment("tix-user7", "a1")

    def fake_github(repo, token, title, body):
        assert repo == "me/repo"
        assert token == "t"
        return {"id": "42", "url": "https://github.com/me/repo/issues/42"}

    monkeypatch.setattr(ticketing, "_github_create_issue", fake_github)
    result = ticketing.create_ticket_for_finding("tix-user7", finding, assessment)
    assert result["provider"] == "github"
    assert result["id"] == "42"
    assert result["url"] == "https://github.com/me/repo/issues/42"


def test_create_ticket_jira_success(monkeypatch):
    ticketing.set_config("tix-user8", "jira", jira_base_url="https://x.atlassian.net",
                          jira_project_key="SEC", jira_email="a@b.com", jira_api_token="t")
    finding = _add_finding("tix-user8", "a1")
    assessment = _make_assessment("tix-user8", "a1")

    def fake_jira(base_url, project_key, email, api_token, title, body):
        assert project_key == "SEC"
        return {"id": "SEC-7", "url": "https://x.atlassian.net/browse/SEC-7"}

    monkeypatch.setattr(ticketing, "_jira_create_issue", fake_jira)
    result = ticketing.create_ticket_for_finding("tix-user8", finding, assessment)
    assert result["provider"] == "jira"
    assert result["id"] == "SEC-7"


def test_create_ticket_propagates_ticketing_error(monkeypatch):
    ticketing.set_config("tix-user9", "github", github_repo="me/repo", github_token="t")
    finding = _add_finding("tix-user9", "a1")
    assessment = _make_assessment("tix-user9", "a1")

    def fake_github_fail(repo, token, title, body):
        raise ticketing.TicketingError("GitHub API returned HTTP 401: b'bad creds'")

    monkeypatch.setattr(ticketing, "_github_create_issue", fake_github_fail)
    with pytest.raises(ticketing.TicketingError):
        ticketing.create_ticket_for_finding("tix-user9", finding, assessment)


# ── _github_create_issue / _jira_create_issue argument validation ──

def test_github_create_issue_requires_repo_and_token():
    with pytest.raises(ticketing.NotConfigured):
        ticketing._github_create_issue("", "", "title", "body")


def test_jira_create_issue_requires_all_fields():
    with pytest.raises(ticketing.NotConfigured):
        ticketing._jira_create_issue("", "SEC", "a@b.com", "t", "title", "body")


def test_jira_create_issue_rejects_invalid_base_url():
    with pytest.raises(ticketing.TicketingError):
        ticketing._jira_create_issue("not-a-url", "SEC", "a@b.com", "t", "title", "body")


# ── findings.attach_ticket() ─────────────────────────────────────────

def test_attach_ticket_sets_fields_and_nothing_else():
    finding = _add_finding("tix-user10", "a1")
    _make_assessment("tix-user10", "a1")
    updated = findings_mod.attach_ticket("tix-user10", finding["id"], provider="github",
                                          ticket_id="9", ticket_url="https://github.com/x/y/issues/9")
    assert updated["ticket_provider"] == "github"
    assert updated["ticket_id"] == "9"
    assert updated["ticket_url"] == "https://github.com/x/y/issues/9"
    # must never touch status/severity
    assert updated["status"] == finding["status"]
    assert updated["severity"] == finding["severity"]


def test_attach_ticket_raises_for_unknown_finding():
    with pytest.raises(KeyError):
        findings_mod.attach_ticket("tix-user11", "does-not-exist", provider="github",
                                    ticket_id="1", ticket_url="https://x")


# ── route-level tests ─────────────────────────────────────────────────

def test_ticketing_settings_route_round_trip(client):
    from tests.conftest import login
    login(client, "route-tix-user1")
    r = client.get("/security/api/settings/ticketing")
    assert r.status_code == 200
    assert r.get_json()["config"]["configured"] is False

    r = client.post("/security/api/settings/ticketing",
                     json={"provider": "github", "github_repo": "me/repo", "github_token": "secret"})
    assert r.status_code == 200
    body = r.get_json()["config"]
    assert body["configured"] is True
    assert "github_token" not in body


def test_ticketing_settings_route_rejects_bad_provider(client):
    from tests.conftest import login
    login(client, "route-tix-user2")
    r = client.post("/security/api/settings/ticketing", json={"provider": "trello"})
    assert r.status_code == 400


def test_create_ticket_route_409_when_not_configured(client):
    from tests.conftest import login
    login(client, "route-tix-user3")
    r = client.post("/security/api/assessments", json={"name": "Route Ticket Test"})
    aid = r.get_json()["assessment"]["id"]
    finding = _add_finding("route-tix-user3", aid)

    r = client.post(f"/security/api/findings/{finding['id']}/ticket", json={})
    assert r.status_code == 409


def test_create_ticket_route_success(client, monkeypatch):
    from tests.conftest import login
    login(client, "route-tix-user4")
    client.post("/security/api/settings/ticketing",
                json={"provider": "github", "github_repo": "me/repo", "github_token": "t"})

    r = client.post("/security/api/assessments", json={"name": "Route Ticket Test 2"})
    aid = r.get_json()["assessment"]["id"]
    finding = _add_finding("route-tix-user4", aid)

    def fake_github(repo, token, title, body):
        return {"id": "5", "url": "https://github.com/me/repo/issues/5"}

    monkeypatch.setattr(ticketing, "_github_create_issue", fake_github)

    r = client.post(f"/security/api/findings/{finding['id']}/ticket", json={})
    assert r.status_code == 200
    body = r.get_json()
    assert body["ticket"]["id"] == "5"
    assert body["finding"]["ticket_url"] == "https://github.com/me/repo/issues/5"


def test_create_ticket_route_404_for_unknown_finding(client):
    from tests.conftest import login
    login(client, "route-tix-user5")
    r = client.post("/security/api/findings/does-not-exist/ticket", json={})
    assert r.status_code == 404


# ── Linear (v29) ─────────────────────────────────────────────────────
#
# Linear's own convention (see _linear_graphql()'s docstring): a
# single GraphQL endpoint for both queries and mutations, and the raw
# API key in the Authorization header with NO Bearer/Basic prefix --
# deliberate, not a bug. Tests below assert this exact shape via a
# FakeConn that inspects the request the module actually sent.

class _FakeLinearResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    def read(self):
        import json as _json
        return _json.dumps(self._body).encode("utf-8")


def _fake_linear_conn(response_body, capture=None, status=200):
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            if capture is not None:
                capture["method"] = method
                capture["path"] = path
                capture["headers"] = headers
                capture["body"] = body

        def getresponse(self):
            return _FakeLinearResp(status, response_body)

        def close(self):
            pass

    return FakeConn


def test_set_config_linear_never_echoes_api_key_back():
    ticketing.set_config("tix-user-lin1", "linear", linear_api_key="secret-key", linear_team_id="team-abc")
    cfg = ticketing.get_config("tix-user-lin1")
    assert cfg["configured"] is True
    assert cfg["provider"] == "linear"
    assert cfg["linear_team_id"] == "team-abc"
    assert "linear_api_key" not in cfg
    assert "secret-key" not in str(cfg)


def test_linear_graphql_sends_raw_api_key_no_prefix(monkeypatch):
    capture = {}
    monkeypatch.setattr(
        ticketing.http.client, "HTTPSConnection",
        _fake_linear_conn({"data": {"ping": True}}, capture=capture),
    )
    ticketing._linear_graphql("raw-key-value", "query { ping }", {})
    assert capture["headers"]["Authorization"] == "raw-key-value"
    assert "Bearer" not in capture["headers"]["Authorization"]
    assert "Basic" not in capture["headers"]["Authorization"]
    assert capture["path"] == "/graphql"


def test_linear_graphql_raises_on_errors_field(monkeypatch):
    monkeypatch.setattr(
        ticketing.http.client, "HTTPSConnection",
        _fake_linear_conn({"errors": [{"message": "bad team id"}]}),
    )
    with pytest.raises(ticketing.TicketingError, match="bad team id"):
        ticketing._linear_graphql("k", "mutation {}", {})


def test_linear_create_issue_requires_team_id():
    with pytest.raises(ticketing.NotConfigured):
        ticketing._linear_create_issue("k", "", "title", "body")


def test_linear_create_issue_success(monkeypatch):
    monkeypatch.setattr(
        ticketing.http.client, "HTTPSConnection",
        _fake_linear_conn({"data": {"issueCreate": {
            "success": True, "issue": {"identifier": "SEC-9", "url": "https://linear.app/x/issue/SEC-9"},
        }}}),
    )
    result = ticketing._linear_create_issue("k", "team-abc", "title", "body")
    assert result == {"id": "SEC-9", "url": "https://linear.app/x/issue/SEC-9"}


def test_linear_create_issue_raises_when_not_success(monkeypatch):
    monkeypatch.setattr(
        ticketing.http.client, "HTTPSConnection",
        _fake_linear_conn({"data": {"issueCreate": {"success": False, "issue": None}}}),
    )
    with pytest.raises(ticketing.TicketingError, match="did not succeed"):
        ticketing._linear_create_issue("k", "team-abc", "title", "body")


def test_linear_get_issue_reads_completed_state_type(monkeypatch):
    monkeypatch.setattr(
        ticketing.http.client, "HTTPSConnection",
        _fake_linear_conn({"data": {"issue": {"state": {"name": "Done", "type": "completed"}}}}),
    )
    status = ticketing._linear_get_issue("k", "SEC-9")
    assert status == {"status": "Done", "resolved": True}


def test_linear_get_issue_not_resolved_for_started_state(monkeypatch):
    monkeypatch.setattr(
        ticketing.http.client, "HTTPSConnection",
        _fake_linear_conn({"data": {"issue": {"state": {"name": "In Progress", "type": "started"}}}}),
    )
    status = ticketing._linear_get_issue("k", "SEC-9")
    assert status["resolved"] is False


def test_create_ticket_for_finding_linear_success(monkeypatch):
    ticketing.set_config("tix-user-lin2", "linear", linear_api_key="k", linear_team_id="team-abc")
    finding = _add_finding("tix-user-lin2", "a1")
    assessment = _make_assessment("tix-user-lin2", "a1")

    def fake_linear(api_key, team_id, title, body):
        assert team_id == "team-abc"
        return {"id": "SEC-3", "url": "https://linear.app/x/issue/SEC-3"}

    monkeypatch.setattr(ticketing, "_linear_create_issue", fake_linear)
    result = ticketing.create_ticket_for_finding("tix-user-lin2", finding, assessment)
    assert result["provider"] == "linear"
    assert result["id"] == "SEC-3"


def test_get_ticket_status_linear_dispatch(monkeypatch):
    ticketing.set_config("tix-user-lin3", "linear", linear_api_key="k", linear_team_id="team-abc")
    finding = {"ticket_provider": "linear", "ticket_id": "SEC-3"}

    def fake_get(api_key, issue_identifier):
        assert issue_identifier == "SEC-3"
        return {"status": "Done", "resolved": True}

    monkeypatch.setattr(ticketing, "_linear_get_issue", fake_get)
    result = ticketing.get_ticket_status("tix-user-lin3", finding)
    assert result["resolved"] is True


def test_ticketing_settings_route_linear_round_trip(client):
    from tests.conftest import login
    login(client, "route-tix-user-lin1")
    r = client.post("/security/api/settings/ticketing",
                     json={"provider": "linear", "linear_api_key": "secret", "linear_team_id": "team-xyz"})
    assert r.status_code == 200
    body = r.get_json()["config"]
    assert body["provider"] == "linear"
    assert body["linear_team_id"] == "team-xyz"
    assert "linear_api_key" not in body
