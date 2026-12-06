# -*- coding: utf-8 -*-
"""tests/test_oauth_login.py — v26's real OAuth2 sign-in (Google/
GitHub) as an additional entry point into the existing session-based
identity mechanism (orchestra_security/oauth_login.py):
configured-provider detection via env vars, authorize-URL construction,
the token-exchange + userinfo pipeline (monkeypatched HTTP, never a
real network call), per-provider identity resolution, and the
state-CSRF-protected /start -> /callback route flow."""

import json

import pytest

from orchestra_security import oauth_login


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn(responses_by_host):
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            self._path = path
            self._headers = headers or {}

        def getresponse(self):
            status, body = responses_by_host[self._host]
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


def _set_google_env(monkeypatch):
    monkeypatch.setenv("SECURITY_LAB_OAUTH_GOOGLE_CLIENT_ID", "gid1")
    monkeypatch.setenv("SECURITY_LAB_OAUTH_GOOGLE_CLIENT_SECRET", "gsecret1")


def _set_github_env(monkeypatch):
    monkeypatch.setenv("SECURITY_LAB_OAUTH_GITHUB_CLIENT_ID", "ghid1")
    monkeypatch.setenv("SECURITY_LAB_OAUTH_GITHUB_CLIENT_SECRET", "ghsecret1")


# ── configured_providers() ──────────────────────────────────────────

def test_no_providers_configured_by_default(monkeypatch):
    monkeypatch.delenv("SECURITY_LAB_OAUTH_GOOGLE_CLIENT_ID", raising=False)
    monkeypatch.delenv("SECURITY_LAB_OAUTH_GOOGLE_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("SECURITY_LAB_OAUTH_GITHUB_CLIENT_ID", raising=False)
    monkeypatch.delenv("SECURITY_LAB_OAUTH_GITHUB_CLIENT_SECRET", raising=False)
    assert oauth_login.configured_providers() == []


def test_provider_configured_only_when_both_vars_set(monkeypatch):
    monkeypatch.setenv("SECURITY_LAB_OAUTH_GOOGLE_CLIENT_ID", "gid1")
    monkeypatch.delenv("SECURITY_LAB_OAUTH_GOOGLE_CLIENT_SECRET", raising=False)
    assert "google" not in oauth_login.configured_providers()

    monkeypatch.setenv("SECURITY_LAB_OAUTH_GOOGLE_CLIENT_SECRET", "gsecret1")
    assert "google" in oauth_login.configured_providers()


def test_both_providers_configured(monkeypatch):
    _set_google_env(monkeypatch)
    _set_github_env(monkeypatch)
    assert set(oauth_login.configured_providers()) == {"google", "github"}


# ── authorize URL ────────────────────────────────────────────────────

def test_build_authorize_url_includes_state_and_client_id(monkeypatch):
    _set_google_env(monkeypatch)
    url = oauth_login.build_authorize_url("google", "https://example.com/cb", "state123")
    assert "client_id=gid1" in url
    assert "state=state123" in url
    assert url.startswith("https://accounts.google.com/o/oauth2/v2/auth?")


def test_build_authorize_url_rejects_unconfigured_provider():
    with pytest.raises(oauth_login.OAuthLoginError, match="not configured"):
        oauth_login.build_authorize_url("google", "https://example.com/cb", "state123")


def test_build_authorize_url_rejects_unknown_provider(monkeypatch):
    _set_google_env(monkeypatch)
    with pytest.raises(oauth_login.OAuthLoginError, match="unknown OAuth provider"):
        oauth_login.build_authorize_url("facebook", "https://example.com/cb", "state123")


def test_new_state_is_random_and_url_safe():
    s1 = oauth_login.new_state()
    s2 = oauth_login.new_state()
    assert s1 != s2
    assert len(s1) > 20


# ── token exchange + userinfo (monkeypatched HTTP) ──────────────────

def test_complete_login_google(monkeypatch):
    _set_google_env(monkeypatch)
    FakeConn = _fake_conn({
        "oauth2.googleapis.com": (200, {"access_token": "fake-google-token"}),
        "www.googleapis.com": (200, {"email": "alice@example.com", "id": "1234"}),
    })
    monkeypatch.setattr(oauth_login.http.client, "HTTPSConnection", FakeConn)
    user_id = oauth_login.complete_login("google", "authcode1", "https://example.com/cb")
    assert user_id == "google:alice@example.com"


def test_complete_login_github(monkeypatch):
    _set_github_env(monkeypatch)
    FakeConn = _fake_conn({
        "github.com": (200, {"access_token": "fake-github-token"}),
        "api.github.com": (200, {"login": "alice-gh", "id": 5678}),
    })
    monkeypatch.setattr(oauth_login.http.client, "HTTPSConnection", FakeConn)
    user_id = oauth_login.complete_login("github", "authcode2", "https://example.com/cb")
    assert user_id == "github:alice-gh"


def test_complete_login_raises_on_token_exchange_failure(monkeypatch):
    _set_google_env(monkeypatch)
    FakeConn = _fake_conn({"oauth2.googleapis.com": (401, {"error": "invalid_grant"})})
    monkeypatch.setattr(oauth_login.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(oauth_login.OAuthLoginError, match="HTTP 401"):
        oauth_login.complete_login("google", "badcode", "https://example.com/cb")


def test_complete_login_raises_when_userinfo_has_no_identity(monkeypatch):
    _set_google_env(monkeypatch)
    FakeConn = _fake_conn({
        "oauth2.googleapis.com": (200, {"access_token": "tok"}),
        "www.googleapis.com": (200, {}),  # no email, no id
    })
    monkeypatch.setattr(oauth_login.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(oauth_login.OAuthLoginError, match="no usable identity field"):
        oauth_login.complete_login("google", "authcode1", "https://example.com/cb")


def test_github_userinfo_request_includes_user_agent(monkeypatch):
    _set_github_env(monkeypatch)
    captured = {}

    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            if self._host == "api.github.com":
                captured["headers"] = headers

        def getresponse(self):
            if self._host == "github.com":
                return _FakeResp(200, {"access_token": "tok"})
            return _FakeResp(200, {"login": "alice-gh"})

        def close(self):
            pass

    monkeypatch.setattr(oauth_login.http.client, "HTTPSConnection", FakeConn)
    oauth_login.complete_login("github", "code", "https://example.com/cb")
    assert "User-Agent" in captured["headers"]


# ── route-level tests ───────────────────────────────────────────────────

def test_providers_route_empty_by_default(client, monkeypatch):
    monkeypatch.delenv("SECURITY_LAB_OAUTH_GOOGLE_CLIENT_ID", raising=False)
    monkeypatch.delenv("SECURITY_LAB_OAUTH_GITHUB_CLIENT_ID", raising=False)
    r = client.get("/security/api/auth/oauth/providers")
    assert r.status_code == 200
    assert r.get_json()["providers"] == []


def test_start_route_redirects_to_authorize_url(client, monkeypatch):
    _set_google_env(monkeypatch)
    r = client.get("/security/api/auth/oauth/google/start", follow_redirects=False)
    assert r.status_code == 302
    assert "accounts.google.com" in r.headers["Location"]


def test_start_route_errors_for_unconfigured_provider(client, monkeypatch):
    monkeypatch.delenv("SECURITY_LAB_OAUTH_GOOGLE_CLIENT_ID", raising=False)
    monkeypatch.delenv("SECURITY_LAB_OAUTH_GOOGLE_CLIENT_SECRET", raising=False)
    r = client.get("/security/api/auth/oauth/google/start")
    assert r.status_code == 400


def test_callback_rejects_state_mismatch(client, monkeypatch):
    _set_google_env(monkeypatch)
    client.get("/security/api/auth/oauth/google/start", follow_redirects=False)
    r = client.get("/security/api/auth/oauth/google/callback?code=abc&state=WRONG_STATE")
    assert r.status_code == 400
    assert "state mismatch" in r.get_json()["error"].lower()


def test_callback_rejects_idp_error_param(client, monkeypatch):
    _set_google_env(monkeypatch)
    r = client.get("/security/api/auth/oauth/google/callback?error=access_denied")
    assert r.status_code == 400


def test_callback_full_flow_sets_session(client, monkeypatch):
    _set_google_env(monkeypatch)
    start_resp = client.get("/security/api/auth/oauth/google/start", follow_redirects=False)
    location = start_resp.headers["Location"]
    import urllib.parse
    state = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)["state"][0]

    FakeConn = _fake_conn({
        "oauth2.googleapis.com": (200, {"access_token": "fake-token"}),
        "www.googleapis.com": (200, {"email": "bob@example.com"}),
    })
    monkeypatch.setattr(oauth_login.http.client, "HTTPSConnection", FakeConn)

    r = client.get(f"/security/api/auth/oauth/google/callback?code=goodcode&state={state}", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["Location"] == "/security"

    with client.session_transaction() as sess:
        assert sess["user"] == "google:bob@example.com"
