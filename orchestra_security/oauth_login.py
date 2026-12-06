# -*- coding: utf-8 -*-
"""
orchestra_security/oauth_login.py — v26's real OAuth2 sign-in (Google
and GitHub) as an ADDITIONAL entry point into this feature's EXISTING
session-based identity mechanism (`session["user"]`, read by
security_lab.py's `current_user_id()` exactly like every other login
path already), for teams who want to sign in with an existing Google/
GitHub account rather than typing a username directly.

**The one-time app.py step this needs, and why**: every route in this
package lives under the same `/security/...` prefix the host app's own
login guard (`app.py`'s `guard()` before_request) already protects —
see DEPLOYMENT.md's original "one-time app.py mount" note. That's
exactly right for every OTHER route in this blueprint, which all assume
a session ALREADY exists. But a login flow is, definitionally, for a
visitor who does NOT have a session yet — if the host's guard blocks an
unauthenticated GET to `/security/api/auth/oauth/google/start` before
it ever reaches this blueprint, that visitor can never start the OAuth
flow. This is the SAME honest limitation v18's inbound webhooks already
documented ("this deployment's host app may redirect the incoming
request to /login before it ever reaches these routes") — applied to a
login route instead of a webhook receiver. DEPLOYMENT.md documents the
one concrete fix: add `/security/api/auth/oauth/` to this deployment's
login-guard exemption list.

**What "SSO integration" means here, precisely — read this before
calling this a replacement for the host app's own authentication**:
this module authenticates a visitor against Google's or GitHub's OWN
OAuth2 identity, then maps that verified identity to a LOCAL user_id
this feature already understands (`"{provider}:{email_or_login}"`, see
`_resolve_user_id()`), and the ROUTE (not this module — this module has
no Flask dependency) sets `session["user"]` to it — structurally
identical to whatever the host app's own `/login` route already does,
just sourced from a third-party IdP token exchange instead of a
password form. It does NOT add a new authorization system, does NOT
change what any `@require_role(...)` check means — a session
established via OAuth is, from every other route's perspective,
indistinguishable from one established any other way.

**Identity mapping is per-provider, not unified across providers**: a
person who signs in via Google AND, separately, via GitHub gets TWO
DIFFERENT local user_ids (`google:alice@example.com` and
`github:alice-gh`) — and therefore two completely separate, unconnected
workspaces in this feature's per-user-bucket storage model (see
`storage.py`). This module does not attempt account linking across
providers. An operator who wants one person to have one workspace
regardless of sign-in method needs to pick exactly one OAuth provider
(or the host app's own original login) and stick with it for that
person.

**CSRF protection for the OAuth flow ITSELF**: the standard OAuth2
`state` parameter (a random, single-use, session-bound token) is
generated at `/start`, stored in the pre-login session, and verified at
`/callback` (constant-time comparison, `secrets.compare_digest`) before
any token exchange happens — the industry-standard mitigation for
OAuth's own cross-site request forgery risk, independent of and prior
to this codebase's own `csrf.py` (which only protects already-
authenticated POST/PUT/DELETE routes, not a pre-login GET redirect
flow).

**Client secrets are deployment-wide, read from environment
variables** (`SECURITY_LAB_OAUTH_GOOGLE_CLIENT_ID`/`_CLIENT_SECRET`,
`SECURITY_LAB_OAUTH_GITHUB_CLIENT_ID`/`_CLIENT_SECRET`) — NOT per-user
settings, since there is by definition no authenticated user yet when
this flow runs. Same "environment variable for a deployment-wide,
pre-login secret" convention `notifications.py`'s
`SECURITY_LAB_WEBHOOK_URL` fallback already established. A provider
with no client ID/secret configured is simply unavailable (the "Sign in
with X" button doesn't appear) rather than erroring.

**Every actual HTTP call uses only stdlib `http.client`/`urllib`** — no
OAuth/OIDC client library dependency, same posture as every other
hand-rolled auth flow in this codebase (`api_tokens.py`'s own bearer
tokens).
"""

import http.client
import json
import os
import secrets
import urllib.parse

_PROVIDERS = {
    "google": {
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_host": "oauth2.googleapis.com",
        "token_path": "/token",
        "userinfo_host": "www.googleapis.com",
        "userinfo_path": "/oauth2/v2/userinfo",
        "scope": "openid email profile",
        "client_id_env": "SECURITY_LAB_OAUTH_GOOGLE_CLIENT_ID",
        "client_secret_env": "SECURITY_LAB_OAUTH_GOOGLE_CLIENT_SECRET",
    },
    "github": {
        "authorize_url": "https://github.com/login/oauth/authorize",
        "token_host": "github.com",
        "token_path": "/login/oauth/access_token",
        "userinfo_host": "api.github.com",
        "userinfo_path": "/user",
        "scope": "read:user user:email",
        "client_id_env": "SECURITY_LAB_OAUTH_GITHUB_CLIENT_ID",
        "client_secret_env": "SECURITY_LAB_OAUTH_GITHUB_CLIENT_SECRET",
    },
}

_REQUEST_TIMEOUT_S = 20


class OAuthLoginError(Exception):
    pass


def configured_providers():
    """Which providers have BOTH env vars set -- used by the UI to only
    show a "Sign in with X" button for providers an operator has
    actually configured."""
    return [name for name, cfg in _PROVIDERS.items()
            if os.environ.get(cfg["client_id_env"]) and os.environ.get(cfg["client_secret_env"])]


def _provider_config(provider):
    if provider not in _PROVIDERS:
        raise OAuthLoginError(f"unknown OAuth provider {provider!r} -- only {sorted(_PROVIDERS)} are supported")
    cfg = _PROVIDERS[provider]
    client_id = os.environ.get(cfg["client_id_env"], "").strip()
    client_secret = os.environ.get(cfg["client_secret_env"], "").strip()
    if not client_id or not client_secret:
        raise OAuthLoginError(
            f"OAuth provider {provider!r} is not configured on this deployment -- set "
            f"{cfg['client_id_env']}/{cfg['client_secret_env']}"
        )
    return cfg, client_id, client_secret


def new_state():
    return secrets.token_urlsafe(32)


def build_authorize_url(provider, redirect_uri, state):
    cfg, client_id, _secret = _provider_config(provider)
    params = {
        "client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code",
        "scope": cfg["scope"], "state": state,
    }
    if provider == "google":
        params["access_type"] = "online"
        params["prompt"] = "select_account"
    return f"{cfg['authorize_url']}?{urllib.parse.urlencode(params)}"


def _token_exchange(provider, code, redirect_uri):
    cfg, client_id, client_secret = _provider_config(provider)
    body = urllib.parse.urlencode({
        "client_id": client_id, "client_secret": client_secret, "code": code,
        "redirect_uri": redirect_uri, "grant_type": "authorization_code",
    }).encode("ascii")
    conn = http.client.HTTPSConnection(cfg["token_host"], timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", cfg["token_path"], body=body, headers={
            "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json",
        })
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise OAuthLoginError(f"could not reach {cfg['token_host']}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise OAuthLoginError(f"{provider} token exchange returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise OAuthLoginError(f"unexpected non-JSON response from {provider} token exchange: {raw[:200]!r}")
    token = parsed.get("access_token")
    if not token:
        raise OAuthLoginError(f"{provider} token exchange response had no access_token: {parsed}")
    return token


def _fetch_userinfo(provider, access_token):
    cfg = _PROVIDERS[provider]
    conn = http.client.HTTPSConnection(cfg["userinfo_host"], timeout=_REQUEST_TIMEOUT_S)
    headers = {"Authorization": f"Bearer {access_token}", "Accept": "application/json"}
    if provider == "github":
        headers["User-Agent"] = "orchestra-security-lab-oauth-login"  # GitHub's API requires one
    try:
        conn.request("GET", cfg["userinfo_path"], headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise OAuthLoginError(f"could not reach {cfg['userinfo_host']}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise OAuthLoginError(f"{provider} userinfo request returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise OAuthLoginError(f"unexpected non-JSON response from {provider} userinfo: {e}")


def _resolve_user_id(provider, userinfo):
    if provider == "google":
        identifier = (userinfo.get("email") or userinfo.get("id") or "").strip()
    elif provider == "github":
        identifier = str(userinfo.get("login") or "").strip()
    else:
        identifier = ""
    if not identifier:
        raise OAuthLoginError(f"{provider} userinfo response had no usable identity field: {userinfo}")
    return f"{provider}:{identifier}"


def complete_login(provider, code, redirect_uri):
    """Runs the full code -> token -> userinfo -> local user_id
    pipeline. Returns the resolved local user_id string (to be assigned
    to session["user"] by the caller -- this module has no Flask
    dependency itself, keeping it independently testable, same
    "plain-data in, plain-data out" separation reporting.py's own
    module docstring already establishes for a different module)."""
    access_token = _token_exchange(provider, code, redirect_uri)
    userinfo = _fetch_userinfo(provider, access_token)
    return _resolve_user_id(provider, userinfo)
