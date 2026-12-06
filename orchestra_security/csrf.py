# -*- coding: utf-8 -*-
"""
orchestra_security/csrf.py — session-bound CSRF token for this feature's
own mutating routes (v2).

The host application (AI Orchestra) has no global CSRF framework —
confirmed by inspecting app.py before writing this feature (see
SECURITY_MODEL.md). v1 covered network-touching actions with a stronger,
parameter-bound approval hash (approvals.py), but left routes like
confirm-scope/transition/review/create-assessment relying only on
session auth, matching the rest of the app's baseline but not adding
anything extra. v2 closes that specific gap for THIS feature without
touching the host app or any other feature: a classic synchronizer-
token pattern, scoped to this blueprint only.

How it works: get_or_create_token() stores a random token in the user's
Flask session (signed, server-verified — not a plain cookie an attacker
page could read or guess) the first time it's needed, and returns it to
the page/JS. Every mutating route below is wrapped in @require_csrf,
which compares the X-CSRF-Token request header against the session
value using a constant-time comparison. A cross-site request forged
against this app can carry the victim's session cookie automatically
(that's what CSRF is), but cannot read the victim's session-stored
token to put it in a custom header — so the comparison fails and the
request is rejected with 403.

(v7) A request carrying a valid `Authorization: Bearer <token>` header
(a Security Lab API token, see api_tokens.py) is exempt from this
check entirely — CSRF relies on the browser automatically attaching
ambient credentials (the session cookie) to a forged cross-site
request; a bearer token is never attached automatically by a browser,
so a page an attacker controls cannot make an authenticated request
with it no matter how it tries. This mirrors how ordinary REST APIs
treat bearer-token auth as inherently CSRF-safe. See api_tokens.py's
module docstring for the honest caveat about whether a bearer-token-
only request even reaches this code on this deployment.
"""

import functools
import hmac
import secrets

from flask import jsonify, request, session

from . import api_tokens

SESSION_KEY = "security_lab_csrf_token"
HEADER_NAME = "X-CSRF-Token"


def get_or_create_token():
    token = session.get(SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[SESSION_KEY] = token
    return token


def _provided_token():
    header = request.headers.get(HEADER_NAME)
    if header:
        return header
    # multipart/form-data routes (evidence import) can't carry a JSON
    # body or a custom header from a plain HTML form the way fetch() can,
    # so also accept a csrf_token form field for those.
    if request.form and request.form.get("csrf_token"):
        return request.form.get("csrf_token")
    body = request.get_json(silent=True) or {}
    return body.get("csrf_token")


def valid_token(provided):
    expected = session.get(SESSION_KEY)
    if not expected or not provided:
        return False
    return hmac.compare_digest(str(expected), str(provided))


def _valid_bearer_token():
    """(v7) Returns True if the request carries a valid, active Security
    Lab API token — such a request is exempt from the CSRF check (see
    module docstring for why)."""
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return False
    raw_token = header[len("Bearer "):].strip()
    return api_tokens.authenticate(raw_token, caller_ip=request.remote_addr) is not None


def require_csrf(view_fn):
    @functools.wraps(view_fn)
    def wrapper(*args, **kwargs):
        if _valid_bearer_token():
            return view_fn(*args, **kwargs)
        if not valid_token(_provided_token()):
            return jsonify({"ok": False, "error": "missing or invalid CSRF token — reload the page"}), 403
        return view_fn(*args, **kwargs)
    return wrapper
