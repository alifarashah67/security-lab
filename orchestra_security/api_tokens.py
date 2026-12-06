# -*- coding: utf-8 -*-
"""
orchestra_security/api_tokens.py — API key / token-based access for
external automation (v7).

WHAT THIS DOES: a user who is already logged into the dashboard can
mint a long-lived bearer token, then hand it to an external script
(a cron job, a Cowork scheduled task, a CI pipeline) so that script can
call this blueprint's own routes with `Authorization: Bearer <token>`
instead of needing this user's session cookie and this blueprint's own
CSRF token on every call. Only a salted SHA-256 hash of the token is
ever stored -- the raw token is returned exactly once, at creation
time, the same convention as GitHub/GitLab personal access tokens.
A global lookup index (`storage.Collection(_INDEX_BUCKET, "tokens")`)
maps token_hash -> owning user_id, so authenticate() can resolve a
token to a user without knowing the user_id up front; each user's own
`api_tokens` collection separately holds the metadata (name, created_at,
last_used_at, active) for listing/revocation in their own dashboard.

**HONEST LIMITATION — READ THIS BEFORE RELYING ON IT FOR "NO SESSION
NEEDED" AUTOMATION**: this token is checked by THIS BLUEPRINT's own
code (see `current_user_id()` / `csrf.require_csrf` in security_lab.py),
which only runs once Flask has already dispatched the request to one of
this blueprint's routes. Whether an unauthenticated request (no host
session cookie) ever reaches that point depends entirely on the HOST
application's own login gate (`guard()` in app.py), which is outside
this feature's file boundary and is not modified by this package. On
the current production deployment, an unauthenticated request to
`/security/api/defaults` is redirected to `/login` before it ever
reaches this blueprint's code (verified empirically during v7
development — see SECURITY_MODEL.md). That means, AS CURRENTLY
DEPLOYED, a bearer token alone does not grant truly cookie-free access;
a calling script still needs some valid session cookie for the host
app, and the token's real, honest benefit today is skipping the
separate CSRF-token round trip (a bearer header is not automatically
attached by a browser the way a cookie is, so it is not CSRF-able, and
`csrf.require_csrf` accepts a valid bearer token as an alternative to
the X-CSRF-Token header). If genuinely cookie-free external automation
is required, the host application's own login gate would need a
corresponding exemption -- a decision for whoever operates app.py, not
something this package can or does change on its own.
"""

import hashlib
import ipaddress
import secrets
import time

from . import permissions, storage
from .models import new_id

# A fixed pseudo-user bucket used only to index token_hash -> owner,
# so authenticate() can resolve identity without an a-priori user_id.
# Never holds anything but this lookup table -- no assessments,
# findings, or other user data live under this bucket.
_INDEX_BUCKET = "_api_token_index"
_INDEX_COLLECTION = "tokens"

TOKEN_PREFIX = "sl_"


def _hash(raw_token):
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _user_tokens(user_id):
    return storage.Collection(user_id, "api_tokens")


def _index():
    return storage.Collection(_INDEX_BUCKET, _INDEX_COLLECTION)


class InvalidIPAllowlist(ValueError):
    pass


def _normalize_ip_allowlist(entries):
    """(v8) Validates and normalizes a list of IPv4/IPv6 addresses or
    CIDR ranges. Raises InvalidIPAllowlist with a clear message on any
    unparseable entry rather than silently dropping it -- a typo in a
    restriction should be loud, not quietly permissive. An empty or
    None input means "no restriction" and is preserved as such."""
    if not entries:
        return []
    normalized = []
    for entry in entries:
        entry = str(entry).strip()
        if not entry:
            continue
        try:
            if "/" in entry:
                normalized.append(str(ipaddress.ip_network(entry, strict=False)))
            else:
                normalized.append(str(ipaddress.ip_address(entry)))
        except ValueError:
            raise InvalidIPAllowlist(f"{entry!r} is not a valid IP address or CIDR range")
    return normalized


def ip_allowed(record, caller_ip):
    """True if `record` has no ip_allowlist configured (unrestricted,
    the default), or if `caller_ip` matches one of its entries exactly
    or falls within one of its CIDR ranges. An unparseable/missing
    caller_ip with a NON-empty allowlist fails closed (denied) --
    a restriction that can't be verified must not be treated as
    satisfied."""
    allowlist = record.get("ip_allowlist") or []
    if not allowlist:
        return True
    if not caller_ip:
        return False
    try:
        addr = ipaddress.ip_address(caller_ip)
    except ValueError:
        return False
    for entry in allowlist:
        try:
            network_or_addr = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if addr in network_or_addr:
            return True
    return False


def create_token(user_id, name, role=permissions.ADMIN, ip_allowlist=None, expires_in_days=None, kind="standard"):
    """Returns the metadata dict INCLUDING the raw token, exactly once.
    Callers (the route) must return this to the requester immediately
    and never persist the raw value anywhere -- only its hash is
    stored, here and in the index. `role` (v7) scopes what this
    specific token can do -- see permissions.py; defaults to "admin"
    (equivalent to pre-v7 behavior) if not specified, or if an
    unrecognized value is passed. `ip_allowlist` (v8) is an optional
    list of IPv4/IPv6 addresses or CIDR ranges -- if non-empty, only
    requests whose source IP matches an entry will authenticate with
    this token; empty/omitted means unrestricted (pre-v8 behavior).
    Raises InvalidIPAllowlist for an unparseable entry. `expires_in_days`
    (v15) is optional -- None/omitted means no expiry at all, byte-for-
    byte the same as every token minted before v15; a positive number
    sets `expires_at` and an expired token stops authenticating (see
    _resolve_active_record()) without ever needing to be explicitly
    revoked, though it still shows up in list_tokens() until someone
    does. `kind` (v15) is a purely cosmetic label ("standard" or
    "auditor") so the dashboard can group tokens by their intended use;
    it has no effect on authentication or authorization -- a token's
    actual behavior is entirely governed by `role`/`ip_allowlist`/
    `expires_at`, never by `kind`."""
    if not permissions.is_valid_role(role):
        role = permissions.ADMIN
    normalized_allowlist = _normalize_ip_allowlist(ip_allowlist)
    expires_at = 0.0
    if expires_in_days is not None:
        try:
            expires_in_days = float(expires_in_days)
        except (TypeError, ValueError):
            raise InvalidIPAllowlist("expires_in_days must be a number")  # reuse: both are "bad token creation param"
        if expires_in_days <= 0:
            raise InvalidIPAllowlist("expires_in_days must be positive")
        expires_at = time.time() + expires_in_days * 86400
    raw_token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    token_hash = _hash(raw_token)
    token_id = new_id("tok")
    record = {
        "id": token_id, "owner_user_id": user_id, "name": (name or "").strip() or "unnamed token",
        "role": role, "ip_allowlist": normalized_allowlist, "token_hash": token_hash,
        "created_at": time.time(), "last_used_at": 0.0, "active": True,
        "expires_at": expires_at, "kind": kind if kind in ("standard", "auditor") else "standard",
    }
    _user_tokens(user_id).save(token_id, record)
    _index().save(token_hash, {"user_id": user_id, "token_id": token_id})
    out = dict(record)
    out["token"] = raw_token
    del out["token_hash"]
    return out


DEFAULT_AUDITOR_EXPIRES_IN_DAYS = 14


def create_auditor_token(user_id, name, expires_in_days=DEFAULT_AUDITOR_EXPIRES_IN_DAYS, ip_allowlist=None):
    """(v15) Convenience wrapper: mints a viewer-role token with a
    mandatory expiry (defaults to 14 days), tagged kind="auditor" for
    the dashboard's dedicated "External auditor access" panel -- for
    handing a time-limited, read-only credential to someone outside the
    organization (an external auditor, a client) without needing to
    create them a real account. Functionally this is exactly a v7 API
    token with role="viewer" and an expiry; nothing here is a separate
    storage model or a new authentication path -- it authenticates,
    lists, and revokes through the exact same functions as every other
    token. See the HONEST LIMITATION in this module's docstring: as
    currently deployed, this bearer token still requires the recipient
    to have SOME valid host-app session cookie, since the host's own
    login gate runs before this blueprint's code ever sees the
    request -- see SECURITY_MODEL.md."""
    if expires_in_days is None or expires_in_days <= 0:
        expires_in_days = DEFAULT_AUDITOR_EXPIRES_IN_DAYS
    return create_token(user_id, name, role=permissions.VIEWER, ip_allowlist=ip_allowlist,
                         expires_in_days=expires_in_days, kind="auditor")


def list_tokens(user_id):
    """Metadata only -- never the raw token (which isn't stored at all
    past creation) and never the hash (no reason to expose it)."""
    items = [t for t in _user_tokens(user_id).list_all() if t.get("owner_user_id") == user_id]
    items.sort(key=lambda t: t.get("created_at", 0), reverse=True)
    for t in items:
        t.pop("token_hash", None)
    return items


def revoke_token(user_id, token_id):
    t = _user_tokens(user_id).load(token_id)
    if not t or t.get("owner_user_id") != user_id:
        return None
    t["active"] = False
    _user_tokens(user_id).save(token_id, t)
    # Also drop it from the global index so authenticate() stops
    # matching it immediately, rather than relying solely on the
    # per-user `active` flag (defense in depth: even a stale/duplicated
    # index entry can't resurrect a revoked token).
    if t.get("token_hash"):
        _index().delete(t["token_hash"])
    return t


def authenticate(raw_token, caller_ip=None):
    """Returns the owning user_id for a valid, active token whose
    (v8) ip_allowlist -- if any -- permits `caller_ip`, or None.
    Updates last_used_at on success (best-effort; a failure to record
    this never blocks authentication itself). `caller_ip` is optional
    for backward compatibility with callers that don't have it (e.g.
    unit tests exercising a token with no ip_allowlist configured) --
    a token WITH a configured allowlist will correctly reject a call
    that omits caller_ip, since ip_allowed() fails closed on a missing
    IP against a non-empty allowlist."""
    record = _resolve_active_record(raw_token)
    if not record or not ip_allowed(record, caller_ip):
        return None
    record["last_used_at"] = time.time()
    _user_tokens(record["owner_user_id"]).save(record["id"], record)
    return record["owner_user_id"]


def get_role(raw_token, caller_ip=None):
    """(v7, IP-checked since v8) Returns the role a valid, active,
    IP-permitted token was minted with, or None otherwise. Does NOT
    update last_used_at -- callers that also call authenticate() on
    the same request already record usage once; this is a read-only
    lookup so checking a route's required role never double-writes."""
    record = _resolve_active_record(raw_token)
    if not record or not ip_allowed(record, caller_ip):
        return None
    return record.get("role")


def get_active_record(raw_token):
    """(v8) Returns the full active token record regardless of its
    ip_allowlist -- deliberately NOT IP-checked, unlike authenticate()/
    get_role(), because the admission-control before_request hook in
    security_lab.py needs to distinguish "no such active token" (fall
    through silently to existing checks) from "token is fine but this
    IP isn't on its allowlist" (reject explicitly with a clear 403)
    rather than collapsing both into one case. Does NOT update
    last_used_at."""
    return _resolve_active_record(raw_token)


def _resolve_active_record(raw_token, now=None):
    if not raw_token or not raw_token.startswith(TOKEN_PREFIX):
        return None
    token_hash = _hash(raw_token)
    entry = _index().load(token_hash)
    if not entry:
        return None
    user_id = entry.get("user_id")
    token_id = entry.get("token_id")
    record = _user_tokens(user_id).load(token_id)
    if not record or not record.get("active"):
        return None
    expires_at = record.get("expires_at") or 0.0
    if expires_at and (now if now is not None else time.time()) > expires_at:
        # (v15) An expired token is treated exactly like an inactive
        # one -- it still shows up in list_tokens() (with its
        # expires_at visible) until someone explicitly revokes it, but
        # it can never authenticate again. No auto-revoke write here on
        # the read path -- this stays a pure lookup, same reasoning as
        # get_role()/get_active_record() never writing last_used_at.
        return None
    return record
