# -*- coding: utf-8 -*-
"""
orchestra_security/public_links.py — time-limited, no-login public
report links (v10).

WHAT THIS DOES: an assessment owner can mint a token-based link
(`GET /security/public/<token>`) to hand to someone WITHOUT a Security
Lab account (an executive, a client) so they can view one report for
one assessment, with an expiry date and a revoke button on the owner's
side. Only a SHA-256 hash of the token is stored, the raw token is
returned exactly once at creation time -- same convention as v7's API
tokens and v9's webhook signing secret.

**CRITICAL HONEST LIMITATION — READ THIS BEFORE RELYING ON THIS FOR AN
ACTUALLY-PUBLIC LINK, read api_tokens.py's identical caveat first**:
this route is checked by THIS BLUEPRINT's own code, which only runs
once Flask has already dispatched the request to one of this
blueprint's routes. Whether an unauthenticated request (no host
session cookie) ever reaches that point depends entirely on the HOST
application's own login gate (`guard()` in app.py), which is outside
this feature's file boundary and is not modified by this package. On
the current production deployment, an unauthenticated request to this
blueprint is redirected to `/login` before it ever reaches this
blueprint's code (verified empirically during v7 development — see
SECURITY_MODEL.md). That means, AS CURRENTLY DEPLOYED, a public link
is NOT actually reachable by someone without a host-app account and an
active session — the recipient would need to log in first, which
defeats the point of a "no account needed" share link. Making this
feature genuinely public requires the host application's own login
gate to exempt `/security/public/<token>` from its login requirement —
a decision for whoever operates app.py, not something this package can
or does change on its own. This feature is still implemented in full
(the token lifecycle, expiry, revocation, and the route itself all
work correctly and are tested end-to-end via Flask's test client,
which bypasses the host app's gate entirely since that gate lives in a
different file this test suite never loads) so it's ready to actually
be public the moment that host-side exemption exists.
"""

import hashlib
import secrets
import time

from . import storage
from .models import new_id

_INDEX_BUCKET = "_public_link_index"
_INDEX_COLLECTION = "links"

TOKEN_PREFIX = "pl_"
# (v19) "status" is deliberately the least-detailed of the three: a
# severity-count summary ONLY, no finding titles/categories/evidence at
# all -- see reporting.status_page_summary()'s own docstring for why
# this is a genuinely different (not just differently-formatted)
# report from "executive" (which DOES include verified-high-risk
# finding TITLES) and "technical" (full findings). Meant for handing a
# client a link they can look at in a browser without seeing anything
# specific enough to be sensitive.
VALID_REPORT_TYPES = ("executive", "technical", "status")
DEFAULT_EXPIRES_IN_DAYS = 7


class InvalidPublicLink(ValueError):
    pass


def _hash(raw_token):
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _user_links(user_id):
    return storage.Collection(user_id, "public_links")


def _index():
    return storage.Collection(_INDEX_BUCKET, _INDEX_COLLECTION)


def create_link(user_id, assessment_id, report_type="executive", expires_in_days=None):
    if report_type not in VALID_REPORT_TYPES:
        raise InvalidPublicLink(f"report_type must be one of {VALID_REPORT_TYPES}, got {report_type!r}")
    try:
        days = float(expires_in_days) if expires_in_days is not None else DEFAULT_EXPIRES_IN_DAYS
    except (TypeError, ValueError):
        raise InvalidPublicLink("expires_in_days must be a number")
    if days <= 0:
        raise InvalidPublicLink("expires_in_days must be positive")

    raw_token = TOKEN_PREFIX + secrets.token_urlsafe(24)
    token_hash = _hash(raw_token)
    link_id = new_id("plnk")
    now = time.time()
    record = {
        "id": link_id, "owner_user_id": user_id, "assessment_id": assessment_id,
        "report_type": report_type, "token_hash": token_hash,
        "created_at": now, "expires_at": now + days * 86400, "revoked": False,
    }
    _user_links(user_id).save(link_id, record)
    _index().save(token_hash, {"user_id": user_id, "link_id": link_id})
    out = dict(record)
    out["url_token"] = raw_token
    del out["token_hash"]
    return out


def list_links(user_id, assessment_id=None):
    """Metadata only -- never the raw token (not stored past creation)
    or its hash."""
    items = _user_links(user_id).list_all()
    if assessment_id:
        items = [l for l in items if l.get("assessment_id") == assessment_id]
    items.sort(key=lambda l: l.get("created_at", 0), reverse=True)
    for l in items:
        l.pop("token_hash", None)
    return items


def revoke_link(user_id, link_id):
    l = _user_links(user_id).load(link_id)
    if not l or l.get("owner_user_id") != user_id:
        return None
    l["revoked"] = True
    _user_links(user_id).save(link_id, l)
    if l.get("token_hash"):
        _index().delete(l["token_hash"])
    return l


def resolve_link(raw_token, now=None):
    """Returns the full link record (including owner_user_id and
    assessment_id) for a valid, unrevoked, unexpired token, or None.
    Never updates any "last viewed" timestamp -- a public link
    deliberately keeps no per-view access log beyond what the host's
    own web server access log might already record."""
    now = now if now is not None else time.time()
    if not raw_token or not raw_token.startswith(TOKEN_PREFIX):
        return None
    token_hash = _hash(raw_token)
    entry = _index().load(token_hash)
    if not entry:
        return None
    record = _user_links(entry["user_id"]).load(entry["link_id"])
    if not record or record.get("revoked"):
        return None
    if record.get("expires_at", 0) < now:
        return None
    return record
