# -*- coding: utf-8 -*-
"""
orchestra_security/shares.py — per-assessment team sharing (v9).

HONEST FRAMING (read permissions.py's module docstring first): this
codebase remains a single-owner-per-user_id storage model. Sharing
does NOT merge two users' data or create a real multi-tenant account
system. Instead, an assessment owner can grant ANOTHER user_id a
narrow, per-assessment, "viewer" (read-only) or "reviewer" (read +
review/retest) grant. That grant is only ever usable through the
dedicated `/security/api/shared/<owner_user_id>/<assessment_id>/...`
routes in security_lab.py -- every one of this feature's PRE-EXISTING
routes (`/security/api/assessments/...`) is completely unmodified and
unaffected by sharing: an assessment owner's own routes still only
ever see their own data, exactly as in every version before v9, and a
person who has been granted access to one assessment can never list,
browse, or otherwise discover any of the owner's OTHER assessments --
only the one they were explicitly granted.

A "reviewer" grant lets the shared user call review_finding/retest
against the OWNER's findings for that one assessment -- the write
lands in the owner's own storage (same as if the owner did it
themselves), but the finding's status_history entry and the audit log
record ALWAYS record the actual shared user's own user_id as the
actor (`actor_user_id=<shared user>`), never silently attributed to
the owner, so it stays honestly traceable who did what even though
the data physically lives under the owner's account. See
security_lab.py's `review_shared_finding`/`retest_shared_finding`
routes.

A "viewer" grant is read-only and cannot mutate anything.

Never grants "admin" -- sharing can only hand out "viewer" or
"reviewer", the two narrower roles from permissions.py; ADMIN remains
exclusively the real account owner's own session, same as v7's API
token role model.

Implementation mirrors v7's api_tokens.py global-index pattern: each
grant is stored twice -- once under the OWNER's own storage (so the
owner can list/manage grants on their own assessments), and once in a
fixed pseudo-user index bucket keyed by (assessment_id, shared_with_user_id)
so a lookup by the SHARED user (who doesn't know a priori which
owner(s) have shared with them) is O(1) rather than a scan across
every other user's storage (which isn't even possible -- storage is
sharded per user_id with no such cross-user query).
"""

import time

from . import permissions, storage

_INDEX_BUCKET = "_shares_index"
_INDEX_COLLECTION = "grants"

SHAREABLE_ROLES = (permissions.VIEWER, permissions.REVIEWER)


class InvalidShare(ValueError):
    pass


def _key(assessment_id, shared_with_user_id):
    return f"{assessment_id}::{shared_with_user_id}"


def _owner_shares(owner_user_id):
    return storage.Collection(owner_user_id, "shares")


def _index():
    return storage.Collection(_INDEX_BUCKET, _INDEX_COLLECTION)


def create_share(owner_user_id, assessment_id, shared_with_user_id, role):
    shared_with_user_id = (shared_with_user_id or "").strip()
    if not shared_with_user_id:
        raise InvalidShare("shared_with_user_id is required")
    if shared_with_user_id == owner_user_id:
        raise InvalidShare("cannot share an assessment with its own owner")
    if role not in SHAREABLE_ROLES:
        raise InvalidShare(f"role must be one of {SHAREABLE_ROLES}, got {role!r}")

    record = {
        "assessment_id": assessment_id,
        "owner_user_id": owner_user_id,
        "shared_with_user_id": shared_with_user_id,
        "role": role,
        "created_at": time.time(),
    }
    key = _key(assessment_id, shared_with_user_id)
    _owner_shares(owner_user_id).save(key, record)
    _index().save(key, record)
    return record


def list_shares(owner_user_id, assessment_id):
    """Every grant the owner has issued for this one assessment --
    used only by the owner's own share-management view."""
    items = _owner_shares(owner_user_id).list_all()
    return [s for s in items if s.get("assessment_id") == assessment_id]


def revoke_share(owner_user_id, assessment_id, shared_with_user_id):
    key = _key(assessment_id, shared_with_user_id)
    _owner_shares(owner_user_id).delete(key)
    _index().delete(key)


def get_grant(owner_user_id, assessment_id, shared_with_user_id):
    """O(1) lookup used by every /shared/... route to check whether
    `shared_with_user_id` currently has access to
    (owner_user_id, assessment_id), and at what role. Returns None if
    no such grant exists OR if the index entry's owner_user_id doesn't
    match the owner_user_id given (defense in depth against a stale or
    mismatched index entry being trusted)."""
    key = _key(assessment_id, shared_with_user_id)
    record = _index().load(key)
    if not record or record.get("owner_user_id") != owner_user_id:
        return None
    return record


def list_shared_with_me(user_id):
    """Every grant issued TO this user_id, across every owner who has
    shared something with them -- the only place this module does a
    scan rather than an O(1) key lookup, and only over the fixed-size
    global index, not over any owner's private data."""
    items = _index().list_all()
    items = [s for s in items if s.get("shared_with_user_id") == user_id]
    items.sort(key=lambda s: s.get("created_at", 0), reverse=True)
    return items
