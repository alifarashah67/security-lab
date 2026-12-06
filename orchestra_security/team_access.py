# -*- coding: utf-8 -*-
"""
orchestra_security/team_access.py — real, whole-workspace team access
(v22), extending v9's `shares.py` from per-assessment grants to
per-WORKSPACE grants.

READ shares.py's own module docstring first for the baseline honesty
framing this module inherits in full: this codebase remains a
single-owner-per-user_id storage model. A workspace grant does NOT
merge two users' data or create a real multi-tenant account system.
What v22 adds is BREADTH, not a new trust boundary: v9's `shares.py`
already lets an owner grant a second real, independently-logged-in
user_id ("viewer" read-only or "reviewer" read+review/retest) access
to ONE assessment; this module lets an owner grant that same second
real user_id the SAME two roles across THEIR ENTIRE WORKSPACE (every
assessment they own, including ones created after the grant), instead
of having to mint a new per-assessment share every time. This is the
"team sharing (v9) grants are per-assessment, not per-organization"
limitation SECURITY_MODEL.md has flagged since v9 -- v22 gives the
owner the option of a broader grant, without removing or changing the
narrower per-assessment option, which still works exactly as before.

**How this plugs into the existing sharing routes rather than
duplicating them**: `security_lab.py`'s `_require_share_grant()` helper
(used by every `/security/api/shared/<owner_user_id>/<assessment_id>/...`
route) now checks a workspace grant via `get_workspace_grant()` as a
FALLBACK whenever no matching per-assessment share exists. This means
every existing shared-assessment route (view assessment, list
findings, view report, review a finding, comment, retest) already
works for a workspace grant with zero new route logic duplicated --
the one thing a per-assessment share can't do that a workspace grant
now can is DISCOVER which assessments exist without already knowing
their IDs, which is what the new
`GET /security/api/team/<owner_user_id>/assessments` route (the one
genuinely new capability this module adds at the route level) is for.

Same restrictions as v9: only VIEWER or REVIEWER can be granted, never
ADMIN -- a workspace-wide grant still cannot create/delete assessments,
manage other shares/grants, change settings, or do anything requiring
ADMIN. The actual account owner's own login session remains the only
way to get ADMIN, exactly as before.

Same actor-attribution honesty as v9: every write a workspace-grant
member makes still lands in the OWNER's own storage (same as a
per-assessment share), but is always recorded with
`actor_user_id=<the member's own user_id>`, never silently attributed
to the owner.

Implementation mirrors shares.py's own global-index pattern exactly:
each grant is stored twice -- once under the owner's own storage (so
the owner can list/manage what they've granted) and once in a fixed
pseudo-user index bucket keyed by (owner_user_id, member_user_id) so a
lookup by the MEMBER (who doesn't know a priori which owner(s) have
granted them workspace access) is O(1).
"""

import time

from . import permissions, storage

_INDEX_BUCKET = "_team_access_index"
_INDEX_COLLECTION = "grants"

WORKSPACE_ROLES = (permissions.VIEWER, permissions.REVIEWER)


class InvalidWorkspaceGrant(ValueError):
    pass


def _key(owner_user_id, member_user_id):
    return f"{owner_user_id}::{member_user_id}"


def _owner_grants(owner_user_id):
    return storage.Collection(owner_user_id, "team_workspace_grants")


def _index():
    return storage.Collection(_INDEX_BUCKET, _INDEX_COLLECTION)


def create_workspace_grant(owner_user_id, member_user_id, role):
    member_user_id = (member_user_id or "").strip()
    if not member_user_id:
        raise InvalidWorkspaceGrant("member_user_id is required")
    if member_user_id == owner_user_id:
        raise InvalidWorkspaceGrant("cannot grant workspace access to its own owner")
    if role not in WORKSPACE_ROLES:
        raise InvalidWorkspaceGrant(f"role must be one of {WORKSPACE_ROLES}, got {role!r}")

    record = {
        "owner_user_id": owner_user_id,
        "member_user_id": member_user_id,
        "role": role,
        "created_at": time.time(),
    }
    key = _key(owner_user_id, member_user_id)
    _owner_grants(owner_user_id).save(key, record)
    _index().save(key, record)
    return record


def list_workspace_grants(owner_user_id):
    """Every workspace grant this owner has issued -- used only by the
    owner's own team-management view."""
    items = _owner_grants(owner_user_id).list_all()
    items.sort(key=lambda g: g.get("created_at", 0), reverse=True)
    return items


def revoke_workspace_grant(owner_user_id, member_user_id):
    key = _key(owner_user_id, member_user_id)
    _owner_grants(owner_user_id).delete(key)
    _index().delete(key)


def get_workspace_grant(owner_user_id, member_user_id):
    """O(1) lookup -- used both by the new discovery route AND as a
    fallback inside security_lab.py's existing `_require_share_grant()`
    helper for every pre-existing per-assessment shared route. Returns
    None if no such grant exists OR if the index entry's owner_user_id
    doesn't match (defense in depth against a stale/mismatched index
    entry being trusted, same check shares.get_grant() already does)."""
    key = _key(owner_user_id, member_user_id)
    record = _index().load(key)
    if not record or record.get("owner_user_id") != owner_user_id:
        return None
    return record


def list_workspaces_shared_with_me(user_id):
    """Every workspace grant issued TO this user_id, across every
    owner who has granted them workspace access -- the only place this
    module does a scan rather than an O(1) key lookup, and only over
    the fixed-size global index, never over any owner's private data."""
    items = _index().list_all()
    items = [g for g in items if g.get("member_user_id") == user_id]
    items.sort(key=lambda g: g.get("created_at", 0), reverse=True)
    return items
