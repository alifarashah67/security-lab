# -*- coding: utf-8 -*-
"""
orchestra_security/permissions.py — role-based access, v7.

HONEST FRAMING (read this before relying on it for anything real):
this codebase has exactly one data owner per `user_id` bucket
(`storage.Collection(user_id, ...)`) -- there is no team, no invited
collaborator, no second human identity beyond the self-attested
`decided_by`/`approver_name` strings already used by the four-eyes
approval workflow (v5). "viewer" / "reviewer" / "admin" here describe
what a given CREDENTIAL is allowed to do against ONE owner's data, not
a real multi-tenant permission system with separate accounts. The
practical use case: the account owner can mint a narrow "viewer" API
token (see api_tokens.py) to hand to something like a read-only
dashboard integration or a CI job that should never be able to create
assessments or approve actions, without exposing every mutating route
to it. A request authenticated by the actual browser session (the real
account owner, logged in via the host app's own login) is always
treated as "admin" -- nothing is restricted for the person who owns
the data; roles only ever narrow what a TOKEN can do relative to that.

Three roles, ordered least to most privileged:
- "viewer"   — read-only: can fetch reports, findings, trends, search,
  compliance mappings, audit verification.
- "reviewer" — viewer + can review/score findings and decide on
  approvals -- the things a human reviewer does, not the things that
  create new risk (declaring/running network actions, creating
  assessments, changing scope, minting tokens, configuring webhooks).
- "admin"    — full access, equivalent to today's pre-v7 behavior for
  every route.
"""

VIEWER = "viewer"
REVIEWER = "reviewer"
ADMIN = "admin"

ROLES = [VIEWER, REVIEWER, ADMIN]
ROLE_RANK = {role: i for i, role in enumerate(ROLES)}


def is_valid_role(role):
    return role in ROLE_RANK


def meets_minimum(role, minimum_role):
    """True if `role` is at or above `minimum_role` in privilege. An
    unrecognized role is treated as having NO privilege (rank -1) --
    fails closed rather than defaulting to broad access."""
    return ROLE_RANK.get(role, -1) >= ROLE_RANK.get(minimum_role, len(ROLES))
