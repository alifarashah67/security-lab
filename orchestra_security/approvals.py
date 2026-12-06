# -*- coding: utf-8 -*-
"""
orchestra_security/approvals.py — parameter-bound human approval gate.

The host application (AI Orchestra) has no global CSRF framework
(confirmed by inspecting app.py before writing this module — see
SECURITY_MODEL.md). For this feature specifically, that gap matters more
than usual because approvals authorize real outbound network actions.
The mitigation implemented here is stronger than typical CSRF-token
matching, not weaker: every approval is bound to a SHA-256 hash of the
exact action parameters (target, tool, port, protocol, timeout, rate
limit — everything runner.py will actually use). If ANY of those
parameters differ at execution time — including a client trying to
reuse an old approval for a new target — the hash won't match and the
run is rejected. Approvals are also single-use (CONSUMED after one
successful run) and scoped to the authenticated session's user, so both
forgery and replay are covered without a separate CSRF token.

v5 adds a four-eyes requirement for risk_level="high" approvals: such an
approval needs decide_approval(approve=True) called by TWO DIFFERENT
`decided_by` identities before its status becomes APPROVED (and
therefore usable by consume_approval() — which still only accepts
APPROVED, so a single-approved high-risk request is structurally
inert). A single rejection from anyone kills it outright regardless of
required_approvals — one veto is enough, symmetric approval is not
required for a "no". The same person attempting to supply BOTH required
approvals is rejected with a clear error rather than silently
succeeding, which is the actual point of a four-eyes control: it must
name someone else, not just require an extra click. See the module
docstring's honest caveat in SECURITY_MODEL.md about what "two people"
means given this feature's per-account (not multi-tenant) data model.

v17 adds an OPTIONAL `expires_in_s` at creation time. A stale approval
sitting around unconsumed is a real risk in a tool whose whole point is
parameter-bound, single-use authorization -- an approval granted for a
specific scan today shouldn't still be silently usable weeks later if
nobody got around to running it. When set, `expires_at` is checked at
TWO points: decide_approval() refuses to move an already-expired
request to APPROVED/AWAITING_SECOND_APPROVAL (an expired request cannot
even start being approved), and consume_approval() refuses to consume
an APPROVED approval whose expiry has since passed, moving it to the
new EXPIRED status instead of running the action. Approvals created
without `expires_in_s` behave exactly as every pre-v17 approval always
has -- `expires_at` defaults to 0.0, meaning "never expires".
"""

import hashlib
import json
import time

from . import storage
from .models import Approval, ApprovalStatus as AS, new_id


def compute_param_hash(*, tool_name, target, action_params):
    canonical = json.dumps(
        {"tool_name": tool_name, "target": target, "params": action_params},
        sort_keys=True, default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_approval_request(user_id, assessment_id, *, action_id, tool_name, target,
                             purpose, expected_traffic, risk_level, timeout_s,
                             rate_limit_per_min, data_to_store, action_params,
                             requested_by, expires_in_s=None):
    param_hash = compute_param_hash(tool_name=tool_name, target=target, action_params=action_params)
    # v5: risk_level="high" requires two DIFFERENT people to approve
    # before this is usable (see module docstring).
    required_approvals = 2 if str(risk_level).lower() == "high" else 1
    # v17: optional expiry -- see module docstring. 0.0 (the Approval
    # dataclass default) means "never expires".
    expires_at = (time.time() + float(expires_in_s)) if expires_in_s else 0.0
    approval = Approval(
        id=new_id("apr"), assessment_id=assessment_id, action_id=action_id,
        tool_name=tool_name, target=target, purpose=purpose,
        expected_traffic=expected_traffic, risk_level=risk_level, timeout_s=timeout_s,
        rate_limit_per_min=rate_limit_per_min, data_to_store=data_to_store,
        param_hash=param_hash, requested_by=requested_by,
        required_approvals=required_approvals, expires_at=expires_at,
    )
    storage.Collection(user_id, "approvals").save(approval.id, approval.to_dict())
    return approval.to_dict()


def is_expired(approval, now=None):
    """v17: True only if this approval has a nonzero expires_at that
    has already passed. An approval with expires_at==0.0 (the default,
    and every pre-v17 approval) never expires."""
    expires_at = approval.get("expires_at") or 0.0
    if not expires_at:
        return False
    now = now if now is not None else time.time()
    return now >= expires_at


def get_approval(user_id, approval_id):
    return storage.Collection(user_id, "approvals").load(approval_id)


def list_approvals(user_id, assessment_id=None, status=None):
    items = storage.Collection(user_id, "approvals").list_all()
    if assessment_id:
        items = [a for a in items if a.get("assessment_id") == assessment_id]
    if status:
        items = [a for a in items if a.get("status") == status]
    return items


def decide_approval(user_id, approval_id, *, approve, decided_by):
    """v5: for a required_approvals=1 approval (the default — everything
    except risk_level="high"), this behaves exactly as before: one
    APPROVE decision fully approves it, one REJECT decision fully
    rejects it. For required_approvals=2, a single APPROVE moves it to
    AWAITING_SECOND_APPROVAL (not yet usable), and it only reaches
    APPROVED once a DIFFERENT decided_by also approves — the same
    person attempting to supply both is rejected with a ValueError. A
    REJECT from anyone, at any point, immediately and fully rejects it
    regardless of how many approvals were still required."""
    coll = storage.Collection(user_id, "approvals")
    approval = coll.load(approval_id)
    if not approval:
        raise KeyError(f"approval {approval_id} not found")
    if approval["status"] not in (AS.PENDING, AS.AWAITING_SECOND_APPROVAL):
        raise ValueError(f"approval {approval_id} is not pending (status={approval['status']})")
    # v17: an already-expired request can't even start being approved --
    # see module docstring.
    if is_expired(approval):
        approval["status"] = AS.EXPIRED
        coll.save(approval_id, approval)
        raise ValueError(f"approval {approval_id} expired before it was decided")

    now = time.time()
    decisions = approval.setdefault("decisions", [])

    if not approve:
        decisions.append({"decided_by": decided_by, "approve": False, "at": now})
        approval["status"] = AS.REJECTED
        approval["approved_by"] = decided_by
        approval["decided_at"] = now
        coll.save(approval_id, approval)
        return approval

    required = approval.get("required_approvals", 1)
    prior_approvers = {d["decided_by"] for d in decisions if d.get("approve")}
    if required > 1 and decided_by in prior_approvers:
        raise ValueError(
            f"this action requires two DIFFERENT people to approve it — "
            f"{decided_by!r} already provided one of the {required} required approvals"
        )

    decisions.append({"decided_by": decided_by, "approve": True, "at": now})
    distinct_approvers = {d["decided_by"] for d in decisions if d.get("approve")}

    if len(distinct_approvers) >= required:
        approval["status"] = AS.APPROVED
        approval["decided_at"] = now
    else:
        approval["status"] = AS.AWAITING_SECOND_APPROVAL
    approval["approved_by"] = ", ".join(sorted(distinct_approvers))
    coll.save(approval_id, approval)
    return approval


def consume_approval(user_id, approval_id, *, tool_name, target, action_params):
    """Called by runner.py immediately before executing an action.
    Verifies the approval is APPROVED and its param_hash matches the
    EXACT parameters about to be used, then marks it CONSUMED so it
    cannot be replayed for a second run. Raises on any mismatch —
    callers must treat this as fatal, not retry with adjusted params
    under the same approval."""
    coll = storage.Collection(user_id, "approvals")
    approval = coll.load(approval_id)
    if not approval:
        raise KeyError(f"approval {approval_id} not found")
    if approval["status"] != AS.APPROVED:
        raise ValueError(f"approval {approval_id} is not in APPROVED status")
    # v17: an APPROVED approval whose expiry has since passed can no
    # longer be consumed -- see module docstring.
    if is_expired(approval):
        approval["status"] = AS.EXPIRED
        coll.save(approval_id, approval)
        raise ValueError(f"approval {approval_id} expired before it was consumed")
    expected_hash = compute_param_hash(tool_name=tool_name, target=target, action_params=action_params)
    if expected_hash != approval["param_hash"]:
        approval["status"] = AS.INVALIDATED
        coll.save(approval_id, approval)
        raise ValueError("action parameters do not match the approved parameters — approval invalidated")
    approval["status"] = AS.CONSUMED
    coll.save(approval_id, approval)
    return approval
