# -*- coding: utf-8 -*-
"""
orchestra_security/bulk_ops.py — bulk finding operations (v11).

Deliberately contains ZERO new mutation logic of its own. Every bulk
operation here is a thin loop over the exact same single-finding
functions this codebase already exclusively trusts to mutate a given
field group (findings.review_finding() for status,
findings.set_tags() for tags, ticketing.create_ticket_for_finding() +
findings.attach_ticket() for tickets) -- so a bulk action can never do
anything a human clicking through each finding one at a time couldn't
already do, and every existing safety rule (illegal-transition
rejection, human-only VERIFIED, evidence requirement) applies
per-finding exactly as before.

Every function here is "best effort, per-item" -- one finding failing
(unknown id, illegal transition, ticketing API error) never aborts or
rolls back the others; the caller gets a per-finding {"ok": bool, ...}
result list so a partial success is visible and actionable rather than
silently all-or-nothing.
"""

from . import findings as findings_mod, ticketing


def bulk_set_status(user_id, finding_ids, *, new_status, actor, actor_user_id, reviewer_notes=""):
    results = []
    for fid in finding_ids:
        try:
            findings_mod.review_finding(
                user_id, fid, new_status=new_status, actor=actor,
                actor_user_id=actor_user_id, reviewer_notes=reviewer_notes,
            )
            results.append({"finding_id": fid, "ok": True})
        except KeyError:
            results.append({"finding_id": fid, "ok": False, "error": "finding not found"})
        except (findings_mod.IllegalFindingTransition, findings_mod.VerificationRequiresEvidence,
                findings_mod.VerificationRequiresHuman) as e:
            results.append({"finding_id": fid, "ok": False, "error": str(e)})
    return results


def bulk_set_tags(user_id, finding_ids, tags):
    results = []
    for fid in finding_ids:
        try:
            findings_mod.set_tags(user_id, fid, tags)
            results.append({"finding_id": fid, "ok": True})
        except KeyError:
            results.append({"finding_id": fid, "ok": False, "error": "finding not found"})
    return results


def bulk_create_tickets(user_id, finding_ids, assessments_by_id):
    """`assessments_by_id` maps assessment_id -> assessment dict,
    pre-fetched by the caller (the route) so this function does no
    storage lookups of its own beyond the finding itself."""
    results = []
    for fid in finding_ids:
        try:
            finding = findings_mod.get_finding(user_id, fid)
            if not finding:
                raise KeyError(fid)
            assessment = assessments_by_id.get(finding.get("assessment_id"))
            if not assessment:
                results.append({"finding_id": fid, "ok": False, "error": "assessment not found"})
                continue
            ticket = ticketing.create_ticket_for_finding(user_id, finding, assessment)
            findings_mod.attach_ticket(
                user_id, fid, provider=ticket["provider"],
                ticket_id=ticket["id"], ticket_url=ticket["url"],
            )
            results.append({"finding_id": fid, "ok": True, "ticket_url": ticket["url"]})
        except KeyError:
            results.append({"finding_id": fid, "ok": False, "error": "finding not found"})
        except ticketing.TicketingError as e:
            results.append({"finding_id": fid, "ok": False, "error": str(e)})
    return results
