# -*- coding: utf-8 -*-
"""
orchestra_security/retention.py — data retention policy + purge (v10).

HONESTY NOTE, same posture as v6's schedules.py, v7's weekly digest,
and v9's retest reminders: this app has no background worker process,
so a retention policy does NOT self-enforce on a timer. Nothing gets
deleted until something explicitly calls purge_due() with confirm=True
-- the dashboard's "Purge now" button (which requires typing a
confirmation phrase, see security_lab.py's route), or an external
cron/scheduled task hitting `POST /security/api/retention/purge-due`
with `{"confirm": true}` on its own cadence. Calling it WITHOUT
confirm=True (the default) is always a safe, read-only dry run that
only reports what WOULD be deleted.

SAFETY BOUNDARY: only assessments in the CLOSED state are ever purge
candidates, regardless of how old an active/in-progress assessment is.
An assessment sitting in DRAFT or REVIEW_REQUIRED for a year past the
retention window is never silently destroyed just because it's old --
only a genuinely finished (CLOSED) assessment is eligible. This is a
deliberate, conservative design choice: age alone is not evidence that
nobody needs an assessment's data anymore, but age of something already
marked done plausibly is.

Purging is irreversible. It deletes the assessment record, every
finding belonging to it, every evidence record AND its on-disk blob
file, every approval, every tool-execution record, every retest-queue
entry, and every v9 sharing grant scoped to it. It NEVER touches or
truncates this user's audit log (audit.py) -- the fact that an
assessment existed and was purged remains permanently recorded there
via the 'purge_assessment' audit event the calling route records, even
after every other trace of the assessment's own data is gone.
"""

import os
import shutil
import time

from . import approvals as approvals_mod, evidence as evidence_mod, findings as findings_mod
from . import shares as shares_mod, storage
from .models import AssessmentState as AS

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "retention_policy"


class InvalidRetentionPolicy(ValueError):
    pass


def get_policy(user_id):
    settings = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY, default={}) or {}
    return {"retention_days": int(settings.get("retention_days", 0))}


def set_policy(user_id, retention_days):
    """retention_days=0 means "disabled" (the default) -- no
    assessment is ever a purge candidate regardless of age or state."""
    try:
        retention_days = int(retention_days)
    except (TypeError, ValueError):
        raise InvalidRetentionPolicy("retention_days must be an integer")
    if retention_days < 0:
        raise InvalidRetentionPolicy("retention_days cannot be negative")
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, {"retention_days": retention_days})
    return get_policy(user_id)


def list_purge_candidates(user_id, now=None):
    now = now if now is not None else time.time()
    days = get_policy(user_id)["retention_days"]
    if not days:
        return []
    cutoff = now - days * 86400
    assessments = storage.Collection(user_id, "assessments").list_all()
    candidates = [a for a in assessments if a.get("state") == AS.CLOSED and a.get("created_at", 0) < cutoff]
    candidates.sort(key=lambda a: a.get("created_at", 0))
    return candidates


def purge_assessment(user_id, assessment_id):
    """Irreversibly deletes one assessment and every record scoped to
    it. Only ever called after list_purge_candidates() has confirmed
    eligibility (state=CLOSED, past the retention window) AND an
    explicit confirm=True from the calling route -- see
    security_lab.py's purge-due route. Safe to call on an
    already-deleted/unknown assessment_id (every step below is a
    no-op if there's nothing matching)."""
    for f in findings_mod.list_findings(user_id, assessment_id):
        storage.Collection(user_id, "findings").delete(f["id"])
        storage.Collection(user_id, "retest_queue").delete(f["id"])

    for e in evidence_mod.list_for_assessment(user_id, assessment_id):
        storage.Collection(user_id, "evidence").delete(e["id"])
    blob_dir = os.path.join(storage.user_dir(user_id), "evidence_blobs", assessment_id)
    shutil.rmtree(blob_dir, ignore_errors=True)

    for a in approvals_mod.list_approvals(user_id, assessment_id):
        storage.Collection(user_id, "approvals").delete(a["id"])

    for t in storage.Collection(user_id, "tool_executions").list_all():
        if t.get("assessment_id") == assessment_id:
            storage.Collection(user_id, "tool_executions").delete(t["id"])

    for s in shares_mod.list_shares(user_id, assessment_id):
        shares_mod.revoke_share(user_id, assessment_id, s["shared_with_user_id"])

    for l in storage.Collection(user_id, "public_links").list_all():
        if l.get("assessment_id") == assessment_id:
            storage.Collection(user_id, "public_links").delete(l["id"])

    storage.Collection(user_id, "assessments").delete(assessment_id)


def purge_due(user_id, now=None, confirm=False):
    """Dry run by default (confirm=False, the safe default matching
    every route that calls this): returns the list of assessments that
    WOULD be purged without deleting anything. Only with confirm=True
    does it actually call purge_assessment() for each candidate."""
    candidates = list_purge_candidates(user_id, now=now)
    preview = [{"id": a["id"], "name": a.get("name"), "created_at": a.get("created_at")} for a in candidates]
    if not confirm:
        return {"dry_run": True, "candidates": preview}
    purged_ids = []
    for a in candidates:
        purge_assessment(user_id, a["id"])
        purged_ids.append(a["id"])
    return {"dry_run": False, "purged_assessment_ids": purged_ids, "purged": preview}
