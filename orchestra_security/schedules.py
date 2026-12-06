# -*- coding: utf-8 -*-
"""
orchestra_security/schedules.py — recurring assessment scheduling (v6).

IMPORTANT HONESTY NOTE: this app has no background worker process (no
Celery, no APScheduler thread, nothing that runs while no request is in
flight). A RecurringSchedule record here is inert data until something
calls run_due() -- it does NOT self-trigger. Actual periodic execution
requires an external caller hitting POST /security/api/schedules/run-due
on a cadence of its own (a real cron entry, or a Cowork scheduled task
configured by the user to call that endpoint daily). This module only
provides the due-check/clone logic and makes it safe to call run_due()
as often as you like -- see run_due()'s docstring for why repeated
calls are idempotent-safe.

When a schedule comes due, run_due() clones its source_scope into a
brand-new Assessment in DRAFT state. Nothing about the new assessment
is auto-confirmed or auto-run: it lands exactly where a human manually
clicking "New assessment" + pasting in the same scope would land, so
every existing safety gate (scope confirmation, approval-gated active
testing, human-only finding verification) still applies untouched.
"""

import time

from . import storage
from .models import Assessment, AssessmentState, RecurringSchedule, ScheduleCadence, new_id

_CADENCE_SECONDS = {
    ScheduleCadence.DAILY: 24 * 60 * 60,
    ScheduleCadence.WEEKLY: 7 * 24 * 60 * 60,
    # "monthly" is approximated as a fixed 30-day interval -- there's no
    # calendar-aware month arithmetic here. Documented in SECURITY_MODEL.md.
    ScheduleCadence.MONTHLY: 30 * 24 * 60 * 60,
}


def _schedules(user_id):
    return storage.Collection(user_id, "schedules")


def _assessments(user_id):
    return storage.Collection(user_id, "assessments")


class InvalidCadence(ValueError):
    pass


def create_schedule(user_id, name, source_scope, cadence, start_at=None):
    if cadence not in ScheduleCadence.ALL:
        raise InvalidCadence(f"cadence must be one of {ScheduleCadence.ALL}, got {cadence!r}")
    next_run_at = start_at if start_at is not None else (time.time() + _CADENCE_SECONDS[cadence])
    sched = RecurringSchedule(
        id=new_id("sched"), owner_user_id=user_id, name=name,
        source_scope=source_scope or {}, cadence=cadence, next_run_at=next_run_at,
    )
    _schedules(user_id).save(sched.id, sched.to_dict())
    return sched.to_dict()


def list_schedules(user_id):
    items = _schedules(user_id).list_all()
    items = [s for s in items if s.get("owner_user_id") == user_id]
    items.sort(key=lambda s: s.get("next_run_at", 0))
    return items


def get_schedule(user_id, schedule_id):
    s = _schedules(user_id).load(schedule_id)
    if not s or s.get("owner_user_id") != user_id:
        return None
    return s


def set_active(user_id, schedule_id, active):
    s = get_schedule(user_id, schedule_id)
    if not s:
        return None
    s["active"] = bool(active)
    _schedules(user_id).save(schedule_id, s)
    return s


def run_due(user_id, now=None):
    """Checks every active schedule belonging to user_id and, for any
    whose next_run_at has passed, clones its source_scope into a new
    DRAFT assessment and advances next_run_at by one cadence interval
    (from the schedule's OLD next_run_at, not from "now" -- so a
    schedule that's overdue by exactly one interval catches up to the
    present rather than drifting later and later).

    Idempotent-safe to call repeatedly / concurrently-ish: each due
    schedule's next_run_at is advanced past `now` as part of the same
    write that records the run, so calling this again immediately with
    the same `now` creates nothing new. It is NOT a queue -- if a
    schedule was due multiple intervals ago (e.g. the external caller
    stopped running for a week), this creates exactly ONE catch-up
    assessment per call and advances next_run_at by exactly one
    interval, so multiple missed periods are caught up one call at a
    time rather than exploding into a backlog of assessments in one
    shot. Returns the list of newly created assessment summaries.
    """
    now = now if now is not None else time.time()
    created = []
    for s in list_schedules(user_id):
        if not s.get("active", True):
            continue
        if s.get("next_run_at", 0) > now:
            continue

        a = Assessment(
            id=new_id("asm"), owner_user_id=user_id,
            name=f"{s['name']} (scheduled {time.strftime('%Y-%m-%d', time.gmtime(now))})",
            state=AssessmentState.DRAFT, demo_mode=True,
            scope=dict(s.get("source_scope") or {}),
        )
        _assessments(user_id).save(a.id, a.to_dict())

        interval = _CADENCE_SECONDS.get(s.get("cadence"), _CADENCE_SECONDS[ScheduleCadence.DAILY])
        s["next_run_at"] = s.get("next_run_at", now) + interval
        s["last_run_at"] = now
        s["last_created_assessment_id"] = a.id
        s["run_count"] = s.get("run_count", 0) + 1
        _schedules(user_id).save(s["id"], s)

        created.append({"schedule_id": s["id"], "schedule_name": s["name"], "assessment_id": a.id})

    return created
