# -*- coding: utf-8 -*-
"""
orchestra_security/scheduler.py — opt-in, in-process background
scheduler (v20).

WHAT THIS CHANGES: since v6, this codebase has repeatedly documented
that it has "no background worker" — every `*_if_due()` mechanism
(recurring schedules, weekly digest, retest reminders, retest digest,
executive digest, SLA escalation) only ever fires when an external
caller (a human clicking a button, or a cron/Cowork scheduled task
hitting the matching route) invokes it. That remains true by DEFAULT.
This module adds an opt-in alternative: a daemon thread, started
inside THIS SAME PROCESS by `start()`, that wakes up on an interval
and calls every registered `*_if_due()` mechanism for every known user
itself — so a deployment that enables it no longer needs an external
cron/Cowork scheduled task wired up for these six mechanisms to fire
on their own configured cadence.

**READ THIS BEFORE ENABLING — the honest limitations, not boilerplate:**

1. **This is a thread inside the Flask process, not a separate
   worker.** If the host app's WSGI server runs more than one worker
   process (e.g. `gunicorn -w 4`), `mount_security_lab(..., enable_scheduler=True)`
   starts one of these threads PER WORKER PROCESS — the interval-gated
   `*_if_due()` functions this module calls would then, without the
   cross-process de-dup below, be checked (and potentially fire) once
   per worker every tick, which for a digest/reminder mechanism could
   mean multiple duplicate notifications going out. This module
   mitigates that with a best-effort, filesystem-based cross-worker
   heartbeat (`_heartbeat_path()`, see `_should_run_tick_now()`) shared
   by every worker process on the same host/container via the same
   `SECURITY_LAB_DATA_DIR` — but this is the SAME "single-operator
   tool, not a distributed lock" caveat this codebase already applies
   to its rate limiter and SQLite storage (see SECURITY_MODEL.md): it
   reduces the duplicate-fire window to a small race rather than
   eliminating it with a true distributed lock. If this deployment
   runs multiple gunicorn workers and duplicate notifications are
   observed, disable the internal scheduler and go back to a single
   external cron/Cowork scheduled task calling the existing
   `POST .../send-if-due` routes instead — that approach has no
   multi-worker duplication risk at all, since exactly one external
   caller fires exactly one HTTP request.
2. **A process restart resets the thread; it does not resend anything
   retroactively.** Same as before: each `*_if_due()` function's own
   interval-gate (stored in each user's own data) is what actually
   prevents duplicate/missed sends across a restart, not this
   scheduler thread itself.
3. **This thread does not run inside the pytest test suite.**
   `start()` is never called by `mount_security_lab()`'s default path
   or by any test fixture — it is exercised directly and deterministically
   (calling `_run_tick_once()` with a fixed `now`) rather than through
   real wall-clock sleeps, so tests stay fast and deterministic. See
   `tests/test_scheduler.py`.
4. **A tick sweeps every user returned by `storage.list_all_users()`.**
   On a deployment with many users, a very long-running individual
   `*_if_due()` call (e.g. one user's `notifications.send_weekly_digest_if_due()`
   blocking on a slow webhook endpoint) delays every subsequent user's
   check in the SAME tick, since this module makes no attempt at
   per-user concurrency (deliberately -- see the storage module's own
   "single-process, not distributed" posture; concurrent SQLite access
   from many threads inside one process is more complexity than this
   feature's user base needs today).
"""

import json
import logging
import os
import threading
import time

from . import storage

logger = logging.getLogger("ai_orchestra.security_lab.scheduler")

DEFAULT_INTERVAL_S = 300  # 5 minutes
_HEARTBEAT_FILENAME = "_scheduler_heartbeat.json"


class SchedulerHandle:
    """Returned by start(). Kept on app.config so a caller (or a test)
    can stop the thread cleanly rather than relying on daemon-thread
    process-exit cleanup alone."""

    def __init__(self, thread, stop_event, interval_s):
        self._thread = thread
        self._stop_event = stop_event
        self.interval_s = interval_s

    def stop(self, timeout=5):
        self._stop_event.set()
        self._thread.join(timeout=timeout)

    def is_alive(self):
        return self._thread.is_alive()


def _heartbeat_path():
    return os.path.join(storage._data_root(), _HEARTBEAT_FILENAME)


def _should_run_tick_now(interval_s, now=None):
    """Best-effort, filesystem-shared cross-worker de-dup -- see module
    docstring's limitation #1. Not a true distributed lock: there is a
    small race window between the read and the write below where two
    workers could both decide to proceed, but for a mechanism whose
    own worst case is "one duplicate notification sent slightly early",
    that's an acceptable trade against the complexity of a real lock
    for what this codebase already frames as a single-operator tool."""
    now = now if now is not None else time.time()
    path = _heartbeat_path()
    last = 0.0
    try:
        with open(path, "r", encoding="utf-8") as fh:
            last = float((json.load(fh) or {}).get("last_tick_started_at", 0.0))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        last = 0.0
    if last and (now - last) < (interval_s * 0.9):
        return False
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"last_tick_started_at": now}, fh)
    except OSError:
        logger.warning("scheduler: could not write heartbeat file %s; proceeding anyway", path)
    return True


def _default_tick_funcs():
    """Wraps every existing *_if_due() mechanism into a uniform
    (name, func(user_id, now) -> bool_sent_or_falsy) shape. Imported
    lazily inside this function, not at module import time, purely to
    keep this module's own import graph simple to reason about (every
    one of these already imports storage.py; none of them import this
    module, so there is no actual circular-import risk either way --
    this is a style choice, not a requirement)."""
    from . import attack_surface_drift, cloud_rescan, digest, dmarc_report_analyzer, notifications, reporting, retest, schedules, sla

    def _tick_schedules(user_id, now):
        return schedules.run_due(user_id, now=now)

    def _tick_weekly_digest(user_id, now):
        trend_rows = reporting.trend_data(user_id)
        return notifications.send_weekly_digest_if_due(user_id, trend_rows, now=now)

    def _tick_executive_digest(user_id, now):
        return digest.send_executive_digest_if_due(user_id, assessment_id=None, now=now)

    def _tick_retest_reminders(user_id, now):
        return retest.send_reminders_if_due(user_id, now=now)

    def _tick_retest_digest(user_id, now):
        result = retest.send_retest_digest_if_due(user_id, now=now)
        return result.get("sent")

    def _tick_sla_escalation(user_id, now):
        return sla.send_escalation_if_due(user_id, now=now)

    def _tick_attack_surface_drift(user_id, now):
        return attack_surface_drift.check_all_assessments_if_due(user_id, now=now)

    def _tick_cloud_rescan(user_id, now):
        return cloud_rescan.check_all_if_due(user_id, now=now)

    def _tick_dmarc_reports(user_id, now):
        return dmarc_report_analyzer.check_if_due(user_id, now=now)

    return [
        ("schedules.run_due", _tick_schedules),
        ("notifications.send_weekly_digest_if_due", _tick_weekly_digest),
        ("digest.send_executive_digest_if_due", _tick_executive_digest),
        ("retest.send_reminders_if_due", _tick_retest_reminders),
        ("retest.send_retest_digest_if_due", _tick_retest_digest),
        ("sla.send_escalation_if_due", _tick_sla_escalation),
        ("attack_surface_drift.check_all_assessments_if_due", _tick_attack_surface_drift),  # v23
        ("cloud_rescan.check_all_if_due", _tick_cloud_rescan),  # v25
        ("dmarc_report_analyzer.check_if_due", _tick_dmarc_reports),  # v36 -- collects only, never analyzes
    ]


def run_tick_once(now=None, tick_funcs=None):
    """Runs every registered tick function for every known user, ONCE,
    synchronously -- no thread, no sleep, no cross-worker heartbeat
    check. This is the function tests call directly (with a fixed
    `now`) and the function the background loop calls once per
    interval. Returns {tick_name: count_of_users_where_it_fired}."""
    now = now if now is not None else time.time()
    funcs = tick_funcs if tick_funcs is not None else _default_tick_funcs()
    results = {name: 0 for name, _ in funcs}
    for user_id in storage.list_all_users():
        for name, func in funcs:
            try:
                fired = func(user_id, now)
            except Exception:
                logger.exception("scheduler: tick %r failed for user %r", name, user_id)
                continue
            if fired:
                results[name] += 1
    return results


def _loop(stop_event, interval_s):
    while not stop_event.is_set():
        try:
            if _should_run_tick_now(interval_s):
                results = run_tick_once()
                fired_any = {k: v for k, v in results.items() if v}
                if fired_any:
                    logger.info("scheduler tick fired: %s", fired_any)
        except Exception:
            logger.exception("scheduler: tick raised unexpectedly")
        stop_event.wait(interval_s)


def start(interval_s=DEFAULT_INTERVAL_S):
    """Starts the background thread and returns a SchedulerHandle.
    Never called automatically -- see mount_security_lab()'s
    `enable_scheduler` parameter, which defaults to False."""
    stop_event = threading.Event()
    thread = threading.Thread(
        target=_loop, args=(stop_event, interval_s), daemon=True, name="seclab-scheduler",
    )
    thread.start()
    logger.info("security lab internal scheduler started (interval=%ss)", interval_s)
    return SchedulerHandle(thread, stop_event, interval_s)
