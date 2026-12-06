# -*- coding: utf-8 -*-
"""tests/test_scheduler.py — v20's opt-in in-process background
scheduler (orchestra_security/scheduler.py) and storage.list_all_users(),
the enumeration helper it relies on. Deliberately never exercises real
wall-clock sleeps or the actual background thread's timing -- see
scheduler.py's own docstring for why: tests call run_tick_once() and
_should_run_tick_now() directly with a fixed `now`."""

import os
import time

from orchestra_security import scheduler, storage


# ── storage.list_all_users() ─────────────────────────────────────────

def test_list_all_users_empty_when_no_data():
    assert storage.list_all_users() == []


def test_list_all_users_finds_users_with_data():
    storage.Collection("user-alpha", "assessments").save("x", {"id": "x"})
    storage.Collection("user-beta", "assessments").save("y", {"id": "y"})
    users = storage.list_all_users()
    assert "user-alpha" in users
    assert "user-beta" in users


def test_list_all_users_ignores_dirs_without_db():
    root = storage._data_root()
    os.makedirs(os.path.join(root, "not-a-real-user"), exist_ok=True)
    users = storage.list_all_users()
    assert "not-a-real-user" not in users


# ── scheduler._should_run_tick_now() (cross-worker heartbeat) ────────

def test_should_run_tick_now_true_when_no_heartbeat_yet():
    assert scheduler._should_run_tick_now(300, now=1000.0) is True


def test_should_run_tick_now_false_within_interval():
    now = 1000.0
    assert scheduler._should_run_tick_now(300, now=now) is True
    assert scheduler._should_run_tick_now(300, now=now + 10) is False


def test_should_run_tick_now_true_after_interval_elapses():
    now = 1000.0
    assert scheduler._should_run_tick_now(300, now=now) is True
    assert scheduler._should_run_tick_now(300, now=now + 400) is True


# ── run_tick_once() ───────────────────────────────────────────────────

def test_run_tick_once_calls_every_registered_func_per_user():
    storage.Collection("tick-user1", "assessments").save("x", {"id": "x"})
    storage.Collection("tick-user2", "assessments").save("y", {"id": "y"})

    calls = []

    def fake_tick(user_id, now):
        calls.append(user_id)
        return False

    results = scheduler.run_tick_once(now=1000.0, tick_funcs=[("fake", fake_tick)])
    assert sorted(calls) == ["tick-user1", "tick-user2"]
    assert results == {"fake": 0}


def test_run_tick_once_counts_fired_users():
    storage.Collection("tick-user3", "assessments").save("x", {"id": "x"})

    def always_fires(user_id, now):
        return True

    results = scheduler.run_tick_once(now=1000.0, tick_funcs=[("f", always_fires)])
    assert results["f"] == 1


def test_run_tick_once_isolates_exceptions_per_user():
    storage.Collection("tick-user4", "assessments").save("x", {"id": "x"})
    storage.Collection("tick-user5", "assessments").save("y", {"id": "y"})

    def maybe_raises(user_id, now):
        if user_id == "tick-user4":
            raise RuntimeError("boom")
        return True

    # Should not raise -- one user's failure must not stop the sweep.
    results = scheduler.run_tick_once(now=1000.0, tick_funcs=[("f", maybe_raises)])
    assert results["f"] == 1  # only tick-user5 succeeded


def test_run_tick_once_default_funcs_do_not_crash(monkeypatch):
    """Smoke test wiring run_tick_once() up to the REAL default tick
    functions (schedules/digest/retest/sla) against a user with no
    settings configured for any of them -- every *_if_due() should just
    return a falsy 'not enabled' result, not raise."""
    storage.Collection("tick-real-user", "assessments").save("x", {"id": "x"})
    results = scheduler.run_tick_once(now=time.time())
    assert isinstance(results, dict)
    assert all(v == 0 for v in results.values())


# ── SchedulerHandle / start() / stop() ────────────────────────────────

def test_start_and_stop_thread():
    handle = scheduler.start(interval_s=9999)
    try:
        assert handle.is_alive()
    finally:
        handle.stop(timeout=2)
    assert not handle.is_alive()


# ── mount_security_lab() wiring ───────────────────────────────────────

def test_mount_without_scheduler_by_default(app):
    assert "SECURITY_LAB_SCHEDULER" not in app.config


def test_mount_with_scheduler_enabled():
    from flask import Flask
    import security_lab
    app = Flask(__name__)
    app.secret_key = "test"
    security_lab.mount_security_lab(app, enable_scheduler=True, scheduler_interval_s=9999)
    try:
        handle = app.config.get("SECURITY_LAB_SCHEDULER")
        assert handle is not None
        assert handle.is_alive()
        assert handle.interval_s == 9999
    finally:
        app.config["SECURITY_LAB_SCHEDULER"].stop(timeout=2)
