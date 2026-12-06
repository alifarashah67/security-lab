# -*- coding: utf-8 -*-
"""tests/test_schedules.py — v6's recurring assessment scheduling
(orchestra_security/schedules.py + its routes). This app has no
background worker: schedules only advance/clone when run_due() (or the
POST .../run-due route) is explicitly called, so these tests exercise
that call directly with controlled `now` values rather than waiting on
a clock."""

import pytest

from orchestra_security import schedules, storage
from orchestra_security.models import ScheduleCadence


def test_create_schedule_computes_next_run_at_from_cadence():
    s = schedules.create_schedule("sch-user1", "Weekly recon", {"target_host": "10.0.0.1"}, "weekly")
    assert s["cadence"] == "weekly"
    assert s["next_run_at"] > 0
    assert s["active"] is True
    assert s["run_count"] == 0


def test_create_schedule_rejects_invalid_cadence():
    with pytest.raises(schedules.InvalidCadence):
        schedules.create_schedule("sch-user2", "Bad", {}, "hourly")


def test_list_schedules_isolated_per_user_and_sorted_by_next_run():
    schedules.create_schedule("sch-user3", "Later", {}, "weekly", start_at=2000)
    schedules.create_schedule("sch-user3", "Sooner", {}, "daily", start_at=1000)
    rows = schedules.list_schedules("sch-user3")
    assert [r["name"] for r in rows] == ["Sooner", "Later"]
    assert schedules.list_schedules("sch-user4") == []


def test_run_due_creates_nothing_when_not_yet_due():
    schedules.create_schedule("sch-user5", "Future", {}, "daily", start_at=999999999999)
    created = schedules.run_due("sch-user5", now=1000)
    assert created == []
    assert storage.Collection("sch-user5", "assessments").list_all() == []


def test_run_due_clones_scope_into_new_draft_assessment():
    s = schedules.create_schedule("sch-user6", "Staging recon",
                                   {"target_host": "staging.local", "allowed_ports": [80, 443]},
                                   "daily", start_at=1000)
    created = schedules.run_due("sch-user6", now=2000)
    assert len(created) == 1
    assert created[0]["schedule_id"] == s["id"]

    assessments = storage.Collection("sch-user6", "assessments").list_all()
    assert len(assessments) == 1
    a = assessments[0]
    assert a["state"] == "DRAFT"
    assert a["scope"]["target_host"] == "staging.local"
    assert a["scope"]["allowed_ports"] == [80, 443]


def test_run_due_advances_next_run_at_and_is_idempotent_for_same_now():
    schedules.create_schedule("sch-user7", "Daily", {}, "daily", start_at=1000)
    first = schedules.run_due("sch-user7", now=2000)
    assert len(first) == 1

    # calling again immediately with the same `now` must be a no-op --
    # next_run_at was already advanced past 2000 by the first call.
    second = schedules.run_due("sch-user7", now=2000)
    assert second == []
    assert len(storage.Collection("sch-user7", "assessments").list_all()) == 1


def test_run_due_catches_up_one_period_per_call_when_overdue():
    # daily cadence, first due at 1000, but we don't check again until
    # a full week later (now=1000 + 7 days) -- run_due should create
    # exactly ONE catch-up assessment and advance by exactly one day,
    # not dump seven assessments in a single call.
    schedules.create_schedule("sch-user8", "Daily", {}, "daily", start_at=1000)
    now = 1000 + 7 * 24 * 60 * 60
    created = schedules.run_due("sch-user8", now=now)
    assert len(created) == 1
    rows = schedules.list_schedules("sch-user8")
    assert rows[0]["next_run_at"] == 1000 + 24 * 60 * 60


def test_run_due_skips_inactive_schedules():
    s = schedules.create_schedule("sch-user9", "Paused", {}, "daily", start_at=1000)
    schedules.set_active("sch-user9", s["id"], False)
    created = schedules.run_due("sch-user9", now=2000)
    assert created == []


def test_set_active_returns_none_for_missing_schedule():
    assert schedules.set_active("sch-user10", "does-not-exist", False) is None


def test_run_due_isolated_per_user():
    schedules.create_schedule("sch-user11", "Mine", {}, "daily", start_at=1000)
    created = schedules.run_due("sch-user12", now=2000)
    assert created == []


# ── route-level tests ─────────────────────────────────────────────────

def test_schedule_routes_end_to_end(client):
    from tests.conftest import login
    login(client, "route-sched-user")
    token = client.get("/security/api/defaults").get_json()["defaults"]["csrf_token"]

    r = client.post("/security/api/schedules", json={
        "name": "Nightly scan", "cadence": "daily", "source_scope": {"target_host": "10.0.0.1"},
    }, headers={"X-CSRF-Token": token})
    assert r.status_code == 200
    sched_id = r.get_json()["schedule"]["id"]

    r = client.get("/security/api/schedules")
    assert r.status_code == 200
    assert len(r.get_json()["schedules"]) == 1

    r = client.post(f"/security/api/schedules/{sched_id}/active", json={"active": False},
                     headers={"X-CSRF-Token": token})
    assert r.status_code == 200
    assert r.get_json()["schedule"]["active"] is False

    r = client.post("/security/api/schedules/run-due", json={}, headers={"X-CSRF-Token": token})
    assert r.status_code == 200
    assert r.get_json()["created"] == []  # inactive, so nothing runs


def test_create_schedule_route_rejects_missing_name(client):
    from tests.conftest import login
    login(client, "route-sched-user2")
    token = client.get("/security/api/defaults").get_json()["defaults"]["csrf_token"]
    r = client.post("/security/api/schedules", json={"cadence": "daily"}, headers={"X-CSRF-Token": token})
    assert r.status_code == 400


def test_create_schedule_route_rejects_bad_cadence(client):
    from tests.conftest import login
    login(client, "route-sched-user3")
    token = client.get("/security/api/defaults").get_json()["defaults"]["csrf_token"]
    r = client.post("/security/api/schedules", json={"name": "X", "cadence": "hourly"},
                     headers={"X-CSRF-Token": token})
    assert r.status_code == 400


def test_schedule_routes_require_csrf(raw_client):
    from tests.conftest import login
    login(raw_client, "route-sched-user4")
    r = raw_client.post("/security/api/schedules", json={"name": "X", "cadence": "daily"})
    assert r.status_code == 403
