# -*- coding: utf-8 -*-
"""tests/test_retention.py — v10's data retention policy and purge
(orchestra_security/retention.py and the /security/api/settings/retention
+ /security/api/retention/purge-due routes)."""

import os

import pytest

from orchestra_security import evidence as evidence_mod, findings as findings_mod
from orchestra_security import retention, shares, storage
from orchestra_security.models import AssessmentState as AS


def _make_assessment(user_id, aid, state=AS.CLOSED, created_at=1000.0, name="Retention Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": state,
        "scope_snapshot": {}, "demo_mode": True, "created_at": created_at,
    })


# ── policy get/set ───────────────────────────────────────────────────

def test_default_policy_is_disabled():
    assert retention.get_policy("ret-user1")["retention_days"] == 0


def test_set_policy_round_trips():
    retention.set_policy("ret-user2", 90)
    assert retention.get_policy("ret-user2")["retention_days"] == 90


def test_set_policy_rejects_negative():
    with pytest.raises(retention.InvalidRetentionPolicy):
        retention.set_policy("ret-user3", -1)


def test_set_policy_rejects_non_integer():
    with pytest.raises(retention.InvalidRetentionPolicy):
        retention.set_policy("ret-user4", "soon")


# ── list_purge_candidates() ──────────────────────────────────────────

def test_no_candidates_when_policy_disabled():
    _make_assessment("ret-user5", "a1", created_at=1.0)
    assert retention.list_purge_candidates("ret-user5", now=100_000_000.0) == []


def test_only_closed_assessments_are_candidates():
    retention.set_policy("ret-user6", 1)  # 1 day
    _make_assessment("ret-user6", "a1", state=AS.CLOSED, created_at=1000.0)
    _make_assessment("ret-user6", "a2", state=AS.DRAFT, created_at=1000.0)
    now = 1000.0 + 2 * 86400
    candidates = retention.list_purge_candidates("ret-user6", now=now)
    assert [a["id"] for a in candidates] == ["a1"]


def test_only_assessments_past_the_window_are_candidates():
    retention.set_policy("ret-user7", 30)
    _make_assessment("ret-user7", "recent", state=AS.CLOSED, created_at=1000.0)
    now = 1000.0 + 5 * 86400  # only 5 days old, window is 30
    assert retention.list_purge_candidates("ret-user7", now=now) == []


def test_candidates_sorted_oldest_first():
    retention.set_policy("ret-user8", 1)
    _make_assessment("ret-user8", "newer", state=AS.CLOSED, created_at=2000.0)
    _make_assessment("ret-user8", "older", state=AS.CLOSED, created_at=1000.0)
    now = 3000.0 + 2 * 86400
    candidates = retention.list_purge_candidates("ret-user8", now=now)
    assert [a["id"] for a in candidates] == ["older", "newer"]


# ── purge_assessment() / purge_due() ─────────────────────────────────

def test_purge_assessment_deletes_assessment_and_findings():
    _make_assessment("ret-user9", "a1")
    f = findings_mod.create_finding(
        "ret-user9", "a1", title="t", category="c", severity="LOW", affected_asset="x", endpoint="y",
        evidence_ids=[], generated_by_tool="tool", deterministic_reasoning="r",
    )
    retention.purge_assessment("ret-user9", "a1")
    assert storage.Collection("ret-user9", "assessments").load("a1") is None
    assert findings_mod.get_finding("ret-user9", f["id"]) is None


def test_purge_assessment_deletes_evidence_and_blob_files():
    _make_assessment("ret-user10", "a1")
    ev = evidence_mod.store_raw("ret-user10", "a1", b"raw bytes", "http_inspector", "raw_stdout")
    assert os.path.exists(ev.stored_path)
    retention.purge_assessment("ret-user10", "a1")
    assert storage.Collection("ret-user10", "evidence").load(ev.id) is None
    assert not os.path.exists(ev.stored_path)


def test_purge_assessment_revokes_shares():
    _make_assessment("ret-user11", "a1")
    shares.create_share("ret-user11", "a1", "some-teammate", "viewer")
    retention.purge_assessment("ret-user11", "a1")
    assert shares.get_grant("ret-user11", "a1", "some-teammate") is None


def test_purge_assessment_is_safe_on_unknown_id():
    retention.purge_assessment("ret-user12", "does-not-exist")  # must not raise


def test_purge_due_dry_run_deletes_nothing():
    retention.set_policy("ret-user13", 1)
    _make_assessment("ret-user13", "a1", state=AS.CLOSED, created_at=1000.0)
    now = 1000.0 + 2 * 86400
    result = retention.purge_due("ret-user13", now=now, confirm=False)
    assert result["dry_run"] is True
    assert len(result["candidates"]) == 1
    assert storage.Collection("ret-user13", "assessments").load("a1") is not None


def test_purge_due_confirmed_actually_deletes():
    retention.set_policy("ret-user14", 1)
    _make_assessment("ret-user14", "a1", state=AS.CLOSED, created_at=1000.0)
    now = 1000.0 + 2 * 86400
    result = retention.purge_due("ret-user14", now=now, confirm=True)
    assert result["dry_run"] is False
    assert result["purged_assessment_ids"] == ["a1"]
    assert storage.Collection("ret-user14", "assessments").load("a1") is None


# ── route-level tests ─────────────────────────────────────────────────

def test_retention_settings_route_round_trip(client):
    from tests.conftest import login
    login(client, "route-ret-user1")
    r = client.get("/security/api/settings/retention")
    assert r.get_json()["policy"]["retention_days"] == 0

    r = client.post("/security/api/settings/retention", json={"retention_days": 45})
    assert r.status_code == 200
    assert r.get_json()["policy"]["retention_days"] == 45


def test_retention_settings_route_rejects_negative(client):
    from tests.conftest import login
    login(client, "route-ret-user2")
    r = client.post("/security/api/settings/retention", json={"retention_days": -5})
    assert r.status_code == 400


def test_purge_due_route_defaults_to_dry_run(client):
    from tests.conftest import login
    login(client, "route-ret-user3")
    client.post("/security/api/settings/retention", json={"retention_days": 0})
    r = client.post("/security/api/retention/purge-due", json={})
    assert r.status_code == 200
    assert r.get_json()["dry_run"] is True


def test_purge_due_route_requires_csrf(raw_client):
    from tests.conftest import login
    login(raw_client, "route-ret-user4")
    r = raw_client.post("/security/api/retention/purge-due", json={})
    assert r.status_code == 403
