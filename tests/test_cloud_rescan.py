# -*- coding: utf-8 -*-
"""tests/test_cloud_rescan.py — v25's opt-in automatic rescanning of
AWS/GCP/Azure/Kubernetes on the internal scheduler
(orchestra_security/cloud_rescan.py): settings, the interval gate, the
"most recently created open assessment" target selection, per-provider
credential-skip and per-provider failure isolation, and the
scheduler.py tick-shaped wrapper."""

import time

import pytest

from orchestra_security import aws_scan, azure_scan, cloud_rescan as cr, gcp_scan, k8s_scan, scheduler, storage


def _configure_aws(user_id):
    aws_scan.set_settings(user_id, access_key_id="AKIA123", secret_access_key="shh", region="us-east-1")


def _make_open_assessment(user_id, name="Test Assessment"):
    from orchestra_security.models import Assessment, new_id
    a = Assessment(id=new_id("asm"), owner_user_id=user_id, name=name)
    storage.Collection(user_id, "assessments").save(a.id, a.to_dict())
    coll = storage.Collection(user_id, "assessments")
    record = coll.load(a.id)
    record["state"] = "EVIDENCE_READY"
    coll.save(a.id, record)
    return record


# ── settings ──────────────────────────────────────────────────────────

def test_default_settings():
    s = cr.get_settings("crsc-user1")
    assert s == {"enabled": False, "interval_s": cr.DEFAULT_INTERVAL_S, "last_run_at": 0.0}


def test_set_settings():
    s = cr.set_settings("crsc-user2", enabled=True, interval_s=3600)
    assert s["enabled"] is True
    assert s["interval_s"] == 3600


def test_set_settings_rejects_too_short_interval():
    with pytest.raises(ValueError, match="at least 300"):
        cr.set_settings("crsc-user3", interval_s=60)


# ── gating ────────────────────────────────────────────────────────────

def test_disabled_by_default_returns_empty():
    _make_open_assessment("crsc-user4")
    _configure_aws("crsc-user4")
    results = cr.run_rescan_for_user("crsc-user4", now=time.time())
    assert results == {}


def test_no_open_assessment_returns_empty():
    cr.set_settings("crsc-user5", enabled=True)
    _configure_aws("crsc-user5")
    results = cr.run_rescan_for_user("crsc-user5", now=time.time())
    assert results == {}


def test_no_credentials_configured_returns_empty():
    cr.set_settings("crsc-user6", enabled=True)
    _make_open_assessment("crsc-user6")
    results = cr.run_rescan_for_user("crsc-user6", now=time.time())
    assert results == {}


def test_respects_interval_gate(monkeypatch):
    cr.set_settings("crsc-user7", enabled=True, interval_s=3600)
    _make_open_assessment("crsc-user7")
    _configure_aws("crsc-user7")
    monkeypatch.setattr(aws_scan, "scan_findings", lambda user_id: [])

    now = time.time()
    # first run succeeds (nothing due yet means last_run_at==0 -> due)
    r1 = cr.run_rescan_for_user("crsc-user7", now=now)
    assert r1 == {"aws": 0}
    # immediately again, well within the interval -- must be gated
    r2 = cr.run_rescan_for_user("crsc-user7", now=now + 10)
    assert r2 == {}
    # far enough later -- due again
    r3 = cr.run_rescan_for_user("crsc-user7", now=now + 3601)
    assert r3 == {"aws": 0}


def test_force_bypasses_interval_gate(monkeypatch):
    cr.set_settings("crsc-user8", enabled=True, interval_s=3600)
    _make_open_assessment("crsc-user8")
    _configure_aws("crsc-user8")
    monkeypatch.setattr(aws_scan, "scan_findings", lambda user_id: [])

    now = time.time()
    cr.run_rescan_for_user("crsc-user8", now=now)
    r2 = cr.run_rescan_for_user("crsc-user8", now=now + 10, force=True)
    assert r2 == {"aws": 0}


def test_force_still_requires_enabled():
    _make_open_assessment("crsc-user9")
    _configure_aws("crsc-user9")
    results = cr.run_rescan_for_user("crsc-user9", now=time.time(), force=True)
    assert results == {}


# ── multi-provider behavior ──────────────────────────────────────────

def test_creates_findings_for_configured_provider_only(monkeypatch):
    cr.set_settings("crsc-user10", enabled=True)
    _make_open_assessment("crsc-user10")
    _configure_aws("crsc-user10")  # only AWS configured -- gcp/azure/k8s left blank

    raw = [{
        "title": "Public bucket", "category": "aws_s3_public_acl", "severity_hint": "HIGH",
        "affected_asset": "my-bucket", "endpoint": "s3://my-bucket",
        "deterministic_reasoning": "test", "remediation_recommendation": "",
    }]
    monkeypatch.setattr(aws_scan, "scan_findings", lambda user_id: raw)

    results = cr.run_rescan_for_user("crsc-user10", now=time.time())
    assert results == {"aws": 1}
    findings = storage.Collection("crsc-user10", "findings").list_all()
    assert len(findings) == 1
    assert findings[0]["generated_by_tool"] == "cloud_rescan:aws"


def test_one_provider_failure_does_not_block_others(monkeypatch):
    cr.set_settings("crsc-user11", enabled=True)
    _make_open_assessment("crsc-user11")
    _configure_aws("crsc-user11")
    azure_scan.set_settings("crsc-user11", tenant_id="t1", client_id="c1",
                             client_secret="s1", subscription_id="sub1")

    monkeypatch.setattr(aws_scan, "scan_findings", lambda user_id: (_ for _ in ()).throw(aws_scan.AWSScanError("boom")))
    monkeypatch.setattr(azure_scan, "scan_findings", lambda user_id: [])

    results = cr.run_rescan_for_user("crsc-user11", now=time.time())
    assert "aws" not in results  # AWS failed and was skipped
    assert results.get("azure") == 0  # Azure still ran despite AWS's failure


def test_picks_most_recently_created_open_assessment(monkeypatch):
    cr.set_settings("crsc-user12", enabled=True)
    _configure_aws("crsc-user12")
    old = _make_open_assessment("crsc-user12", name="Older")
    new = _make_open_assessment("crsc-user12", name="Newer")
    # bump created_at explicitly to guarantee ordering regardless of clock resolution
    coll = storage.Collection("crsc-user12", "assessments")
    o = coll.load(old["id"]); o["created_at"] = 1000; coll.save(old["id"], o)
    n = coll.load(new["id"]); n["created_at"] = 2000; coll.save(new["id"], n)

    raw = [{
        "title": "x", "category": "aws_s3_public_acl", "severity_hint": "LOW",
        "affected_asset": "a", "endpoint": "e", "deterministic_reasoning": "r",
        "remediation_recommendation": "",
    }]
    monkeypatch.setattr(aws_scan, "scan_findings", lambda user_id: raw)
    cr.run_rescan_for_user("crsc-user12", now=time.time())
    findings = storage.Collection("crsc-user12", "findings").list_all()
    assert any(f["assessment_id"] == new["id"] for f in findings)
    assert not any(f["assessment_id"] == old["id"] for f in findings)


# ── scheduler.py tick-shaped wrapper ─────────────────────────────────

def test_check_all_if_due_wrapper(monkeypatch):
    cr.set_settings("crsc-user13", enabled=True)
    _make_open_assessment("crsc-user13")
    _configure_aws("crsc-user13")
    monkeypatch.setattr(aws_scan, "scan_findings", lambda user_id: [])
    assert cr.check_all_if_due("crsc-user13", now=time.time()) is True


def test_registered_in_scheduler_default_tick_funcs():
    funcs = scheduler._default_tick_funcs()
    names = [name for name, _ in funcs]
    assert "cloud_rescan.check_all_if_due" in names


# ── route-level tests ───────────────────────────────────────────────────

def test_settings_route(client):
    from tests.conftest import login
    login(client, "crsc-route-user1")
    r = client.get("/security/api/settings/cloud-rescan")
    assert r.status_code == 200
    assert r.get_json()["settings"]["enabled"] is False

    r = client.post("/security/api/settings/cloud-rescan", json={"enabled": True, "interval_s": 7200})
    assert r.status_code == 200
    settings = r.get_json()["settings"]
    assert settings["enabled"] is True
    assert settings["interval_s"] == 7200


def test_settings_route_rejects_short_interval(client):
    from tests.conftest import login
    login(client, "crsc-route-user2")
    r = client.post("/security/api/settings/cloud-rescan", json={"interval_s": 10})
    assert r.status_code == 400


def test_run_now_route(client, monkeypatch):
    from tests.conftest import login
    login(client, "crsc-route-user3")
    client.post("/security/api/settings/cloud-rescan", json={"enabled": True})
    client.post("/security/api/settings/aws-scan",
                json={"access_key_id": "AKIA1", "secret_access_key": "s1", "region": "us-east-1"})
    r = client.post("/security/api/assessments", json={"name": "Cloud Rescan Route Test"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("crsc-route-user3", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)

    monkeypatch.setattr(aws_scan, "scan_findings", lambda user_id: [])
    r = client.post("/security/api/cloud-rescan/run-now", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()["results"] == {"aws": 0}
