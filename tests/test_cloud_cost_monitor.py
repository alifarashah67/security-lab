# -*- coding: utf-8 -*-
"""tests/test_cloud_cost_monitor.py — v26's live, read-only AWS Cost
Explorer monitoring (orchestra_security/cloud_cost_monitor.py):
settings validation, the hand-rolled SigV4 JSON POST (target-header
assertion, like ECR's), GetCostAndUsage parsing, the anomaly-detection
threshold logic (multiplier AND absolute-floor, both required), and the
route-level finding-creation-only-on-anomaly behavior. HTTP is always
monkeypatched via a FakeConn, never a real network call."""

import json

import pytest

from orchestra_security import aws_scan, cloud_cost_monitor, storage


def _mark_evidence_ready(user_id, aid):
    coll = storage.Collection(user_id, "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn_factory(status, body, capture=None):
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            if capture is not None:
                capture["method"] = method
                capture["path"] = path
                capture["host"] = self._host
                capture["headers"] = headers
                capture["body"] = body

        def getresponse(self):
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


def _ce_response(amounts_by_date):
    return {
        "ResultsByTime": [
            {"TimePeriod": {"Start": d, "End": d}, "Total": {"UnblendedCost": {"Amount": str(a), "Unit": "USD"}}}
            for d, a in amounts_by_date
        ]
    }


def _set_creds(user_id):
    aws_scan.set_settings(user_id, access_key_id="AKIAEXAMPLE", secret_access_key="shh", region="us-east-1")


# ── settings ─────────────────────────────────────────────────────────

def test_default_settings():
    s = cloud_cost_monitor.get_settings("ccm-user1")
    assert s == {"lookback_days": 14, "anomaly_multiplier": 2.0, "min_absolute_increase_usd": 5.0}


def test_set_settings_updates_values():
    s = cloud_cost_monitor.set_settings("ccm-user2", lookback_days=7, anomaly_multiplier=3.0,
                                         min_absolute_increase_usd=10.0)
    assert s == {"lookback_days": 7, "anomaly_multiplier": 3.0, "min_absolute_increase_usd": 10.0}


def test_set_settings_rejects_too_short_lookback():
    with pytest.raises(cloud_cost_monitor.CloudCostMonitorError, match="at least 3"):
        cloud_cost_monitor.set_settings("ccm-user3", lookback_days=2)


def test_set_settings_rejects_multiplier_not_greater_than_one():
    with pytest.raises(cloud_cost_monitor.CloudCostMonitorError, match="greater than 1.0"):
        cloud_cost_monitor.set_settings("ccm-user4", anomaly_multiplier=1.0)


def test_set_settings_rejects_negative_min_increase():
    with pytest.raises(cloud_cost_monitor.CloudCostMonitorError, match="cannot be negative"):
        cloud_cost_monitor.set_settings("ccm-user5", min_absolute_increase_usd=-1.0)


# ── SigV4 signing / request shape ───────────────────────────────────

def test_ce_request_uses_json_target_header(monkeypatch):
    _set_creds("ccm-user6")
    capture = {}
    FakeConn = _fake_conn_factory(200, _ce_response([("2026-09-01", "10.00")]), capture=capture)
    monkeypatch.setattr(cloud_cost_monitor.http.client, "HTTPSConnection", FakeConn)
    cloud_cost_monitor.get_daily_cost("ccm-user6", lookback_days=3)
    assert capture["headers"]["X-Amz-Target"] == "AWSInsightsIndexService.GetCostAndUsage"
    assert capture["host"] == "ce.us-east-1.amazonaws.com"
    assert capture["method"] == "POST"


def test_ce_endpoint_is_fixed_regardless_of_configured_region(monkeypatch):
    """Cost Explorer has exactly one API region -- must stay
    ce.us-east-1.amazonaws.com even if aws_scan.py's region is
    something else entirely."""
    aws_scan.set_settings("ccm-user7", access_key_id="AKIAEXAMPLE", secret_access_key="shh", region="eu-west-1")
    capture = {}
    FakeConn = _fake_conn_factory(200, _ce_response([("2026-09-01", "1.00")]), capture=capture)
    monkeypatch.setattr(cloud_cost_monitor.http.client, "HTTPSConnection", FakeConn)
    cloud_cost_monitor.get_daily_cost("ccm-user7", lookback_days=3)
    assert capture["host"] == "ce.us-east-1.amazonaws.com"


def test_no_credentials_raises_aws_scan_error():
    with pytest.raises(aws_scan.AWSScanError, match="no AWS credentials"):
        cloud_cost_monitor.get_daily_cost("ccm-user8-nocreds")


def test_non_200_raises_cloud_cost_monitor_error(monkeypatch):
    _set_creds("ccm-user9")
    FakeConn = _fake_conn_factory(403, b'{"__type":"AccessDeniedException"}')
    monkeypatch.setattr(cloud_cost_monitor.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(cloud_cost_monitor.CloudCostMonitorError, match="HTTP 403"):
        cloud_cost_monitor.get_daily_cost("ccm-user9", lookback_days=3)


# ── daily cost parsing ──────────────────────────────────────────────

def test_get_daily_cost_parses_amounts(monkeypatch):
    _set_creds("ccm-user10")
    FakeConn = _fake_conn_factory(200, _ce_response([
        ("2026-09-01", "12.34"), ("2026-09-02", "15.00"),
    ]))
    monkeypatch.setattr(cloud_cost_monitor.http.client, "HTTPSConnection", FakeConn)
    daily = cloud_cost_monitor.get_daily_cost("ccm-user10", lookback_days=3)
    assert daily == [
        {"date": "2026-09-01", "amount_usd": 12.34},
        {"date": "2026-09-02", "amount_usd": 15.0},
    ]


# ── anomaly detection ────────────────────────────────────────────────

def test_no_anomaly_when_spend_is_stable():
    daily = [{"date": "d1", "amount_usd": 10.0}, {"date": "d2", "amount_usd": 11.0},
              {"date": "d3", "amount_usd": 10.5}]
    result = cloud_cost_monitor.detect_anomaly("ccm-user11", daily=daily)
    assert result["anomaly"] is False


def test_anomaly_when_spend_spikes_beyond_multiplier_and_absolute_floor():
    cloud_cost_monitor.set_settings("ccm-user12", anomaly_multiplier=2.0, min_absolute_increase_usd=5.0)
    daily = [{"date": "d1", "amount_usd": 10.0}, {"date": "d2", "amount_usd": 10.0},
              {"date": "d3", "amount_usd": 50.0}]
    result = cloud_cost_monitor.detect_anomaly("ccm-user12", daily=daily)
    assert result["anomaly"] is True
    assert result["latest_amount_usd"] == 50.0
    assert result["mean_prior_days_usd"] == 10.0


def test_multiplier_exceeded_but_absolute_floor_not_met_is_not_anomaly():
    """Guards against false positives on near-zero-spend accounts: a
    4.5x multiplier jump from $0.02 to $0.09 is meaningless in dollar
    terms and must NOT be flagged."""
    cloud_cost_monitor.set_settings("ccm-user13", anomaly_multiplier=2.0, min_absolute_increase_usd=5.0)
    daily = [{"date": "d1", "amount_usd": 0.02}, {"date": "d2", "amount_usd": 0.02},
              {"date": "d3", "amount_usd": 0.09}]
    result = cloud_cost_monitor.detect_anomaly("ccm-user13", daily=daily)
    assert result["anomaly"] is False


def test_not_enough_days_is_not_an_error():
    result = cloud_cost_monitor.detect_anomaly("ccm-user14", daily=[{"date": "d1", "amount_usd": 5.0}])
    assert result["anomaly"] is False
    assert "not enough days" in result["reason"]


# ── route-level tests ───────────────────────────────────────────────────

def test_settings_route(client):
    from tests.conftest import login
    login(client, "ccm-route-user1")
    r = client.get("/security/api/settings/cloud-cost-monitor")
    assert r.status_code == 200
    assert r.get_json()["settings"]["lookback_days"] == 14


def test_daily_route_surfaces_credential_error(client):
    from tests.conftest import login
    login(client, "ccm-route-user2-nocreds")
    r = client.get("/security/api/cloud-cost-monitor/daily")
    assert r.status_code == 400
    assert "AWS credentials" in r.get_json()["error"]


def test_check_route_creates_finding_only_on_anomaly(client, monkeypatch):
    from tests.conftest import login
    login(client, "ccm-route-user3")
    _set_creds("ccm-route-user3")
    r = client.post("/security/api/assessments", json={"name": "Cost Monitor Route Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("ccm-route-user3", aid)

    FakeConn = _fake_conn_factory(200, _ce_response([
        ("2026-09-01", "10.00"), ("2026-09-02", "10.00"), ("2026-09-03", "100.00"),
    ]))
    monkeypatch.setattr(cloud_cost_monitor.http.client, "HTTPSConnection", FakeConn)

    r = client.post(f"/security/api/assessments/{aid}/cloud-cost-monitor/check")
    assert r.status_code == 200
    body = r.get_json()
    assert body["result"]["anomaly"] is True
    assert body["finding"] is not None
    assert body["finding"]["category"] == "aws_cost_anomaly"
    assert body["finding"]["severity"] == "INFO"


def test_check_route_no_finding_when_stable(client, monkeypatch):
    from tests.conftest import login
    login(client, "ccm-route-user4")
    _set_creds("ccm-route-user4")
    r = client.post("/security/api/assessments", json={"name": "Cost Monitor Stable Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("ccm-route-user4", aid)

    FakeConn = _fake_conn_factory(200, _ce_response([
        ("2026-09-01", "10.00"), ("2026-09-02", "10.50"), ("2026-09-03", "10.20"),
    ]))
    monkeypatch.setattr(cloud_cost_monitor.http.client, "HTTPSConnection", FakeConn)

    r = client.post(f"/security/api/assessments/{aid}/cloud-cost-monitor/check")
    assert r.status_code == 200
    body = r.get_json()
    assert body["result"]["anomaly"] is False
    assert body["finding"] is None
