# -*- coding: utf-8 -*-
"""tests/test_cloud_logging_audit.py — v37's cloud audit-logging coverage
check (orchestra_security/cloud_logging_audit.py). AWS is faked at the HTTP
level (JSON 1.1 CloudTrail/Logs + Query EC2/S3 XML); Azure/GCP at their
existing helpers -- never a real call."""

import datetime
import json

import pytest

from orchestra_security import (aws_scan, azure_scan, cloud_logging_audit as cla, cloud_native_findings, compliance,
                                gcp_scan, storage)

EC2 = "http://ec2.amazonaws.com/doc/2016-11-15/"
S3 = "http://s3.amazonaws.com/doc/2006-03-01/"


class _Resp:
    def __init__(self, status, body):
        self.status, self._b = status, body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._b


def _vpcs(*ids):
    items = "".join(f"<item><vpcId>{v}</vpcId><cidrBlock>10.0.0.0/16</cidrBlock></item>" for v in ids)
    return f'<DescribeVpcsResponse xmlns="{EC2}"><vpcSet>{items}</vpcSet></DescribeVpcsResponse>'.encode()


def _flowlogs(*active):
    items = "".join(f"<item><resourceId>{v}</resourceId><flowLogStatus>ACTIVE</flowLogStatus></item>" for v in active)
    return f'<DescribeFlowLogsResponse xmlns="{EC2}"><flowLogSet>{items}</flowLogSet></DescribeFlowLogsResponse>'.encode()


def _lifecycle(days):
    return (f'<LifecycleConfiguration xmlns="{S3}"><Rule><ID>x</ID><Status>Enabled</Status>'
            f'<Expiration><Days>{days}</Days></Expiration></Rule></LifecycleConfiguration>').encode()


def _fake_aws(monkeypatch, *, trails, logging_arns, vpcs=("vpc-1",), flow=("vpc-1",), lifecycle=None,
              log_groups=None, seen=None):
    aws_scan.set_settings("cla-aws", access_key_id="AKIA", secret_access_key="s", region="eu-central-1")

    class FakeConn:
        def __init__(self, host, *a, **k):
            self.host = host

        def request(self, method, path, body=None, headers=None):
            self.method, self.path, self.body, self.headers = method, path, body, headers or {}
            if seen is not None:
                seen.append((self.host, self.headers.get("X-Amz-Target"), self.headers))

        def getresponse(self):
            t = self.headers.get("X-Amz-Target", "")
            if t.endswith("DescribeTrails"):
                return _Resp(200, {"trailList": trails})
            if t.endswith("GetTrailStatus"):
                return _Resp(200, {"IsLogging": json.loads(self.body)["Name"] in logging_arns})
            if t.endswith("DescribeLogGroups"):
                return _Resp(200, {"logGroups": log_groups or []})
            if "DescribeVpcs" in self.path:
                return _Resp(200, _vpcs(*vpcs))
            if "DescribeFlowLogs" in self.path:
                return _Resp(200, _flowlogs(*flow))
            if "lifecycle" in self.path:
                return _Resp(200, _lifecycle(lifecycle)) if lifecycle else _Resp(404, b"<Error><Code>NoSuchLifecycleConfiguration</Code></Error>")
            raise AssertionError(f"unexpected request {self.host}{self.path} {t}")

        def close(self):
            pass

    monkeypatch.setattr(cla.http.client, "HTTPSConnection", FakeConn)
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", FakeConn)


def _trail(name, multi=True, validation=True, bucket="ct-logs", lg=None):
    t = {"Name": name, "TrailARN": f"arn:aws:cloudtrail:eu-central-1:1:trail/{name}", "IsMultiRegionTrail": multi,
         "LogFileValidationEnabled": validation, "S3BucketName": bucket, "HomeRegion": "eu-central-1"}
    if lg:
        t["CloudWatchLogsLogGroupArn"] = f"arn:aws:logs:eu-central-1:1:log-group:{lg}:*"
    return t


def _cats(findings):
    return sorted(f["category"] for f in findings)


def test_aws_well_configured_account_is_clean(monkeypatch):
    t = _trail("main", lg="ct-group")
    _fake_aws(monkeypatch, trails=[t], logging_arns={t["TrailARN"]}, lifecycle=400,
              log_groups=[{"logGroupName": "ct-group", "retentionInDays": 731}])
    findings, summary = cla.scan_findings("cla-aws", "aws")
    assert findings == [] and summary["logging_trails"] == 1


def test_aws_no_logging_trail_is_critical(monkeypatch):
    t = _trail("stopped")
    _fake_aws(monkeypatch, trails=[t], logging_arns=set())
    findings, _ = cla.scan_findings("cla-aws", "aws")
    assert [(f["category"], f["severity_hint"]) for f in findings] == [("logging_cloudtrail_missing", "CRITICAL")]


def test_aws_gaps(monkeypatch):
    t = _trail("single", multi=False, validation=False, lg="ct-group")
    _fake_aws(monkeypatch, trails=[t], logging_arns={t["TrailARN"]}, vpcs=("vpc-1", "vpc-2", "vpc-3"), flow=("vpc-1",),
              lifecycle=30, log_groups=[{"logGroupName": "ct-group", "retentionInDays": 14}])
    findings, _ = cla.scan_findings("cla-aws", "aws")
    assert _cats(findings) == ["logging_cloudtrail_no_validation", "logging_cloudtrail_not_multiregion",
                               "logging_short_retention", "logging_short_retention", "logging_vpc_flow_logs_missing"]
    vpc = next(f for f in findings if f["category"] == "logging_vpc_flow_logs_missing")
    assert "vpc-2" in vpc["deterministic_reasoning"] and "vpc-1" not in vpc["endpoint"]


def test_aws_json11_requests_are_signed_including_target(monkeypatch):
    seen = []
    t = _trail("main")
    _fake_aws(monkeypatch, trails=[t], logging_arns={t["TrailARN"]}, seen=seen)
    cla.scan_findings("cla-aws", "aws")
    host, target, headers = next(x for x in seen if x[1] and x[1].endswith("DescribeTrails"))
    assert host == "cloudtrail.eu-central-1.amazonaws.com"
    assert "SignedHeaders=content-type;host;x-amz-date;x-amz-target" in headers["Authorization"]
    assert headers["Content-Type"] == "application/x-amz-json-1.1"


def test_json11_signature_is_deterministic():
    """Same inputs + same timestamp -> same signature (catches accidental nondeterminism)."""
    sigs = []
    class Capture:
        def __init__(self, *a, **k):
            pass
        def request(self, method, path, body=None, headers=None):
            sigs.append(headers["Authorization"])
        def getresponse(self):
            return _Resp(200, {})
        def close(self):
            pass
    now = datetime.datetime(2026, 10, 3, tzinfo=datetime.timezone.utc)
    orig = cla.http.client.HTTPSConnection
    cla.http.client.HTTPSConnection = Capture
    try:
        for _ in range(2):
            cla._aws_json11("cloudtrail", "eu-central-1", cla._CT + "DescribeTrails", {}, "AKIA", "s", now=now)
    finally:
        cla.http.client.HTTPSConnection = orig
    assert sigs[0] == sigs[1] and "Credential=AKIA/20261003/eu-central-1/cloudtrail/aws4_request" in sigs[0]


# ── Azure ────────────────────────────────────────────────────────────────

def _fake_azure(monkeypatch, docs):
    monkeypatch.setattr(azure_scan, "_credentials", lambda uid: ("t", "c", "s", "sub-1"))
    monkeypatch.setattr(azure_scan, "_get_access_token", lambda *a: "tok")
    def get(path, token):
        for prefix, doc in docs.items():
            if path.startswith(prefix):
                return doc
        raise AssertionError(path)
    monkeypatch.setattr(azure_scan, "_signed_get", get)


def test_azure_not_exported(monkeypatch):
    _fake_azure(monkeypatch, {"/subscriptions/sub-1/providers/Microsoft.Insights/diagnosticSettings": {"value": []}})
    findings, _ = cla.scan_findings("cla-az", "azure")
    assert [(f["category"], f["severity_hint"]) for f in findings] == [("logging_azure_activity_log_unrouted", "HIGH")]


def test_azure_missing_categories_and_short_workspace_retention(monkeypatch):
    ws = "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law1"
    _fake_azure(monkeypatch, {
        "/subscriptions/sub-1/providers/Microsoft.Insights/diagnosticSettings": {"value": [{"properties": {
            "workspaceId": ws, "logs": [{"category": "Administrative", "enabled": True},
                                        {"category": "Security", "enabled": False}]}}]},
        ws: {"properties": {"retentionInDays": 30}}})
    findings, _ = cla.scan_findings("cla-az", "azure")
    assert _cats(findings) == ["logging_azure_activity_categories_missing", "logging_short_retention"]
    assert "Security, Policy" in findings[0]["title"] or "Security, Policy" in findings[1]["title"]


# ── GCP ──────────────────────────────────────────────────────────────────

def _fake_gcp(monkeypatch, policy, bucket_days, sinks, subnets):
    monkeypatch.setattr(gcp_scan, "_credentials", lambda uid: ({"client_email": "x"}, "proj"))
    monkeypatch.setattr(cloud_native_findings, "_scc_access_token", lambda sa: "tok")
    def call(method, host, path, token, body=None):
        if path.endswith(":getIamPolicy"):
            assert method == "POST" and body == {"options": {"requestedPolicyVersion": 3}}
            return policy
        if path.endswith("/buckets/_Default"):
            return {"retentionDays": bucket_days}
        if path.endswith("/sinks"):
            return {"sinks": sinks}
        if "aggregated/subnetworks" in path:
            return {"items": {"regions/europe-west1": {"subnetworks": subnets}}}
        raise AssertionError(path)
    monkeypatch.setattr(cla, "_gcp_call", call)


def test_gcp_gaps_and_sink_lowers_retention_severity(monkeypatch):
    _fake_gcp(monkeypatch, {"auditConfigs": []}, 30, [{"name": "_Default"}, {"name": "to-bq"}],
              [{"name": "a", "logConfig": {"enable": True}}, {"name": "b"}, {"name": "proxy", "purpose": "REGIONAL_MANAGED_PROXY"}])
    findings, _ = cla.scan_findings("cla-gcp", "gcp")
    by = {f["category"]: f for f in findings}
    assert set(by) == {"logging_gcp_data_access_logs_off", "logging_short_retention", "logging_gcp_subnet_flow_logs_off"}
    assert by["logging_short_retention"]["severity_hint"] == "LOW"
    assert by["logging_gcp_subnet_flow_logs_off"]["endpoint"] == "b"


def test_gcp_clean(monkeypatch):
    _fake_gcp(monkeypatch, {"auditConfigs": [{"service": "allServices", "auditLogConfigs": [
        {"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}, {"logType": "ADMIN_READ"}]}]}, 400, [],
              [{"name": "a", "logConfig": {"enable": True}}])
    findings, summary = cla.scan_findings("cla-gcp2", "gcp")
    assert findings == [] and summary["default_bucket_retention_days"] == 400


# ── settings / mapping / route ───────────────────────────────────────────

def test_settings():
    assert cla.get_settings("cla-s")["min_retention_days"] == 365
    assert cla.set_settings("cla-s", min_retention_days=90)["min_retention_days"] == 90
    with pytest.raises(cla.CloudLoggingAuditError, match="between"):
        cla.set_settings("cla-s", min_retention_days=5)
    with pytest.raises(cla.CloudLoggingAuditError, match="unknown provider"):
        cla.scan_findings("cla-s", "oracle")


@pytest.mark.parametrize("cat", ["logging_cloudtrail_missing", "logging_cloudtrail_not_multiregion",
                                 "logging_cloudtrail_no_validation", "logging_short_retention",
                                 "logging_vpc_flow_logs_missing", "logging_azure_activity_log_unrouted",
                                 "logging_azure_activity_categories_missing", "logging_gcp_data_access_logs_off",
                                 "logging_gcp_subnet_flow_logs_off"])
def test_categories_map_to_logging_bucket(cat):
    assert compliance.map_finding_category(cat) == ("A09", "CIS-8", "AU-6", "A.8.16", "prefix_fallback")


def test_route(client, monkeypatch):
    from tests.conftest import login
    login(client, "cla-route")
    assert client.post("/security/api/settings/cloud-logging-audit", json={"min_retention_days": 180}).status_code == 200
    aid = client.post("/security/api/assessments", json={"name": "Logs"}).get_json()["assessment"]["id"]
    coll = storage.Collection("cla-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    assert client.post(f"/security/api/assessments/{aid}/cloud-logging-audit/oracle/run", json={}).status_code == 400
    assert client.post(f"/security/api/assessments/{aid}/cloud-logging-audit/aws/run", json={}).status_code == 400  # no creds
    _fake_azure(monkeypatch, {"/subscriptions/sub-1/providers/Microsoft.Insights/diagnosticSettings": {"value": []}})
    r = client.post(f"/security/api/assessments/{aid}/cloud-logging-audit/azure/run", json={})
    assert r.status_code == 200 and [f["category"] for f in r.get_json()["findings"]] == ["logging_azure_activity_log_unrouted"]
