# -*- coding: utf-8 -*-
"""tests/test_cloud_native_findings.py — v31's live cloud-native
findings aggregation (orchestra_security/cloud_native_findings.py):
AWS GuardDuty (GET ListDetectors + POST ListFindings/GetFindings),
AWS Security Hub (POST GetFindings), Azure Defender for Cloud (ARM GET,
reusing azure_scan.py's token exchange), and GCP Security Command
Center (its own RS256 JWT with a broader scope than gcp_scan.py's).
Same FakeConn-monkeypatching convention as test_aws_scan.py/etc --
never a real network call."""

import json

import pytest

from orchestra_security import aws_scan, azure_scan, cloud_native_findings as cnf, gcp_scan, storage

cryptography = pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def _fake_service_account_json():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return json.dumps({
        "type": "service_account", "project_id": "my-gcp-project", "private_key": pem,
        "client_email": "seclab@my-gcp-project.iam.gserviceaccount.com",
        "token_uri": "https://oauth2.googleapis.com/token",
    })


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _seq_conn(responses):
    """responses: an ordered list of (status, body), one per call made
    (regardless of host) -- for GuardDuty's ListDetectors -> ListFindings
    -> GetFindings dependent call chain, which always hits the SAME
    host but different paths in a fixed order."""
    state = {"n": 0}

    class FakeConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, body=None, headers=None):
            pass

        def getresponse(self):
            status, body = responses[state["n"]]
            state["n"] += 1
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


def _host_conn(responses_by_host):
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            pass

        def getresponse(self):
            status, body = responses_by_host[self._host]
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


# ── settings ──────────────────────────────────────────────────────────

def test_default_settings():
    assert cnf.get_settings("cnf-user1") == {"gcp_scc_parent": ""}


def test_set_settings_validates_scc_parent_prefix():
    with pytest.raises(cnf.CloudNativeFindingsError):
        cnf.set_settings("cnf-user2", gcp_scc_parent="not-a-valid-parent")


def test_set_settings_accepts_valid_prefixes():
    for prefix in ("organizations/123", "folders/456", "projects/789"):
        s = cnf.set_settings("cnf-user3", gcp_scc_parent=prefix)
        assert s["gcp_scc_parent"] == prefix


# ── AWS GuardDuty ────────────────────────────────────────────────────

def test_guardduty_no_detector_returns_empty(monkeypatch):
    aws_scan.set_settings("cnf-user4", access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", _seq_conn([
        (200, {"detectorIds": []}),
    ]))
    assert cnf.fetch_guardduty_findings("cnf-user4") == []


def test_guardduty_full_pull_and_shaping(monkeypatch):
    aws_scan.set_settings("cnf-user5", access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", _seq_conn([
        (200, {"detectorIds": ["det1"]}),
        (200, {"findingIds": ["f1"]}),
        (200, {"findings": [{
            "Id": "f1", "Type": "Recon:EC2/PortProbeUnprotectedPort", "Title": "Port probe detected",
            "Severity": 5.5, "Region": "us-east-1", "Description": "A port probe was detected.",
            "Resource": {"InstanceDetails": {"InstanceId": "i-0123"}},
        }]}),
    ]))
    raw = cnf.scan_findings("cnf-user5", "aws_guardduty")
    assert len(raw) == 1
    assert raw[0]["category"] == "aws_guardduty_finding"
    assert raw[0]["severity_hint"] == "MEDIUM"
    assert raw[0]["affected_asset"] == "i-0123"
    assert raw[0]["endpoint"] == "f1"


def test_guardduty_severity_bands():
    assert cnf._guardduty_severity(8.5) == "HIGH"
    assert cnf._guardduty_severity(5.0) == "MEDIUM"
    assert cnf._guardduty_severity(1.0) == "LOW"
    assert cnf._guardduty_severity(None) == "PROVISIONAL"


# ── AWS Security Hub ─────────────────────────────────────────────────

def test_securityhub_shaping(monkeypatch):
    aws_scan.set_settings("cnf-user6", access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", _seq_conn([
        (200, {"Findings": [{
            "Id": "arn:aws:securityhub:...:finding/1", "Title": "S3 bucket without encryption",
            "Severity": {"Label": "HIGH"}, "ProductName": "Security Hub",
            "Description": "This bucket has no default encryption.",
            "Resources": [{"Id": "arn:aws:s3:::my-bucket"}],
        }]}),
    ]))
    raw = cnf.scan_findings("cnf-user6", "aws_securityhub")
    assert len(raw) == 1
    assert raw[0]["category"] == "aws_securityhub_finding"
    assert raw[0]["severity_hint"] == "HIGH"
    assert raw[0]["affected_asset"] == "arn:aws:s3:::my-bucket"


def test_securityhub_informational_downgraded_to_medium(monkeypatch):
    aws_scan.set_settings("cnf-user7", access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", _seq_conn([
        (200, {"Findings": [{
            "Id": "f2", "Title": "Info finding", "Severity": {"Label": "INFORMATIONAL"},
            "Resources": [{"Id": "res-1"}],
        }]}),
    ]))
    raw = cnf.scan_findings("cnf-user7", "aws_securityhub")
    assert raw[0]["severity_hint"] == "MEDIUM"


# ── Azure Defender for Cloud ─────────────────────────────────────────

def test_defender_only_flags_unhealthy(monkeypatch):
    azure_scan.set_settings("cnf-user8", tenant_id="t", client_id="c", client_secret="s", subscription_id="sub1")
    monkeypatch.setattr(azure_scan.http.client, "HTTPSConnection", _host_conn({
        "login.microsoftonline.com": (200, {"access_token": "tok"}),
        "management.azure.com": (200, {"value": [
            {"id": "/subscriptions/sub1/assess/1", "name": "assess1",
             "properties": {"displayName": "Disk encryption should be enabled",
                            "status": {"code": "Unhealthy", "severity": "High"},
                            "resourceDetails": {"Id": "/subscriptions/sub1/vm1"}}},
            {"id": "/subscriptions/sub1/assess/2", "name": "assess2",
             "properties": {"displayName": "Healthy thing", "status": {"code": "Healthy"}}},
        ]}),
    }))
    raw = cnf.scan_findings("cnf-user8", "azure_defender")
    assert len(raw) == 1
    assert raw[0]["category"] == "azure_defender_finding"
    assert raw[0]["severity_hint"] == "HIGH"
    assert raw[0]["affected_asset"] == "/subscriptions/sub1/vm1"


# ── GCP Security Command Center ──────────────────────────────────────

def test_scc_requires_parent_configured(monkeypatch):
    gcp_scan.set_settings("cnf-user9", project_id="p1", service_account_json_text=_fake_service_account_json())
    with pytest.raises(cnf.CloudNativeFindingsError, match="gcp_scc_parent"):
        cnf.fetch_scc_findings("cnf-user9")


def test_scc_shaping(monkeypatch):
    gcp_scan.set_settings("cnf-user10", project_id="p1", service_account_json_text=_fake_service_account_json())
    cnf.set_settings("cnf-user10", gcp_scc_parent="projects/p1")
    monkeypatch.setattr(cnf.http.client, "HTTPSConnection", _host_conn({
        "oauth2.googleapis.com": (200, {"access_token": "tok"}),
        "securitycenter.googleapis.com": (200, {"listFindingsResults": [
            {"finding": {"name": "organizations/1/sources/2/findings/3",
                         "category": "OPEN_FIREWALL", "severity": "HIGH", "state": "ACTIVE",
                         "resourceName": "//compute.googleapis.com/projects/p1/firewalls/fw1"}},
        ]}),
    }))
    raw = cnf.scan_findings("cnf-user10", "gcp_scc")
    assert len(raw) == 1
    assert raw[0]["category"] == "gcp_scc_finding"
    assert raw[0]["severity_hint"] == "HIGH"
    assert raw[0]["affected_asset"] == "//compute.googleapis.com/projects/p1/firewalls/fw1"


def test_scc_requires_cryptography_when_absent(monkeypatch):
    gcp_scan.set_settings("cnf-user11", project_id="p1", service_account_json_text=_fake_service_account_json())
    cnf.set_settings("cnf-user11", gcp_scc_parent="projects/p1")
    monkeypatch.setattr(cnf, "HAVE_CRYPTOGRAPHY", False)
    with pytest.raises(cnf.CloudNativeFindingsError, match="cryptography"):
        cnf.fetch_scc_findings("cnf-user11")


# ── dispatch ─────────────────────────────────────────────────────────

def test_scan_findings_rejects_unknown_provider():
    with pytest.raises(cnf.CloudNativeFindingsError, match="unknown provider"):
        cnf.scan_findings("cnf-user12", "aws_inspector")


# ── route-level tests ─────────────────────────────────────────────────

def test_settings_route(client):
    from tests.conftest import login
    login(client, "cnf-route-user1")
    r = client.get("/security/api/settings/cloud-native-findings")
    assert r.status_code == 200
    r = client.post("/security/api/settings/cloud-native-findings", json={"gcp_scc_parent": "projects/42"})
    assert r.status_code == 200
    assert r.get_json()["settings"]["gcp_scc_parent"] == "projects/42"


def test_run_route_rejects_unknown_provider(client):
    from tests.conftest import login
    login(client, "cnf-route-user2")
    r = client.post("/security/api/assessments", json={"name": "CNF Route Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/cloud-native-findings/bogus/run", json={})
    assert r.status_code == 400


def test_run_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "cnf-route-user3")
    client.post("/security/api/settings/aws-scan",
                json={"access_key_id": "AKIA", "secret_access_key": "s", "region": "us-east-1"})
    r = client.post("/security/api/assessments", json={"name": "CNF Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("cnf-route-user3", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)

    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", _seq_conn([
        (200, {"Findings": [{
            "Id": "f1", "Title": "Finding", "Severity": {"Label": "MEDIUM"}, "Resources": [{"Id": "res-1"}],
        }]}),
    ]))
    r = client.post(f"/security/api/assessments/{aid}/cloud-native-findings/aws_securityhub/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    findings = r.get_json()["findings"]
    assert len(findings) == 1
    assert all(f["evidence_ids"] for f in findings)


def test_run_route_fails_without_credentials(client):
    from tests.conftest import login
    login(client, "cnf-route-user4")
    r = client.post("/security/api/assessments", json={"name": "CNF Route Test 3"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("cnf-route-user4", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)
    r = client.post(f"/security/api/assessments/{aid}/cloud-native-findings/aws_guardduty/run", json={})
    assert r.status_code == 400
