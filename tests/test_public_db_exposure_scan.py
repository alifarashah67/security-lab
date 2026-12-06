# -*- coding: utf-8 -*-
"""tests/test_public_db_exposure_scan.py — v31's live public database
exposure scan (orchestra_security/public_db_exposure_scan.py): AWS RDS
DescribeDBInstances (reusing aws_scan.py's SigV4 GET signer) and GCP
Cloud SQL instances.list (its own RS256 JWT, a broader scope than
gcp_scan.py's). Same FakeConn-monkeypatching convention as
test_aws_scan.py -- never a real network call. See
tests/test_db_exposure_probe.py for the Redis/MongoDB adapter half."""

import json

import pytest

from orchestra_security import aws_scan, gcp_scan, public_db_exposure_scan as dbx, storage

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


_RDS_XML_MIXED = (
    b'<?xml version="1.0"?>'
    b'<DescribeDBInstancesResponse xmlns="http://rds.amazonaws.com/doc/2014-10-31/">'
    b'<DescribeDBInstancesResult><DBInstances>'
    b'<DBInstance><DBInstanceIdentifier>public-db</DBInstanceIdentifier><Engine>postgres</Engine>'
    b'<PubliclyAccessible>true</PubliclyAccessible>'
    b'<Endpoint><Address>public-db.abc.us-east-1.rds.amazonaws.com</Address><Port>5432</Port></Endpoint>'
    b'</DBInstance>'
    b'<DBInstance><DBInstanceIdentifier>private-db</DBInstanceIdentifier><Engine>mysql</Engine>'
    b'<PubliclyAccessible>false</PubliclyAccessible>'
    b'<Endpoint><Address>private-db.abc.us-east-1.rds.amazonaws.com</Address><Port>3306</Port></Endpoint>'
    b'</DBInstance>'
    b'</DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>'
)


# ── AWS RDS ──────────────────────────────────────────────────────────

def test_list_rds_instances_parses_both(monkeypatch):
    aws_scan.set_settings("dbx-user1", access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection",
                         _host_conn({"rds.us-east-1.amazonaws.com": (200, _RDS_XML_MIXED)}))
    instances = dbx.list_rds_instances("dbx-user1")
    assert len(instances) == 2
    pub = next(i for i in instances if i["identifier"] == "public-db")
    assert pub["publicly_accessible"] is True
    priv = next(i for i in instances if i["identifier"] == "private-db")
    assert priv["publicly_accessible"] is False


def test_rds_findings_only_flag_public(monkeypatch):
    aws_scan.set_settings("dbx-user2", access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection",
                         _host_conn({"rds.us-east-1.amazonaws.com": (200, _RDS_XML_MIXED)}))
    raw = dbx.scan_findings("dbx-user2", "aws_rds")
    assert len(raw) == 1
    assert raw[0]["category"] == "aws_rds_publicly_accessible"
    assert raw[0]["severity_hint"] == "HIGH"
    assert raw[0]["affected_asset"] == "public-db"
    assert raw[0]["endpoint"] == "public-db.abc.us-east-1.rds.amazonaws.com:5432"


def test_rds_requires_credentials():
    with pytest.raises(aws_scan.AWSScanError):
        dbx.list_rds_instances("dbx-user3")


# ── GCP Cloud SQL ────────────────────────────────────────────────────

def test_cloudsql_flags_only_public_authorized(monkeypatch):
    gcp_scan.set_settings("dbx-user4", project_id="p1", service_account_json_text=_fake_service_account_json())
    monkeypatch.setattr(dbx.http.client, "HTTPSConnection", _host_conn({
        "oauth2.googleapis.com": (200, {"access_token": "tok"}),
        "sqladmin.googleapis.com": (200, {"items": [
            {"name": "public-instance", "databaseVersion": "POSTGRES_14",
             "settings": {"ipConfiguration": {"ipv4Enabled": True,
                                               "authorizedNetworks": [{"value": "0.0.0.0/0"}]}}},
            {"name": "scoped-instance", "databaseVersion": "MYSQL_8_0",
             "settings": {"ipConfiguration": {"ipv4Enabled": True,
                                               "authorizedNetworks": [{"value": "10.0.0.0/24"}]}}},
            {"name": "private-instance", "databaseVersion": "MYSQL_8_0",
             "settings": {"ipConfiguration": {"ipv4Enabled": False}}},
        ]}),
    }))
    instances = dbx.list_cloudsql_instances("dbx-user4")
    assert len(instances) == 3
    raw = dbx.scan_findings("dbx-user4", "gcp_cloudsql")
    assert len(raw) == 1
    assert raw[0]["category"] == "gcp_cloudsql_public_network"
    assert raw[0]["affected_asset"] == "public-instance"


def test_cloudsql_requires_cryptography_when_absent(monkeypatch):
    gcp_scan.set_settings("dbx-user5", project_id="p1", service_account_json_text=_fake_service_account_json())
    monkeypatch.setattr(dbx, "HAVE_CRYPTOGRAPHY", False)
    with pytest.raises(dbx.PublicDbExposureError, match="cryptography"):
        dbx.list_cloudsql_instances("dbx-user5")


# ── dispatch ─────────────────────────────────────────────────────────

def test_scan_findings_rejects_unknown_provider():
    with pytest.raises(dbx.PublicDbExposureError, match="unknown provider"):
        dbx.scan_findings("dbx-user6", "aws_elasticache")


# ── route-level tests ─────────────────────────────────────────────────

def test_run_route_rejects_unknown_provider(client):
    from tests.conftest import login
    login(client, "dbx-route-user1")
    r = client.post("/security/api/assessments", json={"name": "DB Exposure Route Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/public-db-exposure/mongo_atlas/run", json={})
    assert r.status_code == 400


def test_run_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "dbx-route-user2")
    client.post("/security/api/settings/aws-scan",
                json={"access_key_id": "AKIA", "secret_access_key": "s", "region": "us-east-1"})
    r = client.post("/security/api/assessments", json={"name": "DB Exposure Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("dbx-route-user2", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)

    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection",
                         _host_conn({"rds.us-east-1.amazonaws.com": (200, _RDS_XML_MIXED)}))
    r = client.post(f"/security/api/assessments/{aid}/public-db-exposure/aws_rds/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    findings = r.get_json()["findings"]
    assert len(findings) == 1
    assert all(f["evidence_ids"] for f in findings)


def test_run_route_fails_without_credentials(client):
    from tests.conftest import login
    login(client, "dbx-route-user3")
    r = client.post("/security/api/assessments", json={"name": "DB Exposure Route Test 3"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("dbx-route-user3", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)
    r = client.post(f"/security/api/assessments/{aid}/public-db-exposure/aws_rds/run", json={})
    assert r.status_code == 400
