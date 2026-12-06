# -*- coding: utf-8 -*-
"""tests/test_aws_scan.py — v22's live read-only AWS account scanning
(orchestra_security/aws_scan.py): SigV4 signing, S3 bucket ACL /
ListBuckets, EC2 DescribeSecurityGroups, and its settings/run routes.
Same convention as test_github_code_scanning.py: every outbound call is
monkeypatched via a FakeConn, never a real network call."""

import json

import pytest

from orchestra_security import aws_scan, findings as findings_mod, storage

_LIST_BUCKETS_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Owner><ID>abc</ID><DisplayName>me</DisplayName></Owner>
  <Buckets>
    <Bucket><Name>public-bucket</Name><CreationDate>2024-01-01T00:00:00.000Z</CreationDate></Bucket>
    <Bucket><Name>private-bucket</Name><CreationDate>2024-01-01T00:00:00.000Z</CreationDate></Bucket>
  </Buckets>
</ListAllMyBucketsResult>"""

_PUBLIC_ACL_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Owner><ID>abc</ID><DisplayName>me</DisplayName></Owner>
  <AccessControlList>
    <Grant>
      <Grantee xsi:type="Group" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
        <URI>http://acs.amazonaws.com/groups/global/AllUsers</URI>
      </Grantee>
      <Permission>READ</Permission>
    </Grant>
  </AccessControlList>
</AccessControlPolicy>"""

_PRIVATE_ACL_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Owner><ID>abc</ID><DisplayName>me</DisplayName></Owner>
  <AccessControlList>
    <Grant>
      <Grantee xsi:type="CanonicalUser" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
        <ID>abc</ID><DisplayName>me</DisplayName>
      </Grantee>
      <Permission>FULL_CONTROL</Permission>
    </Grant>
  </AccessControlList>
</AccessControlPolicy>"""

_SECURITY_GROUPS_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<DescribeSecurityGroupsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
  <requestId>req-1</requestId>
  <securityGroupInfo>
    <item>
      <ownerId>111122223333</ownerId>
      <groupId>sg-open-ssh</groupId>
      <groupName>open-ssh-group</groupName>
      <ipPermissions>
        <item>
          <ipProtocol>tcp</ipProtocol>
          <fromPort>22</fromPort>
          <toPort>22</toPort>
          <groups/>
          <ipRanges>
            <item><cidrIp>0.0.0.0/0</cidrIp></item>
          </ipRanges>
        </item>
        <item>
          <ipProtocol>tcp</ipProtocol>
          <fromPort>443</fromPort>
          <toPort>443</toPort>
          <groups/>
          <ipRanges>
            <item><cidrIp>0.0.0.0/0</cidrIp></item>
          </ipRanges>
        </item>
      </ipPermissions>
    </item>
    <item>
      <ownerId>111122223333</ownerId>
      <groupId>sg-locked-down</groupId>
      <groupName>locked-down-group</groupName>
      <ipPermissions>
        <item>
          <ipProtocol>tcp</ipProtocol>
          <fromPort>443</fromPort>
          <toPort>443</toPort>
          <groups/>
          <ipRanges>
            <item><cidrIp>10.0.0.0/8</cidrIp></item>
          </ipRanges>
        </item>
      </ipPermissions>
    </item>
  </securityGroupInfo>
</DescribeSecurityGroupsResponse>"""


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body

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

        def getresponse(self):
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


def _fake_conn_router(responses_by_host):
    """responses_by_host: {host: (status, body)} -- routes based on the
    connection's host, since a single scan_findings() call issues
    requests to three different hosts (s3.amazonaws.com,
    <bucket>.s3.amazonaws.com per bucket, ec2.<region>.amazonaws.com)."""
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
    s = aws_scan.get_settings("aws-user1")
    assert s == {"access_key_id": "", "region": "us-east-1", "secret_configured": False}


def test_set_settings_stores_access_key_and_region_visibly():
    aws_scan.set_settings("aws-user2", access_key_id="AKIAEXAMPLE", secret_access_key="shh", region="us-west-2")
    s = aws_scan.get_settings("aws-user2")
    assert s["access_key_id"] == "AKIAEXAMPLE"
    assert s["region"] == "us-west-2"
    assert s["secret_configured"] is True


def test_settings_never_echo_secret_back():
    aws_scan.set_settings("aws-user3", access_key_id="AKIA", secret_access_key="topsecret")
    s = aws_scan.get_settings("aws-user3")
    assert "topsecret" not in json.dumps(s)
    assert "secret_access_key" not in s


def test_set_settings_rejects_blank_region():
    with pytest.raises(aws_scan.AWSScanError):
        aws_scan.set_settings("aws-user4", region="  ")


def test_scan_requires_credentials():
    with pytest.raises(aws_scan.AWSScanError):
        aws_scan.list_buckets("aws-user5")


# ── SigV4 signing ─────────────────────────────────────────────────────

def test_sigv4_headers_shape():
    headers = aws_scan._sigv4_headers(
        method="GET", service="s3", region="us-east-1", host="s3.amazonaws.com",
        canonical_uri="/", query_params={}, access_key_id="AKIA", secret_access_key="secret",
    )
    assert headers["Host"] == "s3.amazonaws.com"
    assert headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIA/")
    assert "SignedHeaders=host;x-amz-date" in headers["Authorization"]
    assert len(headers["X-Amz-Date"]) == 16 and headers["X-Amz-Date"].endswith("Z")


def test_sigv4_signature_changes_with_different_secret():
    h1 = aws_scan._sigv4_headers(method="GET", service="s3", region="us-east-1", host="h",
                                  canonical_uri="/", query_params={}, access_key_id="AKIA",
                                  secret_access_key="secret1")
    h2 = aws_scan._sigv4_headers(method="GET", service="s3", region="us-east-1", host="h",
                                  canonical_uri="/", query_params={}, access_key_id="AKIA",
                                  secret_access_key="secret2")
    assert h1["Authorization"] != h2["Authorization"]


# ── S3 ────────────────────────────────────────────────────────────────

def test_list_buckets(monkeypatch):
    aws_scan.set_settings("aws-user6", access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    FakeConn = _fake_conn_factory(200, _LIST_BUCKETS_XML)
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", FakeConn)
    buckets = aws_scan.list_buckets("aws-user6")
    assert buckets == ["public-bucket", "private-bucket"]


def test_get_bucket_acl_grants_flags_public_group(monkeypatch):
    aws_scan.set_settings("aws-user7", access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    FakeConn = _fake_conn_factory(200, _PUBLIC_ACL_XML)
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", FakeConn)
    grants = aws_scan.get_bucket_acl_grants("aws-user7", "public-bucket")
    assert len(grants) == 1
    assert grants[0]["grantee"] == "AllUsers (fully public)"
    assert grants[0]["permission"] == "READ"


def test_get_bucket_acl_grants_ignores_canonical_user_grants(monkeypatch):
    aws_scan.set_settings("aws-user8", access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    FakeConn = _fake_conn_factory(200, _PRIVATE_ACL_XML)
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", FakeConn)
    grants = aws_scan.get_bucket_acl_grants("aws-user8", "private-bucket")
    assert grants == []


def test_aws_error_on_non_200(monkeypatch):
    aws_scan.set_settings("aws-user9", access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    FakeConn = _fake_conn_factory(403, b"<Error><Code>AccessDenied</Code></Error>")
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(aws_scan.AWSScanError):
        aws_scan.list_buckets("aws-user9")


def test_aws_error_on_unreachable(monkeypatch):
    aws_scan.set_settings("aws-user10", access_key_id="AKIA", secret_access_key="s", region="us-east-1")

    class BoomConn:
        def __init__(self, *a, **k):
            pass

        def request(self, *a, **k):
            raise OSError("no route to host")

        def close(self):
            pass

    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", BoomConn)
    with pytest.raises(aws_scan.AWSScanError):
        aws_scan.list_buckets("aws-user10")


# ── EC2 security groups ───────────────────────────────────────────────

def test_list_security_groups_parses_open_rules(monkeypatch):
    aws_scan.set_settings("aws-user11", access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    FakeConn = _fake_conn_factory(200, _SECURITY_GROUPS_XML)
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", FakeConn)
    groups = aws_scan.list_security_groups("aws-user11")
    assert len(groups) == 2
    open_group = next(g for g in groups if g["group_id"] == "sg-open-ssh")
    assert len(open_group["open_rules"]) == 2
    locked_group = next(g for g in groups if g["group_id"] == "sg-locked-down")
    assert locked_group["open_rules"] == []


def test_is_sensitive_rule():
    assert aws_scan._is_sensitive_rule("22", "22") is True
    assert aws_scan._is_sensitive_rule("443", "443") is False
    assert aws_scan._is_sensitive_rule("-1", "-1") is True
    assert aws_scan._is_sensitive_rule("20", "25") is True  # range containing port 22


def test_port_label():
    assert aws_scan._port_label("22", "22") == "SSH"
    assert aws_scan._port_label("-1", "-1") == "all ports"
    assert aws_scan._port_label("8000", "8010") == "8000-8010"


# ── scan_findings() (multi-host routing) ──────────────────────────────

def test_scan_findings_combines_s3_and_sg_findings(monkeypatch):
    aws_scan.set_settings("aws-user12", access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    FakeConn = _fake_conn_router({
        "s3.amazonaws.com": (200, _LIST_BUCKETS_XML),
        "public-bucket.s3.amazonaws.com": (200, _PUBLIC_ACL_XML),
        "private-bucket.s3.amazonaws.com": (200, _PRIVATE_ACL_XML),
        "ec2.us-east-1.amazonaws.com": (200, _SECURITY_GROUPS_XML),
    })
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", FakeConn)
    raw = aws_scan.scan_findings("aws-user12")
    categories = {r["category"] for r in raw}
    assert categories == {"aws_s3_public_acl", "aws_sg_open_to_internet"}
    s3_findings = [r for r in raw if r["category"] == "aws_s3_public_acl"]
    assert len(s3_findings) == 1
    assert s3_findings[0]["affected_asset"] == "public-bucket"
    sg_findings = [r for r in raw if r["category"] == "aws_sg_open_to_internet"]
    assert len(sg_findings) == 1  # only the SSH rule is "sensitive" -- 443 open to 0.0.0.0/0 is
    # normal for a public web server and is NOT flagged (see _SENSITIVE_PORTS); sg-locked-down has
    # no rules matching 0.0.0.0/0 at all


def test_scan_findings_skips_bucket_with_unreadable_acl(monkeypatch):
    aws_scan.set_settings("aws-user13", access_key_id="AKIA", secret_access_key="s", region="us-east-1")

    class RouterWithFailure:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, *a, **k):
            pass

        def getresponse(self):
            if self._host == "public-bucket.s3.amazonaws.com":
                return _FakeResp(403, b"<Error/>")
            if self._host == "s3.amazonaws.com":
                return _FakeResp(200, _LIST_BUCKETS_XML)
            if self._host == "private-bucket.s3.amazonaws.com":
                return _FakeResp(200, _PRIVATE_ACL_XML)
            return _FakeResp(200, b"<DescribeSecurityGroupsResponse "
                                   b'xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">'
                                   b"<securityGroupInfo/></DescribeSecurityGroupsResponse>")

        def close(self):
            pass

    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", RouterWithFailure)
    raw = aws_scan.scan_findings("aws-user13")
    assert raw == []  # the 403 bucket is skipped rather than aborting the whole scan


# ── (v30) EC2 security group EGRESS rules ───────────────────────────

_SECURITY_GROUPS_WITH_EGRESS_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<DescribeSecurityGroupsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
  <requestId>req-2</requestId>
  <securityGroupInfo>
    <item>
      <ownerId>111122223333</ownerId>
      <groupId>sg-default-egress</groupId>
      <groupName>default</groupName>
      <ipPermissions/>
      <ipPermissionsEgress>
        <item>
          <ipProtocol>-1</ipProtocol>
          <fromPort>-1</fromPort>
          <toPort>-1</toPort>
          <groups/>
          <ipRanges>
            <item><cidrIp>0.0.0.0/0</cidrIp></item>
          </ipRanges>
        </item>
      </ipPermissionsEgress>
    </item>
    <item>
      <ownerId>111122223333</ownerId>
      <groupId>sg-locked-egress</groupId>
      <groupName>locked-egress</groupName>
      <ipPermissions/>
      <ipPermissionsEgress>
        <item>
          <ipProtocol>tcp</ipProtocol>
          <fromPort>443</fromPort>
          <toPort>443</toPort>
          <groups/>
          <ipRanges>
            <item><cidrIp>10.0.0.0/8</cidrIp></item>
          </ipRanges>
        </item>
      </ipPermissionsEgress>
    </item>
  </securityGroupInfo>
</DescribeSecurityGroupsResponse>"""


def test_list_security_groups_parses_egress_rules(monkeypatch):
    aws_scan.set_settings("aws-user14", access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    FakeConn = _fake_conn_factory(200, _SECURITY_GROUPS_WITH_EGRESS_XML)
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", FakeConn)
    groups = aws_scan.list_security_groups("aws-user14")
    default_group = next(g for g in groups if g["group_id"] == "sg-default-egress")
    assert len(default_group["open_egress_rules"]) == 1
    locked_group = next(g for g in groups if g["group_id"] == "sg-locked-egress")
    assert locked_group["open_egress_rules"] == []


def test_scan_findings_flags_open_egress_as_medium(monkeypatch):
    aws_scan.set_settings("aws-user15", access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    FakeConn = _fake_conn_router({
        "s3.amazonaws.com": (200, b"<ListAllMyBucketsResult "
                                   b'xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                                   b"<Buckets/></ListAllMyBucketsResult>"),
        "ec2.us-east-1.amazonaws.com": (200, _SECURITY_GROUPS_WITH_EGRESS_XML),
    })
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", FakeConn)
    raw = aws_scan.scan_findings("aws-user15")
    egress_findings = [r for r in raw if r["category"] == "aws_sg_open_egress_to_internet"]
    assert len(egress_findings) == 1
    assert egress_findings[0]["severity_hint"] == "MEDIUM"  # never CRITICAL/HIGH -- see module docstring
    assert egress_findings[0]["affected_asset"] == "sg-default-egress"


def test_existing_ingress_fixture_has_no_egress_findings(monkeypatch):
    """Backward-compatibility check: the original (pre-v30) fixture has
    no <ipPermissionsEgress> elements at all, so egress parsing must
    produce zero findings and not error."""
    aws_scan.set_settings("aws-user16", access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    FakeConn = _fake_conn_factory(200, _SECURITY_GROUPS_XML)
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", FakeConn)
    groups = aws_scan.list_security_groups("aws-user16")
    assert all(g["open_egress_rules"] == [] for g in groups)


# ── route-level tests ──────────────────────────────────────────────────

def test_settings_routes(client):
    from tests.conftest import login
    login(client, "aws-route-user1")
    r = client.get("/security/api/settings/aws-scan")
    assert r.status_code == 200
    assert r.get_json()["settings"]["access_key_id"] == ""

    r = client.post("/security/api/settings/aws-scan",
                     json={"access_key_id": "AKIA123", "secret_access_key": "shh", "region": "eu-west-1"})
    assert r.status_code == 200
    settings = r.get_json()["settings"]
    assert settings["access_key_id"] == "AKIA123"
    assert settings["region"] == "eu-west-1"
    assert settings["secret_configured"] is True


def test_run_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "aws-route-user2")
    client.post("/security/api/settings/aws-scan",
                json={"access_key_id": "AKIA", "secret_access_key": "s", "region": "us-east-1"})

    r = client.post("/security/api/assessments", json={"name": "AWS Scan Route Test"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("aws-route-user2", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)

    FakeConn = _fake_conn_router({
        "s3.amazonaws.com": (200, _LIST_BUCKETS_XML),
        "public-bucket.s3.amazonaws.com": (200, _PUBLIC_ACL_XML),
        "private-bucket.s3.amazonaws.com": (200, _PRIVATE_ACL_XML),
        "ec2.us-east-1.amazonaws.com": (200, _SECURITY_GROUPS_XML),
    })
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", FakeConn)

    r = client.post(f"/security/api/assessments/{aid}/aws-scan/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    findings = r.get_json()["findings"]
    assert len(findings) == 2  # 1 public ACL grant + 1 sensitive open SG rule (443 is not flagged)
    categories = {f["category"] for f in findings}
    assert categories == {"aws_s3_public_acl", "aws_sg_open_to_internet"}
    # every created finding must carry real evidence, not evidence_ids=[]
    assert all(f["evidence_ids"] for f in findings)


def test_run_route_fails_without_credentials(client):
    from tests.conftest import login
    login(client, "aws-route-user3")
    r = client.post("/security/api/assessments", json={"name": "AWS Scan Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("aws-route-user3", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)
    r = client.post(f"/security/api/assessments/{aid}/aws-scan/run", json={})
    assert r.status_code == 400
