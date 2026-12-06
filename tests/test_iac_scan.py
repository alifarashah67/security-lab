# -*- coding: utf-8 -*-
"""tests/test_iac_scan.py — v20's static Terraform/CloudFormation
misconfiguration scanning (orchestra_security/iac_scan.py), its
adapter (adapters/iac_scan_adapter.py), and the import route."""

import json

from orchestra_security import compliance, iac_scan, storage
from orchestra_security.adapters.iac_scan_adapter import IacScanAdapter


def _tf_plan(resources):
    return {"planned_values": {"root_module": {"resources": resources}}}


def _cfn(resources):
    return {"Resources": resources}


# ── Terraform: S3 ────────────────────────────────────────────────────

def test_tf_s3_public_acl_flagged():
    doc = _tf_plan([{
        "address": "aws_s3_bucket.bad", "type": "aws_s3_bucket", "name": "bad",
        "values": {"acl": "public-read", "server_side_encryption_configuration": [{"rule": [{}]}],
                   "versioning": [{"enabled": True}]},
    }])
    findings = iac_scan.scan_terraform_plan(doc)
    cats = {f["category"] for f in findings}
    assert "iac_s3_public_acl" in cats


def test_tf_s3_private_encrypted_versioned_clean():
    doc = _tf_plan([{
        "address": "aws_s3_bucket.good", "type": "aws_s3_bucket", "name": "good",
        "values": {"acl": "private", "server_side_encryption_configuration": [{"rule": [{}]}],
                   "versioning": [{"enabled": True}]},
    }])
    findings = iac_scan.scan_terraform_plan(doc)
    assert findings == []


def test_tf_s3_no_encryption_flagged():
    doc = _tf_plan([{
        "address": "aws_s3_bucket.noenc", "type": "aws_s3_bucket", "name": "noenc",
        "values": {"acl": "private", "versioning": [{"enabled": True}]},
    }])
    findings = iac_scan.scan_terraform_plan(doc)
    cats = {f["category"] for f in findings}
    assert "iac_s3_no_encryption" in cats


def test_tf_s3_no_versioning_flagged():
    doc = _tf_plan([{
        "address": "aws_s3_bucket.noversion", "type": "aws_s3_bucket", "name": "noversion",
        "values": {"acl": "private", "server_side_encryption_configuration": [{"rule": [{}]}]},
    }])
    findings = iac_scan.scan_terraform_plan(doc)
    cats = {f["category"] for f in findings}
    assert "iac_s3_no_versioning" in cats


# ── Terraform: security group ────────────────────────────────────────

def test_tf_sg_open_ssh_flagged():
    doc = _tf_plan([{
        "address": "aws_security_group.sg", "type": "aws_security_group", "name": "sg",
        "values": {"ingress": [{"cidr_blocks": ["0.0.0.0/0"], "from_port": 22, "to_port": 22, "protocol": "tcp"}]},
    }])
    findings = iac_scan.scan_terraform_plan(doc)
    assert any(f["category"] == "iac_sg_open_to_world" for f in findings)


def test_tf_sg_open_all_ports_flagged():
    doc = _tf_plan([{
        "address": "aws_security_group.sg2", "type": "aws_security_group", "name": "sg2",
        "values": {"ingress": [{"cidr_blocks": ["0.0.0.0/0"], "from_port": 0, "to_port": 0, "protocol": "-1"}]},
    }])
    findings = iac_scan.scan_terraform_plan(doc)
    assert any(f["category"] == "iac_sg_open_to_world" for f in findings)


def test_tf_sg_scoped_cidr_clean():
    doc = _tf_plan([{
        "address": "aws_security_group.sg3", "type": "aws_security_group", "name": "sg3",
        "values": {"ingress": [{"cidr_blocks": ["10.0.0.0/8"], "from_port": 22, "to_port": 22, "protocol": "tcp"}]},
    }])
    findings = iac_scan.scan_terraform_plan(doc)
    assert findings == []


# ── Terraform: DB instance ───────────────────────────────────────────

def test_tf_db_publicly_accessible_flagged():
    doc = _tf_plan([{
        "address": "aws_db_instance.db", "type": "aws_db_instance", "name": "db",
        "values": {"publicly_accessible": True, "storage_encrypted": True},
    }])
    findings = iac_scan.scan_terraform_plan(doc)
    assert any(f["category"] == "iac_db_publicly_accessible" for f in findings)


def test_tf_db_not_encrypted_flagged():
    doc = _tf_plan([{
        "address": "aws_db_instance.db2", "type": "aws_db_instance", "name": "db2",
        "values": {"publicly_accessible": False, "storage_encrypted": False},
    }])
    findings = iac_scan.scan_terraform_plan(doc)
    assert any(f["category"] == "iac_db_no_encryption" for f in findings)


# ── Terraform: IAM policy ────────────────────────────────────────────

def test_tf_iam_wildcard_flagged():
    policy = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    doc = _tf_plan([{
        "address": "aws_iam_policy.p", "type": "aws_iam_policy", "name": "p",
        "values": {"policy": policy},
    }])
    findings = iac_scan.scan_terraform_plan(doc)
    assert any(f["category"] == "iac_iam_wildcard_policy" for f in findings)


def test_tf_iam_scoped_policy_clean():
    policy = json.dumps({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket/*"}]})
    doc = _tf_plan([{
        "address": "aws_iam_policy.p2", "type": "aws_iam_policy", "name": "p2",
        "values": {"policy": policy},
    }])
    findings = iac_scan.scan_terraform_plan(doc)
    assert findings == []


# ── Terraform: CloudTrail ────────────────────────────────────────────

def test_tf_cloudtrail_logging_disabled_flagged():
    doc = _tf_plan([{
        "address": "aws_cloudtrail.t", "type": "aws_cloudtrail", "name": "t",
        "values": {"enable_logging": False, "is_multi_region_trail": True},
    }])
    findings = iac_scan.scan_terraform_plan(doc)
    assert any(f["category"] == "iac_cloudtrail_logging_disabled" for f in findings)


def test_tf_cloudtrail_not_multiregion_flagged():
    doc = _tf_plan([{
        "address": "aws_cloudtrail.t2", "type": "aws_cloudtrail", "name": "t2",
        "values": {"enable_logging": True, "is_multi_region_trail": False},
    }])
    findings = iac_scan.scan_terraform_plan(doc)
    assert any(f["category"] == "iac_cloudtrail_not_multiregion" for f in findings)


def test_tf_unknown_resource_type_ignored():
    doc = _tf_plan([{
        "address": "aws_lambda_function.f", "type": "aws_lambda_function", "name": "f",
        "values": {},
    }])
    findings = iac_scan.scan_terraform_plan(doc)
    assert findings == []


def test_tf_child_modules_walked_one_level():
    doc = {"planned_values": {"root_module": {
        "resources": [],
        "child_modules": [{"resources": [{
            "address": "module.net.aws_s3_bucket.b", "type": "aws_s3_bucket", "name": "b",
            "values": {"acl": "public-read"},
        }]}],
    }}}
    findings = iac_scan.scan_terraform_plan(doc)
    assert any(f["category"] == "iac_s3_public_acl" for f in findings)


def test_tf_plan_missing_planned_values_raises():
    try:
        iac_scan.scan_terraform_plan({"not_a_plan": True})
        assert False, "expected IacScanError"
    except iac_scan.IacScanError:
        pass


def test_tf_plan_not_dict_raises():
    try:
        iac_scan.scan_terraform_plan(["not", "a", "dict"])
        assert False, "expected IacScanError"
    except iac_scan.IacScanError:
        pass


# ── CloudFormation ────────────────────────────────────────────────────

def test_cfn_s3_public_acl_flagged():
    doc = _cfn({"MyBucket": {"Type": "AWS::S3::Bucket", "Properties": {
        "AccessControl": "PublicRead",
        "BucketEncryption": {"ServerSideEncryptionConfiguration": [{}]},
        "VersioningConfiguration": {"Status": "Enabled"},
    }}})
    findings = iac_scan.scan_cloudformation(doc)
    assert any(f["category"] == "iac_s3_public_acl" for f in findings)


def test_cfn_sg_open_rdp_flagged():
    doc = _cfn({"MySG": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
        "SecurityGroupIngress": [{"CidrIp": "0.0.0.0/0", "FromPort": 3389, "ToPort": 3389, "IpProtocol": "tcp"}],
    }}})
    findings = iac_scan.scan_cloudformation(doc)
    assert any(f["category"] == "iac_sg_open_to_world" for f in findings)


def test_cfn_db_publicly_accessible_flagged():
    doc = _cfn({"MyDB": {"Type": "AWS::RDS::DBInstance", "Properties": {
        "PubliclyAccessible": True, "StorageEncrypted": True,
    }}})
    findings = iac_scan.scan_cloudformation(doc)
    assert any(f["category"] == "iac_db_publicly_accessible" for f in findings)


def test_cfn_iam_wildcard_flagged():
    doc = _cfn({"MyPolicy": {"Type": "AWS::IAM::ManagedPolicy", "Properties": {
        "PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
    }}})
    findings = iac_scan.scan_cloudformation(doc)
    assert any(f["category"] == "iac_iam_wildcard_policy" for f in findings)


def test_cfn_cloudtrail_not_logging_flagged():
    doc = _cfn({"MyTrail": {"Type": "AWS::CloudTrail::Trail", "Properties": {
        "IsLogging": False, "IsMultiRegionTrail": True,
    }}})
    findings = iac_scan.scan_cloudformation(doc)
    assert any(f["category"] == "iac_cloudtrail_logging_disabled" for f in findings)


def test_cfn_missing_resources_raises():
    try:
        iac_scan.scan_cloudformation({"NoResources": True})
        assert False, "expected IacScanError"
    except iac_scan.IacScanError:
        pass


def test_cfn_unknown_resource_type_ignored():
    doc = _cfn({"MyQueue": {"Type": "AWS::SQS::Queue", "Properties": {}}})
    findings = iac_scan.scan_cloudformation(doc)
    assert findings == []


# ── adapter ───────────────────────────────────────────────────────────

def test_adapter_rejects_bad_format():
    adapter = IacScanAdapter()
    result = adapter.run(target="x", params={"raw_bytes": b"{}", "format": "yaml"},
                          scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "error"


def test_adapter_rejects_bad_json():
    adapter = IacScanAdapter()
    result = adapter.run(target="x", params={"raw_bytes": b"not json", "format": "terraform-plan-json"},
                          scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "error"


def test_adapter_terraform_success():
    doc = _tf_plan([{
        "address": "aws_s3_bucket.bad", "type": "aws_s3_bucket", "name": "bad",
        "values": {"acl": "public-read"},
    }])
    adapter = IacScanAdapter()
    result = adapter.run(target="x", params={"raw_bytes": json.dumps(doc).encode(), "format": "terraform-plan-json"},
                          scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) >= 1


def test_adapter_cloudformation_success():
    doc = _cfn({"MyBucket": {"Type": "AWS::S3::Bucket", "Properties": {"AccessControl": "PublicReadWrite"}}})
    adapter = IacScanAdapter()
    result = adapter.run(target="x", params={"raw_bytes": json.dumps(doc).encode(), "format": "cloudformation"},
                          scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) >= 1


# ── compliance mapping ───────────────────────────────────────────────

def test_iac_prefix_maps_to_compliance_frameworks():
    owasp, cis, nist, iso, basis = compliance.map_finding_category("iac_s3_public_acl")
    assert owasp and cis and nist and iso
    assert basis == "prefix_fallback"


# ── route-level test ──────────────────────────────────────────────────

def test_iac_scan_import_route(client):
    from tests.conftest import login
    login(client, "iac-route-user1")
    r = client.post("/security/api/assessments", json={"name": "IaC Route Test"})
    aid = r.get_json()["assessment"]["id"]

    coll = storage.Collection("iac-route-user1", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    a["scope_snapshot"] = {"target_host": "127.0.0.1"}
    coll.save(aid, a)

    doc = _tf_plan([{
        "address": "aws_s3_bucket.bad", "type": "aws_s3_bucket", "name": "bad",
        "values": {"acl": "public-read"},
    }])
    import io
    data = io.BytesIO(json.dumps(doc).encode())
    r = client.post(f"/security/api/assessments/{aid}/evidence/import",
                     data={"tool_name": "iac_scan", "file": (data, "plan.json")},
                     content_type="multipart/form-data")
    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    assert len(body["findings"]) >= 1
