# -*- coding: utf-8 -*-
"""tests/test_resource_tagging_audit.py — v38's cloud resource tagging /
ownership audit. Providers are faked at their existing helpers -- never a
real call."""

import pytest

from orchestra_security import (aws_scan, azure_scan, cloud_logging_audit as cla, cloud_native_findings, compliance,
                                gcp_scan, resource_tagging_audit as rta, storage)

EC2 = "http://ec2.amazonaws.com/doc/2016-11-15/"
S3 = "http://s3.amazonaws.com/doc/2006-03-01/"


def test_settings_defaults_and_validation():
    assert rta.get_settings("rta-s")["required_tags"] == ["owner", "environment"]
    assert rta.set_settings("rta-s", required_tags="Owner, cost-center  env")["required_tags"] == ["Owner", "cost-center", "env"]
    with pytest.raises(rta.ResourceTaggingAuditError):
        rta.set_settings("rta-s", required_tags=" , ")
    with pytest.raises(rta.ResourceTaggingAuditError):
        rta.set_settings("rta-s", required_tags=[f"t{i}" for i in range(21)])


def test_evaluate_aggregates_per_type_case_insensitive_and_empty_values_missing():
    res = [{"id": "i-1", "type": "ec2:instance", "tags": {"Owner": "ali", "Environment": "prod"}},
           {"id": "i-2", "type": "ec2:instance", "tags": {"owner": "", "environment": "dev"}},
           {"id": "i-3", "type": "ec2:instance", "tags": {}},
           {"id": "b-1", "type": "s3:bucket", "tags": {"owner": "x"}},
           {"id": "q-1", "type": "sqs:queue", "tags": {"owner": "x", "environment": "y"}}]
    f, summary = rta.evaluate(res, ["owner", "environment"], "aws")
    by = {x["affected_asset"]: x for x in f}
    assert set(by) == {"aws:ec2:instance", "aws:s3:bucket"}
    assert by["aws:ec2:instance"]["severity_hint"] == "MEDIUM" and "2 of 3" in by["aws:ec2:instance"]["title"]
    assert "owner (2)" in by["aws:ec2:instance"]["deterministic_reasoning"]
    assert by["aws:s3:bucket"]["severity_hint"] == "LOW"  # only environment missing
    pct = {s["type"]: s["compliant_pct"] for s in summary}
    assert pct == {"ec2:instance": 33.3, "s3:bucket": 0.0, "sqs:queue": 100.0}


def test_evaluate_caps_examples_at_ten():
    res = [{"id": f"r{i}", "type": "vm", "tags": {}} for i in range(25)]
    f, _ = rta.evaluate(res, ["owner"], "azure")
    assert f[0]["deterministic_reasoning"].count(", r") == 9 and "25 of 25" in f[0]["title"]


def test_aws_collects_ec2_s3_and_tagging_api(monkeypatch):
    aws_scan.set_settings("rta-aws", access_key_id="AKIA", secret_access_key="s", region="eu-central-1")

    def fake_get(**kw):
        if kw["service"] == "ec2":
            return (f'<DescribeInstancesResponse xmlns="{EC2}"><reservationSet><item><instancesSet>'
                    f'<item><instanceId>i-1</instanceId><instanceType>t3.micro</instanceType><tagSet>'
                    f'<item><key>owner</key><value>a</value></item><item><key>environment</key><value>p</value></item>'
                    f'</tagSet></item><item><instanceId>i-2</instanceId><instanceType>t3.micro</instanceType></item>'
                    f'</instancesSet></item></reservationSet></DescribeInstancesResponse>').encode()
        if kw["host"] == "tagged.s3.amazonaws.com":
            return (f'<Tagging xmlns="{S3}"><TagSet><Tag><Key>owner</Key><Value>a</Value></Tag>'
                    f'<Tag><Key>environment</Key><Value>p</Value></Tag></TagSet></Tagging>').encode()
        raise aws_scan.AWSScanError("HTTP 404 NoSuchTagSet")
    monkeypatch.setattr(aws_scan, "_signed_get", fake_get)
    monkeypatch.setattr(aws_scan, "list_buckets", lambda u: ["tagged", "bare"])
    pages = []

    def fake_json(service, region, target, body, akid, secret, now=None):
        pages.append(body.get("PaginationToken"))
        if not body.get("PaginationToken"):
            return {"ResourceTagMappingList": [
                {"ResourceARN": "arn:aws:rds:eu-central-1:1:db:prod", "Tags": [{"Key": "owner", "Value": "x"}]},
                {"ResourceARN": "arn:aws:ec2:eu-central-1:1:instance/i-1", "Tags": []},
                {"ResourceARN": "arn:aws:s3:::tagged", "Tags": []}], "PaginationToken": "p2"}
        return {"ResourceTagMappingList": [{"ResourceARN": "arn:aws:lambda:eu-central-1:1:function:fn",
                                            "Tags": [{"Key": "owner", "Value": "x"}, {"Key": "environment", "Value": "y"}]}]}
    monkeypatch.setattr(cla, "_aws_json11", fake_json)
    f, s = rta.scan_findings("rta-aws", "aws")
    assert pages == [None, "p2"] and s["resources"] == 6
    assert {x["affected_asset"] for x in f} == {"aws:ec2:instance", "aws:s3:bucket", "aws:rds:db"}
    assert s["compliant_pct"] == 50.0


def test_azure_follows_nextlink_only_on_management_host(monkeypatch):
    monkeypatch.setattr(azure_scan, "_credentials", lambda u: ("t", "c", "s", "sub-1"))
    monkeypatch.setattr(azure_scan, "_get_access_token", lambda *a: "tok")
    calls = []

    def fake(path, token):
        calls.append(path)
        if len(calls) == 1:
            return {"value": [{"id": "/x/vm1", "type": "Microsoft.Compute/virtualMachines", "tags": {"owner": "a"}}],
                    "nextLink": "https://management.azure.com/subscriptions/sub-1/resources?api-version=2021-04-01&skiptoken=2"}
        return {"value": [{"id": "/x/st1", "type": "Microsoft.Storage/storageAccounts"}],
                "nextLink": "https://evil.example.com/steal"}
    monkeypatch.setattr(azure_scan, "_signed_get", fake)
    f, s = rta.scan_findings("rta-az", "azure")
    assert len(calls) == 2 and "skiptoken=2" in calls[1] and s["resources"] == 2
    assert {x["affected_asset"] for x in f} == {"azure:microsoft.compute/virtualmachines",
                                                "azure:microsoft.storage/storageaccounts"}


def test_gcp_labels_and_403_explained(monkeypatch):
    monkeypatch.setattr(gcp_scan, "_credentials", lambda u: ({"client_email": "x"}, "proj"))
    monkeypatch.setattr(cloud_native_findings, "_scc_access_token", lambda sa: "tok")
    monkeypatch.setattr(cla, "_gcp_call", lambda m, h, p, t, b=None: {"results": [
        {"name": "//compute/vm1", "assetType": "compute.googleapis.com/Instance", "labels": {"owner": "a", "environment": "p"}},
        {"name": "//storage/b1", "assetType": "storage.googleapis.com/Bucket"}]})
    f, s = rta.scan_findings("rta-gcp", "gcp")
    assert [x["affected_asset"] for x in f] == ["gcp:bucket"] and s["compliant_pct"] == 50.0

    def denied(*a, **k):
        raise cla.CloudLoggingAuditError("cloudasset.googleapis.com returned HTTP 403")
    monkeypatch.setattr(cla, "_gcp_call", denied)
    with pytest.raises(rta.ResourceTaggingAuditError, match="Cloud Asset API"):
        rta.scan_findings("rta-gcp", "gcp")


def test_unknown_provider():
    with pytest.raises(rta.ResourceTaggingAuditError):
        rta.scan_findings("rta-x", "oracle")


def test_category_maps_to_config_bucket():
    assert compliance.map_finding_category("tagging_missing_required") == ("A05", "CIS-4", "CM-6", "A.8.9", "prefix_fallback")


def test_route(client, monkeypatch):
    from tests.conftest import login
    login(client, "rta-route")
    r = client.post("/security/api/settings/resource-tagging", json={"required_tags": "owner"})
    assert r.status_code == 200 and r.get_json()["settings"]["required_tags"] == ["owner"]
    aid = client.post("/security/api/assessments", json={"name": "Tags"}).get_json()["assessment"]["id"]
    coll = storage.Collection("rta-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    assert client.post(f"/security/api/assessments/{aid}/resource-tagging/oracle/run", json={}).status_code == 400
    assert client.post(f"/security/api/assessments/{aid}/resource-tagging/aws/run", json={}).status_code == 400  # no creds
    monkeypatch.setattr(azure_scan, "_credentials", lambda u: ("t", "c", "s", "sub-1"))
    monkeypatch.setattr(azure_scan, "_get_access_token", lambda *a: "tok")
    monkeypatch.setattr(azure_scan, "_signed_get", lambda p, t: {"value": [{"id": "/vm", "type": "vm", "tags": {}}]})
    r = client.post(f"/security/api/assessments/{aid}/resource-tagging/azure/run", json={})
    assert r.status_code == 200 and [f["category"] for f in r.get_json()["findings"]] == ["tagging_missing_required"]
