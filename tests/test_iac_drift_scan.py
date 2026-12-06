# -*- coding: utf-8 -*-
"""tests/test_iac_drift_scan.py — v33's live Terraform/IaC drift detection
(orchestra_security/iac_drift_scan.py). The live side is faked at the
level of the EXISTING aws_scan/gcp_scan/azure_scan listing helpers this
module reuses (their own HTTP/signing is covered by their own test
files) -- never a real network call."""

import json

import pytest

from orchestra_security import aws_scan, azure_scan, compliance, gcp_scan, iac_drift_scan as drift, storage

AWS_PROVIDER = 'provider["registry.terraform.io/hashicorp/aws"]'


def _state(*resources, version=4):
    return json.dumps({"version": version, "terraform_version": "1.7.0", "resources": list(resources)})


def _res(rtype, name, attrs, mode="managed", module=None, index_key=None):
    inst = {"attributes": attrs}
    if index_key is not None:
        inst["index_key"] = index_key
    r = {"mode": mode, "type": rtype, "name": name, "provider": AWS_PROVIDER, "instances": [inst]}
    if module:
        r["module"] = module
    return r


def _sg(group_id, name, ingress, region="us-east-1"):
    return _res("aws_security_group", name, {
        "id": group_id, "name": name, "arn": f"arn:aws:ec2:{region}:123456789012:security-group/{group_id}",
        "ingress": ingress, "egress": [],
    })


def _ingress(from_port, to_port, protocol="tcp", cidr="0.0.0.0/0"):
    return {"from_port": from_port, "to_port": to_port, "protocol": protocol, "cidr_blocks": [cidr]}


def _fake_aws(monkeypatch, user, groups, buckets):
    aws_scan.set_settings(user, access_key_id="AKIA", secret_access_key="s", region="us-east-1")
    monkeypatch.setattr(aws_scan, "list_security_groups", lambda uid: groups)
    monkeypatch.setattr(aws_scan, "list_buckets", lambda uid: buckets)


def _cats(findings):
    return sorted(f["category"] for f in findings)


# ── state parsing ────────────────────────────────────────────────────────

def test_parse_state_managed_only_with_module_and_index_addresses():
    state = _state(
        _res("aws_s3_bucket", "logs", {"bucket": "logs-bkt"}, module="module.storage", index_key=0),
        _res("aws_s3_bucket", "each", {"bucket": "b"}, index_key="eu"),
        _res("aws_iam_policy_document", "doc", {}, mode="data"),
    )
    parsed = drift.parse_state(state)
    assert [p["address"] for p in parsed] == ['module.storage.aws_s3_bucket.logs[0]', 'aws_s3_bucket.each["eu"]']


@pytest.mark.parametrize("bad, match", [
    ("not json", "not valid JSON"),
    (json.dumps({"foo": 1}), "not a Terraform state"),
    (json.dumps({"version": 3, "resources": []}), "unsupported Terraform state format"),
])
def test_parse_state_rejects_bad_input(bad, match):
    with pytest.raises(drift.IacDriftError, match=match):
        drift.parse_state(bad)


def test_unknown_provider_rejected():
    with pytest.raises(drift.IacDriftError, match="unknown provider"):
        drift.scan_findings("drift-u0", "oracle", _state())


# ── AWS ──────────────────────────────────────────────────────────────────

def test_aws_no_drift_when_live_matches(monkeypatch):
    _fake_aws(monkeypatch, "drift-u1",
              [{"group_id": "sg-1", "group_name": "web", "open_rules": [{"from_port": "443", "to_port": "443"}]}],
              ["assets-bkt"])
    state = _state(_sg("sg-1", "web", [_ingress(443, 443), _ingress(22, 22, cidr="10.0.0.0/8")]),
                   _res("aws_s3_bucket", "assets", {"bucket": "assets-bkt"}))
    findings, summary = drift.scan_findings("drift-u1", "aws", state)
    assert findings == []
    assert summary["compared"] == 2


def test_aws_port_opened_outside_terraform_is_high(monkeypatch):
    _fake_aws(monkeypatch, "drift-u2", [{"group_id": "sg-1", "group_name": "web", "open_rules": [
        {"from_port": "443", "to_port": "443"}, {"from_port": "22", "to_port": "22"}]}], [])
    findings, _ = drift.scan_findings("drift-u2", "aws", _state(_sg("sg-1", "web", [_ingress(443, 443)])))
    assert len(findings) == 1
    f = findings[0]
    assert f["category"] == "iac_drift_internet_exposure_added"
    assert f["severity_hint"] == "HIGH"
    assert "0.0.0.0/0 ports 22-22" in f["title"]
    assert f["endpoint"] == "aws_security_group.web"


def test_aws_all_traffic_rule_matches_live_missing_ports(monkeypatch):
    # protocol -1 in state == live rule with no fromPort/toPort
    _fake_aws(monkeypatch, "drift-u3", [{"group_id": "sg-1", "group_name": "open",
                                          "open_rules": [{"from_port": None, "to_port": None}]}], [])
    findings, _ = drift.scan_findings("drift-u3", "aws", _state(_sg("sg-1", "open", [_ingress(0, 0, "-1")])))
    assert findings == []


def test_aws_deleted_and_narrowed(monkeypatch):
    _fake_aws(monkeypatch, "drift-u4", [{"group_id": "sg-2", "group_name": "db", "open_rules": []}], [])
    state = _state(_sg("sg-1", "gone", []), _sg("sg-2", "db", [_ingress(5432, 5432)]),
                   _res("aws_s3_bucket", "b", {"bucket": "deleted-bkt"}))
    findings, _ = drift.scan_findings("drift-u4", "aws", state)
    assert _cats(findings) == ["iac_drift_attribute_changed", "iac_drift_deleted_outside_terraform",
                               "iac_drift_deleted_outside_terraform"]
    assert {f["severity_hint"] for f in findings if f["category"] == "iac_drift_attribute_changed"} == {"LOW"}


def test_aws_other_region_is_skipped_not_reported_deleted(monkeypatch):
    _fake_aws(monkeypatch, "drift-u5", [], [])
    findings, summary = drift.scan_findings("drift-u5", "aws", _state(_sg("sg-9", "eu", [], region="eu-west-1")))
    assert findings == []
    assert summary["skipped_other_location"] == 1


def test_aws_unmanaged_only_when_requested_and_default_sg_ignored(monkeypatch):
    groups = [{"group_id": "sg-d", "group_name": "default", "open_rules": []},
              {"group_id": "sg-x", "group_name": "clickops", "open_rules": []}]
    _fake_aws(monkeypatch, "drift-u6", groups, ["handmade-bkt"])
    findings, _ = drift.scan_findings("drift-u6", "aws", _state())
    assert findings == []
    findings, summary = drift.scan_findings("drift-u6", "aws", _state(), report_unmanaged=True)
    assert sorted(f["affected_asset"] for f in findings) == ["clickops", "handmade-bkt"]
    assert _cats(findings) == ["iac_drift_unmanaged_cloud_asset"] * 2
    assert summary["report_unmanaged"] is True


def test_unmanaged_findings_are_capped(monkeypatch):
    _fake_aws(monkeypatch, "drift-u7", [], [f"b{i}" for i in range(drift.MAX_UNMANAGED_FINDINGS + 5)])
    findings, summary = drift.scan_findings("drift-u7", "aws", _state(), report_unmanaged=True)
    assert len(findings) == drift.MAX_UNMANAGED_FINDINGS
    assert summary["unmanaged_truncated"] is True


def test_other_provider_types_counted_as_skipped(monkeypatch):
    _fake_aws(monkeypatch, "drift-u8", [], [])
    state = _state(_res("google_storage_bucket", "g", {"name": "g"}), _res("aws_instance", "vm", {"id": "i-1"}))
    findings, summary = drift.scan_findings("drift-u8", "aws", state)
    assert findings == [] and summary["skipped_other_types"] == 2 and summary["compared"] == 0


def test_aws_requires_credentials():
    with pytest.raises(aws_scan.AWSScanError):
        drift.scan_findings("drift-u9", "aws", _state())


# ── GCP ──────────────────────────────────────────────────────────────────

def _fake_gcp(monkeypatch, firewalls, buckets, project="p1"):
    monkeypatch.setattr(gcp_scan, "_credentials", lambda uid: ({"client_email": "x"}, project))
    monkeypatch.setattr(gcp_scan, "_get_access_token", lambda sa: "tok")
    monkeypatch.setattr(gcp_scan, "_signed_get", lambda host, path, token: {"items": firewalls})
    monkeypatch.setattr(gcp_scan, "list_buckets", lambda uid: buckets)


def test_gcp_firewall_opened_live_and_disabled_rule_not_counted(monkeypatch):
    _fake_gcp(monkeypatch, [
        {"name": "allow-web", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
         "allowed": [{"IPProtocol": "tcp", "ports": ["443", "22"]}]},
        {"name": "allow-admin", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"], "disabled": True,
         "allowed": [{"IPProtocol": "tcp", "ports": ["3389"]}]},
    ], ["b1"])
    state = _state(
        _res("google_compute_firewall", "web", {"name": "allow-web", "project": "p1", "direction": "INGRESS",
             "source_ranges": ["0.0.0.0/0"], "allow": [{"protocol": "tcp", "ports": ["443"]}]}),
        _res("google_compute_firewall", "admin", {"name": "allow-admin", "project": "p1", "direction": "INGRESS",
             "source_ranges": ["10.0.0.0/8"], "allow": [{"protocol": "tcp", "ports": ["3389"]}]}),
        _res("google_storage_bucket", "b", {"name": "b1", "project": "p1"}),
        _res("google_storage_bucket", "other", {"name": "b2", "project": "other-project"}),
    )
    findings, summary = drift.scan_findings("drift-g1", "gcp", state)
    assert len(findings) == 1
    assert findings[0]["category"] == "iac_drift_internet_exposure_added"
    assert "tcp:22" in findings[0]["title"]
    assert summary["skipped_other_location"] == 1


def test_gcp_deleted_firewall(monkeypatch):
    _fake_gcp(monkeypatch, [], [])
    findings, _ = drift.scan_findings("drift-g2", "gcp", _state(
        _res("google_compute_firewall", "fw", {"name": "gone", "project": "p1"})))
    assert _cats(findings) == ["iac_drift_deleted_outside_terraform"]


# ── Azure ────────────────────────────────────────────────────────────────

def _fake_azure(monkeypatch, nsgs, accounts, sub="sub-1"):
    monkeypatch.setattr(azure_scan, "_credentials", lambda uid: ("t", "c", "s", sub))
    monkeypatch.setattr(azure_scan, "list_nsg_rules", lambda uid: nsgs)
    monkeypatch.setattr(azure_scan, "list_storage_accounts", lambda uid: accounts)


def _az_id(sub="sub-1"):
    return f"/subscriptions/{sub}/resourceGroups/rg/providers/x/y"


def test_azure_nsg_rule_added_and_storage_made_public(monkeypatch):
    _fake_azure(monkeypatch,
                [{"name": "nsg-web", "open_rules": [{"name": "https", "port_range": "443"},
                                                    {"name": "rdp", "port_range": "3389"}]}],
                [{"name": "stacct", "allow_blob_public_access": True}])
    state = _state(
        _res("azurerm_network_security_group", "web", {"id": _az_id(), "name": "nsg-web", "security_rule": [
            {"name": "https", "direction": "Inbound", "access": "Allow", "source_address_prefix": "*",
             "destination_port_range": "443"}]}),
        _res("azurerm_storage_account", "sa", {"id": _az_id(), "name": "stacct",
                                               "allow_nested_items_to_be_public": False}),
        _res("azurerm_storage_account", "elsewhere", {"id": _az_id("sub-2"), "name": "x"}),
    )
    findings, summary = drift.scan_findings("drift-a1", "azure", state)
    assert _cats(findings) == ["iac_drift_internet_exposure_added"] * 2
    assert any("rdp:3389" in f["title"] for f in findings)
    assert summary["skipped_other_location"] == 1


def test_azure_unknown_public_flag_is_not_guessed(monkeypatch):
    _fake_azure(monkeypatch, [], [{"name": "stacct", "allow_blob_public_access": None}])
    findings, _ = drift.scan_findings("drift-a2", "azure", _state(
        _res("azurerm_storage_account", "sa", {"id": _az_id(), "name": "stacct",
                                               "allow_nested_items_to_be_public": False})))
    assert findings == []


# ── compliance mapping ───────────────────────────────────────────────────

@pytest.mark.parametrize("category", ["iac_drift_internet_exposure_added", "iac_drift_deleted_outside_terraform",
                                      "iac_drift_attribute_changed", "iac_drift_unmanaged_cloud_asset"])
def test_drift_categories_map_to_iac_bucket(category):
    owasp, cis, nist, iso, basis = compliance.map_finding_category(category)
    assert (owasp, cis, nist, iso, basis) == ("A05", "CIS-4", "CM-6", "A.8.9", "prefix_fallback")


# ── routes ───────────────────────────────────────────────────────────────

def _ready_assessment(client, user):
    from tests.conftest import login
    login(client, user)
    aid = client.post("/security/api/assessments", json={"name": "Drift"}).get_json()["assessment"]["id"]
    coll = storage.Collection(user, "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)
    return aid


def test_route_creates_findings_and_never_stores_state(client, monkeypatch):
    aid = _ready_assessment(client, "drift-route-1")
    _fake_aws(monkeypatch, "drift-route-1", [{"group_id": "sg-1", "group_name": "web", "open_rules": [
        {"from_port": "22", "to_port": "22"}]}], [])
    secret = "SUPER-SECRET-DB-PASSWORD-123"
    state = _state(_sg("sg-1", "web", []), _res("aws_db_instance", "db", {"password": secret}))
    r = client.post(f"/security/api/assessments/{aid}/iac-drift/aws/run", json={"state": state})
    assert r.status_code == 200, r.get_data(as_text=True)
    j = r.get_json()
    assert len(j["findings"]) == 1 and j["summary"]["compared"] == 1
    ev_id = j["findings"][0]["evidence_ids"][0]
    from orchestra_security import evidence as evidence_mod
    _record, content = evidence_mod.load_raw("drift-route-1", ev_id)
    stored = json.loads(content)
    assert stored["summary"]["compared"] == 1 and len(stored["findings"]) == 1
    assert secret.encode() not in content


def test_route_validation(client):
    aid = _ready_assessment(client, "drift-route-2")
    assert client.post(f"/security/api/assessments/{aid}/iac-drift/oracle/run", json={"state": "{}"}).status_code == 400
    assert client.post(f"/security/api/assessments/{aid}/iac-drift/aws/run", json={}).status_code == 400
    r = client.post(f"/security/api/assessments/{aid}/iac-drift/aws/run", json={"state": "nope"})
    assert r.status_code == 400 and "valid JSON" in r.get_json()["error"]
