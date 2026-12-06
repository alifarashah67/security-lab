# -*- coding: utf-8 -*-
"""tests/test_serverless_permission_audit.py — v38's Lambda / Cloud
Functions over-permission audit. AWS is faked at aws_scan._signed_get
(Lambda REST JSON + IAM Query XML), GCP at cloud_logging_audit._gcp_call --
never a real call."""

import json
import urllib.parse

import pytest

from orchestra_security import (aws_scan, cloud_logging_audit as cla, cloud_native_findings, compliance, gcp_scan,
                                serverless_permission_audit as spa, storage)

IAM = "https://iam.amazonaws.com/doc/2010-05-08/"


def test_analyze_policy_document_tiers():
    doc = {"Statement": [
        {"Effect": "Allow", "Action": "*", "Resource": "*"},
        {"Effect": "Allow", "Action": ["iam:PassRole", "s3:GetObject"], "Resource": "*"},
        {"Effect": "Allow", "Action": "dynamodb:*", "Resource": "*"},
        {"Effect": "Allow", "Action": "dynamodb:*", "Resource": "arn:aws:dynamodb:::table/t"},
        {"Effect": "Allow", "Action": "lambda:UpdateFunctionCode", "Resource": "arn:aws:lambda:::function:x"},
        {"Effect": "Deny", "Action": "*", "Resource": "*"},
        {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]}
    ev = spa.analyze_policy_document(doc)
    assert len(ev["admin"]) == 1 and ev["admin"][0].startswith('"Action": "*"')
    assert [e.split(" ")[0] for e in ev["escalation"]] == ["iam:passrole", "lambda:updatefunctioncode"]
    assert ev["wildcard"] == ['dynamodb:* on "*"']
    assert spa.analyze_policy_document({"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}}) == \
        {"admin": [], "escalation": [], "wildcard": []}


def _members(tag, *vals):
    return "".join(f"<member><{tag}>{v}</{tag}></member>" for v in vals)


def _fake_aws(monkeypatch, *, functions, urls=None, policies=None, attached=None, inline=None, custom=None):
    aws_scan.set_settings("spa-aws", access_key_id="AKIA", secret_access_key="s", region="eu-central-1")
    urls, policies, attached, inline, custom = urls or {}, policies or {}, attached or {}, inline or {}, custom or {}

    def fake_get(**kw):
        if kw["service"] == "lambda":
            p = kw["canonical_uri"]
            if p == "/2015-03-31/functions/":
                return json.dumps({"Functions": functions}).encode()
            name = urllib.parse.unquote(p.split("/")[3])
            store = urls if p.endswith("/url") else policies
            if name not in store:
                raise aws_scan.AWSScanError("HTTP 404")
            return json.dumps(store[name]).encode()
        q = kw["query_params"]
        act = q["Action"]
        if act == "ListAttachedRolePolicies":
            body = "".join(f"<member><PolicyArn>{a}</PolicyArn></member>" for a in attached.get(q["RoleName"], []))
        elif act == "ListRolePolicies":
            body = "".join(f"<member>{n}</member>" for n in inline.get(q["RoleName"], {}))
        elif act == "GetRolePolicy":
            body = f"<PolicyDocument>{urllib.parse.quote(json.dumps(inline[q['RoleName']][q['PolicyName']]))}</PolicyDocument>"
        elif act == "GetPolicy":
            body = "<Policy><DefaultVersionId>v3</DefaultVersionId></Policy>"
        elif act == "GetPolicyVersion":
            assert q["VersionId"] == "v3"
            body = f"<PolicyVersion><Document>{urllib.parse.quote(json.dumps(custom[q['PolicyArn']]))}</Document></PolicyVersion>"
        else:
            raise AssertionError(act)
        return f'<R xmlns="{IAM}"><Result>{body}</Result></R>'.encode()
    monkeypatch.setattr(aws_scan, "_signed_get", fake_get)


def test_aws_roles_aggregated_and_public_invoke(monkeypatch):
    fns = [{"FunctionName": "api", "FunctionArn": "arn:fn:api", "Role": "arn:aws:iam::1:role/admin-role"},
           {"FunctionName": "worker", "FunctionArn": "arn:fn:worker", "Role": "arn:aws:iam::1:role/admin-role"},
           {"FunctionName": "etl", "FunctionArn": "arn:fn:etl", "Role": "arn:aws:iam::1:role/etl-role"},
           {"FunctionName": "tidy", "FunctionArn": "arn:fn:tidy", "Role": "arn:aws:iam::1:role/tidy-role"}]
    _fake_aws(monkeypatch, functions=fns,
              urls={"api": {"AuthType": "NONE", "FunctionUrl": "https://x.lambda-url"}, "etl": {"AuthType": "AWS_IAM"}},
              policies={"worker": {"Policy": json.dumps({"Statement": [{"Sid": "pub", "Effect": "Allow", "Principal": "*",
                                                                          "Action": "lambda:InvokeFunction"}]})},
                        "etl": {"Policy": json.dumps({"Statement": [{"Sid": "s3", "Effect": "Allow", "Principal": "*",
                                                                       "Condition": {"ArnLike": {}}}]})}},
              attached={"admin-role": ["arn:aws:iam::aws:policy/AdministratorAccess"],
                        "etl-role": ["arn:aws:iam::1:policy/etl-custom", "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"]},
              custom={"arn:aws:iam::1:policy/etl-custom": {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}},
              inline={"etl-role": {"boot": {"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}},
                      "tidy-role": {"ok": {"Statement": [{"Effect": "Allow", "Action": "logs:PutLogEvents", "Resource": "*"}]}}})
    f, s = spa.scan_findings("spa-aws", "aws")
    got = sorted((x["category"], x["affected_asset"], x["severity_hint"]) for x in f)
    assert got == [("serverless_admin_role", "iam-role:admin-role", "CRITICAL"),
                   ("serverless_privilege_escalation", "iam-role:etl-role", "HIGH"),
                   ("serverless_public_invoke", "lambda:api", "MEDIUM"),
                   ("serverless_public_invoke", "lambda:worker", "MEDIUM"),
                   ("serverless_wildcard_permissions", "iam-role:etl-role", "HIGH")]
    admin = next(x for x in f if x["category"] == "serverless_admin_role")
    assert "2 Lambda function(s)" in admin["title"] and "api, worker" in admin["deterministic_reasoning"]
    assert s == {"provider": "aws", "region": "eu-central-1", "functions": 4, "roles": 3}


def _fake_gcp(monkeypatch, *, functions, bindings, fn_iam=None):
    monkeypatch.setattr(gcp_scan, "_credentials", lambda u: ({"client_email": "x"}, "proj"))
    monkeypatch.setattr(cloud_native_findings, "_scc_access_token", lambda sa: "tok")
    fn_iam = fn_iam or {}

    def fake(method, host, path, token, body=None):
        if path.startswith("/v2/projects/proj/locations/-/functions"):
            return {"functions": functions}
        if path.endswith(":getIamPolicy") and host == "cloudresourcemanager.googleapis.com":
            assert method == "POST"
            return {"bindings": bindings}
        name = path[len("/v2/"):-len(":getIamPolicy")]
        if name == "boom":
            raise cla.CloudLoggingAuditError("HTTP 403")
        return fn_iam.get(name, {})
    monkeypatch.setattr(cla, "_gcp_call", fake)


def test_gcp_default_sa_basic_roles_and_public(monkeypatch):
    fns = [{"name": "projects/proj/locations/eu/functions/a", "serviceConfig": {"serviceAccountEmail": "123-compute@developer.gserviceaccount.com"}},
           {"name": "projects/proj/locations/eu/functions/b", "serviceConfig": {"serviceAccountEmail": "fn-b@proj.iam.gserviceaccount.com"}},
           {"name": "projects/proj/locations/eu/functions/c", "serviceConfig": {"serviceAccountEmail": "fn-c@proj.iam.gserviceaccount.com"}},
           {"name": "boom", "serviceConfig": {}}]
    _fake_gcp(monkeypatch, functions=fns,
              bindings=[{"role": "roles/owner", "members": ["serviceAccount:123-compute@developer.gserviceaccount.com"]},
                        {"role": "roles/editor", "members": ["serviceAccount:fn-b@proj.iam.gserviceaccount.com"]},
                        {"role": "roles/storage.objectViewer", "members": ["serviceAccount:fn-c@proj.iam.gserviceaccount.com"]}],
              fn_iam={"projects/proj/locations/eu/functions/c": {"bindings": [{"role": "roles/cloudfunctions.invoker",
                                                                                "members": ["allUsers"]}]}})
    f, s = spa.scan_findings("spa-gcp", "gcp")
    got = sorted((x["category"], x["affected_asset"], x["severity_hint"]) for x in f)
    assert got == [("serverless_admin_role", "cloudfunction:b", "HIGH"),
                   ("serverless_default_service_account", "cloudfunction:a", "CRITICAL"),
                   ("serverless_public_invoke", "cloudfunction:c", "MEDIUM")]
    assert s["functions"] == 4


def test_unknown_provider():
    with pytest.raises(spa.ServerlessAuditError):
        spa.scan_findings("spa-x", "azure")


@pytest.mark.parametrize("cat", ["serverless_admin_role", "serverless_privilege_escalation", "serverless_wildcard_permissions",
                                 "serverless_public_invoke", "serverless_default_service_account"])
def test_categories_map_to_access_control(cat):
    assert compliance.map_finding_category(cat) == ("A01", "CIS-4", "AC-3", "A.5.15", "prefix_fallback")


def test_route(client, monkeypatch):
    from tests.conftest import login
    login(client, "spa-route")
    aid = client.post("/security/api/assessments", json={"name": "Fn"}).get_json()["assessment"]["id"]
    coll = storage.Collection("spa-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    assert client.post(f"/security/api/assessments/{aid}/serverless-permissions/azure/run", json={}).status_code == 400
    assert client.post(f"/security/api/assessments/{aid}/serverless-permissions/aws/run", json={}).status_code == 400  # no creds
    _fake_gcp(monkeypatch, functions=[{"name": "f", "serviceConfig": {"serviceAccountEmail": "proj@appspot.gserviceaccount.com"}}],
              bindings=[])
    r = client.post(f"/security/api/assessments/{aid}/serverless-permissions/gcp/run", json={})
    assert r.status_code == 200 and [f["category"] for f in r.get_json()["findings"]] == ["serverless_default_service_account"]
