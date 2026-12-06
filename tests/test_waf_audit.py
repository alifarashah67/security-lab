# -*- coding: utf-8 -*-
"""tests/test_waf_audit.py — v40's WAF coverage & configuration audit
(orchestra_security/waf_audit.py). AWS is faked at the HTTP level (WAFv2 JSON
1.1 + ELBv2 / CloudFront XML); Azure and GCP at their existing helpers —
never a real call."""

import json

import pytest

from orchestra_security import (aws_scan, azure_scan, cloud_logging_audit as cla, cloud_native_findings, compliance,
                                gcp_scan, storage, waf_audit)

ELB = "http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/"
CF = "http://cloudfront.amazonaws.com/doc/2020-05-31/"
REG = "arn:aws:elasticloadbalancing:eu-central-1:1:loadbalancer/app/"


class _Resp:
    def __init__(self, status, body):
        self.status = status
        self._b = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._b


def _alb(name, scheme="internet-facing", typ="application"):
    return (f"<member><LoadBalancerArn>{REG}{name}/1</LoadBalancerArn><LoadBalancerName>{name}</LoadBalancerName>"
            f"<Scheme>{scheme}</Scheme><Type>{typ}</Type></member>")


def _albs(*members):
    return (f'<DescribeLoadBalancersResponse xmlns="{ELB}"><DescribeLoadBalancersResult><LoadBalancers>'
            f'{"".join(members)}</LoadBalancers></DescribeLoadBalancersResult></DescribeLoadBalancersResponse>').encode()


def _cf(*dists):
    items = "".join(f"<DistributionSummary><Id>{i}</Id><DomainName>{i}.cloudfront.net</DomainName>"
                    f"<Enabled>{e}</Enabled><WebACLId>{w}</WebACLId></DistributionSummary>" for i, e, w in dists)
    return (f'<DistributionList xmlns="{CF}"><Items>{items}</Items></DistributionList>').encode()


def _acl(name, rules, default="Allow"):
    return {"Name": name, "Id": f"id-{name}", "ARN": f"arn:aws:wafv2:eu-central-1:1:regional/webacl/{name}/id-{name}",
            "_detail": {"WebACL": {"Name": name, "DefaultAction": {default: {}}, "Rules": rules}}}


def _managed(action=None):
    r = {"Name": "core", "Statement": {"ManagedRuleGroupStatement": {"VendorName": "AWS", "Name": "AWSManagedRulesCommonRuleSet"}}}
    r["OverrideAction"] = action or {"None": {}}
    return r


def _fake_aws(monkeypatch, *, acls=(), albs=(), distributions=(), logged=(), attached=None, elb_status=200, seen=None):
    aws_scan.set_settings("waf-aws", access_key_id="AKIA", secret_access_key="s", region="eu-central-1")
    by_name = {a["Name"]: a for a in acls}
    arn_to_name = {a["ARN"]: a["Name"] for a in acls}

    class FakeConn:
        def __init__(self, host, *a, **k):
            self.host = host

        def request(self, method, path, body=None, headers=None):
            self.method, self.path, self.body, self.headers = method, path, body, headers or {}
            if seen is not None:
                seen.append((self.host, self.headers.get("X-Amz-Target"), self.path))

        def getresponse(self):
            t = self.headers.get("X-Amz-Target", "")
            payload = json.loads(self.body) if self.body else {}
            if t.endswith("ListWebACLs"):
                if payload["Scope"] == "CLOUDFRONT":
                    return _Resp(200, {"WebACLs": []})
                return _Resp(200, {"WebACLs": [{k: v for k, v in a.items() if k != "_detail"} for a in acls]})
            if t.endswith("GetWebACL"):
                return _Resp(200, by_name[payload["Name"]]["_detail"])
            if t.endswith("GetLoggingConfiguration"):
                if arn_to_name[payload["ResourceArn"]] in logged:
                    return _Resp(200, {"LoggingConfiguration": {"ResourceArn": payload["ResourceArn"]}})
                return _Resp(400, b'{"__type":"WAFNonexistentItemException","message":"no logging"}')
            if t.endswith("ListResourcesForWebACL"):
                name = arn_to_name[payload["WebACLArn"]]
                return _Resp(200, {"ResourceArns": (attached or {}).get(name, [])})
            if "DescribeLoadBalancers" in self.path:
                return _Resp(elb_status, _albs(*albs) if elb_status == 200 else b"<Error><Code>AccessDenied</Code></Error>")
            if "/2020-05-31/distribution" in self.path:
                return _Resp(200, _cf(*distributions))
            raise AssertionError(f"unexpected request {self.host}{self.path} {t}")

        def close(self):
            pass

    monkeypatch.setattr(cla.http.client, "HTTPSConnection", FakeConn)
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", FakeConn)


def _cats(findings):
    return sorted(f["category"] for f in findings)


def test_aws_protected_account_is_clean(monkeypatch):
    good = _acl("good", [_managed(), {"Name": "ip", "Action": {"Block": {}}, "Statement": {"IPSetReferenceStatement": {}}}])
    _fake_aws(monkeypatch, acls=[good], albs=[_alb("web")], distributions=[("E1", "true", "arn:aws:wafv2:us-east-1:1:global/webacl/x/1")],
              logged={"good"}, attached={"good": [f"{REG}web/1"]})
    findings, summary = waf_audit.scan_findings("waf-aws", "aws")
    assert findings == []
    assert summary["web_acls"] == 1 and summary["internet_facing_albs_seen"] == 1 and summary["cloudfront_distributions_seen"] == 1


def test_aws_gaps(monkeypatch):
    empty = _acl("empty", [])
    counting = _acl("counting", [_managed({"Count": {}})])
    custom = _acl("custom", [{"Name": "b", "Action": {"Block": {}}, "Statement": {"IPSetReferenceStatement": {}}}])
    _fake_aws(monkeypatch, acls=[empty, counting, custom], albs=[_alb("web"), _alb("api"), _alb("internal", "internal")],
              distributions=[("E1", "true", ""), ("E2", "true", "arn:x"), ("E3", "false", "")], logged=set(),
              attached={"custom": [f"{REG}web/1"]})
    findings, _ = waf_audit.scan_findings("waf-aws", "aws")
    assert _cats(findings) == sorted(["waf_acl_empty", "waf_acl_count_only", "waf_acl_no_managed_rules",
                                      "waf_acl_no_logging", "waf_acl_no_logging", "waf_acl_no_logging",
                                      "waf_public_alb_unprotected", "waf_cloudfront_unprotected"])
    alb = next(f for f in findings if f["category"] == "waf_public_alb_unprotected")
    assert alb["endpoint"] == "api" and "internal" not in alb["deterministic_reasoning"]   # internal ALB ignored, web protected
    cfd = next(f for f in findings if f["category"] == "waf_cloudfront_unprotected")
    assert cfd["endpoint"] == "E1.cloudfront.net"                                           # disabled E3 ignored, E2 has an ACL
    assert next(f for f in findings if f["category"] == "waf_acl_empty")["severity_hint"] == "MEDIUM"


def test_aws_default_block_acl_is_an_allowlist_not_flagged(monkeypatch):
    allow_list = _acl("allowlist", [], default="Block")
    _fake_aws(monkeypatch, acls=[allow_list], logged={"allowlist"})
    findings, _ = waf_audit.scan_findings("waf-aws", "aws")
    assert findings == []


def test_aws_unreadable_section_becomes_a_note_not_a_failure(monkeypatch):
    _fake_aws(monkeypatch, acls=[], albs=[], elb_status=403)
    findings, summary = waf_audit.scan_findings("waf-aws", "aws")
    assert findings == [] and any("load balancers not readable" in n for n in summary["notes"])


def test_aws_requests_are_signed_for_wafv2(monkeypatch):
    seen = []
    _fake_aws(monkeypatch, acls=[_acl("a", [_managed()])], logged={"a"}, seen=seen)
    waf_audit.scan_findings("waf-aws", "aws")
    assert ("wafv2.eu-central-1.amazonaws.com", "AWSWAF_20190729.ListWebACLs") in [(h, t) for h, t, _p in seen]
    assert ("wafv2.us-east-1.amazonaws.com", "AWSWAF_20190729.ListWebACLs") in [(h, t) for h, t, _p in seen]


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


NET = "/subscriptions/sub-1/providers/Microsoft.Network"


def _gw(name, tier, public=True, cfg=None, policy=None):
    props = {"sku": {"tier": tier},
             "frontendIPConfigurations": [{"properties": {"publicIPAddress": {"id": "x"}} if public else {"properties": {}}}]}
    if cfg:
        props["webApplicationFirewallConfiguration"] = cfg
    if policy:
        props["firewallPolicy"] = {"id": policy}
    return {"name": name, "properties": props}


def test_azure_gaps(monkeypatch):
    _fake_azure(monkeypatch, {
        NET + "/applicationGateways": {"value": [
            _gw("std-public", "Standard_v2"), _gw("std-private", "Standard_v2", public=False),
            _gw("waf-detect", "WAF_v2", cfg={"enabled": True, "firewallMode": "Detection"}),
            _gw("waf-off", "WAF", cfg={"enabled": False, "firewallMode": "Prevention"}),
            _gw("waf-ok", "WAF_v2", cfg={"enabled": True, "firewallMode": "Prevention"}),
            _gw("waf-policy", "WAF_v2", policy="/p")]},
        NET + "/ApplicationGatewayWebApplicationFirewallPolicies": {"value": [
            {"name": "pol-detect", "properties": {"policySettings": {"state": "Enabled", "mode": "Detection"}}},
            {"name": "pol-ok", "properties": {"policySettings": {"state": "Enabled", "mode": "Prevention"}}}]},
        NET + "/frontdoorWebApplicationFirewallPolicies": {"value": [
            {"name": "fd-off", "properties": {"policySettings": {"enabledState": "Disabled", "mode": "Prevention"}}}]}})
    findings, summary = waf_audit.scan_findings("waf-az", "azure")
    by = {f["category"]: f for f in findings}
    assert set(by) == {"waf_azure_appgw_no_waf", "waf_azure_policy_disabled", "waf_azure_policy_detection_only"}
    assert by["waf_azure_appgw_no_waf"]["endpoint"] == "std-public"
    assert by["waf_azure_policy_disabled"]["severity_hint"] == "HIGH"
    assert by["waf_azure_policy_disabled"]["endpoint"] == "fd-off, waf-off"
    assert by["waf_azure_policy_detection_only"]["endpoint"] == "pol-detect, waf-detect"
    assert summary["application_gateways_seen"] == 6 and summary["waf_policies_seen"] == 3


def test_azure_clean(monkeypatch):
    _fake_azure(monkeypatch, {NET + "/applicationGateways": {"value": []},
                              NET + "/ApplicationGatewayWebApplicationFirewallPolicies": {"value": []},
                              NET + "/frontdoorWebApplicationFirewallPolicies": {"value": []}})
    assert waf_audit.scan_findings("waf-az", "azure")[0] == []


# ── GCP ──────────────────────────────────────────────────────────────────

def _fake_gcp(monkeypatch, backends, policies):
    monkeypatch.setattr(gcp_scan, "_credentials", lambda uid: ({"client_email": "x"}, "proj"))
    monkeypatch.setattr(cloud_native_findings, "_scc_access_token", lambda sa: "tok")

    def call(method, host, path, token, body=None):
        assert method == "GET" and host == "compute.googleapis.com"
        if "/global/backendServices" in path:
            return {"items": backends}
        if "/global/securityPolicies" in path:
            return {"items": policies}
        raise AssertionError(path)
    monkeypatch.setattr(cla, "_gcp_call", call)


def test_gcp_gaps(monkeypatch):
    _fake_gcp(monkeypatch,
              backends=[{"name": "web", "loadBalancingScheme": "EXTERNAL_MANAGED"},
                        {"name": "guarded", "loadBalancingScheme": "EXTERNAL", "securityPolicy": "x"},
                        {"name": "internal", "loadBalancingScheme": "INTERNAL_MANAGED"}],
              policies=[{"name": "preview-only", "rules": [{"priority": 100, "action": "deny(403)", "preview": True},
                                                           {"priority": 2147483647, "action": "allow"}]},
                        {"name": "good", "rules": [{"priority": 100, "action": "deny(403)"}],
                         "adaptiveProtectionConfig": {"layer7DdosDefenseConfig": {"enable": True}}}])
    findings, summary = waf_audit.scan_findings("waf-gcp", "gcp")
    by = {f["category"]: f for f in findings}
    assert set(by) == {"waf_gcp_backend_unprotected", "waf_gcp_policy_not_blocking", "waf_gcp_adaptive_protection_off"}
    assert by["waf_gcp_backend_unprotected"]["endpoint"] == "web"
    assert by["waf_gcp_policy_not_blocking"]["endpoint"] == "preview-only"
    assert by["waf_gcp_adaptive_protection_off"]["endpoint"] == "preview-only"
    assert summary["external_backends_seen"] == 2


def test_gcp_clean(monkeypatch):
    _fake_gcp(monkeypatch, backends=[{"name": "web", "loadBalancingScheme": "EXTERNAL", "securityPolicy": "p"}],
              policies=[{"name": "p", "rules": [{"action": "throttle"}],
                         "adaptiveProtectionConfig": {"layer7DdosDefenseConfig": {"enable": True}}}])
    assert waf_audit.scan_findings("waf-gcp", "gcp")[0] == []


# ── mapping / route ──────────────────────────────────────────────────────

def test_unknown_provider():
    with pytest.raises(waf_audit.WafAuditError, match="unknown provider"):
        waf_audit.scan_findings("waf-x", "oracle")


@pytest.mark.parametrize("cat", ["waf_public_alb_unprotected", "waf_cloudfront_unprotected", "waf_acl_empty",
                                 "waf_acl_count_only", "waf_acl_no_managed_rules", "waf_acl_no_logging",
                                 "waf_azure_appgw_no_waf", "waf_azure_policy_disabled",
                                 "waf_azure_policy_detection_only", "waf_gcp_backend_unprotected",
                                 "waf_gcp_policy_not_blocking", "waf_gcp_adaptive_protection_off"])
def test_categories_map_to_network_defence_bucket(cat):
    assert compliance.map_finding_category(cat) == ("A05", "CIS-13", "SC-7", "A.8.20", "prefix_fallback")


def test_route(client, monkeypatch):
    from tests.conftest import login
    login(client, "waf-route")
    aid = client.post("/security/api/assessments", json={"name": "WAF"}).get_json()["assessment"]["id"]
    assert client.post(f"/security/api/assessments/{aid}/waf-audit/azure/run", json={}).status_code == 409   # DRAFT
    coll = storage.Collection("waf-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    assert client.post(f"/security/api/assessments/{aid}/waf-audit/oracle/run", json={}).status_code == 400
    assert client.post(f"/security/api/assessments/{aid}/waf-audit/aws/run", json={}).status_code == 400    # no creds
    _fake_azure(monkeypatch, {NET + "/applicationGateways": {"value": [_gw("std-public", "Standard_v2")]},
                              NET + "/ApplicationGatewayWebApplicationFirewallPolicies": {"value": []},
                              NET + "/frontdoorWebApplicationFirewallPolicies": {"value": []}})
    r = client.post(f"/security/api/assessments/{aid}/waf-audit/azure/run", json={})
    assert r.status_code == 200
    assert [f["category"] for f in r.get_json()["findings"]] == ["waf_azure_appgw_no_waf"]
