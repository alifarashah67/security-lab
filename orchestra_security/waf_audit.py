# -*- coding: utf-8 -*-
"""
orchestra_security/waf_audit.py — v40's live WAF COVERAGE & CONFIGURATION
audit: is every internet-facing entry point actually behind a web application
firewall, and is that firewall configured to stop anything?

This is a read-only configuration review. It never sends a request to the
protected application, never tries a payload, never tests whether a rule can
be evaded — it reads the cloud provider's own control plane (the same
credentials already configured for aws_scan.py / azure_scan.py / gcp_scan.py;
no new credential or setting) and reports gaps in what is deployed.

AWS (configured region for REGIONAL web ACLs, us-east-1 for CLOUDFRONT-scope
ones; WAFv2 is an AWS JSON 1.1 API, signed with cloud_logging_audit's signer):
- `waf_public_alb_unprotected` (MEDIUM) — internet-facing Application Load
  Balancers that no regional web ACL is associated with.
- `waf_cloudfront_unprotected` (MEDIUM) — enabled CloudFront distributions with
  no web ACL.
- `waf_acl_empty` (MEDIUM) — a web ACL whose default action is Allow and that
  has no rules: attached, but it decides nothing.
- `waf_acl_count_only` (MEDIUM) — default action Allow and every rule is in
  Count/Allow mode: the ACL records matches but blocks nothing.
- `waf_acl_no_managed_rules` (LOW) — default-Allow ACL with no AWS/vendor
  managed rule group (a baseline set of rules nobody has to write).
- `waf_acl_no_logging` (LOW) — the ACL has no logging configuration, so a
  blocked (or missed) attack leaves no request-level evidence.

Azure (ARM, azure_scan.py's token):
- `waf_azure_appgw_no_waf` (MEDIUM) — Application Gateways with a public
  frontend whose SKU is not a WAF tier.
- `waf_azure_policy_disabled` (HIGH) — a WAF policy (Application Gateway or
  Front Door) whose state is Disabled.
- `waf_azure_policy_detection_only` (MEDIUM) — a WAF policy / gateway WAF
  configuration in Detection mode (logs, does not block).

GCP (Compute API, cloud_native_findings' read-only token, reused):
- `waf_gcp_backend_unprotected` (MEDIUM) — global external backend services
  with no Cloud Armor security policy.
- `waf_gcp_policy_not_blocking` (MEDIUM) — a Cloud Armor policy that has no
  deny / throttle / ban rule outside preview mode.
- `waf_gcp_adaptive_protection_off` (LOW) — Adaptive Protection (layer-7 DDoS
  defence) disabled on a policy.

**What this does NOT do** (honesty, not a roadmap): no bypass or evasion
testing of any kind, and nothing here proves a rule set is *good* — only that
a firewall exists, is attached and is able to block. Rule content is not
evaluated beyond "is there a managed rule group / a blocking action". AWS:
API Gateway stages, AppSync and Cognito associations are not checked (only
ALBs and CloudFront); one page per list call (the first 100 web ACLs / ALBs /
distributions). Azure: Front Door profiles without a policy are not
enumerated. GCP: regional backend services and Cloud CDN edge policies are
not checked.
"""

from . import aws_scan, azure_scan, cloud_logging_audit as cla, cloud_native_findings, gcp_scan, xml_safety

PROVIDERS = ("aws", "azure", "gcp")
_WAF = "AWSWAF_20190729."
_ELB_NS = "{http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/}"
_CF_NS = "{http://cloudfront.amazonaws.com/doc/2020-05-31/}"
_MAX_LISTED = 10


class WafAuditError(Exception):
    pass


def _f(category, severity, asset, endpoint, title, reasoning, remediation):
    return {"title": title, "category": category, "severity_hint": severity, "affected_asset": asset,
            "endpoint": endpoint, "deterministic_reasoning": reasoning, "remediation_recommendation": remediation}


def _names(items):
    items = sorted(items)
    return ", ".join(items[:_MAX_LISTED]) + (f" … (+{len(items) - _MAX_LISTED})" if len(items) > _MAX_LISTED else "")


# ── AWS ──────────────────────────────────────────────────────────────────

def _find_key(node, key):
    """True if `key` appears anywhere inside a nested WAFv2 Statement."""
    if isinstance(node, dict):
        return key in node or any(_find_key(v, key) for v in node.values())
    if isinstance(node, list):
        return any(_find_key(v, key) for v in node)
    return False


def _rule_blocks(rule):
    """Can this rule stop a request? Action Block/Captcha/Challenge, or a rule
    group whose own actions are left in charge (OverrideAction None)."""
    action = rule.get("Action") or {}
    if any(k in action for k in ("Block", "Captcha", "Challenge")):
        return True
    override = rule.get("OverrideAction")
    return bool(override) and "None" in override


def _acl_findings(akid, secret, scope, region, acl):
    out = []
    name, arn = acl.get("Name", "?"), acl.get("ARN", "")
    detail = cla._aws_json11("wafv2", region, _WAF + "GetWebACL",
                             {"Name": name, "Scope": scope, "Id": acl["Id"]}, akid, secret).get("WebACL", {})
    rules = detail.get("Rules", []) or []
    default_allow = "Allow" in (detail.get("DefaultAction") or {})
    asset = f"{name} ({scope.lower()})"
    if default_allow and not rules:
        out.append(_f("waf_acl_empty", "MEDIUM", asset, arn,
                      f"WAF web ACL {name} has no rules and allows everything by default",
                      "DefaultAction is Allow and the rule list is empty: the ACL can be attached to resources and "
                      "still never blocks a single request.",
                      "Add the AWS managed core rule group and a rate-based rule, or detach and remove the unused ACL."))
    elif default_allow and not any(_rule_blocks(r) for r in rules):
        out.append(_f("waf_acl_count_only", "MEDIUM", asset, arn,
                      f"WAF web ACL {name} only counts matches — no rule blocks",
                      f"DefaultAction is Allow and all {len(rules)} rule(s) are in Count/Allow mode: matched requests "
                      f"are recorded and still reach the application.",
                      "After reviewing the counted traffic for false positives, switch the rules (or the rule "
                      "groups' override) to Block."))
    if default_allow and rules and not any(_find_key(r.get("Statement"), "ManagedRuleGroupStatement") for r in rules):
        out.append(_f("waf_acl_no_managed_rules", "LOW", asset, arn,
                      f"WAF web ACL {name} uses no managed rule group",
                      "Every rule in the ACL is hand-written; none references a managed rule group, so common attack "
                      "classes depend on the custom rules alone.",
                      "Add AWSManagedRulesCommonRuleSet (and the known-bad-inputs set) in front of the custom rules."))
    try:
        cla._aws_json11("wafv2", region, _WAF + "GetLoggingConfiguration", {"ResourceArn": arn}, akid, secret)
    except cla.CloudLoggingAuditError as e:
        if "WAFNonexistentItemException" in str(e):
            out.append(_f("waf_acl_no_logging", "LOW", asset, arn,
                          f"WAF web ACL {name} has logging disabled",
                          "GetLoggingConfiguration reports no configuration: blocked and allowed requests leave no "
                          "request-level record to investigate.",
                          "Enable WAF logging to CloudWatch Logs, S3 or Firehose (redact sensitive headers)."))
        else:
            raise
    return out


def _aws(user_id):
    akid, secret, region = aws_scan._credentials(user_id)
    out, notes = [], []
    acls, protected_albs = [], set()
    for scope, reg in (("REGIONAL", region), ("CLOUDFRONT", "us-east-1")):
        try:
            resp = cla._aws_json11("wafv2", reg, _WAF + "ListWebACLs", {"Scope": scope, "Limit": 100}, akid, secret)
        except cla.CloudLoggingAuditError as e:
            notes.append(f"{scope} web ACLs not readable: {str(e)[:140]}")
            continue
        for acl in resp.get("WebACLs", []) or []:
            acls.append((scope, reg, acl))
    for scope, reg, acl in acls:
        try:
            out.extend(_acl_findings(akid, secret, scope, reg, acl))
            if scope == "REGIONAL":
                res = cla._aws_json11("wafv2", reg, _WAF + "ListResourcesForWebACL",
                                      {"WebACLArn": acl["ARN"], "ResourceType": "APPLICATION_LOAD_BALANCER"},
                                      akid, secret)
                protected_albs.update(res.get("ResourceArns", []) or [])
        except cla.CloudLoggingAuditError as e:
            notes.append(f"web ACL {acl.get('Name', '?')} not fully readable: {str(e)[:140]}")
    # internet-facing ALBs
    albs_total = 0
    try:
        raw = aws_scan._signed_get(service="elasticloadbalancing", region=region,
                                   host=f"elasticloadbalancing.{region}.amazonaws.com", canonical_uri="/",
                                   query_params={"Action": "DescribeLoadBalancers", "Version": "2015-12-01",
                                                 "PageSize": "100"},
                                   access_key_id=akid, secret_access_key=secret)
        exposed = []
        for m in xml_safety.safe_fromstring(raw).iter(f"{_ELB_NS}member"):
            arn = m.findtext(f"{_ELB_NS}LoadBalancerArn")
            if not arn or m.findtext(f"{_ELB_NS}Type") != "application":
                continue
            albs_total += 1
            if m.findtext(f"{_ELB_NS}Scheme") == "internet-facing" and arn not in protected_albs:
                exposed.append(m.findtext(f"{_ELB_NS}LoadBalancerName") or arn)
        if exposed:
            out.append(_f("waf_public_alb_unprotected", "MEDIUM", f"aws:{region}", _names(exposed),
                          f"{len(exposed)} internet-facing load balancer(s) have no WAF web ACL",
                          f"No regional web ACL is associated with {_names(exposed)}: HTTP attacks against the "
                          f"application behind them are not filtered at the edge.",
                          "Associate a web ACL (managed core rules + rate limiting) with each internet-facing ALB."))
    except aws_scan.AWSScanError as e:
        notes.append(f"load balancers not readable: {str(e)[:140]}")
    # CloudFront
    cf_total = 0
    try:
        raw = aws_scan._signed_get(service="cloudfront", region="us-east-1", host="cloudfront.amazonaws.com",
                                   canonical_uri="/2020-05-31/distribution", query_params={"MaxItems": "100"},
                                   access_key_id=akid, secret_access_key=secret)
        bare = []
        for d in xml_safety.safe_fromstring(raw).iter(f"{_CF_NS}DistributionSummary"):
            if (d.findtext(f"{_CF_NS}Enabled") or "").lower() != "true":
                continue
            cf_total += 1
            if not (d.findtext(f"{_CF_NS}WebACLId") or "").strip():
                bare.append(d.findtext(f"{_CF_NS}DomainName") or d.findtext(f"{_CF_NS}Id") or "?")
        if bare:
            out.append(_f("waf_cloudfront_unprotected", "MEDIUM", "aws:cloudfront", _names(bare),
                          f"{len(bare)} CloudFront distribution(s) have no WAF web ACL",
                          f"No web ACL is attached to {_names(bare)}: requests are served (or forwarded to the "
                          f"origin) without WAF inspection.",
                          "Attach a CLOUDFRONT-scope web ACL to every public distribution."))
    except aws_scan.AWSScanError as e:
        notes.append(f"CloudFront distributions not readable: {str(e)[:140]}")
    return out, {"provider": "aws", "region": region, "web_acls": len(acls), "internet_facing_albs_seen": albs_total,
                 "cloudfront_distributions_seen": cf_total, "notes": notes}


# ── Azure ────────────────────────────────────────────────────────────────

def _azure(user_id):
    tenant, client, secret, sub = azure_scan._credentials(user_id)
    token = azure_scan._get_access_token(tenant, client, secret)
    out, notes = [], []
    base = f"/subscriptions/{sub}/providers/Microsoft.Network"
    no_waf, detection, disabled = [], [], []
    seen_gateways = seen_policies = 0

    def get(path, label):
        try:
            return azure_scan._signed_get(path, token).get("value", []) or []
        except azure_scan.AzureScanError as e:
            notes.append(f"{label} not readable: {str(e)[:140]}")
            return []

    for g in get(f"{base}/applicationGateways?api-version=2023-04-01", "application gateways"):
        seen_gateways += 1
        p = g.get("properties") or {}
        name = g.get("name", "?")
        public = any((fe.get("properties") or {}).get("publicIPAddress") for fe in p.get("frontendIPConfigurations", []))
        if not public:
            continue
        if (p.get("sku") or {}).get("tier") not in ("WAF", "WAF_v2"):
            no_waf.append(name)
            continue
        cfg = p.get("webApplicationFirewallConfiguration") or {}
        if not p.get("firewallPolicy") and cfg:
            if cfg.get("enabled") is False:
                disabled.append(name)
            elif cfg.get("firewallMode") == "Detection":
                detection.append(name)
    for path, label, state_key in (
            (f"{base}/ApplicationGatewayWebApplicationFirewallPolicies?api-version=2023-04-01",
             "Application Gateway WAF policies", "state"),
            (f"{base}/frontdoorWebApplicationFirewallPolicies?api-version=2022-05-01",
             "Front Door WAF policies", "enabledState")):
        for pol in get(path, label):
            seen_policies += 1
            ps = (pol.get("properties") or {}).get("policySettings") or {}
            name = pol.get("name", "?")
            if ps.get(state_key) == "Disabled":
                disabled.append(name)
            elif ps.get("mode") == "Detection":
                detection.append(name)
    asset = f"azure:subscription/{sub}"
    if no_waf:
        out.append(_f("waf_azure_appgw_no_waf", "MEDIUM", asset, _names(no_waf),
                      f"{len(no_waf)} public Application Gateway(s) are not a WAF SKU",
                      f"{_names(no_waf)} have a public frontend but run the Standard tier: no web application "
                      f"firewall inspects the traffic.",
                      "Move to the WAF_v2 tier and attach a WAF policy in Prevention mode."))
    if disabled:
        out.append(_f("waf_azure_policy_disabled", "HIGH", asset, _names(disabled),
                      f"{len(disabled)} WAF configuration(s)/policy(ies) are disabled",
                      f"{_names(disabled)}: the firewall is deployed but switched off.",
                      "Enable the WAF policy (state Enabled)."))
    if detection:
        out.append(_f("waf_azure_policy_detection_only", "MEDIUM", asset, _names(detection),
                      f"{len(detection)} WAF configuration(s)/policy(ies) are in Detection mode",
                      f"{_names(detection)} log matching requests but do not block them.",
                      "After tuning exclusions on the logged traffic, switch the mode to Prevention."))
    return out, {"provider": "azure", "subscription": sub, "application_gateways_seen": seen_gateways,
                 "waf_policies_seen": seen_policies, "notes": notes}


# ── GCP ──────────────────────────────────────────────────────────────────

_BLOCKING_PREFIXES = ("deny", "redirect", "rate_based_ban", "throttle")


def _gcp(user_id):
    sa, project = gcp_scan._credentials(user_id)
    token = cloud_native_findings._scc_access_token(sa)  # cloud-platform.read-only
    out, notes = [], []
    asset = f"gcp:{project}"
    bare, seen_backends = [], 0
    try:
        doc = cla._gcp_call("GET", "compute.googleapis.com",
                            f"/compute/v1/projects/{project}/global/backendServices?maxResults=100", token)
        for b in doc.get("items", []) or []:
            if b.get("loadBalancingScheme") not in ("EXTERNAL", "EXTERNAL_MANAGED"):
                continue
            seen_backends += 1
            if not b.get("securityPolicy"):
                bare.append(b.get("name", "?"))
    except cla.CloudLoggingAuditError as e:
        notes.append(f"backend services not readable: {str(e)[:140]}")
    if bare:
        out.append(_f("waf_gcp_backend_unprotected", "MEDIUM", asset, _names(bare),
                      f"{len(bare)} external backend service(s) have no Cloud Armor policy",
                      f"{_names(bare)} sit behind an external load balancer without a security policy: no WAF "
                      f"rules, rate limits or IP controls apply.",
                      "Attach a Cloud Armor security policy (preconfigured WAF rules + rate limiting)."))
    not_blocking, adaptive_off, seen_policies = [], [], 0
    try:
        doc = cla._gcp_call("GET", "compute.googleapis.com",
                            f"/compute/v1/projects/{project}/global/securityPolicies?maxResults=100", token)
        for pol in doc.get("items", []) or []:
            seen_policies += 1
            name = pol.get("name", "?")
            blocking = [r for r in pol.get("rules", []) or []
                        if str(r.get("action", "")).startswith(_BLOCKING_PREFIXES) and not r.get("preview")]
            if not blocking:
                not_blocking.append(name)
            adaptive = (pol.get("adaptiveProtectionConfig") or {}).get("layer7DdosDefenseConfig") or {}
            if not adaptive.get("enable"):
                adaptive_off.append(name)
    except cla.CloudLoggingAuditError as e:
        notes.append(f"security policies not readable: {str(e)[:140]}")
    if not_blocking:
        out.append(_f("waf_gcp_policy_not_blocking", "MEDIUM", asset, _names(not_blocking),
                      f"{len(not_blocking)} Cloud Armor polic(ies) have no active blocking rule",
                      f"{_names(not_blocking)} contain no deny / throttle / ban rule outside preview mode: "
                      f"traffic is only allowed or merely logged.",
                      "Add deny rules for the preconfigured WAF expressions and take them out of preview once "
                      "the logged matches look right."))
    if adaptive_off:
        out.append(_f("waf_gcp_adaptive_protection_off", "LOW", asset, _names(adaptive_off),
                      f"Adaptive Protection is off on {len(adaptive_off)} Cloud Armor polic(ies)",
                      f"layer7DdosDefenseConfig.enable is false on {_names(adaptive_off)}.",
                      "Enable Adaptive Protection to detect and alert on layer-7 DDoS patterns."))
    return out, {"provider": "gcp", "project": project, "external_backends_seen": seen_backends,
                 "security_policies_seen": seen_policies, "notes": notes}


_RUN = {"aws": _aws, "azure": _azure, "gcp": _gcp}


def scan_findings(user_id, provider):
    if provider not in _RUN:
        raise WafAuditError(f"unknown provider {provider!r} -- only 'aws', 'azure' or 'gcp'")
    return _RUN[provider](user_id)
