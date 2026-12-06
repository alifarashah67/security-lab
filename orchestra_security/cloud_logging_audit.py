# -*- coding: utf-8 -*-
"""
orchestra_security/cloud_logging_audit.py — v37's live cloud AUDIT-LOGGING
coverage check: if an account is compromised tomorrow, will there be logs
to investigate it — and will they still exist when someone looks?

Per provider (each uses the credentials already configured for
aws_scan.py / gcp_scan.py / azure_scan.py — no new credential):

AWS (CloudTrail + CloudWatch Logs are JSON 1.1 APIs: a small signed POST
here, the `X-Amz-Target` header included in the signature; S3 and EC2 reuse
aws_scan._signed_get):
- `logging_cloudtrail_missing` (CRITICAL) — no trail is currently logging.
- `logging_cloudtrail_not_multiregion` (HIGH) — trails log, but none covers
  all regions (activity in an unused region is invisible — a classic
  attacker hiding place).
- `logging_cloudtrail_no_validation` (LOW) — log-file integrity validation
  off (tampering with delivered logs would go unnoticed).
- `logging_short_retention` (MEDIUM) — the trail's S3 bucket expires
  objects, or its CloudWatch log group keeps them, for fewer than
  `min_retention_days` (default 365).
- `logging_vpc_flow_logs_missing` (MEDIUM) — VPCs with no ACTIVE flow log
  (network forensics impossible); one finding listing them.

Azure (ARM, azure_scan.py's token):
- `logging_azure_activity_log_unrouted` (HIGH) — no subscription
  diagnostic setting: the Activity Log is then only kept 90 days, in-platform.
- `logging_azure_activity_categories_missing` (MEDIUM) — exported, but
  Administrative / Security / Policy categories are not all enabled.
- `logging_short_retention` (MEDIUM) — the destination Log Analytics
  workspace keeps data for fewer than `min_retention_days`.

GCP (cloud_native_findings.py's read-only `cloud-platform.read-only` token
signing, reused):
- `logging_gcp_data_access_logs_off` (MEDIUM) — no `auditConfigs` entry
  enabling DATA_READ/DATA_WRITE for allServices (Admin Activity logs are
  always on; who READ which data is not logged by default).
- `logging_short_retention` (MEDIUM; LOW when log sinks exist, since those
  may keep a longer copy) — the `_Default` log bucket's retentionDays.
- `logging_gcp_subnet_flow_logs_off` (LOW) — subnetworks without VPC flow
  logs; one finding listing them.

Read-only: GETs, plus POSTs that are read operations by API design
(CloudTrail Describe/GetStatus, CloudWatch DescribeLogGroups, Resource
Manager getIamPolicy).

**What this does NOT do** (honesty, not a roadmap): AWS checks cover the
configured region only (except the trail list, which includes shadow trails
from other regions) and do not evaluate organization trails' member-account
side or S3 Object Lock; Azure NSG/VNet flow logs are not checked; GCP sinks'
own destinations' retention is not followed; a trail logging only management
events (no data events) is not flagged; single page per list call.
"""

import datetime
import hashlib
import hmac
import http.client
import json
import re
import urllib.parse

from . import aws_scan, azure_scan, cloud_native_findings, gcp_scan, storage, xml_safety

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "cloud_logging_audit"
_TIMEOUT_S = 20
DEFAULT_MIN_RETENTION_DAYS = 365
PROVIDERS = ("aws", "azure", "gcp")
_EC2_NS = "{http://ec2.amazonaws.com/doc/2016-11-15/}"
_S3_NS = "{http://s3.amazonaws.com/doc/2006-03-01/}"


class CloudLoggingAuditError(Exception):
    pass


def get_settings(user_id):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    return {"min_retention_days": int(s.get("min_retention_days") or DEFAULT_MIN_RETENTION_DAYS)}


def set_settings(user_id, min_retention_days=None):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    if min_retention_days is not None:
        try:
            n = int(min_retention_days)
        except (TypeError, ValueError):
            raise CloudLoggingAuditError("min_retention_days must be an integer")
        if not 30 <= n <= 3650:
            raise CloudLoggingAuditError("min_retention_days must be between 30 and 3650")
        s["min_retention_days"] = n
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, s)
    return get_settings(user_id)


def _f(category, severity, asset, endpoint, title, reasoning, remediation):
    return {"title": title, "category": category, "severity_hint": severity, "affected_asset": asset,
            "endpoint": endpoint, "deterministic_reasoning": reasoning, "remediation_recommendation": remediation}


# ── AWS ──────────────────────────────────────────────────────────────────

def _aws_json11(service, region, target, body, access_key_id, secret_access_key, now=None):
    """Signed AWS JSON 1.1 POST (X-Amz-Target is part of the signature)."""
    host = f"{service}.{region}.amazonaws.com"
    payload = json.dumps(body).encode("utf-8")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    amz_date, date_stamp = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    ctype = "application/x-amz-json-1.1"
    canonical_headers = f"content-type:{ctype}\nhost:{host}\nx-amz-date:{amz_date}\nx-amz-target:{target}\n"
    signed_headers = "content-type;host;x-amz-date;x-amz-target"
    canonical_request = "\n".join(["POST", "/", "", canonical_headers, signed_headers,
                                   hashlib.sha256(payload).hexdigest()])
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical_request.encode()).hexdigest()])
    key = ("AWS4" + secret_access_key).encode()
    for part in (date_stamp, region, service, "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    headers = {"Host": host, "X-Amz-Date": amz_date, "X-Amz-Target": target, "Content-Type": ctype,
               "Authorization": f"AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, "
                                f"SignedHeaders={signed_headers}, Signature={sig}"}
    conn = http.client.HTTPSConnection(host, timeout=_TIMEOUT_S)
    try:
        conn.request("POST", "/", body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
    except (OSError, http.client.HTTPException) as e:
        raise CloudLoggingAuditError(f"could not reach {host}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise CloudLoggingAuditError(f"{service} {target.rsplit('.', 1)[-1]} returned HTTP {resp.status}: {raw[:400]!r}")
    return json.loads(raw or b"{}")


_CT = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101."


def _bucket_expiration_days(bucket, akid, secret, region):
    """Smallest enabled lifecycle Expiration in days for the bucket, or None."""
    try:
        raw = aws_scan._signed_get(service="s3", region=region, host=f"{bucket}.s3.amazonaws.com", canonical_uri="/",
                                   query_params={"lifecycle": ""}, access_key_id=akid, secret_access_key=secret)
    except aws_scan.AWSScanError as e:
        if "NoSuchLifecycleConfiguration" in str(e) or "HTTP 404" in str(e):
            return None
        raise
    root = xml_safety.safe_fromstring(raw)
    days = [int(r.findtext(f"{_S3_NS}Expiration/{_S3_NS}Days"))
            for r in root.findall(f"{_S3_NS}Rule")
            if r.findtext(f"{_S3_NS}Status") == "Enabled" and (r.findtext(f"{_S3_NS}Expiration/{_S3_NS}Days") or "").isdigit()]
    return min(days) if days else None


def _aws(user_id, min_days):
    akid, secret, region = aws_scan._credentials(user_id)
    out, notes = [], []
    trails = _aws_json11("cloudtrail", region, _CT + "DescribeTrails", {"includeShadowTrails": True}, akid, secret).get("trailList", [])
    logging = []
    for t in trails:
        st = _aws_json11("cloudtrail", t.get("HomeRegion") or region, _CT + "GetTrailStatus", {"Name": t["TrailARN"]},
                         akid, secret)
        if st.get("IsLogging"):
            logging.append(t)
    if not logging:
        out.append(_f("logging_cloudtrail_missing", "CRITICAL", f"aws:{region}", "cloudtrail",
                      "No CloudTrail trail is logging in this AWS account",
                      f"DescribeTrails returned {len(trails)} trail(s), none with IsLogging=true. API activity "
                      f"(who created users, changed policies, deleted resources) is not being recorded beyond "
                      f"CloudTrail's 90-day Event history.",
                      "Create a multi-region trail with log-file validation, delivering to a dedicated S3 bucket."))
    else:
        if not any(t.get("IsMultiRegionTrail") for t in logging):
            out.append(_f("logging_cloudtrail_not_multiregion", "HIGH", f"aws:{region}", "cloudtrail",
                          "No logging CloudTrail trail covers all regions",
                          f"{len(logging)} trail(s) are logging, but none has IsMultiRegionTrail=true: activity in "
                          f"other regions — a common place to hide resources — is not recorded.",
                          "Convert the main trail to a multi-region trail."))
        for t in logging:
            name = t.get("Name", t["TrailARN"])
            if not t.get("LogFileValidationEnabled"):
                out.append(_f("logging_cloudtrail_no_validation", "LOW", name, t["TrailARN"],
                              f"CloudTrail trail {name} has log-file integrity validation off",
                              "Without digest files, deleted or edited log files cannot be detected.",
                              "Enable log file validation on the trail."))
            if t.get("S3BucketName"):
                try:
                    exp = _bucket_expiration_days(t["S3BucketName"], akid, secret, region)
                except aws_scan.AWSScanError as e:
                    notes.append(f"lifecycle of {t['S3BucketName']} not readable: {str(e)[:120]}")
                    exp = None
                if exp is not None and exp < min_days:
                    out.append(_f("logging_short_retention", "MEDIUM", t["S3BucketName"], f"s3://{t['S3BucketName']}",
                                  f"CloudTrail logs in s3://{t['S3BucketName']} are deleted after {exp} day(s)",
                                  f"The bucket's lifecycle expires objects after {exp} day(s), below the required "
                                  f"{min_days}: incidents are often discovered months later.",
                                  f"Keep CloudTrail logs at least {min_days} days (move to cheaper storage instead of expiring)."))
            lg = t.get("CloudWatchLogsLogGroupArn") or ""
            m = re.search(r":log-group:([^:]+)", lg)
            if m:
                groups = _aws_json11("logs", region, "Logs_20140328.DescribeLogGroups", {"logGroupNamePrefix": m.group(1)},
                                     akid, secret).get("logGroups", [])
                for g in groups:
                    r = g.get("retentionInDays")
                    if g.get("logGroupName") == m.group(1) and r is not None and r < min_days:
                        out.append(_f("logging_short_retention", "MEDIUM", m.group(1), lg,
                                      f"CloudWatch log group {m.group(1)} keeps CloudTrail events {r} day(s)",
                                      f"retentionInDays={r}, below the required {min_days}.",
                                      f"Set the log group retention to at least {min_days} days."))
    vpcs_raw = aws_scan._signed_get(service="ec2", region=region, host=f"ec2.{region}.amazonaws.com", canonical_uri="/",
                                    query_params={"Action": "DescribeVpcs", "Version": "2016-11-15"},
                                    access_key_id=akid, secret_access_key=secret)
    fl_raw = aws_scan._signed_get(service="ec2", region=region, host=f"ec2.{region}.amazonaws.com", canonical_uri="/",
                                  query_params={"Action": "DescribeFlowLogs", "Version": "2016-11-15"},
                                  access_key_id=akid, secret_access_key=secret)
    vpcs = {i.findtext(f"{_EC2_NS}vpcId") for i in xml_safety.safe_fromstring(vpcs_raw).iter(f"{_EC2_NS}item")
            if i.findtext(f"{_EC2_NS}vpcId") and i.find(f"{_EC2_NS}cidrBlock") is not None}
    covered = {i.findtext(f"{_EC2_NS}resourceId") for i in xml_safety.safe_fromstring(fl_raw).iter(f"{_EC2_NS}item")
               if (i.findtext(f"{_EC2_NS}flowLogStatus") or "").upper() == "ACTIVE"}
    missing = sorted(vpcs - covered)
    if missing:
        out.append(_f("logging_vpc_flow_logs_missing", "MEDIUM", f"aws:{region}", ", ".join(missing[:10]),
                      f"{len(missing)} VPC(s) in {region} have no active flow log",
                      f"No ACTIVE flow log on {', '.join(missing[:10])}{' …' if len(missing) > 10 else ''}: network "
                      f"connections (exfiltration, scanning, lateral movement) cannot be reconstructed afterwards.",
                      "Enable VPC flow logs (at least REJECT traffic, ideally ALL) to S3 or CloudWatch Logs."))
    return out, {"provider": "aws", "region": region, "trails": len(trails), "logging_trails": len(logging),
                 "vpcs": len(vpcs), "notes": notes}


# ── Azure ────────────────────────────────────────────────────────────────

_ACTIVITY_CATEGORIES = ("Administrative", "Security", "Policy")


def _azure(user_id, min_days):
    tenant, client, secret, sub = azure_scan._credentials(user_id)
    token = azure_scan._get_access_token(tenant, client, secret)
    doc = azure_scan._signed_get(f"/subscriptions/{sub}/providers/Microsoft.Insights/diagnosticSettings"
                                 f"?api-version=2021-05-01-preview", token)
    settings = doc.get("value", [])
    out, notes = [], []
    asset = f"azure:subscription/{sub}"
    if not settings:
        out.append(_f("logging_azure_activity_log_unrouted", "HIGH", asset, "diagnosticSettings",
                      "The subscription's Activity Log is not exported anywhere",
                      "No subscription-level diagnostic setting exists: Azure keeps the Activity Log for 90 days only, "
                      "inside the portal, where an attacker with enough rights can also see what is logged.",
                      "Add a diagnostic setting sending Administrative, Security and Policy categories to a Log "
                      "Analytics workspace or storage account."))
        return out, {"provider": "azure", "subscription": sub, "diagnostic_settings": 0, "notes": notes}
    enabled = {l.get("category") for s in settings for l in (s.get("properties") or {}).get("logs", []) if l.get("enabled")}
    missing = [c for c in _ACTIVITY_CATEGORIES if c not in enabled]
    if missing:
        out.append(_f("logging_azure_activity_categories_missing", "MEDIUM", asset, "diagnosticSettings",
                      f"Activity Log export misses categories: {', '.join(missing)}",
                      f"Diagnostic settings exist but {', '.join(missing)} are not enabled in any of them.",
                      "Enable at least Administrative, Security and Policy in the subscription diagnostic setting."))
    for s in settings:
        ws = (s.get("properties") or {}).get("workspaceId")
        if not ws:
            continue
        try:
            w = azure_scan._signed_get(f"{ws}?api-version=2022-10-01", token)
        except azure_scan.AzureScanError as e:
            notes.append(f"workspace {ws.rsplit('/', 1)[-1]} not readable: {str(e)[:120]}")
            continue
        r = (w.get("properties") or {}).get("retentionInDays")
        if isinstance(r, int) and r < min_days:
            out.append(_f("logging_short_retention", "MEDIUM", ws.rsplit("/", 1)[-1], ws,
                          f"Log Analytics workspace {ws.rsplit('/', 1)[-1]} keeps the Activity Log {r} day(s)",
                          f"retentionInDays={r}, below the required {min_days}.",
                          f"Raise the workspace retention (or archive to storage) to at least {min_days} days."))
    return out, {"provider": "azure", "subscription": sub, "diagnostic_settings": len(settings), "notes": notes}


# ── GCP ──────────────────────────────────────────────────────────────────

def _gcp_call(method, host, path, token, body=None):
    conn = http.client.HTTPSConnection(host, timeout=_TIMEOUT_S)
    try:
        conn.request(method, path, body=json.dumps(body).encode() if body is not None else None,
                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        resp = conn.getresponse()
        raw = resp.read()
    except (OSError, http.client.HTTPException) as e:
        raise CloudLoggingAuditError(f"could not reach {host}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise CloudLoggingAuditError(f"{host}{path.split('?')[0]} returned HTTP {resp.status}: {raw[:300]!r}")
    return json.loads(raw or b"{}")


def _gcp(user_id, min_days):
    sa, project = gcp_scan._credentials(user_id)
    token = cloud_native_findings._scc_access_token(sa)  # cloud-platform.read-only
    out, notes = [], []
    pol = _gcp_call("POST", "cloudresourcemanager.googleapis.com", f"/v1/projects/{project}:getIamPolicy", token,
                    {"options": {"requestedPolicyVersion": 3}})
    data_logs = set()
    for ac in pol.get("auditConfigs", []):
        if ac.get("service") == "allServices":
            data_logs |= {c.get("logType") for c in ac.get("auditLogConfigs", [])}
    if not {"DATA_READ", "DATA_WRITE"} <= data_logs:
        out.append(_f("logging_gcp_data_access_logs_off", "MEDIUM", f"gcp:{project}", "auditConfigs",
                      f"Data Access audit logs are not enabled for all services in {project}",
                      f"The project IAM policy enables {sorted(data_logs) or 'no'} Data Access log types for "
                      f"allServices: Admin Activity is logged, but who READ or changed data is not.",
                      "Enable DATA_READ and DATA_WRITE (and ADMIN_READ) audit logs for allServices — at least for "
                      "Cloud Storage and the databases holding sensitive data."))
    bucket = _gcp_call("GET", "logging.googleapis.com", f"/v2/projects/{project}/locations/global/buckets/_Default", token)
    days = bucket.get("retentionDays", 30)
    if days < min_days:
        sinks = _gcp_call("GET", "logging.googleapis.com", f"/v2/projects/{project}/sinks", token).get("sinks", [])
        user_sinks = [s for s in sinks if s.get("name") not in ("_Default", "_Required")]
        out.append(_f("logging_short_retention", "LOW" if user_sinks else "MEDIUM", f"gcp:{project}",
                      "logging/buckets/_Default", f"The _Default log bucket of {project} keeps logs {days} day(s)",
                      f"retentionDays={days}, below the required {min_days}."
                      + (f" {len(user_sinks)} log sink(s) export logs elsewhere and may keep a longer copy — check "
                         f"their destinations." if user_sinks else " No export sink exists, so this is the only copy."),
                      f"Raise the bucket retention to at least {min_days} days or export to a long-term sink."))
    subs = _gcp_call("GET", "compute.googleapis.com", f"/compute/v1/projects/{project}/aggregated/subnetworks", token)
    off = []
    for scope in (subs.get("items") or {}).values():
        for sn in scope.get("subnetworks", []) or []:
            if sn.get("purpose") not in (None, "PRIVATE"):
                continue  # proxy-only / PSC subnets cannot have flow logs
            if not (sn.get("logConfig") or {}).get("enable"):
                off.append(sn.get("name", "?"))
    if off:
        out.append(_f("logging_gcp_subnet_flow_logs_off", "LOW", f"gcp:{project}", ", ".join(off[:10]),
                      f"{len(off)} subnetwork(s) in {project} have VPC flow logs off",
                      f"No flow logs on {', '.join(off[:10])}{' …' if len(off) > 10 else ''}.",
                      "Enable VPC flow logs on subnetworks carrying production traffic."))
    return out, {"provider": "gcp", "project": project, "data_access_log_types": sorted(data_logs),
                 "default_bucket_retention_days": days, "notes": notes}


_RUN = {"aws": _aws, "azure": _azure, "gcp": _gcp}


def scan_findings(user_id, provider):
    if provider not in _RUN:
        raise CloudLoggingAuditError(f"unknown provider {provider!r} -- only 'aws', 'azure' or 'gcp'")
    return _RUN[provider](user_id, get_settings(user_id)["min_retention_days"])
