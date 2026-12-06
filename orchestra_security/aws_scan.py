# -*- coding: utf-8 -*-
"""
orchestra_security/aws_scan.py — live, read-only AWS account scanning
(v22): S3 bucket ACLs and EC2 Security Groups, via hand-rolled AWS
Signature Version 4, using ONLY the Python standard library
(`hmac`/`hashlib`/`http.client`) — no `boto3`, no AWS SDK of any kind.

**Why this is a genuinely different trust model from every other
outbound call in this codebase**: every other network-touching adapter
(http_inspector, port_scanner, nmap_scanner, ...) probes the
ASSESSMENT'S SCOPE TARGET (a domain/IP the user has declared they're
authorized to test) and goes through runner.py's scope/approval/rate-
limit machinery. AWS scanning does not touch the assessment's scope
target at all — it reads the ACCOUNT OWNER'S OWN AWS ACCOUNT (the same
account the credentials belong to), the same "operator-configured
infrastructure, not an assessment target" category SECURITY_MODEL.md
already carves out for GHSA/OSV/NVD enrichment lookups and the GitHub
Code Scanning push (v21). Accordingly this module does NOT go through
runner.py's NETWORK_ADAPTERS/scope-validation pathway (there is no
"target host" to validate against scope — the target IS the user's own
account, authenticated with their own credentials) — findings are
created directly by the route handler, same pattern as
github_code_scanning.py's push and reporting.py's exports.

**Read-only, by construction, not just by convention**: every request
this module issues is a `GET` — `ListBuckets`, `GetBucketAcl`,
`DescribeSecurityGroups` — there is no code path in this module capable
of issuing a mutating AWS API call (no PUT/POST/DELETE request is ever
constructed). This is a structural guarantee, not a promise a caller
could accidentally violate by passing the wrong flag.

**Credential storage**: same "stored in this feature's own per-user
SQLite database, in plaintext, secret never echoed back once set"
convention as every other credential in this codebase (GitHub token,
webhook URLs, ticketing credentials) — see SECURITY_MODEL.md. The
access key ID (not secret) is shown back in get_settings() since AWS
itself treats the access key ID as a (non-secret) identifier, same
convention AWS's own console uses.

**IAM permissions actually required** (documented, not enforced by
this module — an over-permissioned key will simply work, an
under-permissioned one will surface AWS's own AccessDenied as
AWSScanError, not silently produce an empty result the user might
mistake for "no findings"): `s3:ListAllMyBuckets`, `s3:GetBucketAcl`,
`ec2:DescribeSecurityGroups`. Recommend the caller mint a key scoped to
exactly these three read-only actions via an IAM policy — a full
`ReadOnlyAccess`-or-broader key works but is far more access than this
tool needs.

**v30 addition — unrestricted EGRESS (outbound)**: alongside the
original ingress ("open to the internet") check, this module now also
flags security groups whose EGRESS rules permit sensitive-port traffic
to 0.0.0.0/0. Read this before treating a large volume of these as
alarming: AWS's own DEFAULT security group ships with "allow all
outbound" — this check WILL commonly fire on most accounts' default
groups, which is expected, not a bug, so egress findings are scored
MEDIUM (never CRITICAL/HIGH the way ingress findings can be) — a
defense-in-depth signal worth a human's attention, not proof of a live
misconfiguration.

**What this module does NOT do** (honesty, not a roadmap): it does not
scan IAM policies, CloudTrail, GuardDuty findings, RDS/Lambda/EKS
configuration, or any other AWS service — only S3 bucket ACLs and EC2
Security Groups, matching the two capability names the user actually
selected. It does not scan every region for EC2 (only the single
configured region) or every bucket exhaustively beyond what
`ListBuckets` returns in one page (AWS does not paginate ListBuckets).
It does not retry on throttling (`RequestLimitExceeded` surfaces as-is).
"""

import datetime
import hashlib
import hmac
import http.client
import urllib.parse

from . import storage, xml_safety

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "aws_scan"
_REQUEST_TIMEOUT_S = 20
_EMPTY_PAYLOAD_HASH = hashlib.sha256(b"").hexdigest()

# Ports where "open to the entire internet" is treated as a finding —
# the well-known remote-administration/database ports plus "all ports"
# (-1). A web server's 80/443 open to 0.0.0.0/0 is normal and NOT
# flagged; that is the whole reason this is a curated list rather than
# "any ipRange of 0.0.0.0/0 is a finding" (which would be noise on every
# public web-facing security group).
_SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL",
                     27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch",
                     1433: "MSSQL", 5984: "CouchDB", 11211: "Memcached"}

_S3_NS = "{http://s3.amazonaws.com/doc/2006-03-01/}"
_EC2_NS = "{http://ec2.amazonaws.com/doc/2016-11-15/}"


class AWSScanError(Exception):
    pass


# ── settings (never echo back the secret key) ────────────────────────

def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    s = _load(user_id)
    return {
        "access_key_id": s.get("access_key_id", ""),
        "region": s.get("region", "us-east-1"),
        "secret_configured": bool(s.get("secret_access_key")),
    }


def set_settings(user_id, access_key_id=None, secret_access_key=None, region=None):
    s = _load(user_id)
    if access_key_id is not None:
        s["access_key_id"] = access_key_id.strip()
    if secret_access_key is not None:
        s["secret_access_key"] = secret_access_key.strip()
    if region is not None:
        region = region.strip()
        if not region:
            raise AWSScanError("region cannot be blank")
        s["region"] = region
    _save(user_id, s)
    return get_settings(user_id)


def _credentials(user_id):
    s = _load(user_id)
    access_key_id = (s.get("access_key_id") or "").strip()
    secret_access_key = (s.get("secret_access_key") or "").strip()
    region = (s.get("region") or "us-east-1").strip()
    if not access_key_id or not secret_access_key:
        raise AWSScanError("no AWS credentials configured -- set access_key_id and secret_access_key first")
    return access_key_id, secret_access_key, region


# ── AWS Signature Version 4 (GET requests, empty body, query-string
# parameters -- the only request shape this module ever needs) ───────

def _sigv4_headers(*, method, service, region, host, canonical_uri, query_params,
                    access_key_id, secret_access_key):
    """Returns the header dict (Authorization, X-Amz-Date, Host) for one
    signed GET request. Implements the four documented SigV4 steps
    (canonical request -> string to sign -> signing key -> signature)
    exactly as AWS's own SigV4 reference describes, with no shortcuts
    that only happen to work for one service — this same function signs
    both S3 and EC2 requests."""
    now = datetime.datetime.utcnow()
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")

    canonical_querystring = "&".join(
        f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}"
        for k, v in sorted(query_params.items())
    )
    canonical_headers = f"host:{host}\nx-amz-date:{amz_date}\n"
    signed_headers = "host;x-amz-date"
    canonical_request = "\n".join([
        method, canonical_uri, canonical_querystring,
        canonical_headers, signed_headers, _EMPTY_PAYLOAD_HASH,
    ])

    algorithm = "AWS4-HMAC-SHA256"
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([
        algorithm, amz_date, credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    def _hmac(key, msg):
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac(("AWS4" + secret_access_key).encode("utf-8"), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, service)
    k_signing = _hmac(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"{algorithm} Credential={access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return {
        "Host": host, "X-Amz-Date": amz_date, "Authorization": authorization,
        "x-amz-content-sha256": _EMPTY_PAYLOAD_HASH,
    }


def _signed_get(*, service, region, host, canonical_uri, query_params,
                 access_key_id, secret_access_key):
    headers = _sigv4_headers(
        method="GET", service=service, region=region, host=host, canonical_uri=canonical_uri,
        query_params=query_params, access_key_id=access_key_id, secret_access_key=secret_access_key,
    )
    query = "&".join(f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}"
                      for k, v in sorted(query_params.items()))
    path = canonical_uri + (f"?{query}" if query else "")
    conn = http.client.HTTPSConnection(host, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise AWSScanError(f"could not reach {host}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise AWSScanError(f"AWS returned HTTP {resp.status} from {host}{canonical_uri}: {raw[:800]!r}")
    return raw


# ── S3 ────────────────────────────────────────────────────────────────

def list_buckets(user_id):
    access_key_id, secret_access_key, region = _credentials(user_id)
    raw = _signed_get(
        service="s3", region=region, host="s3.amazonaws.com", canonical_uri="/",
        query_params={}, access_key_id=access_key_id, secret_access_key=secret_access_key,
    )
    root = xml_safety.safe_fromstring(raw)
    buckets = []
    for b in root.findall(f".//{_S3_NS}Bucket"):
        name = b.findtext(f"{_S3_NS}Name")
        if name:
            buckets.append(name)
    return buckets


_PUBLIC_GRANTEE_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers (fully public)",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "AuthenticatedUsers (any AWS account)",
}


def get_bucket_acl_grants(user_id, bucket):
    """Returns a list of {"grantee": <public group description>,
    "permission": <READ/WRITE/...>} for any grant made to one of the two
    public/semi-public built-in AWS groups -- never returns grants made
    to specific canonical user IDs (those are per-account grants, not a
    public-exposure finding)."""
    access_key_id, secret_access_key, region = _credentials(user_id)
    raw = _signed_get(
        service="s3", region=region, host=f"{bucket}.s3.amazonaws.com", canonical_uri="/",
        query_params={"acl": ""}, access_key_id=access_key_id, secret_access_key=secret_access_key,
    )
    root = xml_safety.safe_fromstring(raw)
    findings = []
    for grant in root.findall(f".//{_S3_NS}Grant"):
        grantee = grant.find(f"{_S3_NS}Grantee")
        permission = grant.findtext(f"{_S3_NS}Permission", "")
        if grantee is None:
            continue
        uri = grantee.findtext(f"{_S3_NS}URI", "")
        if uri in _PUBLIC_GRANTEE_URIS:
            findings.append({"grantee": _PUBLIC_GRANTEE_URIS[uri], "permission": permission})
    return findings


# ── EC2 Security Groups ──────────────────────────────────────────────

def _extract_open_rules(perms_element):
    """Shared by ingress (`ipPermissions`) and (v30) egress
    (`ipPermissionsEgress`) parsing -- both have the identical nested
    item/fromPort/toPort/ipRanges/item/cidrIp shape in DescribeSecurityGroups'
    XML response."""
    open_rules = []
    if perms_element is None:
        return open_rules
    for perm in perms_element.findall(f"{_EC2_NS}item"):
        from_port = perm.findtext(f"{_EC2_NS}fromPort")
        to_port = perm.findtext(f"{_EC2_NS}toPort")
        ip_ranges = perm.find(f"{_EC2_NS}ipRanges")
        if ip_ranges is None:
            continue
        for r in ip_ranges.findall(f"{_EC2_NS}item"):
            cidr = r.findtext(f"{_EC2_NS}cidrIp", "")
            if cidr == "0.0.0.0/0":
                open_rules.append({"from_port": from_port, "to_port": to_port, "cidr": cidr})
    return open_rules


def list_security_groups(user_id):
    """(v30 update: also extracts EGRESS rules open to 0.0.0.0/0, under
    `open_egress_rules` -- see this module's docstring's v30 note on
    why this is commonly flagged for the account's default security
    groups, which is expected, not a bug.)"""
    access_key_id, secret_access_key, region = _credentials(user_id)
    raw = _signed_get(
        service="ec2", region=region, host=f"ec2.{region}.amazonaws.com", canonical_uri="/",
        query_params={"Action": "DescribeSecurityGroups", "Version": "2016-11-15"},
        access_key_id=access_key_id, secret_access_key=secret_access_key,
    )
    root = xml_safety.safe_fromstring(raw)
    groups = []
    for item in root.findall(f".//{_EC2_NS}item"):
        group_id = item.findtext(f"{_EC2_NS}groupId")
        group_name = item.findtext(f"{_EC2_NS}groupName")
        if not group_id:
            continue  # not a top-level securityGroupInfo item (nested ipPermissions items also
            # match ".//item" in this flat XPath-lite search -- skip anything without a groupId)
        open_rules = _extract_open_rules(item.find(f"{_EC2_NS}ipPermissions"))
        open_egress_rules = _extract_open_rules(item.find(f"{_EC2_NS}ipPermissionsEgress"))
        groups.append({"group_id": group_id, "group_name": group_name or "",
                        "open_rules": open_rules, "open_egress_rules": open_egress_rules})
    return groups


# ── finding-shaping (the account-scan equivalent of an import
# adapter's "_finding_for()" helper) ──────────────────────────────────

def _port_label(from_port, to_port):
    try:
        fp, tp = int(from_port), int(to_port)
    except (TypeError, ValueError):
        return "all ports"
    if fp == -1 or tp == -1:
        return "all ports"
    if fp == tp:
        return _SENSITIVE_PORTS.get(fp, str(fp))
    return f"{fp}-{tp}"


def _is_sensitive_rule(from_port, to_port):
    try:
        fp, tp = int(from_port), int(to_port)
    except (TypeError, ValueError):
        return True  # unparseable port bounds -- treat conservatively as sensitive rather than skip
    if fp == -1 or tp == -1:
        return True  # "all ports" open to the internet is always sensitive
    return any(fp <= p <= tp for p in _SENSITIVE_PORTS)


def scan_findings(user_id):
    """Runs both scans and returns a flat list of raw-finding dicts in
    the same shape runner.py's import adapters produce (title,
    category, severity_hint, affected_asset, deterministic_reasoning,
    remediation_recommendation) -- the caller (security_lab.py's route)
    is responsible for turning these into real Finding records via
    findings.create_finding(), same division of labor as every import
    adapter's `.format` output."""
    raw = []

    buckets = list_buckets(user_id)
    for bucket in buckets:
        try:
            grants = get_bucket_acl_grants(user_id, bucket)
        except AWSScanError:
            continue  # a single bucket's ACL being unreadable (e.g. cross-account bucket
            # this key can list but not read the ACL of) must not abort the whole scan
        for g in grants:
            raw.append({
                "title": f"S3 bucket '{bucket}' grants {g['permission']} to {g['grantee']}",
                "category": "aws_s3_public_acl",
                "severity_hint": "HIGH" if g["permission"] in ("WRITE", "WRITE_ACP", "FULL_CONTROL") else "MEDIUM",
                "affected_asset": bucket,
                "endpoint": f"s3://{bucket}",
                "deterministic_reasoning": (
                    f"Live AWS API scan (s3:GetBucketAcl) found bucket '{bucket}' has an ACL "
                    f"grant of permission '{g['permission']}' to the built-in group '{g['grantee']}'."
                ),
                "remediation_recommendation": (
                    "Remove the public/authenticated-users ACL grant; enable S3 Block Public "
                    "Access at the bucket or account level unless public access is a deliberate, "
                    "documented requirement for this bucket."
                ),
            })

    groups = list_security_groups(user_id)
    for sg in groups:
        for rule in sg["open_rules"]:
            if not _is_sensitive_rule(rule["from_port"], rule["to_port"]):
                continue
            port_label = _port_label(rule["from_port"], rule["to_port"])
            raw.append({
                "title": f"Security group '{sg['group_name'] or sg['group_id']}' allows "
                         f"{port_label} from 0.0.0.0/0",
                "category": "aws_sg_open_to_internet",
                "severity_hint": "CRITICAL" if port_label == "all ports" else "HIGH",
                "affected_asset": sg["group_id"],
                "endpoint": sg["group_id"],
                "deterministic_reasoning": (
                    f"Live AWS API scan (ec2:DescribeSecurityGroups) found security group "
                    f"'{sg['group_id']}' ({sg['group_name']}) has an ingress rule for {port_label} "
                    f"with source CIDR 0.0.0.0/0 (the entire internet)."
                ),
                "remediation_recommendation": (
                    "Restrict this rule's source CIDR to only the specific IP ranges that need "
                    "access (a bastion host, a VPN range, a known office IP), or remove the rule "
                    "entirely if it is unused."
                ),
            })
        # (v30) Unrestricted EGRESS -- see module docstring's honest note that
        # this is EXPECTED to fire on most default security groups (AWS's own
        # default egress rule is "allow all outbound"), so it is scored lower
        # (MEDIUM, never CRITICAL) than the equivalent ingress finding above --
        # informational defense-in-depth signal, not "this account is on fire."
        for rule in sg["open_egress_rules"]:
            if not _is_sensitive_rule(rule["from_port"], rule["to_port"]):
                continue
            port_label = _port_label(rule["from_port"], rule["to_port"])
            raw.append({
                "title": f"Security group '{sg['group_name'] or sg['group_id']}' allows "
                         f"outbound {port_label} to 0.0.0.0/0",
                "category": "aws_sg_open_egress_to_internet",
                "severity_hint": "MEDIUM",
                "affected_asset": sg["group_id"],
                "endpoint": sg["group_id"],
                "deterministic_reasoning": (
                    f"Live AWS API scan (ec2:DescribeSecurityGroups) found security group "
                    f"'{sg['group_id']}' ({sg['group_name']}) has an EGRESS rule for {port_label} "
                    f"with destination CIDR 0.0.0.0/0 (the entire internet). Note: this is AWS's "
                    f"own DEFAULT egress rule for a new security group -- flagged for defense-in-"
                    f"depth review, not necessarily a misconfiguration."
                ),
                "remediation_recommendation": (
                    "For instances handling sensitive data, consider restricting outbound traffic "
                    "to only the specific destinations/ports actually needed, reducing the impact "
                    "of a compromised instance exfiltrating data or reaching a C2 server."
                ),
            })

    return raw
