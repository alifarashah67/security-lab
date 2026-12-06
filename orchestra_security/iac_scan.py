# -*- coding: utf-8 -*-
"""
orchestra_security/iac_scan.py — static Infrastructure-as-Code
misconfiguration scanning (v20). Import-only, same posture as every
other *_importer/*_scan module in this package (sbom_importer,
secrets_scan, license_scan, k8s_importer): no network access, no
credentials, entirely offline over a document a reviewer already
generated/authored and uploads here. Does NOT call `terraform plan`,
does NOT connect to any cloud provider API, does NOT deploy or read
live infrastructure state — it reads a JSON document someone already
produced (a `terraform show -json <planfile>` export, or a raw
CloudFormation JSON template) and flags a small, curated set of
common misconfiguration patterns purely by static inspection of that
document's declared values.

HONEST SCOPE NOTE, read before treating this as a full IaC scanner:
this is a deliberately narrow rule set over five resource types
(S3 bucket, EC2/VPC security group, RDS DB instance, IAM policy,
CloudTrail trail) across two input formats (Terraform plan JSON,
CloudFormation JSON template) — it is not a Checkov/tfsec/cfn-lint
replacement, has no policy-as-code engine, no custom rule
authoring, no Azure/GCP resource types, and no HCL parsing (Terraform
input MUST already be JSON, i.e. the output of
`terraform show -json planfile > plan.json`, not a raw `.tf` file).
Every check here is a single, narrowly-scoped, literal condition on a
declared value — there is no data-flow analysis, no variable
resolution beyond what the input JSON already resolved (Terraform's
own `show -json` already resolves variables/expressions into concrete
planned values, so this module never has to), and no attempt to
reason about what a `count`/`for_each`-expanded resource's *actual*
runtime value will be beyond what's already in the plan.

Two formats, normalized into one shared internal shape before any
check runs, so every check function is format-agnostic:

    {"address": "<resource address/logical id>",
     "canonical_type": "s3_bucket" | "security_group" | "db_instance"
                        | "iam_policy" | "cloudtrail",
     "props": {<check-specific normalized booleans/lists, see
                _normalize_terraform_resource()/_normalize_cfn_resource()>}}

`format="terraform-plan-json"` expects the *planned_values* shape of
`terraform show -json`'s output: a top-level object with
`planned_values.root_module.resources` (and, best-effort,
`planned_values.root_module.child_modules[*].resources` one level
deep — nested child modules beyond that are not walked, to keep this
genuinely simple rather than reimplementing Terraform's own module
graph walker).

`format="cloudformation"` expects a raw CloudFormation template JSON
document: a top-level object with a `Resources` map of
`{logical_id: {"Type": ..., "Properties": {...}}}`.
"""

import json

_SEVERITY = {"HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}

# Resource-type name (per format) -> canonical internal type this
# module's checks understand.
_TERRAFORM_TYPE_MAP = {
    "aws_s3_bucket": "s3_bucket",
    "aws_security_group": "security_group",
    "aws_db_instance": "db_instance",
    "aws_iam_policy": "iam_policy",
    "aws_iam_role_policy": "iam_policy",
    "aws_iam_user_policy": "iam_policy",
    "aws_cloudtrail": "cloudtrail",
}
_CFN_TYPE_MAP = {
    "AWS::S3::Bucket": "s3_bucket",
    "AWS::EC2::SecurityGroup": "security_group",
    "AWS::RDS::DBInstance": "db_instance",
    "AWS::IAM::Policy": "iam_policy",
    "AWS::IAM::ManagedPolicy": "iam_policy",
    "AWS::CloudTrail::Trail": "cloudtrail",
}

_SENSITIVE_PORTS = {22, 3389}


class IacScanError(ValueError):
    pass


# ── format-specific normalization ──────────────────────────────────

def _tf_resources(doc):
    """Yields every resource dict from planned_values.root_module,
    plus one level of child_modules -- see module docstring for why
    this deliberately does not recurse deeper."""
    root = ((doc.get("planned_values") or {}).get("root_module") or {})
    for r in root.get("resources") or []:
        yield r
    for child in root.get("child_modules") or []:
        for r in child.get("resources") or []:
            yield r


def _normalize_terraform_resource(r):
    ttype = r.get("type", "")
    canonical = _TERRAFORM_TYPE_MAP.get(ttype)
    if not canonical:
        return None
    values = r.get("values") or {}
    address = r.get("address") or f"{ttype}.{r.get('name', '?')}"
    props = {}

    if canonical == "s3_bucket":
        props["public_acl"] = values.get("acl") in ("public-read", "public-read-write")
        props["encrypted"] = bool(values.get("server_side_encryption_configuration"))
        versioning = values.get("versioning") or []
        props["versioning_enabled"] = any(
            (v or {}).get("enabled") for v in versioning if isinstance(v, dict)
        )
    elif canonical == "security_group":
        open_ports = []
        for rule in values.get("ingress") or []:
            cidrs = rule.get("cidr_blocks") or []
            if "0.0.0.0/0" not in cidrs:
                continue
            from_port = rule.get("from_port")
            to_port = rule.get("to_port")
            protocol = rule.get("protocol")
            if protocol in ("-1", -1) or (from_port in (0, None) and to_port in (0, None)):
                open_ports.append("all")
            else:
                for p in _SENSITIVE_PORTS:
                    if from_port is not None and to_port is not None and from_port <= p <= to_port:
                        open_ports.append(p)
        props["open_to_world_ports"] = open_ports
    elif canonical == "db_instance":
        props["publicly_accessible"] = bool(values.get("publicly_accessible"))
        props["encrypted"] = bool(values.get("storage_encrypted"))
    elif canonical == "iam_policy":
        policy_raw = values.get("policy")
        props["has_wildcard"] = _policy_json_has_wildcard(policy_raw)
    elif canonical == "cloudtrail":
        props["logging_enabled"] = values.get("enable_logging", True) is not False
        props["multi_region"] = bool(values.get("is_multi_region_trail"))

    return {"address": address, "canonical_type": canonical, "props": props}


def _cfn_resources(doc):
    resources = doc.get("Resources")
    if not isinstance(resources, dict):
        raise IacScanError("CloudFormation JSON has no top-level 'Resources' map")
    for logical_id, body in resources.items():
        yield logical_id, body or {}


def _normalize_cfn_resource(logical_id, body):
    ctype = body.get("Type", "")
    canonical = _CFN_TYPE_MAP.get(ctype)
    if not canonical:
        return None
    p = body.get("Properties") or {}
    props = {}

    if canonical == "s3_bucket":
        props["public_acl"] = p.get("AccessControl") in ("PublicRead", "PublicReadWrite")
        props["encrypted"] = bool(p.get("BucketEncryption"))
        versioning = p.get("VersioningConfiguration") or {}
        props["versioning_enabled"] = versioning.get("Status") == "Enabled"
    elif canonical == "security_group":
        open_ports = []
        for rule in p.get("SecurityGroupIngress") or []:
            cidr = rule.get("CidrIp")
            if cidr != "0.0.0.0/0":
                continue
            from_port = rule.get("FromPort")
            to_port = rule.get("ToPort")
            protocol = rule.get("IpProtocol")
            if protocol in ("-1", -1) or (from_port in (0, None) and to_port in (0, None)):
                open_ports.append("all")
            else:
                for prt in _SENSITIVE_PORTS:
                    if from_port is not None and to_port is not None and from_port <= prt <= to_port:
                        open_ports.append(prt)
        props["open_to_world_ports"] = open_ports
    elif canonical == "db_instance":
        props["publicly_accessible"] = bool(p.get("PubliclyAccessible"))
        props["encrypted"] = bool(p.get("StorageEncrypted"))
    elif canonical == "iam_policy":
        policy_doc = p.get("PolicyDocument")
        props["has_wildcard"] = _policy_dict_has_wildcard(policy_doc)
    elif canonical == "cloudtrail":
        props["logging_enabled"] = p.get("IsLogging", True) is not False
        props["multi_region"] = bool(p.get("IsMultiRegionTrail"))

    return {"address": logical_id, "canonical_type": canonical, "props": props}


def _policy_json_has_wildcard(policy_raw):
    """Terraform's `policy` attribute on IAM policy resources is a
    JSON-encoded STRING (unlike CloudFormation's PolicyDocument, which
    is an already-decoded object) -- this parses that string form."""
    if not policy_raw or not isinstance(policy_raw, str):
        return False
    try:
        doc = json.loads(policy_raw)
    except (json.JSONDecodeError, TypeError):
        return False
    return _policy_dict_has_wildcard(doc)


def _policy_dict_has_wildcard(doc):
    if not isinstance(doc, dict):
        return False
    statements = doc.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    for stmt in statements or []:
        if not isinstance(stmt, dict):
            continue
        if stmt.get("Effect") != "Allow":
            continue
        for key in ("Action", "Resource"):
            val = stmt.get(key)
            vals = val if isinstance(val, list) else [val]
            if "*" in vals:
                return True
    return False


# ── shared checks over normalized resources ────────────────────────

def _checks_for(resource):
    ctype = resource["canonical_type"]
    props = resource["props"]
    address = resource["address"]
    out = []

    if ctype == "s3_bucket":
        if props.get("public_acl"):
            out.append(_finding(
                address, "iac_s3_public_acl", "HIGH",
                f"S3 bucket {address} has a public ACL (public-read or public-read-write)",
                "The bucket's declared ACL grants read (or read/write) access to everyone on the "
                "internet, not just authenticated AWS principals.",
                "Set the bucket ACL to 'private' and use bucket policies / IAM for any legitimate "
                "cross-account or public-object access instead of a bucket-wide public ACL.",
            ))
        if not props.get("encrypted"):
            out.append(_finding(
                address, "iac_s3_no_encryption", "MEDIUM",
                f"S3 bucket {address} has no server-side encryption configured",
                "No server_side_encryption_configuration / BucketEncryption block is declared for "
                "this bucket, so objects are stored without encryption-at-rest guarantees from this "
                "declaration alone.",
                "Add a server-side encryption configuration (SSE-S3 or SSE-KMS) to the bucket.",
            ))
        if not props.get("versioning_enabled"):
            out.append(_finding(
                address, "iac_s3_no_versioning", "LOW",
                f"S3 bucket {address} does not have versioning enabled",
                "Without versioning, an accidental delete or overwrite of an object cannot be "
                "recovered through the bucket itself.",
                "Enable versioning, especially for buckets holding anything not trivially "
                "reproducible from another source.",
            ))
    elif ctype == "security_group":
        for port in props.get("open_to_world_ports") or []:
            label = "all ports/protocols" if port == "all" else f"port {port}"
            out.append(_finding(
                address, "iac_sg_open_to_world", "HIGH",
                f"Security group {address} allows {label} from 0.0.0.0/0",
                f"An ingress rule permits {label} from the entire internet (0.0.0.0/0), not a "
                f"scoped CIDR range.",
                "Restrict the CIDR range to only the specific addresses/ranges that need access, "
                "or put the resource behind a bastion/VPN instead of exposing it directly.",
            ))
    elif ctype == "db_instance":
        if props.get("publicly_accessible"):
            out.append(_finding(
                address, "iac_db_publicly_accessible", "HIGH",
                f"DB instance {address} is publicly accessible",
                "publicly_accessible/PubliclyAccessible is set true, giving the database a public "
                "endpoint reachable from the internet rather than only from within the VPC.",
                "Set publicly_accessible to false and access the database through a VPN, bastion, "
                "or application tier inside the same VPC.",
            ))
        if not props.get("encrypted"):
            out.append(_finding(
                address, "iac_db_no_encryption", "MEDIUM",
                f"DB instance {address} does not have storage encryption enabled",
                "storage_encrypted/StorageEncrypted is not set true, so data at rest on this "
                "instance is not encrypted through this declaration.",
                "Enable storage encryption (note: for RDS this generally cannot be changed after "
                "creation without a snapshot-and-restore).",
            ))
    elif ctype == "iam_policy":
        if props.get("has_wildcard"):
            out.append(_finding(
                address, "iac_iam_wildcard_policy", "HIGH",
                f"IAM policy {address} grants a wildcard Action or Resource on an Allow statement",
                "At least one Allow statement uses '*' for Action and/or Resource, granting far "
                "broader permissions than almost any legitimate use case needs.",
                "Scope the policy to the specific actions and resource ARNs actually required "
                "(least privilege).",
            ))
    elif ctype == "cloudtrail":
        if not props.get("logging_enabled"):
            out.append(_finding(
                address, "iac_cloudtrail_logging_disabled", "MEDIUM",
                f"CloudTrail trail {address} has logging disabled",
                "enable_logging/IsLogging is set false, so this trail is declared but not actually "
                "recording API activity.",
                "Enable logging on the trail so API activity is actually captured.",
            ))
        if not props.get("multi_region"):
            out.append(_finding(
                address, "iac_cloudtrail_not_multiregion", "LOW",
                f"CloudTrail trail {address} is not configured as multi-region",
                "is_multi_region_trail/IsMultiRegionTrail is not set true, so API activity in "
                "regions other than the trail's home region is not captured by this trail.",
                "Set is_multi_region_trail to true unless there is a specific, documented reason "
                "to scope logging to a single region.",
            ))

    return out


def _finding(address, category, severity, title, reasoning, remediation):
    return {
        "title": title[:300],
        "category": category,
        "severity_hint": severity,
        "affected_asset": address,
        "endpoint": address,
        "deterministic_reasoning": reasoning[:1500],
        "remediation_recommendation": remediation[:1500],
    }


# ── public entry points ─────────────────────────────────────────────

def scan_terraform_plan(doc):
    """`doc` is an already-JSON-decoded `terraform show -json` plan
    document. Returns a list of finding-shaped dicts."""
    if not isinstance(doc, dict):
        raise IacScanError("Terraform plan JSON must be a top-level object")
    if "planned_values" not in doc:
        raise IacScanError(
            "Terraform plan JSON has no 'planned_values' key -- this must be the output of "
            "'terraform show -json <planfile>', not a raw .tf/.tfvars file")
    findings = []
    for r in _tf_resources(doc):
        normalized = _normalize_terraform_resource(r)
        if normalized:
            findings.extend(_checks_for(normalized))
    return findings


def scan_cloudformation(doc):
    """`doc` is an already-JSON-decoded CloudFormation template.
    Returns a list of finding-shaped dicts."""
    if not isinstance(doc, dict):
        raise IacScanError("CloudFormation JSON must be a top-level object")
    findings = []
    for logical_id, body in _cfn_resources(doc):
        normalized = _normalize_cfn_resource(logical_id, body)
        if normalized:
            findings.extend(_checks_for(normalized))
    return findings
