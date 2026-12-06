# -*- coding: utf-8 -*-
"""
orchestra_security/iac_drift_scan.py — v33's live Terraform/IaC DRIFT
detection: compares what a Terraform state file says was APPLIED against
what actually exists in the live AWS/GCP/Azure account RIGHT NOW, and
reports the difference.

**Relationship to iac_scan.py (v20)**: that module is static — it reads
a `terraform show -json` PLAN (or a CloudFormation template) and flags
misconfigurations IN THE CODE, with no network access. This module is
its live counterpart: the code may be perfectly fine, but someone opened
a port in the console, deleted a bucket by hand, or created resources
Terraform never knew about. Findings use the `iac_drift_` category
prefix (not iac_scan.py's bare `iac_` rule names) so a reviewer can
always tell, from the category alone, whether an IaC finding came from
static code analysis or from a live comparison — same "never conflate
the two evidence sources" reasoning k8s_scan.py documents for its
`k8s_live_` vs k8s_importer.py's `k8s_cis_` prefixes.

**Input**: a Terraform state file (format version 4, i.e. Terraform
0.12+, the JSON `terraform.tfstate` / `terraform state pull` output),
pasted or uploaded per run. **The state file itself is NEVER stored** —
Terraform state routinely contains plaintext secrets (database
passwords, private keys, access tokens in resource attributes), so this
module extracts only the handful of non-secret attributes it compares
(names/IDs, internet-open rule signatures, public-access flags) and the
route stores only the resulting findings + a count summary as evidence.

**Reuses the SAME AWS/GCP/Azure credentials already configured for
aws_scan.py/gcp_scan.py/azure_scan.py** (via each module's own listing
helpers / `_credentials()`), same "no separate credential step"
convention as public_db_exposure_scan.py/cloud_native_findings.py. No
settings of its own.

**What is compared, per provider** (deliberately the SECURITY-relevant
subset, not every attribute of every resource type):

- AWS: `aws_security_group` (exists? internet-open 0.0.0.0/0 INGRESS
  port signature) and `aws_s3_bucket` (exists?).
- GCP: `google_compute_firewall` (exists? enabled 0.0.0.0/0 INGRESS
  protocol:port signature) and `google_storage_bucket` (exists?).
- Azure: `azurerm_network_security_group` (exists? internet-sourced
  inbound Allow rule signature) and `azurerm_storage_account` (exists?
  blob public-access flag).

Finding categories: `iac_drift_internet_exposure_added` (HIGH — live has
an internet-open rule / public access the state does not: the drift an
attacker benefits from), `iac_drift_deleted_outside_terraform` (MEDIUM —
in state, gone live), `iac_drift_attribute_changed` (LOW — state had an
internet-open rule / public access that is no longer live: narrower
than the code says, still drift the next `terraform apply` will
silently revert), and, only when `report_unmanaged=True`,
`iac_drift_unmanaged_cloud_asset` (LOW — exists live, of a compared
type, but not in this state file). Unmanaged reporting is OFF by
default because one state file rarely covers a whole account — other
state files, other teams, and console-created defaults would otherwise
all show up as noise.

**Read-only, by construction**: every live call goes through the
existing GET-only helpers of aws_scan.py/gcp_scan.py/azure_scan.py.

**What this does NOT do** (honesty, not a roadmap): does not run
`terraform plan` or read remote state backends (S3/GCS/Terraform Cloud)
itself — the operator supplies the state; does not compare any resource
type beyond the six above or any attribute beyond the ones listed (tags,
instance sizes, IAM policies etc. are out of scope); does not follow
modules into separate state files; AWS security groups are only compared
in aws_scan.py's configured region (a state resource whose ARN names a
DIFFERENT region is skipped and counted, never reported as "deleted"),
and likewise GCP resources in a different `project` and Azure resources
in a different subscription are skipped; Azure NSGs are matched by name
across the subscription (Azure allows the same NSG name in two resource
groups — a documented edge case); inherits the single-page listing
caveat every live-scan module in this codebase already carries.
"""

import json

from . import aws_scan, azure_scan, gcp_scan

MIN_STATE_VERSION = 4
MAX_UNMANAGED_FINDINGS = 50

_AWS_TYPES = ("aws_security_group", "aws_s3_bucket")
_GCP_TYPES = ("google_compute_firewall", "google_storage_bucket")
_AZURE_TYPES = ("azurerm_network_security_group", "azurerm_storage_account")
PROVIDER_TYPES = {"aws": _AWS_TYPES, "gcp": _GCP_TYPES, "azure": _AZURE_TYPES}


class IacDriftError(Exception):
    pass


# ── state parsing ────────────────────────────────────────────────────────

def parse_state(state):
    """Accepts the state as a JSON string or an already-parsed dict.
    Returns a list of {"address", "type", "attributes"} for every MANAGED
    resource instance (data sources are skipped -- they describe things
    Terraform reads, not things it owns)."""
    if isinstance(state, (str, bytes)):
        try:
            state = json.loads(state)
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise IacDriftError(f"state is not valid JSON: {e}")
    if not isinstance(state, dict) or not isinstance(state.get("resources"), list):
        raise IacDriftError("not a Terraform state file (expected a JSON object with a 'resources' list)")
    version = state.get("version")
    if not isinstance(version, int) or version < MIN_STATE_VERSION:
        raise IacDriftError(
            f"unsupported Terraform state format version {version!r} -- only version "
            f"{MIN_STATE_VERSION}+ (Terraform 0.12 and later) is supported"
        )
    out = []
    for r in state["resources"]:
        if not isinstance(r, dict) or r.get("mode") != "managed":
            continue
        base = f"{r.get('type', '')}.{r.get('name', '')}"
        if r.get("module"):
            base = f"{r['module']}.{base}"
        for inst in r.get("instances") or []:
            attrs = (inst or {}).get("attributes") or {}
            address = base
            if "index_key" in (inst or {}):
                address += f"[{json.dumps(inst['index_key'])}]"
            out.append({"address": address, "type": r.get("type", ""), "attributes": attrs})
    return out


# ── signatures (the compared, non-secret subset of each resource) ───────

def _aws_port_label(from_port, to_port, protocol=None):
    if protocol in ("-1", "all") or from_port is None or to_port is None:
        return "all"
    try:
        return f"{int(from_port)}-{int(to_port)}"
    except (TypeError, ValueError):
        return "all"


def _aws_state_open_ingress(attrs):
    labels = set()
    for rule in attrs.get("ingress") or []:
        if "0.0.0.0/0" in (rule.get("cidr_blocks") or []):
            labels.add(_aws_port_label(rule.get("from_port"), rule.get("to_port"), str(rule.get("protocol"))))
    return labels


def _aws_live_open_ingress(group):
    return {_aws_port_label(r.get("from_port"), r.get("to_port")) for r in group.get("open_rules") or []}


def _gcp_open_ingress(item, *, ranges_key, allow_key, proto_key):
    if item.get("disabled") or (item.get("direction") or "INGRESS") != "INGRESS":
        return set()
    if "0.0.0.0/0" not in (item.get(ranges_key) or []):
        return set()
    labels = set()
    for allowed in item.get(allow_key) or []:
        proto = allowed.get(proto_key, "")
        for port in allowed.get("ports") or ["all"]:
            labels.add(f"{proto}:{port}")
    return labels


def _azure_port_range(single, multiple):
    return single or ",".join(multiple or []) or "*"


def _azure_state_open_inbound(attrs):
    labels = set()
    for rule in attrs.get("security_rule") or []:
        if rule.get("direction") != "Inbound" or rule.get("access") != "Allow":
            continue
        prefixes = list(rule.get("source_address_prefixes") or [])
        if rule.get("source_address_prefix"):
            prefixes.append(rule["source_address_prefix"])
        if any((p or "").lower() in azure_scan._INTERNET_SOURCE_PREFIXES for p in prefixes):
            port_range = _azure_port_range(rule.get("destination_port_range"), rule.get("destination_port_ranges"))
            labels.add(f"{rule.get('name', '')}:{port_range}")
    return labels


def _azure_state_blob_public(attrs):
    for key in ("allow_nested_items_to_be_public", "allow_blob_public_access"):
        if key in attrs and attrs[key] is not None:
            return bool(attrs[key])
    return None


# ── live inventory, per provider ──────────────────────────────────────────

def _live_aws(user_id):
    _key, _secret, region = aws_scan._credentials(user_id)
    groups = {g["group_id"]: g for g in aws_scan.list_security_groups(user_id)}
    return {"region": region, "security_groups": groups, "buckets": set(aws_scan.list_buckets(user_id))}


def _live_gcp(user_id):
    sa, project_id = gcp_scan._credentials(user_id)
    token = gcp_scan._get_access_token(sa)
    doc = gcp_scan._signed_get("compute.googleapis.com",
                                f"/compute/v1/projects/{project_id}/global/firewalls", token)
    firewalls = {item.get("name", ""): item for item in doc.get("items", []) if item.get("name")}
    return {"project_id": project_id, "firewalls": firewalls, "buckets": set(gcp_scan.list_buckets(user_id))}


def _live_azure(user_id):
    _tenant, _client, _secret, subscription_id = azure_scan._credentials(user_id)
    nsgs = {n["name"]: n for n in azure_scan.list_nsg_rules(user_id)}
    accounts = {a["name"]: a for a in azure_scan.list_storage_accounts(user_id)}
    return {"subscription_id": subscription_id, "nsgs": nsgs, "storage_accounts": accounts}


# ── finding-shaping ────────────────────────────────────────────────────

def _finding(category, severity, address, asset, title, reasoning, remediation):
    return {
        "title": title, "category": category, "severity_hint": severity,
        "affected_asset": asset, "endpoint": address,
        "deterministic_reasoning": reasoning, "remediation_recommendation": remediation,
    }


def _deleted(address, asset, kind):
    return _finding(
        "iac_drift_deleted_outside_terraform", "MEDIUM", address, asset,
        f"{kind} '{asset}' ({address}) is in Terraform state but no longer exists live",
        f"The Terraform state lists {address} ({kind} '{asset}'), but the live cloud API returned no such "
        f"{kind}. It was deleted (or renamed) outside Terraform; the next `terraform apply` will try to "
        f"recreate it.",
        "Find out who removed it and why (cloud audit log), then either restore it through Terraform or "
        "remove it from the configuration and state deliberately.",
    )


def _exposure_added(address, asset, kind, extra):
    return _finding(
        "iac_drift_internet_exposure_added", "HIGH", address, asset,
        f"{kind} '{asset}' is more exposed live than in Terraform state: {', '.join(sorted(extra))}",
        f"Live {kind} '{asset}' ({address}) allows internet access that the Terraform state does not "
        f"contain: {', '.join(sorted(extra))}. This was changed outside Terraform (console/CLI/another "
        f"tool) and is invisible to anyone reviewing the Terraform code.",
        "Revert the out-of-band change (or codify it in Terraform if it is genuinely required, so it is "
        "reviewed), and check the cloud audit log for who made it.",
    )


def _narrowed(address, asset, kind, missing):
    return _finding(
        "iac_drift_attribute_changed", "LOW", address, asset,
        f"{kind} '{asset}' differs from Terraform state: {', '.join(sorted(missing))} no longer live",
        f"The Terraform state for {address} records {', '.join(sorted(missing))}, which the live {kind} "
        f"no longer has. The live configuration is narrower than the code; the next `terraform apply` "
        f"will silently re-open it.",
        "Decide which is correct: if the narrower live setting is intended, update the Terraform code; "
        "otherwise re-apply.",
    )


def _unmanaged(asset, kind):
    return _finding(
        "iac_drift_unmanaged_cloud_asset", "LOW", asset, asset,
        f"{kind} '{asset}' exists live but is not in this Terraform state",
        f"Live {kind} '{asset}' is not managed by the supplied Terraform state. It may belong to another "
        f"state file, or it was created by hand and is outside code review.",
        "Import it into the owning Terraform configuration, or confirm which other state manages it.",
    )


def _compare_aws(resources, live, report_unmanaged, summary):
    out = []
    seen_groups, seen_buckets = set(), set()
    for r in resources:
        a = r["attributes"]
        if r["type"] == "aws_security_group":
            arn = a.get("arn") or ""
            parts = arn.split(":")
            if len(parts) > 3 and parts[3] and parts[3] != live["region"]:
                summary["skipped_other_location"] += 1
                continue
            summary["compared"] += 1
            group_id = a.get("id", "")
            name = a.get("name") or group_id
            seen_groups.add(group_id)
            group = live["security_groups"].get(group_id)
            if group is None:
                out.append(_deleted(r["address"], name, "security group"))
                continue
            state_open, live_open = _aws_state_open_ingress(a), _aws_live_open_ingress(group)
            extra = {f"0.0.0.0/0 ports {p}" for p in live_open - state_open}
            missing = {f"0.0.0.0/0 ports {p}" for p in state_open - live_open}
            if extra:
                out.append(_exposure_added(r["address"], name, "security group", extra))
            if missing:
                out.append(_narrowed(r["address"], name, "security group", missing))
        elif r["type"] == "aws_s3_bucket":
            summary["compared"] += 1
            bucket = a.get("bucket") or a.get("id", "")
            seen_buckets.add(bucket)
            if bucket not in live["buckets"]:
                out.append(_deleted(r["address"], bucket, "S3 bucket"))
    if report_unmanaged:
        for group_id, g in sorted(live["security_groups"].items()):
            if group_id not in seen_groups and g.get("group_name") != "default":
                out.append(_unmanaged(g.get("group_name") or group_id, "security group"))
        for bucket in sorted(live["buckets"] - seen_buckets):
            out.append(_unmanaged(bucket, "S3 bucket"))
    return out


def _compare_gcp(resources, live, report_unmanaged, summary):
    out = []
    seen_fw, seen_buckets = set(), set()
    for r in resources:
        a = r["attributes"]
        if a.get("project") and a["project"] != live["project_id"]:
            summary["skipped_other_location"] += 1
            continue
        if r["type"] == "google_compute_firewall":
            summary["compared"] += 1
            name = a.get("name", "")
            seen_fw.add(name)
            item = live["firewalls"].get(name)
            if item is None:
                out.append(_deleted(r["address"], name, "firewall rule"))
                continue
            state_open = _gcp_open_ingress(a, ranges_key="source_ranges", allow_key="allow", proto_key="protocol")
            live_open = _gcp_open_ingress(item, ranges_key="sourceRanges", allow_key="allowed", proto_key="IPProtocol")
            extra = {f"0.0.0.0/0 {p}" for p in live_open - state_open}
            missing = {f"0.0.0.0/0 {p}" for p in state_open - live_open}
            if extra:
                out.append(_exposure_added(r["address"], name, "firewall rule", extra))
            if missing:
                out.append(_narrowed(r["address"], name, "firewall rule", missing))
        elif r["type"] == "google_storage_bucket":
            summary["compared"] += 1
            name = a.get("name", "")
            seen_buckets.add(name)
            if name not in live["buckets"]:
                out.append(_deleted(r["address"], name, "Cloud Storage bucket"))
    if report_unmanaged:
        for name in sorted(set(live["firewalls"]) - seen_fw):
            if not name.startswith("default-"):
                out.append(_unmanaged(name, "firewall rule"))
        for name in sorted(live["buckets"] - seen_buckets):
            out.append(_unmanaged(name, "Cloud Storage bucket"))
    return out


def _compare_azure(resources, live, report_unmanaged, summary):
    out = []
    seen_nsgs, seen_accounts = set(), set()
    for r in resources:
        a = r["attributes"]
        rid = (a.get("id") or "").lower()
        if rid.startswith("/subscriptions/") and rid.split("/")[2] != live["subscription_id"].lower():
            summary["skipped_other_location"] += 1
            continue
        if r["type"] == "azurerm_network_security_group":
            summary["compared"] += 1
            name = a.get("name", "")
            seen_nsgs.add(name)
            nsg = live["nsgs"].get(name)
            if nsg is None:
                out.append(_deleted(r["address"], name, "network security group"))
                continue
            state_open = _azure_state_open_inbound(a)
            live_open = {f"{x.get('name', '')}:{x.get('port_range', '*')}" for x in nsg.get("open_rules") or []}
            extra = {f"internet inbound rule {p}" for p in live_open - state_open}
            missing = {f"internet inbound rule {p}" for p in state_open - live_open}
            if extra:
                out.append(_exposure_added(r["address"], name, "network security group", extra))
            if missing:
                out.append(_narrowed(r["address"], name, "network security group", missing))
        elif r["type"] == "azurerm_storage_account":
            summary["compared"] += 1
            name = a.get("name", "")
            seen_accounts.add(name)
            account = live["storage_accounts"].get(name)
            if account is None:
                out.append(_deleted(r["address"], name, "storage account"))
                continue
            state_public = _azure_state_blob_public(a)
            live_public = account.get("allow_blob_public_access")
            if state_public is None or live_public is None:
                continue  # one side doesn't say -- never guess a drift from missing data
            if live_public and not state_public:
                out.append(_exposure_added(r["address"], name, "storage account", {"blob public access enabled"}))
            elif state_public and not live_public:
                out.append(_narrowed(r["address"], name, "storage account", {"blob public access enabled"}))
    if report_unmanaged:
        for name in sorted(set(live["nsgs"]) - seen_nsgs):
            out.append(_unmanaged(name, "network security group"))
        for name in sorted(set(live["storage_accounts"]) - seen_accounts):
            out.append(_unmanaged(name, "storage account"))
    return out


_LIVE = {"aws": _live_aws, "gcp": _live_gcp, "azure": _live_azure}
_COMPARE = {"aws": _compare_aws, "gcp": _compare_gcp, "azure": _compare_azure}


def scan_findings(user_id, provider, state, report_unmanaged=False):
    """provider must be 'aws', 'gcp' or 'azure'. Returns (raw_findings,
    summary) -- summary is a small, secret-free dict of counts, safe to
    store as evidence alongside the findings (the state itself is not)."""
    if provider not in PROVIDER_TYPES:
        raise IacDriftError(f"unknown provider {provider!r} -- only 'aws', 'gcp' or 'azure' are supported")
    all_resources = parse_state(state)
    resources = [r for r in all_resources if r["type"] in PROVIDER_TYPES[provider]]
    summary = {
        "provider": provider, "state_resources": len(all_resources),
        "compared_types": list(PROVIDER_TYPES[provider]), "compared": 0,
        "skipped_other_types": len(all_resources) - len(resources), "skipped_other_location": 0,
        "report_unmanaged": bool(report_unmanaged), "unmanaged_truncated": False,
    }
    live = _LIVE[provider](user_id)
    findings = _COMPARE[provider](resources, live, report_unmanaged, summary)
    unmanaged = [f for f in findings if f["category"] == "iac_drift_unmanaged_cloud_asset"]
    if len(unmanaged) > MAX_UNMANAGED_FINDINGS:
        keep = set(id(f) for f in unmanaged[:MAX_UNMANAGED_FINDINGS])
        findings = [f for f in findings if f["category"] != "iac_drift_unmanaged_cloud_asset" or id(f) in keep]
        summary["unmanaged_truncated"] = True
    return findings, summary
