# -*- coding: utf-8 -*-
"""
orchestra_security/resource_tagging_audit.py — v38's live cloud resource
TAGGING / OWNERSHIP compliance audit: which resources have no owner (or
miss the other tags your organisation requires), so nobody is accountable
for patching, cost or deletion — orphaned resources are where forgotten,
unpatched, exposed infrastructure lives.

Required tags are configured (`required_tags`, default `owner, environment`;
matched case-insensitively on the key; an empty value counts as missing).
Findings are aggregated per resource TYPE so a large account produces a
readable report: `tagging_missing_required` (MEDIUM when the `owner`-like
tag is missing — nobody is accountable — else LOW), listing counts and up
to 10 example resource ids; the run summary carries the compliance % per
type. Reuses the AWS / Azure / GCP credentials already configured.

- **AWS**: EC2 instances (`DescribeInstances`, includes never-tagged ones)
  and S3 buckets (`GetBucketTagging` per bucket, max MAX_BUCKETS; a bucket
  with no tag set counts as untagged), plus every other resource type the
  Resource Groups Tagging API returns (JSON 1.1 `GetResources`, paginated).
  Honest limit: that API only returns resources that have, or once had,
  tags — a never-tagged resource of another type is invisible to it.
- **Azure**: every resource in the subscription (ARM `/resources`), tags
  included — complete coverage.
- **GCP**: Cloud Asset Inventory `searchAllResources` (labels) — needs the
  Cloud Asset API enabled in the project.

Read-only (GETs, plus Tagging API / Asset search POSTs that are reads).

**What this does NOT do** (honesty, not a roadmap): does not validate tag
VALUES against an allowed list or check that the named owner still exists;
AWS covers the configured region (S3 is global); GCP covers one project;
at most MAX_RESOURCES resources per run.
"""

import json
import re
import urllib.parse

from . import aws_scan, azure_scan, cloud_logging_audit as cla, cloud_native_findings, gcp_scan, storage, xml_safety

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "resource_tagging_audit"
DEFAULT_REQUIRED = ["owner", "environment"]
MAX_RESOURCES = 5000
MAX_BUCKETS = 100
PROVIDERS = ("aws", "azure", "gcp")
_EC2 = "{http://ec2.amazonaws.com/doc/2016-11-15/}"
_S3 = "{http://s3.amazonaws.com/doc/2006-03-01/}"
_OWNER_LIKE = re.compile(r"owner|team|contact|maintainer", re.I)


class ResourceTaggingAuditError(Exception):
    pass


def get_settings(user_id):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    return {"required_tags": list(s.get("required_tags") or DEFAULT_REQUIRED)}


def set_settings(user_id, required_tags=None):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    if required_tags is not None:
        vals = re.split(r"[\s,]+", required_tags) if isinstance(required_tags, str) else list(required_tags)
        vals = [v.strip() for v in vals if v and v.strip()]
        if not vals:
            raise ResourceTaggingAuditError("at least one required tag is needed")
        if len(vals) > 20:
            raise ResourceTaggingAuditError("at most 20 required tags")
        s["required_tags"] = vals
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, s)
    return get_settings(user_id)


def evaluate(resources, required, provider):
    """Pure step. resources: [{"id", "type", "tags": {k: v}}]. Returns (findings, per_type)."""
    req = [r.lower() for r in required]
    per_type = {}
    for res in resources[:MAX_RESOURCES]:
        keys = {k.lower() for k, v in (res.get("tags") or {}).items() if str(v).strip()}
        missing = [r for r in req if r not in keys]
        t = per_type.setdefault(res["type"], {"total": 0, "noncompliant": 0, "missing": {}, "examples": []})
        t["total"] += 1
        if missing:
            t["noncompliant"] += 1
            for m in missing:
                t["missing"][m] = t["missing"].get(m, 0) + 1
            if len(t["examples"]) < 10:
                t["examples"].append(res["id"])
    findings, summary = [], []
    for rtype, t in sorted(per_type.items(), key=lambda kv: -kv[1]["noncompliant"]):
        pct = round(100.0 * (t["total"] - t["noncompliant"]) / t["total"], 1)
        summary.append({"type": rtype, "resources": t["total"], "noncompliant": t["noncompliant"], "compliant_pct": pct,
                        "missing": t["missing"]})
        if not t["noncompliant"]:
            continue
        ownerless = any(_OWNER_LIKE.search(m) for m in t["missing"])
        miss = ", ".join(f"{k} ({n})" for k, n in sorted(t["missing"].items()))
        findings.append({
            "title": f"{t['noncompliant']} of {t['total']} {provider} {rtype} resource(s) miss required tags",
            "category": "tagging_missing_required", "severity_hint": "MEDIUM" if ownerless else "LOW",
            "affected_asset": f"{provider}:{rtype}", "endpoint": ", ".join(t["examples"][:3]),
            "deterministic_reasoning": (
                f"{t['noncompliant']} {rtype} resource(s) lack required tag(s): {miss}. Examples: "
                f"{', '.join(t['examples'])}." + (" Without an owner tag nobody is accountable for patching, "
                                                  "exposure or deletion of these resources." if ownerless else "")),
            "remediation_recommendation": (
                "Tag these resources (and enforce it at creation time: AWS tag policies / SCPs, Azure Policy "
                "'require a tag', GCP organization policies or IaC defaults)."),
        })
    return findings, summary


# ── collectors ────────────────────────────────────────────────────────────

def _aws_resources(user_id):
    akid, secret, region = aws_scan._credentials(user_id)
    out, seen = [], set()
    raw = aws_scan._signed_get(service="ec2", region=region, host=f"ec2.{region}.amazonaws.com", canonical_uri="/",
                               query_params={"Action": "DescribeInstances", "Version": "2016-11-15"},
                               access_key_id=akid, secret_access_key=secret)
    for inst in xml_safety.safe_fromstring(raw).iter(f"{_EC2}item"):
        iid = inst.findtext(f"{_EC2}instanceId")
        if not iid or inst.find(f"{_EC2}instanceType") is None:
            continue
        tags = {t.findtext(f"{_EC2}key"): t.findtext(f"{_EC2}value") or ""
                for t in inst.findall(f"{_EC2}tagSet/{_EC2}item")}
        out.append({"id": iid, "type": "ec2:instance", "tags": tags})
        seen.add(iid)
    for bucket in aws_scan.list_buckets(user_id)[:MAX_BUCKETS]:
        try:
            braw = aws_scan._signed_get(service="s3", region=region, host=f"{bucket}.s3.amazonaws.com", canonical_uri="/",
                                        query_params={"tagging": ""}, access_key_id=akid, secret_access_key=secret)
            tags = {t.findtext(f"{_S3}Key"): t.findtext(f"{_S3}Value") or ""
                    for t in xml_safety.safe_fromstring(braw).iter(f"{_S3}Tag")}
        except aws_scan.AWSScanError as e:
            if "NoSuchTagSet" not in str(e) and "HTTP 404" not in str(e):
                raise
            tags = {}
        out.append({"id": bucket, "type": "s3:bucket", "tags": tags})
    token = ""
    while len(out) < MAX_RESOURCES:
        body = {"ResourcesPerPage": 100}
        if token:
            body["PaginationToken"] = token
        doc = cla._aws_json11("tagging", region, "ResourceGroupsTaggingAPI_20170126.GetResources", body, akid, secret)
        for m in doc.get("ResourceTagMappingList", []):
            arn = m.get("ResourceARN", "")
            parts = arn.split(":")
            rtype = f"{parts[2]}:{parts[5].split('/')[0]}" if len(parts) > 5 else "unknown"
            rid = arn.rsplit("/", 1)[-1] if "/" in arn else arn
            if rid in seen or rtype in ("ec2:instance", "s3:bucket") or (len(parts) > 2 and parts[2] == "s3"):
                continue
            out.append({"id": arn, "type": rtype, "tags": {t["Key"]: t.get("Value", "") for t in m.get("Tags", [])}})
        token = doc.get("PaginationToken") or ""
        if not token:
            break
    return out


def _azure_resources(user_id):
    tenant, client, secret, sub = azure_scan._credentials(user_id)
    token = azure_scan._get_access_token(tenant, client, secret)
    out, path = [], f"/subscriptions/{sub}/resources?api-version=2021-04-01"
    while path and len(out) < MAX_RESOURCES:
        doc = azure_scan._signed_get(path, token)
        for r in doc.get("value", []):
            out.append({"id": r.get("id", ""), "type": (r.get("type") or "unknown").lower(), "tags": r.get("tags") or {}})
        nxt = doc.get("nextLink") or ""
        parts = urllib.parse.urlsplit(nxt)
        path = (parts.path + "?" + parts.query) if nxt and parts.hostname == "management.azure.com" else ""
    return out


def _gcp_resources(user_id):
    sa, project = gcp_scan._credentials(user_id)
    token = cloud_native_findings._scc_access_token(sa)
    out, page = [], ""
    while len(out) < MAX_RESOURCES:
        q = f"/v1/projects/{project}:searchAllResources?pageSize=500" + (f"&pageToken={urllib.parse.quote(page)}" if page else "")
        try:
            doc = cla._gcp_call("GET", "cloudasset.googleapis.com", q, token)
        except cla.CloudLoggingAuditError as e:
            if "HTTP 403" in str(e):
                raise ResourceTaggingAuditError("Cloud Asset API search refused (HTTP 403) -- enable the Cloud Asset "
                                                "API in the project and grant the service account roles/cloudasset.viewer")
            raise
        for r in doc.get("results", []):
            out.append({"id": r.get("name", ""), "type": (r.get("assetType") or "unknown").split("/")[-1].lower(),
                        "tags": r.get("labels") or {}})
        page = doc.get("nextPageToken") or ""
        if not page:
            break
    return out


_COLLECT = {"aws": _aws_resources, "azure": _azure_resources, "gcp": _gcp_resources}


def scan_findings(user_id, provider):
    if provider not in _COLLECT:
        raise ResourceTaggingAuditError(f"unknown provider {provider!r} -- only 'aws', 'azure' or 'gcp'")
    required = get_settings(user_id)["required_tags"]
    resources = _COLLECT[provider](user_id)
    findings, per_type = evaluate(resources, required, provider)
    total = len(resources)
    bad = sum(t["noncompliant"] for t in per_type)
    return findings, {"provider": provider, "required_tags": required, "resources": total,
                      "compliant_pct": round(100.0 * (total - bad) / total, 1) if total else None,
                      "by_type": per_type[:50], "truncated": total >= MAX_RESOURCES}
