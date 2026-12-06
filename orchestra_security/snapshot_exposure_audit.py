# -*- coding: utf-8 -*-
"""
orchestra_security/snapshot_exposure_audit.py — v39's live cloud SNAPSHOT /
MACHINE-IMAGE public-exposure scan. A public disk snapshot, database
snapshot or machine image is a full copy of a server's disk or a database —
anyone can restore it in their own account and read every file, password
hash, key and record on it, without ever touching your network.

- **AWS** (configured region): your EBS snapshots that are public
  (`DescribeSnapshots RestorableBy=all` — complete, no cap) or shared with
  an AWS account not in `trusted_account_ids` (per-snapshot
  `createVolumePermission`, first MAX_ITEMS); your AMIs that are public or
  shared with untrusted accounts (`launchPermission`); manual RDS snapshots
  whose `restore` attribute is `all` (public) or untrusted accounts; and the
  account-level "block public access" settings for EBS snapshots and AMIs.
- **Azure**: disk snapshots whose `networkAccessPolicy` is `AllowAll` (anyone
  holding an export SAS URL can download them from anywhere) and Azure
  Compute Galleries shared as `Community` (public to every Azure user).
- **GCP**: images and disk snapshots whose IAM policy grants `allUsers` /
  `allAuthenticatedUsers`.

Findings: `snapshot_public` (CRITICAL — disk/DB snapshot readable by anyone),
`snapshot_image_public` (HIGH — machine image usable by anyone),
`snapshot_shared_untrusted` (MEDIUM; LOW for images — shared with a specific
account you have not listed as trusted), `snapshot_block_public_off` (LOW —
the account-level guard rail is off), `snapshot_download_unrestricted` (LOW).

Read-only: Describe*/GET only — nothing is unshared or deleted.

**What this does NOT do** (honesty, not a roadmap): Aurora cluster
snapshots, EBS snapshots in other regions and GCP machine images are not
checked; at most MAX_ITEMS snapshots/images are checked for cross-account
shares per provider.
"""

import re

from . import aws_scan, azure_scan, cloud_logging_audit as cla, cloud_native_findings, gcp_scan, storage, xml_safety

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "snapshot_exposure_audit"
MAX_ITEMS = 200
PROVIDERS = ("aws", "azure", "gcp")
_EC2 = "{http://ec2.amazonaws.com/doc/2016-11-15/}"
_RDS = "{http://rds.amazonaws.com/doc/2014-10-31/}"
_PUBLIC_MEMBERS = ("allUsers", "allAuthenticatedUsers")


class SnapshotExposureAuditError(Exception):
    pass


def get_settings(user_id):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    return {"trusted_account_ids": list(s.get("trusted_account_ids") or [])}


def set_settings(user_id, trusted_account_ids=None):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    if trusted_account_ids is not None:
        vals = (re.split(r"[\s,]+", trusted_account_ids) if isinstance(trusted_account_ids, str)
                else list(trusted_account_ids))
        vals = [str(v).strip() for v in vals if v and str(v).strip()]
        bad = [v for v in vals if not re.fullmatch(r"\d{12}", v)]
        if bad:
            raise SnapshotExposureAuditError(f"not a 12-digit AWS account id: {bad[0]!r}")
        s["trusted_account_ids"] = vals[:100]
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, s)
    return get_settings(user_id)


def _f(category, severity, asset, endpoint, title, reasoning, remediation):
    return {"title": title, "category": category, "severity_hint": severity, "affected_asset": asset,
            "endpoint": endpoint, "deterministic_reasoning": reasoning, "remediation_recommendation": remediation}


_FIX_PUBLIC = ("Remove the public permission now, then find out how long it was public (CloudTrail "
               "ModifySnapshotAttribute / ModifyImageAttribute / ModifyDBSnapshotAttribute) and rotate every "
               "credential, key and password that was on that disk or database.")


# ── AWS ──────────────────────────────────────────────────────────────────

def _aws(user_id, trusted):
    akid, secret, region = aws_scan._credentials(user_id)

    def call(service, params, version):
        host = f"{service}.{region}.amazonaws.com"
        return xml_safety.safe_fromstring(aws_scan._signed_get(
            service=service, region=region, host=host, canonical_uri="/",
            query_params={**params, "Version": version}, access_key_id=akid, secret_access_key=secret))

    def ec2(params):
        return call("ec2", params, "2016-11-15")

    out, notes = [], []
    # EBS snapshots
    public = set()
    for it in ec2({"Action": "DescribeSnapshots", "Owner.1": "self", "RestorableBy.1": "all"}).iter(f"{_EC2}item"):
        sid = it.findtext(f"{_EC2}snapshotId")
        if not sid or sid in public:
            continue
        public.add(sid)
        out.append(_f("snapshot_public", "CRITICAL", f"ebs-snapshot:{sid}", sid,
                      f"EBS snapshot {sid} is public",
                      f"Snapshot {sid} ({it.findtext(f'{_EC2}volumeSize') or '?'} GiB, "
                      f"'{(it.findtext(f'{_EC2}description') or '')[:60]}') can be copied into ANY AWS account and "
                      f"mounted — every file on the source volume is readable.", _FIX_PUBLIC))
    own = [it.findtext(f"{_EC2}snapshotId") for it in ec2({"Action": "DescribeSnapshots", "Owner.1": "self"}).iter(f"{_EC2}item")
           if it.find(f"{_EC2}snapshotId") is not None]
    own = list(dict.fromkeys(own))
    if len(own) > MAX_ITEMS:
        notes.append(f"{len(own)} snapshots; cross-account sharing checked on the first {MAX_ITEMS}")
    for sid in own[:MAX_ITEMS]:
        if sid in public:
            continue
        perm = ec2({"Action": "DescribeSnapshotAttribute", "SnapshotId": sid, "Attribute": "createVolumePermission"})
        accts = sorted({u.text for u in perm.iter(f"{_EC2}userId") if u.text and u.text not in trusted})
        if accts:
            out.append(_f("snapshot_shared_untrusted", "MEDIUM", f"ebs-snapshot:{sid}", sid,
                          f"EBS snapshot {sid} is shared with {len(accts)} untrusted AWS account(s)",
                          f"Account(s) {', '.join(accts[:10])} can create volumes from {sid} and are not in the "
                          f"trusted-accounts list.",
                          "Remove the share if it is not needed, or add the account to 'Trusted AWS accounts'."))
    # AMIs
    images = list(ec2({"Action": "DescribeImages", "Owner.1": "self"}).iter(f"{_EC2}item"))
    images = [i for i in images if i.find(f"{_EC2}imageId") is not None]
    for img in images[:MAX_ITEMS]:
        iid, name = img.findtext(f"{_EC2}imageId"), img.findtext(f"{_EC2}name") or ""
        if (img.findtext(f"{_EC2}isPublic") or "").lower() == "true":
            out.append(_f("snapshot_image_public", "HIGH", f"ami:{iid}", iid, f"AMI {iid} ({name[:40]}) is public",
                          f"Any AWS account can launch {iid} and read its root disk — including any baked-in "
                          f"credentials, keys, application code and config.", _FIX_PUBLIC))
            continue
        perm = ec2({"Action": "DescribeImageAttribute", "ImageId": iid, "Attribute": "launchPermission"})
        accts = sorted({u.text for u in perm.iter(f"{_EC2}userId") if u.text and u.text not in trusted})
        if accts:
            out.append(_f("snapshot_shared_untrusted", "LOW", f"ami:{iid}", iid,
                          f"AMI {iid} ({name[:40]}) is shared with {len(accts)} untrusted AWS account(s)",
                          f"Account(s) {', '.join(accts[:10])} can launch {iid}.",
                          "Remove the share if it is not needed, or add the account to 'Trusted AWS accounts'."))
    # account-level block public access
    for action, tag, label, good in (("GetSnapshotBlockPublicAccessState", "state", "EBS snapshots", ("block-all-sharing", "block-new-sharing")),
                                     ("GetImageBlockPublicAccessState", "imageBlockPublicAccessState", "AMIs", ("block-new-sharing",))):
        try:
            state = ec2({"Action": action}).findtext(f".//{_EC2}{tag}") or ""
        except aws_scan.AWSScanError as e:
            notes.append(f"{action}: {str(e)[:80]}")
            continue
        if state and state not in good:
            out.append(_f("snapshot_block_public_off", "LOW", f"aws-region:{region}", action,
                          f"Block public access for {label} is off in {region} ({state})",
                          f"The account-level guard rail that stops anyone making {label} public is '{state}'.",
                          f"Enable block public access for {label} in the EC2 console (Data protection and security)."))
    # RDS manual snapshots
    dbs = [d.findtext(f"{_RDS}DBSnapshotIdentifier") for d in
           call("rds", {"Action": "DescribeDBSnapshots", "SnapshotType": "manual"}, "2014-10-31").iter(f"{_RDS}DBSnapshot")]
    dbs = [d for d in dbs if d]
    for dbid in dbs[:MAX_ITEMS]:
        attrs = call("rds", {"Action": "DescribeDBSnapshotAttributes", "DBSnapshotIdentifier": dbid}, "2014-10-31")
        vals = [v.text for a in attrs.iter(f"{_RDS}DBSnapshotAttribute") if a.findtext(f"{_RDS}AttributeName") == "restore"
                for v in a.iter(f"{_RDS}AttributeValue") if v.text]
        if "all" in vals:
            out.append(_f("snapshot_public", "CRITICAL", f"rds-snapshot:{dbid}", dbid, f"RDS snapshot {dbid} is public",
                          f"Any AWS account can restore {dbid} into its own database instance and read every table.",
                          _FIX_PUBLIC))
        elif [v for v in vals if v not in trusted]:
            accts = sorted(v for v in vals if v not in trusted)
            out.append(_f("snapshot_shared_untrusted", "MEDIUM", f"rds-snapshot:{dbid}", dbid,
                          f"RDS snapshot {dbid} is shared with {len(accts)} untrusted AWS account(s)",
                          f"Account(s) {', '.join(accts[:10])} can restore {dbid}.",
                          "Remove the share if it is not needed, or add the account to 'Trusted AWS accounts'."))
    return out, {"provider": "aws", "region": region, "ebs_snapshots": len(own), "amis": len(images),
                 "rds_manual_snapshots": len(dbs), "notes": notes}


# ── Azure ────────────────────────────────────────────────────────────────

def _azure(user_id, trusted):
    tenant, client, secret, sub = azure_scan._credentials(user_id)
    token = azure_scan._get_access_token(tenant, client, secret)
    snaps = azure_scan._signed_get(f"/subscriptions/{sub}/providers/Microsoft.Compute/snapshots?api-version=2023-04-02",
                                   token).get("value", [])
    out = []
    for s in snaps[:MAX_ITEMS]:
        p = s.get("properties") or {}
        if p.get("networkAccessPolicy", "AllowAll") == "AllowAll" and p.get("publicNetworkAccess", "Enabled") != "Disabled":
            out.append(_f("snapshot_download_unrestricted", "LOW", f"azure-snapshot:{s.get('name')}", s.get("id", ""),
                          f"Snapshot {s.get('name')} can be exported from any network",
                          "networkAccessPolicy is AllowAll: anyone holding an export SAS URL for this snapshot can "
                          "download the full disk from anywhere on the internet.",
                          "Set networkAccessPolicy to DenyAll (or AllowPrivate with a disk access resource) and "
                          "publicNetworkAccess to Disabled."))
    galleries = azure_scan._signed_get(f"/subscriptions/{sub}/providers/Microsoft.Compute/galleries?api-version=2022-03-03",
                                       token).get("value", [])
    for g in galleries:
        perm = (((g.get("properties") or {}).get("sharingProfile")) or {}).get("permissions")
        if perm == "Community":
            out.append(_f("snapshot_image_public", "HIGH", f"azure-gallery:{g.get('name')}", g.get("id", ""),
                          f"Compute gallery {g.get('name')} is shared with the whole Azure community",
                          "Every image in a Community gallery can be used by any Azure subscription.", _FIX_PUBLIC))
    return out, {"provider": "azure", "snapshots": len(snaps), "galleries": len(galleries)}


# ── GCP ──────────────────────────────────────────────────────────────────

def _gcp(user_id, trusted):
    sa, project = gcp_scan._credentials(user_id)
    token = cloud_native_findings._scc_access_token(sa)
    out, counts = [], {}
    for kind, cat, sev in (("images", "snapshot_image_public", "HIGH"), ("snapshots", "snapshot_public", "CRITICAL")):
        items = cla._gcp_call("GET", "compute.googleapis.com", f"/compute/v1/projects/{project}/global/{kind}?maxResults=500",
                              token).get("items", [])
        counts[kind] = len(items)
        for it in items[:MAX_ITEMS]:
            name = it.get("name", "")
            pol = cla._gcp_call("GET", "compute.googleapis.com",
                                f"/compute/v1/projects/{project}/global/{kind}/{name}/getIamPolicy", token)
            members = sorted({m for b in pol.get("bindings", []) for m in b.get("members", []) if m in _PUBLIC_MEMBERS})
            if members:
                what = "Image" if kind == "images" else "Disk snapshot"
                out.append(_f(cat, sev, f"gcp-{kind[:-1]}:{name}", it.get("selfLink", name),
                              f"{what} {name} is accessible to {', '.join(members)}",
                              f"The IAM policy of {kind[:-1]} {name} grants {', '.join(members)} — anyone with a Google "
                              f"account can create a disk from it and read its contents.", _FIX_PUBLIC))
    return out, {"provider": "gcp", "project": project, **counts}


_RUN = {"aws": _aws, "azure": _azure, "gcp": _gcp}


def scan_findings(user_id, provider):
    if provider not in _RUN:
        raise SnapshotExposureAuditError(f"unknown provider {provider!r} -- only 'aws', 'azure' or 'gcp'")
    return _RUN[provider](user_id, set(get_settings(user_id)["trusted_account_ids"]))
