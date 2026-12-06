# -*- coding: utf-8 -*-
"""
orchestra_security/backup_dr.py — v40's live BACKUP & DISASTER-RECOVERY
READINESS audit: if a database is deleted, encrypted by ransomware or its
zone disappears tomorrow, is there a recent backup to restore — and does
anything stop someone deleting the backups too?

Read-only configuration review over the cloud control plane, using the
credentials already configured for aws_scan.py / azure_scan.py / gcp_scan.py
(no new credential). Two thresholds are configurable (settings route below):
`min_retention_days` (default 7) and `max_backup_age_hours` (default 48 —
the recovery-point objective the protected resources are held to).

AWS (configured region; RDS and ELB-style Query APIs via aws_scan._signed_get,
AWS Backup's REST API likewise):
- `backup_rds_none` (HIGH) — standalone RDS instance with BackupRetentionPeriod 0
  (automated backups off: no restore, no point-in-time recovery).
- `backup_rds_short_retention` (MEDIUM) — retention below `min_retention_days`.
- `backup_rds_single_az` (LOW) — not Multi-AZ (a zone failure means downtime and
  a restore from backup, not a failover).
- `backup_rds_no_delete_guard` (LOW) — deletion protection off.
- `backup_aws_no_plan` (MEDIUM) — RDS instances exist but AWS Backup has no plan,
  so nothing centrally schedules, retains or reports on backups.
- `backup_aws_short_lifecycle` (MEDIUM) — a plan rule deletes recovery points
  before `min_retention_days`.
- `backup_aws_stale_recovery` (MEDIUM) — a resource protected by AWS Backup whose
  LAST successful backup is older than `max_backup_age_hours` (the RPO is being
  missed right now).

Azure (ARM):
- `backup_azure_no_vault` (MEDIUM) — virtual machines exist but there is no
  Recovery Services vault in the subscription.
- `backup_azure_soft_delete_off` (MEDIUM) — vault soft delete disabled (a deleted
  backup is gone immediately — the standard ransomware step).
- `backup_azure_local_redundancy` (LOW) — vault storage is locally redundant only.

GCP (Cloud SQL Admin API, read-only token reused from cloud_native_findings):
- `backup_gcp_sql_none` (HIGH) — primary instance with automated backups off.
- `backup_gcp_sql_no_pitr` (LOW) — backups on but no point-in-time recovery
  (PostgreSQL PITR / MySQL binary logging).
- `backup_gcp_sql_single_zone` (LOW) — ZONAL availability type.
- `backup_gcp_sql_no_delete_guard` (LOW) — deletion protection off.

**What this does NOT do** (honesty, not a roadmap): nothing is restored or
tested — a backup that exists is not proven restorable (run a restore drill).
RPO is judged only from AWS Backup's last-backup time, not from RDS snapshots,
Azure backup items or Cloud SQL backup runs; RTO is not measured at all.
Aurora cluster members are skipped (their backups are configured on the
cluster), as are read replicas; EBS/EFS/DynamoDB/S3 backup coverage and Azure
SQL / disk backups are not enumerated; AWS Backup vault lock and cross-region
copies are not evaluated; one page per list call.
"""

import time

from . import aws_scan, azure_scan, cloud_logging_audit as cla, cloud_native_findings, gcp_scan, storage, xml_safety

PROVIDERS = ("aws", "azure", "gcp")
_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "backup_dr"
DEFAULT_MIN_RETENTION_DAYS = 7
DEFAULT_MAX_BACKUP_AGE_HOURS = 48
_RDS_NS = "{http://rds.amazonaws.com/doc/2014-10-31/}"
_MAX_LISTED = 10
_MAX_PLANS = 20


class BackupDrError(Exception):
    pass


def get_settings(user_id):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    return {"min_retention_days": int(s.get("min_retention_days") or DEFAULT_MIN_RETENTION_DAYS),
            "max_backup_age_hours": int(s.get("max_backup_age_hours") or DEFAULT_MAX_BACKUP_AGE_HOURS)}


def set_settings(user_id, min_retention_days=None, max_backup_age_hours=None):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    for key, value, lo, hi in (("min_retention_days", min_retention_days, 1, 365),
                               ("max_backup_age_hours", max_backup_age_hours, 1, 720)):
        if value in (None, ""):
            continue
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise BackupDrError(f"{key} must be an integer")
        if not lo <= n <= hi:
            raise BackupDrError(f"{key} must be between {lo} and {hi}")
        s[key] = n
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, s)
    return get_settings(user_id)


def _f(category, severity, asset, endpoint, title, reasoning, remediation):
    return {"title": title, "category": category, "severity_hint": severity, "affected_asset": asset,
            "endpoint": endpoint, "deterministic_reasoning": reasoning, "remediation_recommendation": remediation}


def _names(items):
    items = sorted(items)
    return ", ".join(items[:_MAX_LISTED]) + (f" … (+{len(items) - _MAX_LISTED})" if len(items) > _MAX_LISTED else "")


# ── AWS ──────────────────────────────────────────────────────────────────

def _backup_get(akid, secret, region, uri):
    import json
    raw = aws_scan._signed_get(service="backup", region=region, host=f"backup.{region}.amazonaws.com",
                               canonical_uri=uri, query_params={}, access_key_id=akid, secret_access_key=secret)
    try:
        return json.loads(raw or b"{}")
    except ValueError:
        raise BackupDrError(f"AWS Backup {uri} returned a non-JSON response")


def _aws(user_id, cfg):
    akid, secret, region = aws_scan._credentials(user_id)
    out, notes = [], []
    min_days, max_age_h = cfg["min_retention_days"], cfg["max_backup_age_hours"]
    raw = aws_scan._signed_get(service="rds", region=region, host=f"rds.{region}.amazonaws.com", canonical_uri="/",
                               query_params={"Action": "DescribeDBInstances", "Version": "2014-10-31",
                                             "MaxRecords": "100"},
                               access_key_id=akid, secret_access_key=secret)
    none, short, single, unguarded, total = [], [], [], [], 0
    for db in xml_safety.safe_fromstring(raw).iter(f"{_RDS_NS}DBInstance"):
        ident = db.findtext(f"{_RDS_NS}DBInstanceIdentifier")
        if not ident:
            continue
        total += 1
        replica = bool(db.findtext(f"{_RDS_NS}ReadReplicaSourceDBInstanceIdentifier"))
        cluster = bool(db.findtext(f"{_RDS_NS}DBClusterIdentifier"))
        if (db.findtext(f"{_RDS_NS}DeletionProtection") or "").lower() == "false":
            unguarded.append(ident)
        if replica or cluster:
            continue
        ret = db.findtext(f"{_RDS_NS}BackupRetentionPeriod") or ""
        if ret.isdigit():
            if int(ret) == 0:
                none.append(ident)
            elif int(ret) < min_days:
                short.append(f"{ident} ({ret}d)")
        if (db.findtext(f"{_RDS_NS}MultiAZ") or "").lower() == "false":
            single.append(ident)
    asset = f"aws:{region}"
    if none:
        out.append(_f("backup_rds_none", "HIGH", asset, _names(none),
                      f"{len(none)} RDS instance(s) have automated backups turned off",
                      f"BackupRetentionPeriod is 0 on {_names(none)}: there is nothing to restore from and no "
                      f"point-in-time recovery if the data is deleted or corrupted.",
                      f"Set the backup retention period to at least {min_days} days."))
    if short:
        out.append(_f("backup_rds_short_retention", "MEDIUM", asset, _names(short),
                      f"{len(short)} RDS instance(s) keep backups for fewer than {min_days} days",
                      f"Retention on {_names(short)} is below the required {min_days} days: damage noticed after a "
                      f"weekend or a holiday may already be unrecoverable.",
                      f"Raise the backup retention period to at least {min_days} days."))
    if single:
        out.append(_f("backup_rds_single_az", "LOW", asset, _names(single),
                      f"{len(single)} RDS instance(s) are not Multi-AZ",
                      f"{_names(single)} run in one availability zone: a zone outage means downtime plus a restore, "
                      f"not an automatic failover.",
                      "Enable Multi-AZ for production databases."))
    if unguarded:
        out.append(_f("backup_rds_no_delete_guard", "LOW", asset, _names(unguarded),
                      f"{len(unguarded)} RDS instance(s) have deletion protection off",
                      f"DeletionProtection is false on {_names(unguarded)}: one API call (or a mistaken terraform "
                      f"destroy) deletes the instance.",
                      "Enable deletion protection on production databases."))
    plans = []
    try:
        plans = _backup_get(akid, secret, region, "/backup/plans/").get("BackupPlansList", []) or []
        if not plans and total:
            out.append(_f("backup_aws_no_plan", "MEDIUM", asset, "aws-backup",
                          "AWS Backup has no backup plan in this region",
                          f"{total} RDS instance(s) exist but no AWS Backup plan does: backups rely on each service's "
                          f"own settings, with no central schedule, retention, or compliance reporting.",
                          "Create an AWS Backup plan (daily rule, retention above the required minimum) and assign "
                          "the databases by tag."))
        short_rules = []
        for plan in plans[:_MAX_PLANS]:
            detail = _backup_get(akid, secret, region, f"/backup/plans/{plan['BackupPlanId']}/")
            for rule in (detail.get("BackupPlan") or {}).get("Rules", []) or []:
                days = (rule.get("Lifecycle") or {}).get("DeleteAfterDays")
                if isinstance(days, int) and days < min_days:
                    short_rules.append(f"{plan.get('BackupPlanName', '?')}/{rule.get('RuleName', '?')} ({days}d)")
        if short_rules:
            out.append(_f("backup_aws_short_lifecycle", "MEDIUM", asset, _names(short_rules),
                          f"{len(short_rules)} AWS Backup rule(s) delete recovery points before {min_days} days",
                          f"DeleteAfterDays is below {min_days} on {_names(short_rules)}.",
                          f"Keep recovery points at least {min_days} days (and copy critical ones to another "
                          f"account or region)."))
        stale = []
        now = time.time()
        for r in (_backup_get(akid, secret, region, "/resources/").get("Results", []) or []):
            last = r.get("LastBackupTime")
            if isinstance(last, (int, float)) and now - last > max_age_h * 3600:
                stale.append(f"{(r.get('ResourceArn') or '?').rsplit(':', 1)[-1]} ({int((now - last) // 3600)}h)")
        if stale:
            out.append(_f("backup_aws_stale_recovery", "MEDIUM", asset, _names(stale),
                          f"{len(stale)} protected resource(s) have no backup newer than {max_age_h} hours",
                          f"The last successful AWS Backup of {_names(stale)} is older than the {max_age_h}-hour "
                          f"objective: the recovery point objective is being missed right now.",
                          "Check the backup job history for failures (permissions, vault policy, quota) and rerun."))
    except (aws_scan.AWSScanError, BackupDrError) as e:
        notes.append(f"AWS Backup not readable: {str(e)[:160]}")
    return out, {"provider": "aws", "region": region, "rds_instances": total, "backup_plans": len(plans),
                 "notes": notes}


# ── Azure ────────────────────────────────────────────────────────────────

def _azure(user_id, cfg):
    tenant, client, secret, sub = azure_scan._credentials(user_id)
    token = azure_scan._get_access_token(tenant, client, secret)
    out, notes = [], []
    asset = f"azure:subscription/{sub}"
    vaults = azure_scan._signed_get(
        f"/subscriptions/{sub}/providers/Microsoft.RecoveryServices/vaults?api-version=2023-04-01", token).get("value", [])
    if not vaults:
        try:
            vms = azure_scan._signed_get(
                f"/subscriptions/{sub}/providers/Microsoft.Compute/virtualMachines?api-version=2023-03-01",
                token).get("value", [])
        except azure_scan.AzureScanError as e:
            vms = []
            notes.append(f"virtual machines not readable: {str(e)[:140]}")
        if vms:
            out.append(_f("backup_azure_no_vault", "MEDIUM", asset, "Microsoft.RecoveryServices/vaults",
                          "No Recovery Services vault exists although virtual machines do",
                          f"{len(vms)} virtual machine(s) found, zero Recovery Services vaults: Azure Backup is "
                          f"not protecting them (other backup tooling is not visible to this check).",
                          "Create a Recovery Services vault and a daily backup policy for the VMs."))
        return out, {"provider": "azure", "subscription": sub, "vaults": 0, "notes": notes}
    soft_off, local = [], []
    for v in vaults:
        name, vid = v.get("name", "?"), v.get("id", "")
        try:
            conf = azure_scan._signed_get(f"{vid}/backupconfig/vaultconfig?api-version=2023-04-01", token)
            state = (conf.get("properties") or {}).get("softDeleteFeatureState")
            if state == "Disabled":
                soft_off.append(name)
        except azure_scan.AzureScanError as e:
            notes.append(f"vault {name} config not readable: {str(e)[:120]}")
        try:
            st = (azure_scan._signed_get(f"{vid}/backupstorageconfig/vaultstorageconfig?api-version=2023-04-01",
                                         token).get("properties") or {})
            if (st.get("storageModelType") or st.get("storageType")) == "LocallyRedundant":
                local.append(name)
        except azure_scan.AzureScanError as e:
            notes.append(f"vault {name} storage config not readable: {str(e)[:120]}")
    if soft_off:
        out.append(_f("backup_azure_soft_delete_off", "MEDIUM", asset, _names(soft_off),
                      f"Soft delete is disabled on {len(soft_off)} Recovery Services vault(s)",
                      f"{_names(soft_off)}: a deleted backup item is purged immediately — an attacker (or a "
                      f"mistake) with vault rights can destroy the backups together with the data.",
                      "Enable soft delete (and Multi-User Authorization / immutability for critical vaults)."))
    if local:
        out.append(_f("backup_azure_local_redundancy", "LOW", asset, _names(local),
                      f"{len(local)} Recovery Services vault(s) use locally redundant storage",
                      f"{_names(local)} keep backups in a single datacenter: a regional disaster loses the "
                      f"backups with the workload.",
                      "Use geo- or zone-redundant vault storage (set before the first item is protected)."))
    return out, {"provider": "azure", "subscription": sub, "vaults": len(vaults), "notes": notes}


# ── GCP ──────────────────────────────────────────────────────────────────

def _gcp(user_id, cfg):
    sa, project = gcp_scan._credentials(user_id)
    token = cloud_native_findings._scc_access_token(sa)
    doc = cla._gcp_call("GET", "sqladmin.googleapis.com", f"/v1/projects/{project}/instances", token)
    none, no_pitr, zonal, unguarded, total = [], [], [], [], 0
    for inst in doc.get("items", []) or []:
        if inst.get("instanceType") == "READ_REPLICA_INSTANCE":
            continue
        total += 1
        name, st = inst.get("name", "?"), inst.get("settings") or {}
        bc = st.get("backupConfiguration") or {}
        if not bc.get("enabled"):
            none.append(name)
        elif not (bc.get("pointInTimeRecoveryEnabled") or bc.get("binaryLogEnabled")):
            no_pitr.append(name)
        if st.get("availabilityType") == "ZONAL":
            zonal.append(name)
        if not st.get("deletionProtectionEnabled"):
            unguarded.append(name)
    out, asset = [], f"gcp:{project}"
    if none:
        out.append(_f("backup_gcp_sql_none", "HIGH", asset, _names(none),
                      f"{len(none)} Cloud SQL instance(s) have automated backups off",
                      f"backupConfiguration.enabled is false on {_names(none)}: no automated backup to restore.",
                      "Enable automated backups (and point-in-time recovery)."))
    if no_pitr:
        out.append(_f("backup_gcp_sql_no_pitr", "LOW", asset, _names(no_pitr),
                      f"{len(no_pitr)} Cloud SQL instance(s) have no point-in-time recovery",
                      f"Daily backups only on {_names(no_pitr)}: up to a day of data is lost on restore.",
                      "Enable point-in-time recovery (PostgreSQL) or binary logging (MySQL)."))
    if zonal:
        out.append(_f("backup_gcp_sql_single_zone", "LOW", asset, _names(zonal),
                      f"{len(zonal)} Cloud SQL instance(s) are zonal",
                      f"availabilityType is ZONAL on {_names(zonal)}: a zone outage means downtime until restore.",
                      "Use REGIONAL (high availability) for production instances."))
    if unguarded:
        out.append(_f("backup_gcp_sql_no_delete_guard", "LOW", asset, _names(unguarded),
                      f"{len(unguarded)} Cloud SQL instance(s) have deletion protection off",
                      f"deletionProtectionEnabled is false on {_names(unguarded)}.",
                      "Enable deletion protection on production instances."))
    return out, {"provider": "gcp", "project": project, "sql_instances": total, "notes": []}


_RUN = {"aws": _aws, "azure": _azure, "gcp": _gcp}


def scan_findings(user_id, provider):
    if provider not in _RUN:
        raise BackupDrError(f"unknown provider {provider!r} -- only 'aws', 'azure' or 'gcp'")
    return _RUN[provider](user_id, get_settings(user_id))
