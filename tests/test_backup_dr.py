# -*- coding: utf-8 -*-
"""tests/test_backup_dr.py — v40's backup / disaster-recovery readiness audit
(orchestra_security/backup_dr.py). AWS faked at the HTTP level (RDS Query XML +
AWS Backup REST JSON); Azure/GCP at their existing helpers — never a real call."""

import json
import time

import pytest

from orchestra_security import (aws_scan, azure_scan, backup_dr, cloud_logging_audit as cla, cloud_native_findings,
                                compliance, gcp_scan, storage)

RDS = "http://rds.amazonaws.com/doc/2014-10-31/"


class _Resp:
    def __init__(self, status, body):
        self.status = status
        self._b = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._b


def _db(ident, retention=7, multi_az=True, protected=True, replica_of=None, cluster=None):
    extra = (f"<ReadReplicaSourceDBInstanceIdentifier>{replica_of}</ReadReplicaSourceDBInstanceIdentifier>" if replica_of else "")
    extra += (f"<DBClusterIdentifier>{cluster}</DBClusterIdentifier>" if cluster else "")
    return (f"<DBInstance><DBInstanceIdentifier>{ident}</DBInstanceIdentifier><BackupRetentionPeriod>{retention}</BackupRetentionPeriod>"
            f"<MultiAZ>{str(multi_az).lower()}</MultiAZ><DeletionProtection>{str(protected).lower()}</DeletionProtection>{extra}</DBInstance>")


def _fake_aws(monkeypatch, dbs, plans=(), plan_rules=None, resources=(), backup_status=200):
    aws_scan.set_settings("bk-aws", access_key_id="AKIA", secret_access_key="s", region="eu-central-1")

    class FakeConn:
        def __init__(self, host, *a, **k):
            self.host = host

        def request(self, method, path, body=None, headers=None):
            self.method, self.path = method, path

        def getresponse(self):
            if self.host.startswith("rds."):
                assert "DescribeDBInstances" in self.path
                return _Resp(200, (f'<DescribeDBInstancesResponse xmlns="{RDS}"><DescribeDBInstancesResult><DBInstances>'
                                   f'{"".join(dbs)}</DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>').encode())
            assert self.host.startswith("backup.")
            if backup_status != 200:
                return _Resp(backup_status, b'{"message":"denied"}')
            if self.path.startswith("/backup/plans/"):
                if self.path == "/backup/plans/":
                    return _Resp(200, {"BackupPlansList": [{"BackupPlanId": p, "BackupPlanName": f"plan-{p}"} for p in plans]})
                pid = self.path.strip("/").split("/")[-1]
                return _Resp(200, {"BackupPlan": {"Rules": (plan_rules or {}).get(pid, [])}})
            if self.path.startswith("/resources/"):
                return _Resp(200, {"Results": list(resources)})
            raise AssertionError(self.path)

        def close(self):
            pass

    monkeypatch.setattr(cla.http.client, "HTTPSConnection", FakeConn)
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", FakeConn)


def _cats(findings):
    return sorted(f["category"] for f in findings)


def test_aws_healthy_account_is_clean(monkeypatch):
    now = time.time()
    _fake_aws(monkeypatch, [_db("prod")], plans=["p1"],
              plan_rules={"p1": [{"RuleName": "daily", "Lifecycle": {"DeleteAfterDays": 35}}]},
              resources=[{"ResourceArn": "arn:aws:rds:eu:1:db:prod", "LastBackupTime": now - 3600}])
    findings, summary = backup_dr.scan_findings("bk-aws", "aws")
    assert findings == [] and summary["rds_instances"] == 1 and summary["backup_plans"] == 1


def test_aws_rds_gaps(monkeypatch):
    _fake_aws(monkeypatch, [_db("nobackup", retention=0, multi_az=False, protected=False),
                            _db("short", retention=3),
                            _db("replica", retention=0, multi_az=False, replica_of="nobackup"),   # replicas skipped
                            _db("aurora-1", retention=1, cluster="c1")],                            # cluster members skipped
              plans=["p1"])
    findings, _ = backup_dr.scan_findings("bk-aws", "aws")
    by = {f["category"]: f for f in findings}
    assert set(by) == {"backup_rds_none", "backup_rds_short_retention", "backup_rds_single_az", "backup_rds_no_delete_guard"}
    assert by["backup_rds_none"]["severity_hint"] == "HIGH" and by["backup_rds_none"]["endpoint"] == "nobackup"
    assert by["backup_rds_short_retention"]["endpoint"] == "short (3d)"
    assert by["backup_rds_single_az"]["endpoint"] == "nobackup"
    assert "replica" not in by["backup_rds_single_az"]["endpoint"]


def test_aws_backup_plan_gaps_and_stale_recovery(monkeypatch):
    now = time.time()
    _fake_aws(monkeypatch, [_db("prod")], plans=["p1"],
              plan_rules={"p1": [{"RuleName": "hourly", "Lifecycle": {"DeleteAfterDays": 2}}, {"RuleName": "keep"}]},
              resources=[{"ResourceArn": "arn:aws:rds:eu:1:db:prod", "LastBackupTime": now - 5 * 86400},
                         {"ResourceArn": "arn:aws:rds:eu:1:db:fresh", "LastBackupTime": now - 60}])
    findings, _ = backup_dr.scan_findings("bk-aws", "aws")
    assert _cats(findings) == ["backup_aws_short_lifecycle", "backup_aws_stale_recovery"]
    stale = next(f for f in findings if f["category"] == "backup_aws_stale_recovery")
    assert stale["endpoint"].startswith("db:prod") is False and "prod" in stale["endpoint"] and "fresh" not in stale["endpoint"]


def test_aws_no_plan_only_flagged_when_databases_exist(monkeypatch):
    _fake_aws(monkeypatch, [_db("prod")], plans=[])
    assert _cats(backup_dr.scan_findings("bk-aws", "aws")[0]) == ["backup_aws_no_plan"]
    _fake_aws(monkeypatch, [], plans=[])
    assert backup_dr.scan_findings("bk-aws", "aws")[0] == []


def test_aws_backup_api_denied_is_a_note(monkeypatch):
    _fake_aws(monkeypatch, [_db("prod")], backup_status=403)
    findings, summary = backup_dr.scan_findings("bk-aws", "aws")
    assert findings == [] and any("AWS Backup not readable" in n for n in summary["notes"])


def test_thresholds_are_configurable(monkeypatch):
    assert backup_dr.get_settings("bk-s") == {"min_retention_days": 7, "max_backup_age_hours": 48}
    assert backup_dr.set_settings("bk-s", min_retention_days=14, max_backup_age_hours=24) == {
        "min_retention_days": 14, "max_backup_age_hours": 24}
    _fake_aws(monkeypatch, [_db("prod", retention=10)])
    aws_scan.set_settings("bk-s", access_key_id="AKIA", secret_access_key="s", region="eu-central-1")
    findings, _ = backup_dr.scan_findings("bk-s", "aws")
    assert _cats(findings) == ["backup_aws_no_plan", "backup_rds_short_retention"]
    with pytest.raises(backup_dr.BackupDrError, match="between"):
        backup_dr.set_settings("bk-s", min_retention_days=0)
    with pytest.raises(backup_dr.BackupDrError, match="integer"):
        backup_dr.set_settings("bk-s", max_backup_age_hours="soon")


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


VAULTS = "/subscriptions/sub-1/providers/Microsoft.RecoveryServices/vaults"
VMS = "/subscriptions/sub-1/providers/Microsoft.Compute/virtualMachines"


def test_azure_vms_without_vault(monkeypatch):
    _fake_azure(monkeypatch, {VAULTS: {"value": []}, VMS: {"value": [{"name": "vm1"}, {"name": "vm2"}]}})
    findings, summary = backup_dr.scan_findings("bk-az", "azure")
    assert [(f["category"], f["severity_hint"]) for f in findings] == [("backup_azure_no_vault", "MEDIUM")] and summary["vaults"] == 0


def test_azure_no_vault_no_vms_is_clean(monkeypatch):
    _fake_azure(monkeypatch, {VAULTS: {"value": []}, VMS: {"value": []}})
    assert backup_dr.scan_findings("bk-az", "azure")[0] == []


def test_azure_vault_gaps(monkeypatch):
    v1, v2 = "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.RecoveryServices/vaults/risky", \
        "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.RecoveryServices/vaults/solid"
    _fake_azure(monkeypatch, {
        VAULTS: {"value": [{"name": "risky", "id": v1}, {"name": "solid", "id": v2}]},
        v1 + "/backupconfig": {"properties": {"softDeleteFeatureState": "Disabled"}},
        v1 + "/backupstorageconfig": {"properties": {"storageModelType": "LocallyRedundant"}},
        v2 + "/backupconfig": {"properties": {"softDeleteFeatureState": "AlwaysON"}},
        v2 + "/backupstorageconfig": {"properties": {"storageType": "GeoRedundant"}}})
    findings, _ = backup_dr.scan_findings("bk-az", "azure")
    by = {f["category"]: f for f in findings}
    assert set(by) == {"backup_azure_soft_delete_off", "backup_azure_local_redundancy"}
    assert by["backup_azure_soft_delete_off"]["endpoint"] == "risky" and by["backup_azure_local_redundancy"]["endpoint"] == "risky"


# ── GCP ──────────────────────────────────────────────────────────────────

def _fake_gcp(monkeypatch, instances):
    monkeypatch.setattr(gcp_scan, "_credentials", lambda uid: ({"client_email": "x"}, "proj"))
    monkeypatch.setattr(cloud_native_findings, "_scc_access_token", lambda sa: "tok")

    def call(method, host, path, token, body=None):
        assert (method, host, path) == ("GET", "sqladmin.googleapis.com", "/v1/projects/proj/instances")
        return {"items": instances}
    monkeypatch.setattr(cla, "_gcp_call", call)


def _sql(name, enabled=True, pitr=True, avail="REGIONAL", guard=True, typ="CLOUD_SQL_INSTANCE", binlog=False):
    return {"name": name, "instanceType": typ, "settings": {
        "backupConfiguration": {"enabled": enabled, "pointInTimeRecoveryEnabled": pitr, "binaryLogEnabled": binlog},
        "availabilityType": avail, "deletionProtectionEnabled": guard}}


def test_gcp_gaps(monkeypatch):
    _fake_gcp(monkeypatch, [_sql("nobackup", enabled=False, pitr=False, avail="ZONAL", guard=False),
                            _sql("daily-only", pitr=False),
                            _sql("mysql-binlog", pitr=False, binlog=True),
                            _sql("replica", enabled=False, typ="READ_REPLICA_INSTANCE"),
                            _sql("good")])
    findings, summary = backup_dr.scan_findings("bk-gcp", "gcp")
    by = {f["category"]: f for f in findings}
    assert set(by) == {"backup_gcp_sql_none", "backup_gcp_sql_no_pitr", "backup_gcp_sql_single_zone", "backup_gcp_sql_no_delete_guard"}
    assert by["backup_gcp_sql_none"]["endpoint"] == "nobackup" and by["backup_gcp_sql_none"]["severity_hint"] == "HIGH"
    assert by["backup_gcp_sql_no_pitr"]["endpoint"] == "daily-only"      # binlog counts as PITR; none-backup listed separately
    assert summary["sql_instances"] == 5 - 1


# ── mapping / route ──────────────────────────────────────────────────────

def test_unknown_provider():
    with pytest.raises(backup_dr.BackupDrError, match="unknown provider"):
        backup_dr.scan_findings("bk-x", "oracle")


@pytest.mark.parametrize("cat", ["backup_rds_none", "backup_rds_short_retention", "backup_rds_single_az",
                                 "backup_rds_no_delete_guard", "backup_aws_no_plan", "backup_aws_short_lifecycle",
                                 "backup_aws_stale_recovery", "backup_azure_no_vault", "backup_azure_soft_delete_off",
                                 "backup_azure_local_redundancy", "backup_gcp_sql_none", "backup_gcp_sql_no_pitr",
                                 "backup_gcp_sql_single_zone", "backup_gcp_sql_no_delete_guard"])
def test_categories_map_to_data_recovery_bucket(cat):
    assert compliance.map_finding_category(cat) == ("A05", "CIS-11", "CP-9", "A.8.13", "prefix_fallback")


def test_routes(client, monkeypatch):
    from tests.conftest import login
    login(client, "bk-route")
    assert client.get("/security/api/settings/backup-dr").get_json()["settings"] == {"min_retention_days": 7, "max_backup_age_hours": 48}
    assert client.post("/security/api/settings/backup-dr", json={"min_retention_days": 30}).status_code == 200
    assert client.post("/security/api/settings/backup-dr", json={"min_retention_days": 0}).status_code == 400
    aid = client.post("/security/api/assessments", json={"name": "Backups"}).get_json()["assessment"]["id"]
    coll = storage.Collection("bk-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    assert client.post(f"/security/api/assessments/{aid}/backup-dr/oracle/run", json={}).status_code == 400
    _fake_azure(monkeypatch, {VAULTS: {"value": []}, VMS: {"value": [{"name": "vm1"}]}})
    r = client.post(f"/security/api/assessments/{aid}/backup-dr/azure/run", json={})
    assert r.status_code == 200 and [f["category"] for f in r.get_json()["findings"]] == ["backup_azure_no_vault"]
