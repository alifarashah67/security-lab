# -*- coding: utf-8 -*-
"""tests/test_snapshot_exposure_audit.py — v39's snapshot / machine-image
public-exposure scan. AWS is faked at aws_scan._signed_get (EC2 + RDS Query
XML), Azure at azure_scan._signed_get, GCP at cloud_logging_audit._gcp_call
-- never a real call."""

import pytest

from orchestra_security import (aws_scan, azure_scan, cloud_logging_audit as cla, cloud_native_findings, compliance,
                                gcp_scan, snapshot_exposure_audit as sea, storage)

EC2 = "http://ec2.amazonaws.com/doc/2016-11-15/"
RDS = "http://rds.amazonaws.com/doc/2014-10-31/"


def test_settings_validation():
    assert sea.set_settings("sea-s", trusted_account_ids="111122223333, 444455556666")["trusted_account_ids"] == \
        ["111122223333", "444455556666"]
    with pytest.raises(sea.SnapshotExposureAuditError):
        sea.set_settings("sea-s", trusted_account_ids="12345")


def _x(ns, body):
    return f'<R xmlns="{ns}">{body}</R>'.encode()


def _snap(sid, extra=""):
    return (f"<item><snapshotId>{sid}</snapshotId><volumeSize>8</volumeSize><description>db backup</description>"
            f"<tagSet><item><key>Name</key><value>x</value></item></tagSet>{extra}</item>")


def _fake_aws(monkeypatch, *, public=(), own=(), snap_shares=None, images=(), image_shares=None, bpa=("unblocked", "unblocked"),
              dbs=None, seen=None):
    aws_scan.set_settings("sea-aws", access_key_id="AKIA", secret_access_key="s", region="eu-central-1")
    snap_shares, image_shares, dbs = snap_shares or {}, image_shares or {}, dbs or {}

    def fake(**kw):
        q = kw["query_params"]
        if seen is not None:
            seen.append(q["Action"])
        a = q["Action"]
        if a == "DescribeSnapshots":
            ids = public if q.get("RestorableBy.1") == "all" else own
            return _x(EC2, f"<snapshotSet>{''.join(_snap(s) for s in ids)}</snapshotSet>")
        if a == "DescribeSnapshotAttribute":
            return _x(EC2, "<createVolumePermission>" + "".join(f"<item><userId>{u}</userId></item>"
                                                                for u in snap_shares.get(q["SnapshotId"], [])) + "</createVolumePermission>")
        if a == "DescribeImages":
            return _x(EC2, "<imagesSet>" + "".join(
                f"<item><imageId>{i}</imageId><name>golden-{i}</name><isPublic>{str(p).lower()}</isPublic>"
                f"<blockDeviceMapping><item><deviceName>/dev/xvda</deviceName></item></blockDeviceMapping></item>"
                for i, p in images) + "</imagesSet>")
        if a == "DescribeImageAttribute":
            return _x(EC2, "<launchPermission>" + "".join(f"<item><userId>{u}</userId></item>"
                                                         for u in image_shares.get(q["ImageId"], [])) + "</launchPermission>")
        if a == "GetSnapshotBlockPublicAccessState":
            return _x(EC2, f"<state>{bpa[0]}</state>")
        if a == "GetImageBlockPublicAccessState":
            if bpa[1] is None:
                raise aws_scan.AWSScanError("HTTP 400 InvalidAction")
            return _x(EC2, f"<imageBlockPublicAccessState>{bpa[1]}</imageBlockPublicAccessState>")
        if a == "DescribeDBSnapshots":
            assert kw["service"] == "rds" and q["Version"] == "2014-10-31" and q["SnapshotType"] == "manual"
            return _x(RDS, "<DescribeDBSnapshotsResult><DBSnapshots>" + "".join(
                f"<DBSnapshot><DBSnapshotIdentifier>{d}</DBSnapshotIdentifier></DBSnapshot>" for d in dbs)
                + "</DBSnapshots></DescribeDBSnapshotsResult>")
        if a == "DescribeDBSnapshotAttributes":
            vals = "".join(f"<AttributeValue>{v}</AttributeValue>" for v in dbs[q["DBSnapshotIdentifier"]])
            return _x(RDS, f"<DescribeDBSnapshotAttributesResult><DBSnapshotAttributesResult><DBSnapshotAttributes>"
                           f"<DBSnapshotAttribute><AttributeName>restore</AttributeName><AttributeValues>{vals}</AttributeValues>"
                           f"</DBSnapshotAttribute></DBSnapshotAttributes></DBSnapshotAttributesResult></DescribeDBSnapshotAttributesResult>")
        raise AssertionError(a)
    monkeypatch.setattr(aws_scan, "_signed_get", fake)


def test_aws_full(monkeypatch):
    sea.set_settings("sea-aws", trusted_account_ids="111122223333")
    _fake_aws(monkeypatch, public=["snap-pub"], own=["snap-pub", "snap-shared", "snap-trusted", "snap-private"],
              snap_shares={"snap-shared": ["999988887777"], "snap-trusted": ["111122223333"]},
              images=[("ami-pub", True), ("ami-shared", False), ("ami-priv", False)], image_shares={"ami-shared": ["999988887777"]},
              bpa=("block-new-sharing", "unblocked"),
              dbs={"db-pub": ["all"], "db-shared": ["999988887777", "111122223333"], "db-priv": []})
    f, s = sea.scan_findings("sea-aws", "aws")
    got = sorted((x["category"], x["affected_asset"], x["severity_hint"]) for x in f)
    assert got == [("snapshot_block_public_off", "aws-region:eu-central-1", "LOW"),
                   ("snapshot_image_public", "ami:ami-pub", "HIGH"),
                   ("snapshot_public", "ebs-snapshot:snap-pub", "CRITICAL"),
                   ("snapshot_public", "rds-snapshot:db-pub", "CRITICAL"),
                   ("snapshot_shared_untrusted", "ami:ami-shared", "LOW"),
                   ("snapshot_shared_untrusted", "ebs-snapshot:snap-shared", "MEDIUM"),
                   ("snapshot_shared_untrusted", "rds-snapshot:db-shared", "MEDIUM")]
    shared_db = next(x for x in f if x["affected_asset"] == "rds-snapshot:db-shared")
    assert "999988887777" in shared_db["deterministic_reasoning"] and "111122223333" not in shared_db["deterministic_reasoning"]
    assert s["ebs_snapshots"] == 4 and s["amis"] == 3 and s["rds_manual_snapshots"] == 3


def test_aws_bpa_unsupported_is_a_note_not_a_failure(monkeypatch):
    seen = []
    _fake_aws(monkeypatch, bpa=("block-all-sharing", None), seen=seen)
    f, s = sea.scan_findings("sea-aws", "aws")
    assert f == [] and any("GetImageBlockPublicAccessState" in n for n in s["notes"])
    assert "DescribeSnapshotAttribute" not in seen  # no snapshots -> no per-snapshot calls


def test_aws_cross_account_check_capped(monkeypatch):
    seen = []
    monkeypatch.setattr(sea, "MAX_ITEMS", 3)
    _fake_aws(monkeypatch, own=[f"snap-{i}" for i in range(5)], bpa=("block-all-sharing", "block-new-sharing"), seen=seen)
    _, s = sea.scan_findings("sea-aws", "aws")
    assert seen.count("DescribeSnapshotAttribute") == 3 and "first 3" in s["notes"][0]


def test_azure(monkeypatch):
    monkeypatch.setattr(azure_scan, "_credentials", lambda u: ("t", "c", "s", "sub-1"))
    monkeypatch.setattr(azure_scan, "_get_access_token", lambda *a: "tok")

    def fake(path, token):
        if "/snapshots?" in path:
            return {"value": [{"name": "open", "id": "/s/open", "properties": {"networkAccessPolicy": "AllowAll"}},
                              {"name": "closed", "id": "/s/closed", "properties": {"networkAccessPolicy": "DenyAll"}},
                              {"name": "pna-off", "id": "/s/p", "properties": {"networkAccessPolicy": "AllowAll",
                                                                               "publicNetworkAccess": "Disabled"}}]}
        return {"value": [{"name": "community", "id": "/g/c", "properties": {"sharingProfile": {"permissions": "Community"}}},
                          {"name": "private", "id": "/g/p", "properties": {"sharingProfile": {"permissions": "Private"}}}]}
    monkeypatch.setattr(azure_scan, "_signed_get", fake)
    f, s = sea.scan_findings("sea-az", "azure")
    assert sorted((x["category"], x["affected_asset"]) for x in f) == [
        ("snapshot_download_unrestricted", "azure-snapshot:open"), ("snapshot_image_public", "azure-gallery:community")]
    assert s == {"provider": "azure", "snapshots": 3, "galleries": 2}


def test_gcp(monkeypatch):
    monkeypatch.setattr(gcp_scan, "_credentials", lambda u: ({"client_email": "x"}, "proj"))
    monkeypatch.setattr(cloud_native_findings, "_scc_access_token", lambda sa: "tok")
    pols = {"images/pub-img": ["allAuthenticatedUsers"], "snapshots/pub-snap": ["allUsers", "user:a@corp.com"]}

    def fake(method, host, path, token, body=None):
        assert method == "GET" and host == "compute.googleapis.com"
        if path.endswith("?maxResults=500"):
            kind = path.split("/global/")[1].split("?")[0]
            names = {"images": ["pub-img", "priv-img"], "snapshots": ["pub-snap"]}[kind]
            return {"items": [{"name": n, "selfLink": f"https://x/{n}"} for n in names]}
        key = "/".join(path.split("/global/")[1].split("/")[:2])
        return {"bindings": [{"role": "roles/compute.imageUser", "members": pols.get(key, ["user:a@corp.com"])}]}
    monkeypatch.setattr(cla, "_gcp_call", fake)
    f, s = sea.scan_findings("sea-gcp", "gcp")
    assert sorted((x["category"], x["affected_asset"], x["severity_hint"]) for x in f) == [
        ("snapshot_image_public", "gcp-image:pub-img", "HIGH"), ("snapshot_public", "gcp-snapshot:pub-snap", "CRITICAL")]
    assert s["images"] == 2 and s["snapshots"] == 1


@pytest.mark.parametrize("cat", ["snapshot_public", "snapshot_image_public", "snapshot_shared_untrusted",
                                 "snapshot_block_public_off", "snapshot_download_unrestricted"])
def test_categories_map(cat):
    assert compliance.map_finding_category(cat) == ("A01", "CIS-3", "AC-3", "A.8.3", "prefix_fallback")


def test_route(client, monkeypatch):
    from tests.conftest import login
    login(client, "sea-route")
    assert client.post("/security/api/settings/snapshot-exposure", json={"trusted_account_ids": "abc"}).status_code == 400
    aid = client.post("/security/api/assessments", json={"name": "Snap"}).get_json()["assessment"]["id"]
    coll = storage.Collection("sea-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    assert client.post(f"/security/api/assessments/{aid}/snapshot-exposure/oracle/run", json={}).status_code == 400
    assert client.post(f"/security/api/assessments/{aid}/snapshot-exposure/aws/run", json={}).status_code == 400  # no creds
    monkeypatch.setattr(azure_scan, "_credentials", lambda u: ("t", "c", "s", "sub-1"))
    monkeypatch.setattr(azure_scan, "_get_access_token", lambda *a: "tok")
    monkeypatch.setattr(azure_scan, "_signed_get", lambda p, t: {"value": [{"name": "o", "properties": {}}]} if "snapshots" in p else {"value": []})
    r = client.post(f"/security/api/assessments/{aid}/snapshot-exposure/azure/run", json={})
    assert r.status_code == 200 and [f["category"] for f in r.get_json()["findings"]] == ["snapshot_download_unrestricted"]
