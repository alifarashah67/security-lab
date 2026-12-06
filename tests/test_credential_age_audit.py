# -*- coding: utf-8 -*-
"""tests/test_credential_age_audit.py — v38's API key / credential
rotation-age audit. Every provider is faked (IAM XML at aws_scan._signed_get,
Graph at identity_provider_scan, GCP IAM at cloud_logging_audit._gcp_call,
GitHub at http.client) -- never a real call."""

import datetime
import json

import pytest

from orchestra_security import (aws_scan, cloud_logging_audit as cla, cloud_native_findings, compliance,
                                credential_age_audit as caa, gcp_scan, github_code_scanning,
                                identity_provider_scan as idp, storage)

IAM = "https://iam.amazonaws.com/doc/2010-05-08/"
NOW = datetime.datetime(2026, 10, 1, tzinfo=datetime.timezone.utc)


def _ago(days):
    return (NOW - datetime.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_settings_validation():
    assert caa.get_settings("caa-s") == {"max_age_days": 90}
    assert caa.set_settings("caa-s", max_age_days="180") == {"max_age_days": 180}
    for bad in ("x", 3, 1000):
        with pytest.raises(caa.CredentialAgeAuditError):
            caa.set_settings("caa-s", max_age_days=bad)


@pytest.mark.parametrize("ts,expect", [("2026-01-02T03:04:05Z", "2026-01-02 03:04:05+00:00"),
                                       ("2026-01-02T03:04:05.1234567Z", "2026-01-02 03:04:05+00:00"),
                                       ("2026-12-31 10:00:00 UTC", "2026-12-31 10:00:00+00:00"),
                                       ("2026-12-31 10:00:00 +0100", "2026-12-31 10:00:00+01:00"),
                                       ("garbage", "None"), ("", "None")])
def test_parse_timestamps(ts, expect):
    assert str(caa._parse(ts)) == expect


def test_aws_access_keys(monkeypatch):
    aws_scan.set_settings("caa-aws", access_key_id="AKIAOWNKEY000001", secret_access_key="s", region="eu-central-1")
    keys = {"alice": [("AKIAOWNKEY000001", "Active", 200), ("AKIAALICE0000002", "Inactive", 900)],
            "bob": [("AKIABOB000000003", "Active", 30)], "ci": [("AKIACI0000000004", "Active", 120)]}

    def fake_get(**kw):
        q = kw["query_params"]
        if q["Action"] == "ListUsers":
            body = "".join(f"<member><UserName>{u}</UserName></member>" for u in keys)
        else:
            body = "".join(f"<member><AccessKeyId>{k}</AccessKeyId><Status>{st}</Status><CreateDate>{_ago(d)}</CreateDate></member>"
                           for k, st, d in keys[q["UserName"]])
        return f'<R xmlns="{IAM}"><Result><L>{body}</L></Result></R>'.encode()
    monkeypatch.setattr(aws_scan, "_signed_get", fake_get)
    f, s = caa.scan_findings("caa-aws", "aws", now=NOW)
    got = {x["affected_asset"]: x for x in f}
    assert set(got) == {"iam-user:alice", "iam-user:ci"}
    assert got["iam-user:alice"]["severity_hint"] == "HIGH" and "Security Lab itself" in got["iam-user:alice"]["deterministic_reasoning"]
    assert got["iam-user:ci"]["severity_hint"] == "MEDIUM" and got["iam-user:ci"]["endpoint"] == "AKIA…0004"
    assert "AKIACI0000000004" not in json.dumps(f)  # full key ids never written into findings
    assert s == {"provider": "aws", "users": 3, "access_keys": 4}


def test_m365_secrets_and_certificates(monkeypatch):
    monkeypatch.setattr(idp, "_m365_credentials", lambda u: ("t", "c", "s"))
    monkeypatch.setattr(idp, "_m365_get_access_token", lambda *a: "tok")
    apps = [{"appId": "app-1", "displayName": "Payroll",
             "passwordCredentials": [{"displayName": "old", "startDateTime": _ago(400), "endDateTime": _ago(-300)},
                                     {"displayName": "fresh-long", "startDateTime": _ago(10), "endDateTime": _ago(-720)},
                                     {"hint": "abc", "startDateTime": _ago(500), "endDateTime": _ago(5)}],
             "keyCredentials": [{"displayName": "cert", "startDateTime": _ago(30), "endDateTime": _ago(-700)}]},
            {"appId": "app-2", "displayName": "Clean",
             "passwordCredentials": [{"displayName": "ok", "startDateTime": _ago(10), "endDateTime": _ago(-80)}]}]
    seen = []
    monkeypatch.setattr(idp, "_m365_get", lambda path, token: seen.append(path) or {"value": apps})
    f, s = caa.scan_findings("caa-m365", "m365", now=NOW)
    assert sorted(x["category"] for x in f) == ["keyage_expired_unremoved", "keyage_no_expiry", "keyage_rotation_overdue"]
    assert all("client secret" in x["title"] for x in f)
    assert any("fresh-long" in x["title"] and "730 day(s)" in x["title"] for x in f)  # long-lived certs are not flagged
    assert "passwordCredentials" in seen[0] and s == {"provider": "m365", "applications": 2, "credentials": 5}


def test_gcp_user_managed_keys(monkeypatch):
    monkeypatch.setattr(gcp_scan, "_credentials", lambda u: ({"private_key_id": "ownkey123456789"}, "proj"))
    monkeypatch.setattr(cloud_native_findings, "_scc_access_token", lambda sa: "tok")

    def fake(method, host, path, token, body=None):
        assert method == "GET" and host == "iam.googleapis.com"
        if path.endswith("/serviceAccounts?pageSize=100"):
            return {"accounts": [{"email": "a@proj.iam.gserviceaccount.com"}, {"email": "b@proj.iam.gserviceaccount.com"}]}
        assert "keyTypes=USER_MANAGED" in path
        if "/a@" in path:
            return {"keys": [{"name": "projects/proj/serviceAccounts/a/keys/ownkey123456789", "validAfterTime": _ago(100)},
                             {"name": "projects/proj/serviceAccounts/a/keys/disabledold", "validAfterTime": _ago(900), "disabled": True}]}
        return {"keys": [{"name": "projects/proj/serviceAccounts/b/keys/newkey", "validAfterTime": _ago(5)}]}
    monkeypatch.setattr(cla, "_gcp_call", fake)
    f, s = caa.scan_findings("caa-gcp", "gcp", now=NOW)
    assert [(x["affected_asset"], x["severity_hint"]) for x in f] == [("serviceaccount:a@proj.iam.gserviceaccount.com", "MEDIUM")]
    assert "Security Lab itself" in f[0]["deterministic_reasoning"]
    assert s["service_accounts"] == 2 and s["user_managed_keys"] == 3


class _GH:
    status, header = 200, None

    def __init__(self, *a, **k):
        pass

    def request(self, method, path, headers=None):
        assert method == "GET" and path == "/user" and headers["Authorization"] == "Bearer ghp_x"

    def getresponse(self):
        me = self

        class R:
            status = me.status
            def read(self):
                return b"{}"
            def getheader(self, name):
                assert name == "github-authentication-token-expiration"
                return me.header
        return R()

    def close(self):
        pass


@pytest.mark.parametrize("header,cats", [(None, ["keyage_no_expiry"]), ("2027-12-31 10:00:00 UTC", ["keyage_no_expiry"]),
                                         ("2026-11-15 10:00:00 UTC", [])])
def test_github_token_expiry(monkeypatch, header, cats):
    monkeypatch.setattr(github_code_scanning, "get_repo_and_token", lambda u: ("o/r", "ghp_x"))
    monkeypatch.setattr(_GH, "header", header)
    monkeypatch.setattr(caa.http.client, "HTTPSConnection", _GH)
    f, s = caa.scan_findings("caa-gh", "github", now=NOW)
    assert [x["category"] for x in f] == cats and "ghp_x" not in json.dumps([f, s])


def test_github_bad_token(monkeypatch):
    monkeypatch.setattr(github_code_scanning, "get_repo_and_token", lambda u: ("o/r", "ghp_x"))
    monkeypatch.setattr(_GH, "status", 401)
    monkeypatch.setattr(caa.http.client, "HTTPSConnection", _GH)
    with pytest.raises(caa.CredentialAgeAuditError, match="HTTP 401"):
        caa.scan_findings("caa-gh2", "github", now=NOW)


def test_stored_credentials_fingerprint_clock(monkeypatch):
    u = "caa-stored"
    aws_scan.set_settings(u, access_key_id="AKIAEXAMPLE00001", secret_access_key="supersecretvalue1", region="eu-central-1")
    storage.Collection(u, "cloudflare_scan_settings").save("cfg", {"api_token": "cf-token-abcdef", "zone": "x"})
    f, s = caa.scan_findings(u, "stored", now=NOW)
    assert f == [] and s["credentials_tracked"] >= 2
    state = json.dumps(storage.Collection(u, "settings").load(caa._STATE_KEY))
    assert "supersecretvalue1" not in state and "cf-token-abcdef" not in state  # only short fingerprints are kept
    later = NOW + datetime.timedelta(days=100)
    f, _ = caa.scan_findings(u, "stored", now=later)
    assert {x["endpoint"] for x in f} >= {"secret_access_key", "api_token"}
    assert all(x["category"] == "keyage_rotation_overdue" and "at least 100 day(s)" in x["title"] for x in f)
    storage.Collection(u, "cloudflare_scan_settings").save("cfg", {"api_token": "cf-token-ROTATED", "zone": "x"})
    f, _ = caa.scan_findings(u, "stored", now=later + datetime.timedelta(days=1))
    assert "api_token" not in {x["endpoint"] for x in f} and "secret_access_key" in {x["endpoint"] for x in f}


def test_unknown_provider():
    with pytest.raises(caa.CredentialAgeAuditError):
        caa.scan_findings("caa-x", "okta")


@pytest.mark.parametrize("cat", ["keyage_rotation_overdue", "keyage_no_expiry", "keyage_expired_unremoved"])
def test_categories_map_to_identification(cat):
    assert compliance.map_finding_category(cat) == ("A07", "CIS-16", "IA-2", "A.5.17", "prefix_fallback")


def test_route(client, monkeypatch):
    from tests.conftest import login
    login(client, "caa-route")
    assert client.post("/security/api/settings/credential-age", json={"max_age_days": 5}).status_code == 400
    r = client.post("/security/api/settings/credential-age", json={"max_age_days": 60})
    assert r.status_code == 200 and r.get_json()["settings"] == {"max_age_days": 60}
    aid = client.post("/security/api/assessments", json={"name": "Keys"}).get_json()["assessment"]["id"]
    coll = storage.Collection("caa-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    assert client.post(f"/security/api/assessments/{aid}/credential-age/okta/run", json={}).status_code == 400
    assert client.post(f"/security/api/assessments/{aid}/credential-age/aws/run", json={}).status_code == 400  # no creds
    r = client.post(f"/security/api/assessments/{aid}/credential-age/stored/run", json={})
    assert r.status_code == 200 and r.get_json()["findings"] == []
