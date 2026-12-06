# -*- coding: utf-8 -*-
"""tests/test_container_registry_scan.py — v25's live container
registry vulnerability scanning (orchestra_security/container_registry_scan.py):
ECR's JSON-protocol SigV4 POST calls and GCP Container Analysis's
bearer-token GET, reusing aws_scan/gcp_scan's stored credentials. Same
FakeConn-monkeypatching convention as test_aws_scan.py/etc -- never a
real network call."""

import json

import pytest

from orchestra_security import aws_scan, container_registry_scan as crs, gcp_scan, storage

_DESCRIBE_REPOS_RESPONSE = (200, {"repositories": [{"repositoryName": "my-app"}]})

_DESCRIBE_IMAGES_RESPONSE = (200, {"imageDetails": [
    {"imageDigest": "sha256:abc123", "imageTags": ["latest"],
     "imageScanStatus": {"status": "COMPLETE"}},
    {"imageDigest": "sha256:def456", "imageTags": ["old"],
     "imageScanStatus": {"status": "PENDING"}},  # not yet scanned -- must be skipped
]})

_SCAN_FINDINGS_RESPONSE = (200, {"imageScanFindings": {"findings": [
    {"name": "CVE-2024-1111", "severity": "HIGH", "description": "bad thing",
     "attributes": [{"key": "package_name", "value": "openssl"}, {"key": "package_version", "value": "1.0"}]},
    {"name": "CVE-2024-2222", "severity": "INFORMATIONAL", "description": "minor"},
]}})


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _ecr_router(monkeypatch):
    calls = []

    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            target = (headers or {}).get("X-Amz-Target", "")
            calls.append(target)
            self._target = target

        def getresponse(self):
            if "DescribeRepositories" in self._target:
                return _FakeResp(*_DESCRIBE_REPOS_RESPONSE)
            if "DescribeImages" in self._target:
                return _FakeResp(*_DESCRIBE_IMAGES_RESPONSE)
            if "DescribeImageScanFindings" in self._target:
                return _FakeResp(*_SCAN_FINDINGS_RESPONSE)
            raise AssertionError(f"unexpected target {self._target}")

        def close(self):
            pass

    monkeypatch.setattr(crs.http.client, "HTTPSConnection", FakeConn)
    return calls


def _configure_aws(user_id):
    aws_scan.set_settings(user_id, access_key_id="AKIA123", secret_access_key="shh", region="us-east-1")


def _configure_gcp(user_id):
    gcp_scan.set_settings(
        user_id, project_id="proj-1",
        service_account_json_text=json.dumps({
            "private_key": "unused", "client_email": "sa@proj-1.iam.gserviceaccount.com",
            "token_uri": "https://oauth2.googleapis.com/token",
        }),
    )


# ── ECR ──────────────────────────────────────────────────────────────

def test_list_ecr_repositories(monkeypatch):
    _configure_aws("creg-user1")
    _ecr_router(monkeypatch)
    repos = crs.list_ecr_repositories("creg-user1")
    assert repos == ["my-app"]


def test_ecr_findings_skips_incomplete_scans_and_maps_severity(monkeypatch):
    _configure_aws("creg-user2")
    _ecr_router(monkeypatch)
    findings = crs.scan_findings("creg-user2", "ecr")
    # only the COMPLETE image (latest) is queried; its 2 findings both appear
    assert len(findings) == 2
    high = next(f for f in findings if f["cve_id"] == "CVE-2024-1111")
    assert high["severity_hint"] == "HIGH"
    assert high["category"] == "container_ecr_vuln"
    assert high["affected_asset"] == "my-app:latest"
    info = next(f for f in findings if f["cve_id"] == "CVE-2024-2222")
    assert info["severity_hint"] == "INFO"


def test_ecr_requires_aws_credentials():
    with pytest.raises(aws_scan.AWSScanError):
        crs.list_ecr_repositories("creg-user3")


def test_ecr_signed_post_includes_correct_target_header(monkeypatch):
    _configure_aws("creg-user4")
    calls = _ecr_router(monkeypatch)
    crs.list_ecr_repositories("creg-user4")
    assert calls == ["AmazonEC2ContainerRegistry_V20150921.DescribeRepositories"]


# ── GCP Container Analysis ──────────────────────────────────────────────

def test_gcp_vulnerability_occurrences(monkeypatch):
    _configure_gcp("creg-user5")
    monkeypatch.setattr(crs, "_gcp_get_access_token", lambda sa, scope: "fake-token")

    occurrences_doc = {"occurrences": [
        {"resourceUri": "https://gcr.io/proj-1/my-app@sha256:xyz",
         "noteName": "projects/goog-vulnz/notes/CVE-2024-3333",
         "vulnerability": {"severity": "CRITICAL", "shortDescription": "bad",
                            "packageIssue": [{"affectedPackage": "libc",
                                              "affectedVersion": {"name": "2.31"}}]}},
    ]}

    class FakeConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, body=None, headers=None):
            pass

        def getresponse(self):
            return _FakeResp(200, occurrences_doc)

        def close(self):
            pass

    monkeypatch.setattr(crs.http.client, "HTTPSConnection", FakeConn)
    findings = crs.scan_findings("creg-user5", "gcr")
    assert len(findings) == 1
    f = findings[0]
    assert f["cve_id"] == "CVE-2024-3333"
    assert f["severity_hint"] == "CRITICAL"
    assert f["category"] == "container_gcr_vuln"
    assert "libc@2.31" in f["endpoint"]


def test_gcr_requires_gcp_credentials():
    with pytest.raises(gcp_scan.GCPScanError):
        crs.list_gcp_vulnerability_occurrences("creg-user6")


def test_scan_findings_rejects_unknown_provider():
    with pytest.raises(crs.ContainerRegistryScanError, match="unknown provider"):
        crs.scan_findings("creg-user7", "dockerhub")


# ── route-level tests ───────────────────────────────────────────────────

def test_run_route_ecr_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "creg-route-user1")
    _configure_aws("creg-route-user1")

    r = client.post("/security/api/assessments", json={"name": "Container Registry Route Test"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("creg-route-user1", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)

    _ecr_router(monkeypatch)

    r = client.post(f"/security/api/assessments/{aid}/container-registry/ecr/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    findings = r.get_json()["findings"]
    assert len(findings) == 2
    assert all(f["evidence_ids"] for f in findings)
    high_finding = next(f for f in findings if f["severity"] == "HIGH")
    assert high_finding["cve_id"] == "CVE-2024-1111"


def test_run_route_rejects_unknown_provider(client):
    from tests.conftest import login
    login(client, "creg-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Container Registry Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/container-registry/dockerhub/run", json={})
    assert r.status_code == 400


def test_run_route_fails_without_credentials(client):
    from tests.conftest import login
    login(client, "creg-route-user3")
    r = client.post("/security/api/assessments", json={"name": "Container Registry Route Test 3"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("creg-route-user3", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)
    r = client.post(f"/security/api/assessments/{aid}/container-registry/ecr/run", json={})
    assert r.status_code == 400
