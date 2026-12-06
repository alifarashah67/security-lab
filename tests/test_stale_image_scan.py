# -*- coding: utf-8 -*-
"""tests/test_stale_image_scan.py — v29's live stale/EOL container
image scan across K8s/ECR (orchestra_security/stale_image_scan.py):
settings, EOL-tag matching, ':latest' tag flagging, K8s pod-image
extraction, and ECR age-based staleness. HTTP is always monkeypatched
via a FakeConn, never a real network call."""

import json
import time as real_time

import pytest

from orchestra_security import aws_scan, k8s_scan, stale_image_scan, storage


def _mark_evidence_ready(user_id, aid):
    coll = storage.Collection(user_id, "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn_factory(status, body):
    class FakeConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, body=None, headers=None):
            pass

        def getresponse(self):
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


def _set_k8s_creds(user_id):
    k8s_scan.set_settings(user_id, api_server="https://k8s.example.com:6443", bearer_token="tok")


def _set_aws_creds(user_id):
    aws_scan.set_settings(user_id, access_key_id="AKIAEXAMPLE", secret_access_key="shh", region="us-east-1")


# ── settings ─────────────────────────────────────────────────────────

def test_default_settings():
    assert stale_image_scan.get_settings("staleimg-user1") == {"staleness_days": 180}


def test_set_settings():
    assert stale_image_scan.set_settings("staleimg-user2", staleness_days=30) == {"staleness_days": 30}


def test_set_settings_rejects_bad_value():
    with pytest.raises(stale_image_scan.StaleImageScanError, match="at least 1"):
        stale_image_scan.set_settings("staleimg-user3", staleness_days=0)


# ── _eol_finding() / _latest_tag_finding() ──────────────────────────

def test_eol_finding_matches_curated_pattern():
    f = stale_image_scan._eol_finding("myapp:python:2.7-slim", "k8s", "ns/pod1")
    assert f is not None
    assert f["category"] == "k8s_eol_base_image"


def test_eol_finding_no_match_returns_none():
    assert stale_image_scan._eol_finding("myapp:python:3.12-slim", "k8s", "ns/pod1") is None


def test_latest_tag_flagged():
    f = stale_image_scan._latest_tag_finding("myapp:latest", "k8s", "ns/pod1")
    assert f is not None
    assert f["category"] == "k8s_unpinned_latest_tag"
    assert f["severity_hint"] == "LOW"


def test_pinned_tag_not_flagged():
    assert stale_image_scan._latest_tag_finding("myapp:v1.2.3", "k8s", "ns/pod1") is None


# ── K8s ──────────────────────────────────────────────────────────────

def test_k8s_scan_flags_eol_and_latest(monkeypatch):
    _set_k8s_creds("staleimg-user4")
    pods_doc = {"items": [{
        "metadata": {"namespace": "default", "name": "web-1"},
        "spec": {"containers": [
            {"image": "python:2.7-slim"},
            {"image": "nginx:latest"},
            {"image": "myapp:v1.0.0"},
        ]},
    }]}
    monkeypatch.setattr(k8s_scan.http.client, "HTTPSConnection", _fake_conn_factory(200, pods_doc))
    findings = stale_image_scan.scan_findings("staleimg-user4", "k8s")
    categories = [f["category"] for f in findings]
    assert "k8s_eol_base_image" in categories
    assert "k8s_unpinned_latest_tag" in categories
    assert len(findings) == 2  # myapp:v1.0.0 triggers neither check


def test_k8s_no_credentials_raises():
    with pytest.raises(k8s_scan.K8sScanError, match="missing Kubernetes settings"):
        stale_image_scan.scan_findings("staleimg-user5-nocreds", "k8s")


# ── ECR ──────────────────────────────────────────────────────────────

def _ecr_describe_repos(names):
    return {"repositories": [{"repositoryName": n} for n in names]}


def _ecr_describe_images(images):
    return {"imageDetails": images}


def test_ecr_scan_flags_stale_image(monkeypatch):
    _set_aws_creds("staleimg-user6")
    old_timestamp = real_time.time() - (200 * 86400)  # 200 days ago, past default 180-day threshold
    call_state = {"n": 0}

    class FakeConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, body=None, headers=None):
            self._body = body

        def getresponse(self):
            call_state["n"] += 1
            if call_state["n"] == 1:
                return _FakeResp(200, _ecr_describe_repos(["my-repo"]))
            return _FakeResp(200, _ecr_describe_images([
                {"imageTags": ["v1"], "imageDigest": "sha256:abc", "imagePushedAt": old_timestamp},
            ]))

        def close(self):
            pass

    monkeypatch.setattr(stale_image_scan.container_registry_scan.http.client, "HTTPSConnection", FakeConn)
    findings = stale_image_scan.scan_findings("staleimg-user6", "ecr")
    categories = [f["category"] for f in findings]
    assert "ecr_stale_image" in categories


def test_ecr_scan_no_finding_for_recent_image(monkeypatch):
    _set_aws_creds("staleimg-user7")
    call_state = {"n": 0}

    class FakeConn:
        def __init__(self, host, *a, **k):
            pass

        def request(self, method, path, body=None, headers=None):
            pass

        def getresponse(self):
            call_state["n"] += 1
            if call_state["n"] == 1:
                return _FakeResp(200, _ecr_describe_repos(["my-repo"]))
            return _FakeResp(200, _ecr_describe_images([
                {"imageTags": ["v2"], "imageDigest": "sha256:def", "imagePushedAt": real_time.time()},
            ]))

        def close(self):
            pass

    monkeypatch.setattr(stale_image_scan.container_registry_scan.http.client, "HTTPSConnection", FakeConn)
    findings = stale_image_scan.scan_findings("staleimg-user7", "ecr")
    assert findings == []


# ── dispatch ─────────────────────────────────────────────────────────

def test_unknown_provider_raises():
    with pytest.raises(stale_image_scan.StaleImageScanError, match="unknown provider"):
        stale_image_scan.scan_findings("staleimg-user-x", "dockerhub")


# ── route-level tests ───────────────────────────────────────────────────

def test_settings_route(client):
    from tests.conftest import login
    login(client, "staleimg-route-user1")
    r = client.get("/security/api/settings/stale-image-scan")
    assert r.status_code == 200
    assert r.get_json()["settings"]["staleness_days"] == 180


def test_run_route_bad_provider(client):
    from tests.conftest import login
    login(client, "staleimg-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Stale Image Route Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/stale-image-scan/dockerhub/run", json={})
    assert r.status_code == 400


def test_run_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "staleimg-route-user3")
    _set_k8s_creds("staleimg-route-user3")
    r = client.post("/security/api/assessments", json={"name": "Stale Image Route Findings Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("staleimg-route-user3", aid)
    pods_doc = {"items": [{
        "metadata": {"namespace": "default", "name": "web-1"},
        "spec": {"containers": [{"image": "python:2.7-slim"}]},
    }]}
    monkeypatch.setattr(k8s_scan.http.client, "HTTPSConnection", _fake_conn_factory(200, pods_doc))
    r = client.post(f"/security/api/assessments/{aid}/stale-image-scan/k8s/run", json={})
    assert r.status_code == 200
    findings = r.get_json()["findings"]
    assert len(findings) == 1
    assert findings[0]["category"] == "k8s_eol_base_image"
