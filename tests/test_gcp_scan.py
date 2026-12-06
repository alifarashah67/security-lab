# -*- coding: utf-8 -*-
"""tests/test_gcp_scan.py — v23's live read-only GCP account scanning
(orchestra_security/gcp_scan.py): settings, the self-signed JWT ->
OAuth2 token exchange, Cloud Storage bucket IAM checks, Compute Engine
firewall rule checks. Same convention as test_aws_scan.py: every
outbound call is monkeypatched via a FakeConn, never a real network
call. Requires `cryptography` to be installed in the TEST environment
to generate a throwaway RSA key pair for the fixture service account --
gcp_scan.py itself degrades gracefully (raises GCPScanError) when
`cryptography` is absent, which is exercised separately below by
forcing HAVE_CRYPTOGRAPHY False."""

import base64
import json

import pytest

from orchestra_security import gcp_scan, storage

cryptography = pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def _fake_service_account_json():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return json.dumps({
        "type": "service_account",
        "project_id": "my-gcp-project",
        "private_key": pem,
        "client_email": "seclab@my-gcp-project.iam.gserviceaccount.com",
        "token_uri": "https://oauth2.googleapis.com/token",
    })


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn_router(responses_by_host_and_path_prefix):
    """responses_by_host_and_path_prefix: {host: (status, body)} --
    every request to a given host gets that host's fixed response,
    matching the single-call-per-host shape every test below needs
    (token exchange always goes to oauth2.googleapis.com, storage
    calls to storage.googleapis.com, compute calls to
    compute.googleapis.com)."""
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            pass

        def getresponse(self):
            status, body = responses_by_host_and_path_prefix[self._host]
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


_TOKEN_RESPONSE = (200, {"access_token": "fake-access-token", "expires_in": 3600, "token_type": "Bearer"})

_LIST_BUCKETS_RESPONSE = (200, {"items": [{"name": "public-bucket"}, {"name": "private-bucket"}]})

_PUBLIC_IAM_RESPONSE = (200, {"bindings": [
    {"role": "roles/storage.objectViewer", "members": ["allUsers", "user:someone@example.com"]},
]})

_PRIVATE_IAM_RESPONSE = (200, {"bindings": [
    {"role": "roles/storage.admin", "members": ["user:someone@example.com"]},
]})

_FIREWALLS_RESPONSE = (200, {"items": [
    {"name": "allow-ssh", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
    {"name": "allow-https", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}]},
    {"name": "allow-internal", "sourceRanges": ["10.0.0.0/8"], "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}]},
    {"name": "disabled-rule", "disabled": True, "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
]})


# ── settings ──────────────────────────────────────────────────────────

def test_default_settings():
    s = gcp_scan.get_settings("gcp-user1")
    assert s == {"project_id": "", "client_email": "", "configured": False}


def test_set_settings_stores_project_and_parses_sa_json():
    sa_json = _fake_service_account_json()
    gcp_scan.set_settings("gcp-user2", project_id="my-gcp-project", service_account_json_text=sa_json)
    s = gcp_scan.get_settings("gcp-user2")
    assert s["project_id"] == "my-gcp-project"
    assert s["client_email"] == "seclab@my-gcp-project.iam.gserviceaccount.com"
    assert s["configured"] is True


def test_settings_never_echo_private_key_back():
    sa_json = _fake_service_account_json()
    gcp_scan.set_settings("gcp-user3", project_id="p", service_account_json_text=sa_json)
    s = gcp_scan.get_settings("gcp-user3")
    assert "PRIVATE KEY" not in json.dumps(s)
    assert "private_key" not in s


def test_set_settings_rejects_invalid_json():
    with pytest.raises(gcp_scan.GCPScanError, match="not valid JSON"):
        gcp_scan.set_settings("gcp-user4", service_account_json_text="not json")


def test_set_settings_rejects_missing_required_field():
    with pytest.raises(gcp_scan.GCPScanError, match="missing required field"):
        gcp_scan.set_settings("gcp-user5", service_account_json_text=json.dumps({"client_email": "x"}))


def test_scan_requires_credentials():
    with pytest.raises(gcp_scan.GCPScanError):
        gcp_scan.list_buckets("gcp-user6")


def test_scan_requires_project_id():
    gcp_scan.set_settings("gcp-user7", service_account_json_text=_fake_service_account_json())
    with pytest.raises(gcp_scan.GCPScanError, match="project_id"):
        gcp_scan.list_buckets("gcp-user7")


# ── JWT / token exchange ───────────────────────────────────────────────

def test_build_signed_jwt_has_three_parts():
    sa = json.loads(_fake_service_account_json())
    jwt = gcp_scan._build_signed_jwt(sa)
    assert len(jwt.split(".")) == 3


def test_build_signed_jwt_header_and_claims_decode():
    sa = json.loads(_fake_service_account_json())
    jwt = gcp_scan._build_signed_jwt(sa)
    header_b64, claims_b64, _sig = jwt.split(".")

    def _pad_decode(s):
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

    header = json.loads(_pad_decode(header_b64))
    claims = json.loads(_pad_decode(claims_b64))
    assert header == {"alg": "RS256", "typ": "JWT"}
    assert claims["iss"] == sa["client_email"]
    assert claims["aud"] == sa["token_uri"]


def test_build_signed_jwt_raises_without_cryptography(monkeypatch):
    monkeypatch.setattr(gcp_scan, "HAVE_CRYPTOGRAPHY", False)
    sa = json.loads(_fake_service_account_json())
    with pytest.raises(gcp_scan.GCPScanError, match="cryptography"):
        gcp_scan._build_signed_jwt(sa)


def test_get_access_token_success(monkeypatch):
    sa = json.loads(_fake_service_account_json())
    FakeConn = _fake_conn_router({"oauth2.googleapis.com": _TOKEN_RESPONSE})
    monkeypatch.setattr(gcp_scan.http.client, "HTTPSConnection", FakeConn)
    token = gcp_scan._get_access_token(sa)
    assert token == "fake-access-token"


def test_get_access_token_raises_on_error_status(monkeypatch):
    sa = json.loads(_fake_service_account_json())
    FakeConn = _fake_conn_router({"oauth2.googleapis.com": (401, {"error": "invalid_grant"})})
    monkeypatch.setattr(gcp_scan.http.client, "HTTPSConnection", FakeConn)
    with pytest.raises(gcp_scan.GCPScanError):
        gcp_scan._get_access_token(sa)


# ── Cloud Storage ─────────────────────────────────────────────────────

def test_list_buckets(monkeypatch):
    gcp_scan.set_settings("gcp-user8", project_id="my-gcp-project", service_account_json_text=_fake_service_account_json())
    FakeConn = _fake_conn_router({
        "oauth2.googleapis.com": _TOKEN_RESPONSE,
        "storage.googleapis.com": _LIST_BUCKETS_RESPONSE,
    })
    monkeypatch.setattr(gcp_scan.http.client, "HTTPSConnection", FakeConn)
    buckets = gcp_scan.list_buckets("gcp-user8")
    assert buckets == ["public-bucket", "private-bucket"]


def test_get_bucket_public_bindings_flags_allusers(monkeypatch):
    gcp_scan.set_settings("gcp-user9", project_id="p", service_account_json_text=_fake_service_account_json())
    FakeConn = _fake_conn_router({
        "oauth2.googleapis.com": _TOKEN_RESPONSE,
        "storage.googleapis.com": _PUBLIC_IAM_RESPONSE,
    })
    monkeypatch.setattr(gcp_scan.http.client, "HTTPSConnection", FakeConn)
    bindings = gcp_scan.get_bucket_public_bindings("gcp-user9", "public-bucket")
    assert len(bindings) == 1
    assert bindings[0]["member"] == "allUsers (fully public)"
    assert bindings[0]["role"] == "roles/storage.objectViewer"


def test_get_bucket_public_bindings_ignores_specific_members(monkeypatch):
    gcp_scan.set_settings("gcp-user10", project_id="p", service_account_json_text=_fake_service_account_json())
    FakeConn = _fake_conn_router({
        "oauth2.googleapis.com": _TOKEN_RESPONSE,
        "storage.googleapis.com": _PRIVATE_IAM_RESPONSE,
    })
    monkeypatch.setattr(gcp_scan.http.client, "HTTPSConnection", FakeConn)
    bindings = gcp_scan.get_bucket_public_bindings("gcp-user10", "private-bucket")
    assert bindings == []


# ── Compute Engine firewall rules ─────────────────────────────────────

def test_list_firewall_rules_filters_non_internet_and_disabled(monkeypatch):
    gcp_scan.set_settings("gcp-user11", project_id="p", service_account_json_text=_fake_service_account_json())
    FakeConn = _fake_conn_router({
        "oauth2.googleapis.com": _TOKEN_RESPONSE,
        "compute.googleapis.com": _FIREWALLS_RESPONSE,
    })
    monkeypatch.setattr(gcp_scan.http.client, "HTTPSConnection", FakeConn)
    rules = gcp_scan.list_firewall_rules("gcp-user11")
    names = {r["name"] for r in rules}
    assert names == {"allow-ssh", "allow-https"}  # allow-internal has no 0.0.0.0/0; disabled-rule is skipped


def test_rule_is_sensitive():
    assert gcp_scan._rule_is_sensitive([{"protocol": "tcp", "ports": ["22"]}]) is True
    assert gcp_scan._rule_is_sensitive([{"protocol": "tcp", "ports": ["443"]}]) is False
    assert gcp_scan._rule_is_sensitive([{"protocol": "tcp", "ports": ["all"]}]) is True
    assert gcp_scan._rule_is_sensitive([{"protocol": "tcp", "ports": ["20-25"]}]) is True


# ── (v30) EGRESS firewall rules ─────────────────────────────────────

_FIREWALLS_WITH_EGRESS_RESPONSE = (200, {"items": [
    {"name": "allow-ssh", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
    {"name": "default-allow-egress", "direction": "EGRESS", "destinationRanges": ["0.0.0.0/0"],
     "allowed": [{"IPProtocol": "all", "ports": ["all"]}]},
    {"name": "egress-internal-only", "direction": "EGRESS", "destinationRanges": ["10.0.0.0/8"],
     "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}]},
]})


def test_list_firewall_rules_includes_egress_open_to_internet(monkeypatch):
    gcp_scan.set_settings("gcp-user13", project_id="p", service_account_json_text=_fake_service_account_json())
    FakeConn = _fake_conn_router({
        "oauth2.googleapis.com": _TOKEN_RESPONSE,
        "compute.googleapis.com": _FIREWALLS_WITH_EGRESS_RESPONSE,
    })
    monkeypatch.setattr(gcp_scan.http.client, "HTTPSConnection", FakeConn)
    rules = gcp_scan.list_firewall_rules("gcp-user13")
    names = {r["name"] for r in rules}
    assert names == {"allow-ssh", "default-allow-egress"}  # egress-internal-only has no 0.0.0.0/0 destination


def test_scan_findings_flags_egress_as_medium(monkeypatch):
    gcp_scan.set_settings("gcp-user14", project_id="my-gcp-project", service_account_json_text=_fake_service_account_json())

    class Router:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, *a, **k):
            pass

        def getresponse(self):
            if self._host == "oauth2.googleapis.com":
                return _FakeResp(*_TOKEN_RESPONSE)
            if self._host == "storage.googleapis.com":
                return _FakeResp(200, {"items": []})
            if self._host == "compute.googleapis.com":
                return _FakeResp(*_FIREWALLS_WITH_EGRESS_RESPONSE)
            raise AssertionError(f"unexpected host {self._host}")

        def close(self):
            pass

    monkeypatch.setattr(gcp_scan.http.client, "HTTPSConnection", Router)
    raw = gcp_scan.scan_findings("gcp-user14")
    egress_findings = [r for r in raw if r["category"] == "gcp_firewall_open_egress_to_internet"]
    assert len(egress_findings) == 1
    assert egress_findings[0]["severity_hint"] == "MEDIUM"
    assert egress_findings[0]["affected_asset"] == "default-allow-egress"


# ── scan_findings() (multi-host routing) ──────────────────────────────

def test_scan_findings_combines_storage_and_firewall_findings(monkeypatch):
    gcp_scan.set_settings("gcp-user12", project_id="my-gcp-project", service_account_json_text=_fake_service_account_json())

    class Router:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, *a, **k):
            pass

        def getresponse(self):
            if self._host == "oauth2.googleapis.com":
                return _FakeResp(*_TOKEN_RESPONSE)
            if self._host == "storage.googleapis.com":
                # first call (bucket list) needs items; subsequent IAM calls keyed by nothing else --
                # use a shared counter-free approach: return list response once ambiguous, so instead
                # route by call order via a mutable closure list
                return _FakeResp(*Router._storage_responses.pop(0))
            if self._host == "compute.googleapis.com":
                return _FakeResp(*_FIREWALLS_RESPONSE)
            raise AssertionError(f"unexpected host {self._host}")

        def close(self):
            pass

    Router._storage_responses = [_LIST_BUCKETS_RESPONSE, _PUBLIC_IAM_RESPONSE, _PRIVATE_IAM_RESPONSE]
    monkeypatch.setattr(gcp_scan.http.client, "HTTPSConnection", Router)

    raw = gcp_scan.scan_findings("gcp-user12")
    categories = {r["category"] for r in raw}
    assert categories == {"gcp_storage_public_iam", "gcp_firewall_open_to_internet"}
    storage_findings = [r for r in raw if r["category"] == "gcp_storage_public_iam"]
    assert len(storage_findings) == 1
    assert storage_findings[0]["affected_asset"] == "public-bucket"
    fw_findings = [r for r in raw if r["category"] == "gcp_firewall_open_to_internet"]
    assert len(fw_findings) == 1  # only allow-ssh (port 22) is sensitive; allow-https (443) is
    # normal for a public web server and is not flagged, same "curated sensitive ports" reasoning
    # as aws_scan.py


# ── route-level tests ──────────────────────────────────────────────────

def test_settings_routes(client):
    from tests.conftest import login
    login(client, "gcp-route-user1")
    r = client.get("/security/api/settings/gcp-scan")
    assert r.status_code == 200
    assert r.get_json()["settings"]["project_id"] == ""

    r = client.post("/security/api/settings/gcp-scan",
                     json={"project_id": "proj-x", "service_account_json": _fake_service_account_json()})
    assert r.status_code == 200, r.get_data(as_text=True)
    settings = r.get_json()["settings"]
    assert settings["project_id"] == "proj-x"
    assert settings["configured"] is True


def test_run_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "gcp-route-user2")
    client.post("/security/api/settings/gcp-scan",
                json={"project_id": "my-gcp-project", "service_account_json": _fake_service_account_json()})

    r = client.post("/security/api/assessments", json={"name": "GCP Scan Route Test"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("gcp-route-user2", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)

    class Router:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, *a, **k):
            pass

        def getresponse(self):
            if self._host == "oauth2.googleapis.com":
                return _FakeResp(*_TOKEN_RESPONSE)
            if self._host == "storage.googleapis.com":
                return _FakeResp(*Router._storage_responses.pop(0))
            if self._host == "compute.googleapis.com":
                return _FakeResp(*_FIREWALLS_RESPONSE)
            raise AssertionError(f"unexpected host {self._host}")

        def close(self):
            pass

    Router._storage_responses = [_LIST_BUCKETS_RESPONSE, _PUBLIC_IAM_RESPONSE, _PRIVATE_IAM_RESPONSE]
    monkeypatch.setattr(gcp_scan.http.client, "HTTPSConnection", Router)

    r = client.post(f"/security/api/assessments/{aid}/gcp-scan/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    findings = r.get_json()["findings"]
    assert len(findings) == 2  # 1 public IAM binding + 1 sensitive open firewall rule (allow-ssh)
    assert all(f["evidence_ids"] for f in findings)


def test_run_route_fails_without_credentials(client):
    from tests.conftest import login
    login(client, "gcp-route-user3")
    r = client.post("/security/api/assessments", json={"name": "GCP Scan Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("gcp-route-user3", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)
    r = client.post(f"/security/api/assessments/{aid}/gcp-scan/run", json={})
    assert r.status_code == 400
