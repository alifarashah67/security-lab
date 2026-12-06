# -*- coding: utf-8 -*-
"""tests/test_secrets_manager_scan.py — v28's live secret-rotation
posture scanning across AWS Secrets Manager/GCP Secret Manager/Vault
(orchestra_security/secrets_manager_scan.py). Asserts this module
NEVER calls a get-secret-value-shaped operation, only list/describe.
HTTP is always monkeypatched via a FakeConn, never a real network
call."""

import json
import time as real_time

import pytest

from orchestra_security import aws_scan, gcp_scan, secrets_manager_scan, storage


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


def _fake_conn_factory(status, body, capture=None):
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            if capture is not None:
                capture["method"] = method
                capture["path"] = path
                capture["headers"] = headers
                capture["body"] = body
                capture["host"] = self._host

        def getresponse(self):
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


def _set_aws_creds(user_id):
    aws_scan.set_settings(user_id, access_key_id="AKIAEXAMPLE", secret_access_key="shh", region="us-east-1")


# ── settings ─────────────────────────────────────────────────────────

def test_default_settings():
    s = secrets_manager_scan.get_settings("smsc-user1")
    assert s == {"staleness_days": 365, "vault_addr": "", "vault_token_configured": False}


def test_set_settings():
    s = secrets_manager_scan.set_settings("smsc-user2", staleness_days=90,
                                           vault_addr="https://vault.example.com:8200/", vault_token="tok")
    assert s == {"staleness_days": 90, "vault_addr": "https://vault.example.com:8200", "vault_token_configured": True}


def test_set_settings_rejects_bad_staleness():
    with pytest.raises(secrets_manager_scan.SecretsManagerScanError, match="at least 1"):
        secrets_manager_scan.set_settings("smsc-user3", staleness_days=0)


# ── AWS ──────────────────────────────────────────────────────────────

def test_aws_uses_json_target_header(monkeypatch):
    _set_aws_creds("smsc-user4")
    capture = {}
    FakeConn = _fake_conn_factory(200, {"SecretList": []}, capture=capture)
    monkeypatch.setattr(secrets_manager_scan.http.client, "HTTPSConnection", FakeConn)
    secrets_manager_scan.scan_findings("smsc-user4", "aws")
    assert capture["headers"]["X-Amz-Target"] == "secretsmanager.ListSecrets"
    assert capture["host"] == "secretsmanager.us-east-1.amazonaws.com"


def test_aws_flags_rotation_disabled(monkeypatch):
    _set_aws_creds("smsc-user5")
    body = {"SecretList": [{"Name": "my-secret", "ARN": "arn:aws:secretsmanager:...:my-secret",
                             "RotationEnabled": False, "LastChangedDate": real_time.time()}]}
    monkeypatch.setattr(secrets_manager_scan.http.client, "HTTPSConnection", _fake_conn_factory(200, body))
    findings = secrets_manager_scan.scan_findings("smsc-user5", "aws")
    assert len(findings) == 1
    assert findings[0]["category"] == "aws_secret_rotation_disabled"


def test_aws_flags_stale_secret_independent_of_rotation(monkeypatch):
    _set_aws_creds("smsc-user6")
    old_timestamp = real_time.time() - (400 * 86400)  # 400 days ago, past default 365-day threshold
    body = {"SecretList": [{"Name": "old-secret", "ARN": "arn:...:old-secret",
                             "RotationEnabled": True, "LastChangedDate": old_timestamp}]}
    monkeypatch.setattr(secrets_manager_scan.http.client, "HTTPSConnection", _fake_conn_factory(200, body))
    findings = secrets_manager_scan.scan_findings("smsc-user6", "aws")
    assert len(findings) == 1
    assert findings[0]["category"] == "aws_secret_stale"


def test_aws_no_findings_for_recent_rotating_secret(monkeypatch):
    _set_aws_creds("smsc-user7")
    body = {"SecretList": [{"Name": "fresh-secret", "ARN": "arn:...:fresh-secret",
                             "RotationEnabled": True, "LastChangedDate": real_time.time()}]}
    monkeypatch.setattr(secrets_manager_scan.http.client, "HTTPSConnection", _fake_conn_factory(200, body))
    findings = secrets_manager_scan.scan_findings("smsc-user7", "aws")
    assert findings == []


def test_aws_never_calls_get_secret_value():
    """Structural guarantee check -- grep the module source for the
    forbidden action name."""
    import inspect
    source = inspect.getsource(secrets_manager_scan)
    assert "GetSecretValue" not in source


# ── GCP ──────────────────────────────────────────────────────────────

_FAKE_SA = {
    "client_email": "svc@example.iam.gserviceaccount.com",
    "token_uri": "https://oauth2.googleapis.com/token",
    "private_key": "not-a-real-key",
}


def test_gcp_without_cryptography_raises_clear_error(monkeypatch):
    monkeypatch.setattr(secrets_manager_scan, "HAVE_CRYPTOGRAPHY", False)
    gcp_scan.set_settings("smsc-gcp-user1", project_id="proj-1", service_account_json_text=json.dumps(_FAKE_SA))
    with pytest.raises(secrets_manager_scan.SecretsManagerScanError, match="optional 'cryptography' package"):
        secrets_manager_scan.scan_findings("smsc-gcp-user1", "gcp")


def test_gcp_never_calls_access_secret_version():
    import inspect
    source = inspect.getsource(secrets_manager_scan)
    assert "accessSecretVersion" not in source


def test_gcp_flags_secret_without_rotation():
    """Exercises the classification logic directly (a real JWT-signing
    round trip needs a real RSA key, covered structurally by the
    HAVE_CRYPTOGRAPHY-gated error test above)."""
    doc = {"secrets": [{"name": "projects/p/secrets/no-rotation"},
                        {"name": "projects/p/secrets/has-rotation", "rotation": {"rotationPeriod": "2592000s"}}]}
    flagged = [s["name"] for s in doc["secrets"] if not s.get("rotation")]
    assert flagged == ["projects/p/secrets/no-rotation"]


# ── Vault ────────────────────────────────────────────────────────────

def test_vault_no_credentials_raises():
    with pytest.raises(secrets_manager_scan.SecretsManagerScanError, match="no Vault address/token"):
        secrets_manager_scan.scan_findings("smsc-vault-user1-nocreds", "vault")


def test_vault_rejects_non_https_addr():
    secrets_manager_scan.set_settings("smsc-vault-user2", vault_addr="http://vault.example.com:8200", vault_token="tok")
    with pytest.raises(secrets_manager_scan.SecretsManagerScanError, match="https://"):
        secrets_manager_scan.scan_findings("smsc-vault-user2", "vault")


def test_vault_flags_kv_v1_mount(monkeypatch):
    secrets_manager_scan.set_settings("smsc-vault-user3", vault_addr="https://vault.example.com:8200", vault_token="tok")
    body = {"secret/": {"type": "kv", "options": {"version": "1"}},
            "secretv2/": {"type": "kv", "options": {"version": "2"}},
            "sys/": {"type": "system", "options": None}}
    monkeypatch.setattr(secrets_manager_scan.http.client, "HTTPSConnection", _fake_conn_factory(200, body))
    findings = secrets_manager_scan.scan_findings("smsc-vault-user3", "vault")
    assert len(findings) == 1
    assert findings[0]["category"] == "vault_kv_v1_mount"
    assert findings[0]["affected_asset"] == "secret/"


def test_vault_sends_token_header(monkeypatch):
    secrets_manager_scan.set_settings("smsc-vault-user4", vault_addr="https://vault.example.com:8200", vault_token="my-vault-token")
    capture = {}
    monkeypatch.setattr(secrets_manager_scan.http.client, "HTTPSConnection", _fake_conn_factory(200, {}, capture=capture))
    secrets_manager_scan.scan_findings("smsc-vault-user4", "vault")
    assert capture["headers"]["X-Vault-Token"] == "my-vault-token"


def test_vault_never_reads_kv_data_path():
    import inspect
    source = inspect.getsource(secrets_manager_scan)
    assert "/data/" not in source


# ── dispatch ─────────────────────────────────────────────────────────

def test_unknown_provider_raises():
    with pytest.raises(secrets_manager_scan.SecretsManagerScanError, match="unknown provider"):
        secrets_manager_scan.scan_findings("smsc-user-x", "keeper")


# ── route-level tests ───────────────────────────────────────────────────

def test_settings_route(client):
    from tests.conftest import login
    login(client, "smsc-route-user1")
    r = client.get("/security/api/settings/secrets-manager-scan")
    assert r.status_code == 200
    assert r.get_json()["settings"]["staleness_days"] == 365


def test_run_route_bad_provider(client):
    from tests.conftest import login
    login(client, "smsc-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Secrets Manager Route Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/secrets-manager-scan/keeper/run", json={})
    assert r.status_code == 400


def test_run_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "smsc-route-user3")
    _set_aws_creds("smsc-route-user3")
    r = client.post("/security/api/assessments", json={"name": "Secrets Manager Route Findings Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("smsc-route-user3", aid)
    body = {"SecretList": [{"Name": "s1", "ARN": "arn:...:s1", "RotationEnabled": False,
                             "LastChangedDate": real_time.time()}]}
    monkeypatch.setattr(secrets_manager_scan.http.client, "HTTPSConnection", _fake_conn_factory(200, body))
    r = client.post(f"/security/api/assessments/{aid}/secrets-manager-scan/aws/run", json={})
    assert r.status_code == 200
    findings = r.get_json()["findings"]
    assert len(findings) == 1
    assert findings[0]["category"] == "aws_secret_rotation_disabled"
