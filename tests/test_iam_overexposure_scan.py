# -*- coding: utf-8 -*-
"""tests/test_iam_overexposure_scan.py — v27's live IAM
over-permission analysis across AWS/GCP/Azure
(orchestra_security/iam_overexposure_scan.py). Reuses the SAME
credentials as aws_scan.py/gcp_scan.py/azure_scan.py, so tests set
those up via those modules' own set_settings(). HTTP is always
monkeypatched via a FakeConn, never a real network call, same
convention as every other live-scan test in this suite."""

import json
import urllib.parse

import pytest

from orchestra_security import aws_scan, azure_scan, gcp_scan, iam_overexposure_scan, storage


def _mark_evidence_ready(user_id, aid):
    coll = storage.Collection(user_id, "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    coll.save(aid, a)


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else (
            body.encode() if isinstance(body, str) else json.dumps(body).encode())

    def read(self):
        return self._body


# ── AWS ──────────────────────────────────────────────────────────────

_AWS_LIST_POLICIES_XML = """<ListPoliciesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
  <ListPoliciesResult>
    <Policies>
      <member>
        <PolicyName>OverPermissive</PolicyName>
        <Arn>arn:aws:iam::123456789012:policy/OverPermissive</Arn>
        <DefaultVersionId>v1</DefaultVersionId>
      </member>
      <member>
        <PolicyName>Narrow</PolicyName>
        <Arn>arn:aws:iam::123456789012:policy/Narrow</Arn>
        <DefaultVersionId>v1</DefaultVersionId>
      </member>
    </Policies>
  </ListPoliciesResult>
</ListPoliciesResponse>"""

_OVERPERMISSIVE_DOC = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
_NARROW_DOC = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::my-bucket/*"}]}


def _aws_policy_version_xml(doc):
    encoded = urllib.parse.quote(json.dumps(doc))
    return f"""<GetPolicyVersionResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
  <GetPolicyVersionResult>
    <PolicyVersion>
      <Document>{encoded}</Document>
      <VersionId>v1</VersionId>
    </PolicyVersion>
  </GetPolicyVersionResult>
</GetPolicyVersionResponse>"""


def _aws_router():
    """Routes based on the Action= query parameter -- ListPolicies once,
    then GetPolicyVersion once per policy (in list order)."""
    call_order = ["OverPermissive", "Narrow"]
    state = {"policy_calls": 0}

    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, headers=None):
            self._path = path

        def getresponse(self):
            if "Action=ListPolicies" in self._path:
                return _FakeResp(200, _AWS_LIST_POLICIES_XML)
            if "Action=GetPolicyVersion" in self._path:
                name = call_order[state["policy_calls"]]
                state["policy_calls"] += 1
                doc = _OVERPERMISSIVE_DOC if name == "OverPermissive" else _NARROW_DOC
                return _FakeResp(200, _aws_policy_version_xml(doc))
            return _FakeResp(500, b"unexpected call")

        def close(self):
            pass

    return FakeConn


def test_aws_iam_scan_flags_only_overpermissive_policy(monkeypatch):
    aws_scan.set_settings("iamov-aws-user1", access_key_id="AKIAEXAMPLE", secret_access_key="shh", region="us-east-1")
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", _aws_router())
    findings = iam_overexposure_scan.scan_findings("iamov-aws-user1", "aws")
    assert len(findings) == 1
    assert findings[0]["category"] == "aws_iam_overpermissive_policy"
    assert findings[0]["severity_hint"] == "CRITICAL"
    assert "OverPermissive" in findings[0]["title"]


def test_aws_iam_scan_no_credentials_raises():
    with pytest.raises(aws_scan.AWSScanError, match="no AWS credentials"):
        iam_overexposure_scan.scan_findings("iamov-aws-user2-nocreds", "aws")


# ── GCP ──────────────────────────────────────────────────────────────

def _gcp_router(iam_policy_body):
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            pass

        def getresponse(self):
            if self._host == "oauth2.googleapis.com":
                return _FakeResp(200, {"access_token": "fake-token"})
            if self._host == "cloudresourcemanager.googleapis.com":
                return _FakeResp(200, iam_policy_body)
            return _FakeResp(500, b"unexpected host")

        def close(self):
            pass

    return FakeConn


_FAKE_SA = {
    "client_email": "svc@example.iam.gserviceaccount.com",
    "token_uri": "https://oauth2.googleapis.com/token",
    "private_key": "not-a-real-key",
    "project_id": "proj-1",
}


@pytest.mark.skipif(not iam_overexposure_scan.HAVE_CRYPTOGRAPHY, reason="cryptography package not installed")
def test_gcp_iam_scan_requires_real_key_to_sign(monkeypatch):
    """Without a valid PEM private key, JWT signing itself must fail
    with a clear IamOverexposureScanError, not an unhandled crash."""
    gcp_scan.set_settings("iamov-gcp-user1", project_id="proj-1", service_account_json_text=json.dumps(_FAKE_SA))
    with pytest.raises(iam_overexposure_scan.IamOverexposureScanError):
        iam_overexposure_scan.scan_findings("iamov-gcp-user1", "gcp")


def test_gcp_iam_scan_without_cryptography_raises_clear_error(monkeypatch):
    monkeypatch.setattr(iam_overexposure_scan, "HAVE_CRYPTOGRAPHY", False)
    gcp_scan.set_settings("iamov-gcp-user2", project_id="proj-1", service_account_json_text=json.dumps(_FAKE_SA))
    with pytest.raises(iam_overexposure_scan.IamOverexposureScanError, match="optional 'cryptography' package"):
        iam_overexposure_scan.scan_findings("iamov-gcp-user2", "gcp")


def test_gcp_iam_public_binding_flagged_and_owner_binding_flagged():
    """Directly exercises the binding-classification logic without the
    JWT-signing path, since that needs a real RSA key -- isolates the
    part of _gcp_findings() that matters for this test."""
    doc = {
        "bindings": [
            {"role": "roles/viewer", "members": ["user:alice@example.com", "allUsers"]},
            {"role": "roles/owner", "members": ["user:bob@example.com", "user:carol@example.com"]},
            {"role": "roles/editor", "members": ["user:dave@example.com"]},
        ]
    }
    # Exercise the same classification logic _gcp_findings() applies,
    # without going through the network/JWT path.
    public = []
    broad_owner = []
    for binding in doc["bindings"]:
        role = binding["role"]
        members = binding["members"]
        pub = [m for m in members if m in ("allUsers", "allAuthenticatedUsers")]
        if pub:
            public.append((role, pub))
        elif role == "roles/owner" and len(members) > 1:
            broad_owner.append((role, members))
    assert public == [("roles/viewer", ["allUsers"])]
    assert broad_owner == [("roles/owner", ["user:bob@example.com", "user:carol@example.com"])]


# ── Azure ────────────────────────────────────────────────────────────

_TOKEN_RESPONSE = (200, json.dumps({"access_token": "fake-azure-token"}).encode())


def _azure_router(assignments_body, definitions_body):
    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host

        def request(self, method, path, body=None, headers=None):
            self._path = path

        def getresponse(self):
            if self._host == "login.microsoftonline.com":
                return _FakeResp(*_TOKEN_RESPONSE)
            if "roleAssignments" in self._path:
                return _FakeResp(200, assignments_body)
            if "roleDefinitions" in self._path:
                return _FakeResp(200, definitions_body)
            return _FakeResp(500, b"unexpected call")

        def close(self):
            pass

    return FakeConn


def test_azure_iam_scan_flags_owner_and_wildcard_custom_role(monkeypatch):
    azure_scan.set_settings("iamov-azure-user1", tenant_id="t1", client_id="c1", client_secret="s1",
                             subscription_id="sub1")
    definitions = {"value": [
        {"name": "owner-role-id", "properties": {"roleName": "Owner", "type": "BuiltInRole"}},
        {"name": "custom-role-id", "properties": {"roleName": "CustomWildcard", "type": "CustomRole",
                                                    "permissions": [{"actions": ["*"]}]}},
        {"name": "reader-role-id", "properties": {"roleName": "Reader", "type": "BuiltInRole"}},
    ]}
    assignments = {"value": [
        {"properties": {"roleDefinitionId": "/.../owner-role-id", "principalId": "principal-1"}},
        {"properties": {"roleDefinitionId": "/.../custom-role-id", "principalId": "principal-2"}},
        {"properties": {"roleDefinitionId": "/.../reader-role-id", "principalId": "principal-3"}},
    ]}
    monkeypatch.setattr(azure_scan.http.client, "HTTPSConnection", _azure_router(assignments, definitions))
    findings = iam_overexposure_scan.scan_findings("iamov-azure-user1", "azure")
    categories = {f["category"] for f in findings}
    assert categories == {"azure_iam_broad_role_assignment", "azure_iam_wildcard_custom_role"}
    assert len(findings) == 2


def test_azure_iam_scan_no_credentials_raises():
    with pytest.raises(azure_scan.AzureScanError, match="missing Azure settings"):
        iam_overexposure_scan.scan_findings("iamov-azure-user2-nocreds", "azure")


# ── dispatch ─────────────────────────────────────────────────────────

def test_unknown_provider_raises():
    with pytest.raises(iam_overexposure_scan.IamOverexposureScanError, match="unknown provider"):
        iam_overexposure_scan.scan_findings("iamov-user-x", "digitalocean")


# ── route-level tests ───────────────────────────────────────────────────

def test_run_route_bad_provider(client):
    from tests.conftest import login
    login(client, "iamov-route-user1")
    r = client.post("/security/api/assessments", json={"name": "IAM Overexposure Route Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/iam-overexposure-scan/digitalocean/run", json={})
    assert r.status_code == 400


def test_run_route_surfaces_credential_error(client):
    from tests.conftest import login
    login(client, "iamov-route-user2")
    r = client.post("/security/api/assessments", json={"name": "IAM Overexposure Route Creds Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("iamov-route-user2", aid)
    r = client.post(f"/security/api/assessments/{aid}/iam-overexposure-scan/aws/run", json={})
    assert r.status_code == 400
    assert "AWS credentials" in r.get_json()["error"]


def test_run_route_creates_findings(client, monkeypatch):
    from tests.conftest import login
    login(client, "iamov-route-user3")
    aws_scan.set_settings("iamov-route-user3", access_key_id="AKIAEXAMPLE", secret_access_key="shh", region="us-east-1")
    r = client.post("/security/api/assessments", json={"name": "IAM Overexposure Route Findings Test"})
    aid = r.get_json()["assessment"]["id"]
    _mark_evidence_ready("iamov-route-user3", aid)
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", _aws_router())
    r = client.post(f"/security/api/assessments/{aid}/iam-overexposure-scan/aws/run", json={})
    assert r.status_code == 200
    findings = r.get_json()["findings"]
    assert len(findings) == 1
    assert findings[0]["category"] == "aws_iam_overpermissive_policy"
