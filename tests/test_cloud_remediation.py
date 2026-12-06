# -*- coding: utf-8 -*-
"""tests/test_cloud_remediation.py — v24's real automated cloud
remediation (orchestra_security/cloud_remediation.py): the two-person
approval gate is actually enforced (a single-approver attempt must NOT
allow the mutating call to fire), the curated action set boundaries,
and the actual (monkeypatched) mutating HTTP call shape for each of the
three providers. Same FakeConn-monkeypatching convention as
test_aws_scan.py/test_gcp_scan.py/test_azure_scan.py -- never a real
network call."""

import json

import pytest

from orchestra_security import (
    approvals as approvals_mod,
    aws_scan,
    azure_scan,
    cloud_remediation,
    findings as findings_mod,
    gcp_scan,
    storage,
)
from orchestra_security.models import ApprovalStatus as AS
from orchestra_security.models import FindingStatus as FS


class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._body


def _fake_conn_by_host(responses_by_host):
    """responses_by_host: host -> either a fixed (status, body), or a
    callable(method, path, body) -> (status, body) for hosts that need
    to distinguish GET vs PUT/PATCH or vary by path."""

    class FakeConn:
        def __init__(self, host, *a, **k):
            self._host = host
            self._method = None
            self._path = None
            self._body = None

        def request(self, method, path, body=None, headers=None):
            self._method = method
            self._path = path
            self._body = body

        def getresponse(self):
            entry = responses_by_host[self._host]
            if callable(entry):
                status, body = entry(self._method, self._path, self._body)
            else:
                status, body = entry
            return _FakeResp(status, body)

        def close(self):
            pass

    return FakeConn


# ── curated action set ──────────────────────────────────────────────────

def test_list_curated_actions_has_exactly_three():
    actions = cloud_remediation.list_curated_actions()
    assert set(actions) == {
        "aws_s3_make_bucket_private",
        "gcp_gcs_remove_public_iam_binding",
        "azure_storage_disable_public_access",
    }


def test_propose_rejects_non_curated_action_type():
    with pytest.raises(cloud_remediation.RemediationError, match="non-curated"):
        cloud_remediation.propose_remediation(
            "rem-user1", "assess-1", action_type="aws_delete_everything",
            target="some-bucket", requested_by="alice",
        )


def test_propose_rejects_blank_target():
    with pytest.raises(cloud_remediation.RemediationError, match="target is required"):
        cloud_remediation.propose_remediation(
            "rem-user2", "assess-1", action_type="aws_s3_make_bucket_private",
            target="   ", requested_by="alice",
        )


# ── the approval it creates is a real risk_level="high" one ────────────

def test_propose_creates_high_risk_approval_requiring_two_approvals():
    approval = cloud_remediation.propose_remediation(
        "rem-user3", "assess-1", action_type="aws_s3_make_bucket_private",
        target="my-bucket", requested_by="alice",
    )
    assert approval["risk_level"] == "high"
    assert approval["required_approvals"] == 2
    assert approval["status"] == AS.PENDING


# ── the two-person gate is ACTUALLY enforced before any mutating call ──

def test_execute_refuses_with_only_one_approval(monkeypatch):
    called = {"n": 0}

    def _boom(*a, **k):
        called["n"] += 1
        raise AssertionError("mutating dispatch must never be reached without full approval")

    monkeypatch.setattr(cloud_remediation, "_dispatch", _boom)

    approval = cloud_remediation.propose_remediation(
        "rem-user4", "assess-1", action_type="aws_s3_make_bucket_private",
        target="my-bucket", requested_by="alice",
    )
    approvals_mod.decide_approval("rem-user4", approval["id"], approve=True, decided_by="alice")

    with pytest.raises(ValueError, match="not in APPROVED status"):
        cloud_remediation.execute_remediation("rem-user4", "assess-1", approval["id"], actor_user_id="alice")
    assert called["n"] == 0


def test_execute_refuses_same_approver_twice(monkeypatch):
    monkeypatch.setattr(cloud_remediation, "_dispatch",
                         lambda *a, **k: (lambda: (_ for _ in ()).throw(AssertionError("unreachable")))())

    approval = cloud_remediation.propose_remediation(
        "rem-user5", "assess-1", action_type="aws_s3_make_bucket_private",
        target="my-bucket", requested_by="alice",
    )
    approvals_mod.decide_approval("rem-user5", approval["id"], approve=True, decided_by="alice")
    with pytest.raises(ValueError, match="two DIFFERENT people"):
        approvals_mod.decide_approval("rem-user5", approval["id"], approve=True, decided_by="alice")


def test_execute_succeeds_after_two_different_approvers(monkeypatch):
    monkeypatch.setattr(cloud_remediation, "_dispatch",
                         lambda user_id, action_type, target: ({"before": True}, {"after": False}))

    approval = cloud_remediation.propose_remediation(
        "rem-user6", "assess-1", action_type="aws_s3_make_bucket_private",
        target="my-bucket", requested_by="alice",
    )
    approvals_mod.decide_approval("rem-user6", approval["id"], approve=True, decided_by="alice")
    approvals_mod.decide_approval("rem-user6", approval["id"], approve=True, decided_by="bob")

    result = cloud_remediation.execute_remediation("rem-user6", "assess-1", approval["id"], actor_user_id="carol")
    assert result["record"]["before"] == {"before": True}
    assert result["record"]["after"] == {"after": False}
    assert result["record"]["approved_by"] == "alice, bob"
    assert result["evidence"].source_tool == "cloud_remediation:aws_s3_make_bucket_private"


def test_execute_cannot_replay_same_approval(monkeypatch):
    monkeypatch.setattr(cloud_remediation, "_dispatch",
                         lambda user_id, action_type, target: ({}, {}))

    approval = cloud_remediation.propose_remediation(
        "rem-user7", "assess-1", action_type="aws_s3_make_bucket_private",
        target="my-bucket", requested_by="alice",
    )
    approvals_mod.decide_approval("rem-user7", approval["id"], approve=True, decided_by="alice")
    approvals_mod.decide_approval("rem-user7", approval["id"], approve=True, decided_by="bob")
    cloud_remediation.execute_remediation("rem-user7", "assess-1", approval["id"], actor_user_id="carol")

    with pytest.raises(ValueError, match="not in APPROVED status"):
        cloud_remediation.execute_remediation("rem-user7", "assess-1", approval["id"], actor_user_id="carol")


def test_execute_rejects_approval_from_a_different_assessment():
    approval = cloud_remediation.propose_remediation(
        "rem-user8", "assess-1", action_type="aws_s3_make_bucket_private",
        target="my-bucket", requested_by="alice",
    )
    with pytest.raises(cloud_remediation.RemediationError, match="does not belong"):
        cloud_remediation.execute_remediation("rem-user8", "assess-OTHER", approval["id"], actor_user_id="carol")


# ── auto-transitions a VERIFIED finding to REMEDIATED, leaves others alone ──

def test_execute_transitions_verified_finding_to_remediated(monkeypatch):
    monkeypatch.setattr(cloud_remediation, "_dispatch", lambda user_id, action_type, target: ({}, {}))

    from orchestra_security import evidence as ev_mod
    seed_ev = ev_mod.store_raw("rem-user9", "assess-1", b"seed evidence", source_tool="aws_scan",
                                content_type="raw_stdout", summary="seed")
    f = findings_mod.create_finding(
        "rem-user9", "assess-1", title="Public bucket", category="aws_s3_public_acl", severity="HIGH",
        affected_asset="my-bucket", endpoint="s3://my-bucket", evidence_ids=[seed_ev.id],
        generated_by_tool="aws_scan", deterministic_reasoning="test",
    )
    f = findings_mod.review_finding("rem-user9", f["id"], new_status=FS.VERIFIED, actor="human",
                                     actor_user_id="reviewer1")

    approval = cloud_remediation.propose_remediation(
        "rem-user9", "assess-1", action_type="aws_s3_make_bucket_private",
        target="my-bucket", requested_by="alice", finding_id=f["id"],
    )
    approvals_mod.decide_approval("rem-user9", approval["id"], approve=True, decided_by="alice")
    approvals_mod.decide_approval("rem-user9", approval["id"], approve=True, decided_by="bob")
    result = cloud_remediation.execute_remediation("rem-user9", "assess-1", approval["id"], actor_user_id="carol")

    assert result["finding"]["status"] == FS.REMEDIATED
    stored = findings_mod.get_finding("rem-user9", f["id"])
    assert stored["status"] == FS.REMEDIATED
    assert result["evidence"].id in stored["evidence_ids"]


def test_execute_leaves_non_verified_finding_untouched(monkeypatch):
    monkeypatch.setattr(cloud_remediation, "_dispatch", lambda user_id, action_type, target: ({}, {}))

    f = findings_mod.create_finding(
        "rem-user10", "assess-1", title="Public bucket", category="aws_s3_public_acl", severity="HIGH",
        affected_asset="my-bucket", endpoint="s3://my-bucket", evidence_ids=[], generated_by_tool="aws_scan",
        deterministic_reasoning="test",  # default initial_status=OBSERVED, not VERIFIED
    )

    approval = cloud_remediation.propose_remediation(
        "rem-user10", "assess-1", action_type="aws_s3_make_bucket_private",
        target="my-bucket", requested_by="alice", finding_id=f["id"],
    )
    approvals_mod.decide_approval("rem-user10", approval["id"], approve=True, decided_by="alice")
    approvals_mod.decide_approval("rem-user10", approval["id"], approve=True, decided_by="bob")
    result = cloud_remediation.execute_remediation("rem-user10", "assess-1", approval["id"], actor_user_id="carol")

    assert result["finding"] is None
    stored = findings_mod.get_finding("rem-user10", f["id"])
    assert stored["status"] == FS.OBSERVED  # untouched -- the cloud-side fix still happened (in `result["record"]`)


# ── AWS S3 make-bucket-private: real (monkeypatched) SigV4 PUT shape ────

def test_aws_dispatch_puts_private_canned_acl(monkeypatch):
    aws_scan.set_settings("rem-aws1", access_key_id="AKIA123", secret_access_key="shh", region="us-east-1")

    def s3_router(method, path, body):
        if method == "GET":
            # get_bucket_acl_grants() before/after read -- empty ACL doc either time
            xml = (b'<?xml version="1.0" encoding="UTF-8"?>'
                   b'<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                   b'<AccessControlList></AccessControlList></AccessControlPolicy>')
            return 200, xml
        if method == "PUT":
            assert path == "/?acl"
            return 200, b""
        raise AssertionError(f"unexpected method {method}")

    FakeConn = _fake_conn_by_host({"my-bucket.s3.amazonaws.com": s3_router})
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", FakeConn)
    monkeypatch.setattr(cloud_remediation.http.client, "HTTPSConnection", FakeConn)

    before, after = cloud_remediation._aws_s3_make_bucket_private("rem-aws1", "my-bucket")
    assert before == {"public_grants": []}
    assert after == {"public_grants": [], "canned_acl_set": "private"}


def test_aws_dispatch_raises_on_non_2xx_put(monkeypatch):
    aws_scan.set_settings("rem-aws2", access_key_id="AKIA123", secret_access_key="shh", region="us-east-1")

    def s3_router(method, path, body):
        if method == "GET":
            xml = (b'<?xml version="1.0" encoding="UTF-8"?>'
                   b'<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                   b'<AccessControlList></AccessControlList></AccessControlPolicy>')
            return 200, xml
        return 403, b"AccessDenied"

    FakeConn = _fake_conn_by_host({"my-bucket.s3.amazonaws.com": s3_router})
    monkeypatch.setattr(aws_scan.http.client, "HTTPSConnection", FakeConn)
    monkeypatch.setattr(cloud_remediation.http.client, "HTTPSConnection", FakeConn)

    with pytest.raises(cloud_remediation.RemediationError, match="HTTP 403"):
        cloud_remediation._aws_s3_make_bucket_private("rem-aws2", "my-bucket")


# ── GCP remove-public-iam-binding: real (monkeypatched) GET+PUT shape ──

def test_gcp_dispatch_removes_only_public_members(monkeypatch):
    gcp_scan.set_settings(
        "rem-gcp1", project_id="proj-1",
        service_account_json_text=json.dumps({
            "private_key": "unused-because-token-exchange-is-monkeypatched",
            "client_email": "sa@proj-1.iam.gserviceaccount.com",
            "token_uri": "https://oauth2.googleapis.com/token",
        }),
    )
    monkeypatch.setattr(gcp_scan, "_get_access_token", lambda sa: "fake-gcp-token")

    policy_doc = {
        "bindings": [
            {"role": "roles/storage.objectViewer", "members": ["allUsers", "user:someone@example.com"]},
            {"role": "roles/storage.legacyBucketReader", "members": ["allAuthenticatedUsers"]},
            {"role": "roles/storage.admin", "members": ["user:admin@example.com"]},
        ],
        "etag": "ETAG123",
    }
    put_calls = []

    def gcs_router(method, path, body):
        if method == "GET":
            return 200, policy_doc
        if method == "PUT":
            put_calls.append(json.loads(body))
            return 200, {"bindings": json.loads(body)["bindings"]}
        raise AssertionError(f"unexpected method {method}")

    FakeConn = _fake_conn_by_host({"storage.googleapis.com": gcs_router})
    monkeypatch.setattr(cloud_remediation.http.client, "HTTPSConnection", FakeConn)

    before, after = cloud_remediation._gcp_remove_public_iam_binding("rem-gcp1", "my-gcs-bucket")

    assert len(put_calls) == 1
    sent_bindings = put_calls[0]["bindings"]
    assert put_calls[0]["etag"] == "ETAG123"
    roles_and_members = {(b["role"], tuple(b["members"])) for b in sent_bindings}
    # allUsers/allAuthenticatedUsers gone; the un-public members/bindings are preserved untouched
    assert ("roles/storage.objectViewer", ("user:someone@example.com",)) in roles_and_members
    assert ("roles/storage.admin", ("user:admin@example.com",)) in roles_and_members
    assert not any(b["role"] == "roles/storage.legacyBucketReader" for b in sent_bindings)  # had ONLY allAuthenticatedUsers
    assert len(before["public_bindings"]) == 2  # allUsers grant + allAuthenticatedUsers grant


def test_gcp_dispatch_raises_when_nothing_public_to_remove(monkeypatch):
    gcp_scan.set_settings(
        "rem-gcp2", project_id="proj-1",
        service_account_json_text=json.dumps({
            "private_key": "unused", "client_email": "sa@proj-1.iam.gserviceaccount.com",
            "token_uri": "https://oauth2.googleapis.com/token",
        }),
    )
    monkeypatch.setattr(gcp_scan, "_get_access_token", lambda sa: "fake-gcp-token")

    policy_doc = {"bindings": [{"role": "roles/storage.admin", "members": ["user:admin@example.com"]}]}

    def gcs_router(method, path, body):
        return 200, policy_doc

    FakeConn = _fake_conn_by_host({"storage.googleapis.com": gcs_router})
    monkeypatch.setattr(cloud_remediation.http.client, "HTTPSConnection", FakeConn)

    with pytest.raises(cloud_remediation.RemediationError, match="nothing to do"):
        cloud_remediation._gcp_remove_public_iam_binding("rem-gcp2", "my-gcs-bucket")


# ── Azure disable-public-access: real (monkeypatched) GET+PATCH shape ──

def test_azure_dispatch_requires_compound_target():
    with pytest.raises(cloud_remediation.RemediationError, match="resource_group/storage_account_name"):
        cloud_remediation._azure_disable_public_access("rem-az1", "juststorageaccountname")


def test_azure_dispatch_patches_allow_blob_public_access_false(monkeypatch):
    azure_scan.set_settings("rem-az2", tenant_id="tenant-1", client_id="client-1",
                             client_secret="shh", subscription_id="sub-1")

    account_doc = {"properties": {"allowBlobPublicAccess": True, "minimumTlsVersion": "TLS1_2"}}
    patched_bodies = []

    def arm_router(method, path, body):
        if method == "GET":
            return 200, account_doc
        if method == "PATCH":
            patched_bodies.append(json.loads(body))
            return 200, {"properties": {"allowBlobPublicAccess": False, "minimumTlsVersion": "TLS1_2"}}
        raise AssertionError(f"unexpected method {method}")

    FakeConn = _fake_conn_by_host({
        "login.microsoftonline.com": (200, {"access_token": "fake-azure-token", "expires_in": 3600}),
        "management.azure.com": arm_router,
    })
    monkeypatch.setattr(azure_scan.http.client, "HTTPSConnection", FakeConn)
    monkeypatch.setattr(cloud_remediation.http.client, "HTTPSConnection", FakeConn)

    before, after = cloud_remediation._azure_disable_public_access("rem-az2", "my-rg/mystorageacct")
    assert before == {"allow_blob_public_access": True}
    assert after == {"allow_blob_public_access": False}
    assert patched_bodies[0] == {"properties": {"allowBlobPublicAccess": False}}


# ── route-level tests ───────────────────────────────────────────────────

def test_list_actions_route(client):
    from tests.conftest import login
    login(client, "rem-route-user1")
    r = client.get("/security/api/cloud-remediation/actions")
    assert r.status_code == 200
    assert "aws_s3_make_bucket_private" in r.get_json()["actions"]


def test_propose_and_execute_route_flow(client, monkeypatch):
    from tests.conftest import login

    login(client, "rem-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Cloud Remediation Route Test"})
    aid = r.get_json()["assessment"]["id"]

    monkeypatch.setattr(cloud_remediation, "_dispatch",
                         lambda user_id, action_type, target: ({"before": "public"}, {"after": "private"}))

    r = client.post(f"/security/api/assessments/{aid}/cloud-remediation/propose",
                     json={"action_type": "aws_s3_make_bucket_private", "target": "my-bucket"})
    assert r.status_code == 200, r.get_data(as_text=True)
    approval_id = r.get_json()["approval"]["id"]

    r = client.post(f"/security/api/cloud-remediation/{approval_id}/execute", json={"assessment_id": aid})
    assert r.status_code == 409, r.get_data(as_text=True)  # only one approver so far -- must be refused

    approvals_mod.decide_approval("rem-route-user2", approval_id, approve=True, decided_by="alice")
    approvals_mod.decide_approval("rem-route-user2", approval_id, approve=True, decided_by="bob")

    r = client.post(f"/security/api/cloud-remediation/{approval_id}/execute", json={"assessment_id": aid})
    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    assert body["record"]["before"] == {"before": "public"}
    assert body["record"]["after"] == {"after": "private"}
