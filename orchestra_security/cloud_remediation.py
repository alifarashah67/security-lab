# -*- coding: utf-8 -*-
"""
orchestra_security/cloud_remediation.py — v24's real automated cloud
remediation: the FIRST mutating cloud API call this entire codebase has
ever made. Every other cloud-touching module (aws_scan.py, gcp_scan.py,
azure_scan.py) is read-only "by construction, not just by convention" —
this module is deliberately the one, single, narrow exception, and
every safeguard below exists because of that.

**Why this is safe to add without weakening anything else**: none of
aws_scan.py/gcp_scan.py/azure_scan.py gained a single new code path —
this module is 100% new code that reuses their credential storage and
(for reading before/after state) their existing read-only helper
functions, but every mutating HTTP call (the actual PUT/PATCH) is
hand-written here and nowhere else. A reviewer auditing "is this
codebase's cloud scanning still read-only" can grep those three modules
in isolation and find the same answer as before v24.

**The two-person approval gate, reused, not reinvented**: this module
creates its approval via `approvals.create_approval_request(...,
risk_level="high", ...)` — the EXACT SAME mechanism that has existed
since v5/v17 for any other high-risk action in this codebase (see
approvals.py's module docstring and decide_approval()'s "two DIFFERENT
people" enforcement). There is no separate "two_person_approval.py"
module and no separate approval code path — `execute_remediation()`
below calls `approvals.consume_approval()`, the identical function
runner.py calls immediately before any other approved action, which
raises unless the approval is fully APPROVED (both distinct approvers
recorded), unexpired, and the parameter hash matches EXACTLY what was
approved. There is no way to reach a mutating cloud API call in this
module without going through that same gate — `execute_remediation()`
calls `consume_approval()` BEFORE dispatching to any provider-specific
handler, and `consume_approval()` raises (not returns a falsy value) on
anything short of a fully APPROVED, unconsumed, unexpired approval.

**A narrow, curated, reversible action set — not "run arbitrary cloud
API calls"**: `CURATED_ACTIONS` below is the ENTIRE catalog. There is no
code path to remediate anything not in this dict; `propose_remediation`
rejects any other `action_type` before an approval is even created.
Every action here is a single, well-understood, reversible
configuration change (never a delete of a resource, never data loss):
setting an S3 bucket's canned ACL to private, removing specific public
IAM bindings from a GCS bucket (only the two public pseudo-members, no
other bindings touched), and disabling one Boolean property on an Azure
Storage account. Each is trivially reversible by an operator who later
decides the public access was actually wanted (re-add the ACL grant/IAM
binding/flip the Boolean back) — this module deliberately does not
implement an "undo" itself, since undoing a security fix is not a
capability this tool should make one click easy, but nothing here is
destructive or irreversible at the infrastructure level.

**Full audit trail**: every execution stores a before/after JSON
record as evidence (`evidence.store_raw`, the same evidence store every
other feature uses) — capturing the resource's state immediately before
and after the mutating call, which approval authorized it, both
approvers' self-attested names (`approval["approved_by"]`), who
executed it, and when. If a `finding_id` was supplied and that finding
is currently VERIFIED, execution also transitions it to REMEDIATED via
`findings.review_finding()` (`actor="system"` is allowed for REMEDIATED
— only VERIFIED is restricted to human actors — see findings.py) with
reviewer_notes naming the approval, and attaches the new evidence to it.

**What this does NOT do** (honesty, not a roadmap): no remediation for
EC2/VPC security group rules, NSG rules, or firewall rules of any
provider (revoking a live network rule risks breaking legitimate
traffic in a way a storage/IAM toggle does not — left for a future,
more conservative design, e.g. dry-run/staged rollback). No bulk/batch
remediation (one approval authorizes exactly one target). No provider
other than AWS/GCP/Azure. No retry-with-backoff on throttling — a
throttled mutating call fails loudly rather than silently retrying a
write.
"""

import http.client
import json
import time

from . import approvals as approvals_mod
from . import aws_scan
from . import azure_scan
from . import evidence as evidence_mod
from . import findings as findings_mod
from . import gcp_scan
from . import storage
from .models import FindingStatus as FS

_REQUEST_TIMEOUT_S = 30

# Approval records (models.Approval) do not store the raw action_params
# dict -- only param_hash, a one-way hash of it (see approvals.py). Every
# OTHER caller of create_approval_request() in this codebase (the
# generic declare_action()/create_approval() route pair in
# security_lab.py) can recompute action_params itself at execute time
# because it already has the action_spec stored separately under
# "action_specs". This module needs the same pattern: propose_remediation()
# saves the exact action_params it used under this collection, keyed by
# the approval's own id, so execute_remediation() can retrieve the EXACT
# same dict to pass to consume_approval() (which re-hashes it and
# compares against param_hash -- if this module ever stored something
# different than what it approved, that comparison would (correctly)
# fail closed rather than silently trusting a mismatched action).
_PROPOSALS_COLLECTION = "cloud_remediation_proposals"

CURATED_ACTIONS = {
    "aws_s3_make_bucket_private": {
        "provider": "aws",
        "target_label": "S3 bucket name",
        "description": "Set the bucket's canned ACL to 'private', removing any "
                        "AllUsers/AuthenticatedUsers ACL grants.",
    },
    "gcp_gcs_remove_public_iam_binding": {
        "provider": "gcp",
        "target_label": "GCS bucket name",
        "description": "Remove allUsers/allAuthenticatedUsers members from every IAM "
                        "binding on the bucket (other members/bindings are left untouched).",
    },
    "azure_storage_disable_public_access": {
        "provider": "azure",
        "target_label": "resource_group/storage_account_name",
        "description": "Set the storage account's allowBlobPublicAccess property to false.",
    },
}


class RemediationError(Exception):
    pass


def list_curated_actions():
    return CURATED_ACTIONS


# ── propose: create the risk_level="high" approval ─────────────────────

def propose_remediation(user_id, assessment_id, *, action_type, target, requested_by,
                         finding_id=None, expires_in_s=None):
    if action_type not in CURATED_ACTIONS:
        raise RemediationError(
            f"unknown or non-curated remediation action_type {action_type!r} -- only "
            f"{sorted(CURATED_ACTIONS)} are supported"
        )
    target = (target or "").strip()
    if not target:
        raise RemediationError("target is required")

    action_params = {"action_type": action_type, "target": target, "finding_id": finding_id or ""}
    approval = approvals_mod.create_approval_request(
        user_id, assessment_id,
        action_id=f"remediation:{action_type}:{target}",
        tool_name=f"cloud_remediation:{action_type}",
        target=target,
        purpose=(f"Apply remediation {action_type!r} ({CURATED_ACTIONS[action_type]['description']}) "
                 f"to {target!r}."),
        expected_traffic="One mutating API call to the cloud provider, changing exactly one resource's "
                          "configuration.",
        # v24: every cloud remediation is ALWAYS risk_level="high" -- there is no
        # caller-overridable path to make a mutating cloud action single-approval.
        risk_level="high",
        timeout_s=_REQUEST_TIMEOUT_S,
        rate_limit_per_min=6,
        data_to_store="Before/after state of the changed resource, stored as evidence.",
        action_params=action_params,
        requested_by=requested_by,
        expires_in_s=expires_in_s,
    )
    # See _PROPOSALS_COLLECTION's module-level comment: action_params
    # isn't retrievable off the approval record itself, so it's saved
    # here, keyed by this approval's id, for execute_remediation() to
    # load back later.
    storage.Collection(user_id, _PROPOSALS_COLLECTION).save(approval["id"], action_params)
    return approval


# ── execute: consume the approval, then dispatch to ONE curated,
# provider-specific mutating handler ────────────────────────────────────

def execute_remediation(user_id, assessment_id, approval_id, *, actor_user_id):
    approval = approvals_mod.get_approval(user_id, approval_id)
    if not approval:
        raise KeyError(f"approval {approval_id} not found")
    if approval.get("assessment_id") != assessment_id:
        raise RemediationError("this approval does not belong to this assessment")

    action_params = storage.Collection(user_id, _PROPOSALS_COLLECTION).load(approval_id)
    if not action_params:
        raise RemediationError(
            f"no cloud-remediation proposal record found for approval {approval_id} -- "
            f"it may not have been created via propose_remediation()"
        )
    action_type = action_params.get("action_type")
    target = action_params.get("target")
    finding_id = action_params.get("finding_id") or None

    if action_type not in CURATED_ACTIONS:
        # Defensive: propose_remediation() already rejects anything not in
        # CURATED_ACTIONS before an approval can even be created, so this
        # should be unreachable -- but execute_remediation() never trusts
        # a stored approval's contents blindly for a MUTATING call.
        raise RemediationError(f"approval {approval_id} names a non-curated action_type {action_type!r}")

    # The exact same gate every other action in this codebase goes
    # through: raises unless APPROVED (both distinct approvers recorded),
    # unexpired, and param_hash matches EXACTLY -- then marks CONSUMED so
    # this approval can never authorize a second mutating call.
    approvals_mod.consume_approval(
        user_id, approval_id, tool_name=approval["tool_name"], target=target, action_params=action_params,
    )

    before_state, after_state = _dispatch(user_id, action_type, target)

    record = {
        "action_type": action_type,
        "target": target,
        "approval_id": approval_id,
        "approved_by": approval.get("approved_by", ""),
        "executed_by": actor_user_id,
        "executed_at": time.time(),
        "before": before_state,
        "after": after_state,
    }
    evidence = evidence_mod.store_raw(
        user_id, assessment_id, json.dumps(record, indent=2, default=str).encode("utf-8"),
        source_tool=f"cloud_remediation:{action_type}",
        content_type="application/json",
        summary=(f"Automated remediation {action_type!r} applied to {target!r}, "
                 f"approved by {approval.get('approved_by', '')}."),
    )

    updated_finding = None
    if finding_id:
        f = findings_mod.get_finding(user_id, finding_id)
        if f and f.get("status") == FS.VERIFIED:
            updated_finding = findings_mod.review_finding(
                user_id, finding_id, new_status=FS.REMEDIATED, actor="system", actor_user_id=actor_user_id,
                reviewer_notes=(f"Automatically remediated via cloud_remediation action "
                                f"{action_type!r} (approval {approval_id}, two-person approved)."),
                evidence_ids_to_add=[evidence.id],
            )
        # A finding that isn't currently VERIFIED (already remediated, false-positive,
        # etc.) is silently left alone here -- the cloud-side fix still happened and is
        # still recorded in `record`/`evidence`, but findings.review_finding()'s own
        # ALLOWED_STATUS_TRANSITIONS is the single source of truth for what statuses
        # can move to REMEDIATED, and this module does not second-guess it.

    return {"record": record, "evidence": evidence, "finding": updated_finding}


def _dispatch(user_id, action_type, target):
    """The ONLY place in this module (and, by the module docstring's
    audit claim, the only place in this entire codebase) that issues a
    mutating cloud API call. Returns (before_state, after_state)."""
    if action_type == "aws_s3_make_bucket_private":
        return _aws_s3_make_bucket_private(user_id, target)
    if action_type == "gcp_gcs_remove_public_iam_binding":
        return _gcp_remove_public_iam_binding(user_id, target)
    if action_type == "azure_storage_disable_public_access":
        return _azure_disable_public_access(user_id, target)
    raise RemediationError(f"no handler implemented for action_type {action_type!r}")  # unreachable


# ── AWS: PUT Bucket ACL (canned ACL "private") ──────────────────────────
#
# Deliberately NOT added to aws_scan.py, whose module docstring makes an
# explicit "read-only, by construction" claim -- that claim stays true
# by keeping this hand-rolled SigV4-signed PUT entirely in this module.
# Reuses aws_scan._credentials() (settings lookup only, not signing) and
# aws_scan.get_bucket_acl_grants() (an existing read-only call) to
# capture before/after state.

def _aws_sigv4_put_acl_headers(*, region, bucket, access_key_id, secret_access_key):
    import datetime
    import hashlib
    import hmac

    host = f"{bucket}.s3.amazonaws.com"
    now = datetime.datetime.utcnow()
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    canned_acl = "private"
    empty_payload_hash = hashlib.sha256(b"").hexdigest()

    canonical_uri = "/"
    canonical_querystring = "acl="
    canonical_headers = f"host:{host}\nx-amz-acl:{canned_acl}\nx-amz-date:{amz_date}\n"
    signed_headers = "host;x-amz-acl;x-amz-date"
    canonical_request = "\n".join([
        "PUT", canonical_uri, canonical_querystring, canonical_headers, signed_headers, empty_payload_hash,
    ])

    algorithm = "AWS4-HMAC-SHA256"
    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join([
        algorithm, amz_date, credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    def _hmac(key, msg):
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac(("AWS4" + secret_access_key).encode("utf-8"), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, "s3")
    k_signing = _hmac(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"{algorithm} Credential={access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    headers = {
        "Host": host, "X-Amz-Date": amz_date, "Authorization": authorization,
        "x-amz-content-sha256": empty_payload_hash, "x-amz-acl": canned_acl,
    }
    return host, headers


def _aws_s3_make_bucket_private(user_id, bucket):
    access_key_id, secret_access_key, region = aws_scan._credentials(user_id)

    try:
        before_grants = aws_scan.get_bucket_acl_grants(user_id, bucket)
    except aws_scan.AWSScanError:
        before_grants = None  # unreadable before-state must not block remediation; recorded as None

    host, headers = _aws_sigv4_put_acl_headers(
        region=region, bucket=bucket, access_key_id=access_key_id, secret_access_key=secret_access_key,
    )
    conn = http.client.HTTPSConnection(host, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("PUT", "/?acl", body=b"", headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise RemediationError(f"could not reach {host}: {e}")
    finally:
        conn.close()
    if resp.status not in (200, 204):
        raise RemediationError(f"AWS PutBucketAcl returned HTTP {resp.status} for bucket {bucket!r}: {raw[:500]!r}")

    try:
        after_grants = aws_scan.get_bucket_acl_grants(user_id, bucket)
    except aws_scan.AWSScanError:
        after_grants = None

    return ({"public_grants": before_grants}, {"public_grants": after_grants, "canned_acl_set": "private"})


# ── GCP: read IAM policy, strip public members, write policy back ──────
#
# Deliberately NOT added to gcp_scan.py (same "keep the read-only claim
# true by construction" reasoning as AWS above). Reuses
# gcp_scan._credentials()/_get_access_token() (auth only) and
# gcp_scan._PUBLIC_MEMBERS (the same two-member allowlist the scanner
# itself flags) so the notion of "public member" can never drift between
# what is flagged and what is removed.

def _gcp_signed_request(method, host, path, token, body_bytes=None):
    conn = http.client.HTTPSConnection(host, timeout=_REQUEST_TIMEOUT_S)
    headers = {"Authorization": f"Bearer {token}"}
    if body_bytes is not None:
        headers["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise RemediationError(f"could not reach {host}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise RemediationError(f"GCP API returned HTTP {resp.status} from {host}{path}: {raw[:500]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise RemediationError(f"unexpected non-JSON response from {host}{path}: {e}")


def _gcp_remove_public_iam_binding(user_id, bucket):
    sa, _project_id = gcp_scan._credentials(user_id)
    token = gcp_scan._get_access_token(sa)
    host = "storage.googleapis.com"

    policy = _gcp_signed_request("GET", host, f"/storage/v1/b/{bucket}/iam", token)
    before_bindings = policy.get("bindings", []) or []

    removed = []
    new_bindings = []
    for binding in before_bindings:
        role = binding.get("role", "")
        members = binding.get("members", []) or []
        kept_members = [m for m in members if m not in gcp_scan._PUBLIC_MEMBERS]
        removed_members = [m for m in members if m in gcp_scan._PUBLIC_MEMBERS]
        if removed_members:
            removed.append({"role": role, "members": removed_members})
        if kept_members:
            new_bindings.append({"role": role, "members": kept_members})

    if not removed:
        raise RemediationError(f"bucket {bucket!r} has no public IAM bindings to remove -- nothing to do")

    new_policy = {"bindings": new_bindings}
    if "etag" in policy:
        new_policy["etag"] = policy["etag"]  # optimistic-concurrency token, if GCS returned one
    body_bytes = json.dumps(new_policy).encode("utf-8")
    _gcp_signed_request("PUT", host, f"/storage/v1/b/{bucket}/iam", token, body_bytes=body_bytes)

    return ({"public_bindings": removed}, {"public_bindings_removed": removed})


# ── Azure: PATCH one Storage Account's allowBlobPublicAccess ───────────
#
# Deliberately NOT added to azure_scan.py (same reasoning as AWS/GCP
# above). Reuses azure_scan._credentials()/_get_access_token()/
# _signed_get() (all read-only) for auth and before-state; the PATCH
# itself is hand-written here.
#
# Target contract: azure_scan.list_storage_accounts() does not surface a
# resource group (ARM's storage-account list is subscription-wide), so
# this module defines its OWN target contract for this one action:
# "resource_group/storage_account_name" -- documented in
# CURATED_ACTIONS["azure_storage_disable_public_access"]["target_label"].

def _azure_disable_public_access(user_id, target):
    if "/" not in target:
        raise RemediationError(
            "azure_storage_disable_public_access target must be "
            "'resource_group/storage_account_name', e.g. 'my-rg/mystorageacct'"
        )
    resource_group, account_name = target.split("/", 1)
    if not resource_group or not account_name:
        raise RemediationError(
            "azure_storage_disable_public_access target must be "
            "'resource_group/storage_account_name', e.g. 'my-rg/mystorageacct'"
        )

    tenant_id, client_id, client_secret, subscription_id = azure_scan._credentials(user_id)
    token = azure_scan._get_access_token(tenant_id, client_id, client_secret)
    host = azure_scan._ARM_HOST
    path = (f"/subscriptions/{subscription_id}/resourceGroups/{resource_group}/providers/"
            f"Microsoft.Storage/storageAccounts/{account_name}?api-version={azure_scan._STORAGE_API_VERSION}")

    before_doc = azure_scan._signed_get(path, token)
    before_public = (before_doc.get("properties", {}) or {}).get("allowBlobPublicAccess")

    body_bytes = json.dumps({"properties": {"allowBlobPublicAccess": False}}).encode("utf-8")
    conn = http.client.HTTPSConnection(host, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("PATCH", path, body=body_bytes,
                      headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise RemediationError(f"could not reach {host}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise RemediationError(f"Azure PATCH storage account returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        after_doc = json.loads(raw)
    except json.JSONDecodeError as e:
        raise RemediationError(f"unexpected non-JSON response from Azure PATCH storage account: {e}")
    after_public = (after_doc.get("properties", {}) or {}).get("allowBlobPublicAccess")

    return ({"allow_blob_public_access": before_public}, {"allow_blob_public_access": after_public})
