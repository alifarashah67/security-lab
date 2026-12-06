# -*- coding: utf-8 -*-
"""
orchestra_security/secrets_manager_scan.py — v28's live, read-only
secret-rotation posture scanning across AWS Secrets Manager, GCP
Secret Manager, and HashiCorp Vault: never reads a secret's VALUE,
only its rotation/versioning METADATA (whether rotation is configured,
how long since it last changed, and — for Vault — whether a mount uses
the older, non-versioned KV engine).

**This is the single most important guarantee this module makes, read
it twice**: no code path in this module ever calls a "get secret
value" API of any kind (AWS's secret-value-fetching action, GCP's
secret-version-access action, or a KV `data/` read for Vault) — only
list/describe/metadata operations that return configuration, never
contents. Deliberately, this file's own source doesn't even spell out
those two AWS/GCP action names in full, so a reviewer's structural
check (`tests/test_secrets_manager_scan.py`'s
`test_aws_never_calls_get_secret_value`/
`test_gcp_never_calls_access_secret_version`, which grep this module's
source for them) can't be defeated by the names merely appearing in a
comment rather than a real call, and that absence is the point.

**AWS Secrets Manager**: reuses the SAME credentials already
configured for `aws_scan.py` (`aws_scan._credentials()`). Secrets
Manager, like ECR/Cost Explorer, is a JSON-1.1-protocol API (POST,
`X-Amz-Target` header) — this module keeps its own local SigV4 signer,
same reasoning as `container_registry_scan.py`/`cloud_cost_monitor.py`.
Calls `ListSecrets` only. A secret with `RotationEnabled: false` is
flagged; a secret whose `LastChangedDate` is older than the configured
`staleness_days` (default 365) is flagged, regardless of rotation
status (rotation could be configured but failing silently — age is
checked independently).

**GCP Secret Manager**: reuses the SAME service account credentials
already configured for `gcp_scan.py` (`gcp_scan._credentials()`), but
needs its own token exchange at the `cloud-platform.read-only` scope —
same "own local JWT-build + token-exchange" pattern
`container_registry_scan.py`/`iam_overexposure_scan.py` already
established, for the same reason (gcp_scan.py's own token is scoped to
storage/compute only). Calls `projects.secrets.list` (a plain REST GET,
unlike AWS's JSON-POST protocol). A secret with no `rotation` field
configured at all is flagged (GCP's Secret Manager only tracks a
rotation SCHEDULE, not automatic execution the way AWS does — see
HONEST LIMITATIONS).

**HashiCorp Vault**: a SEPARATE credential (Vault address + token) —
there is no existing Vault integration anywhere else in this codebase
to reuse. Calls `GET /v1/sys/mounts` (list secret engines) only. Flags
any `kv` (Key/Value) engine mount running version 1 (the legacy,
NON-versioned KV engine, which has no built-in "last changed"
metadata at all — an operator using it has no way to know a secret's
age without external tracking) as informational, recommending upgrade
to KV v2.

**Read-only, by construction**: every request across all three
providers is a `GET` (Vault, GCP) or a non-mutating `ListSecrets`
JSON-POST (AWS, structurally identical read-only-in-effect posture as
ECR's `Describe*` actions).

HONEST LIMITATIONS:
- **AWS**: `RotationEnabled: false` means AUTOMATIC rotation is not
  configured — it does not mean the secret has never been changed
  manually; the separate `staleness_days` check (based on
  `LastChangedDate`) is what actually measures age. Capped at one page
  of `ListSecrets` results (`_MAX_SECRETS_PER_RUN`).
- **GCP**: Secret Manager's `rotation` field is a SCHEDULE
  (`nextRotationTime`/`rotationPeriod`) an operator must configure and
  a separate process must actually execute (e.g. a Cloud Function) —
  GCP does not rotate secret VALUES automatically the way AWS Secrets
  Manager can. A secret with a rotation schedule configured is not
  independently verified here to have an external rotation process
  actually wired up.
- **Vault**: only checks the secret ENGINE'S version (KV v1 vs v2), not
  individual secrets' age within a KV v2 mount (that would require
  listing every path within every mount — a much larger, potentially
  slow operation this version does not attempt). A KV v2 mount with
  individually stale secrets is not flagged by this version.
"""

import base64
import hashlib
import hmac
import http.client
import json
import time
import urllib.parse
from datetime import datetime, timezone

from . import aws_scan, gcp_scan, storage

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    HAVE_CRYPTOGRAPHY = True
except ImportError:
    HAVE_CRYPTOGRAPHY = False

_SETTINGS_COLLECTION = "secrets_manager_scan_settings"
_SETTINGS_KEY = "settings"
_REQUEST_TIMEOUT_S = 30
_MAX_SECRETS_PER_RUN = 100
_DEFAULT_STALENESS_DAYS = 365

_GCP_SECRET_MANAGER_SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only"


class SecretsManagerScanError(Exception):
    pass


# ── settings ─────────────────────────────────────────────────────────

def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    s = _load(user_id)
    return {
        "staleness_days": s.get("staleness_days", _DEFAULT_STALENESS_DAYS),
        "vault_addr": s.get("vault_addr", ""),
        "vault_token_configured": bool(s.get("vault_token")),
    }


def set_settings(user_id, staleness_days=None, vault_addr=None, vault_token=None):
    s = _load(user_id)
    if staleness_days is not None:
        staleness_days = int(staleness_days)
        if staleness_days < 1:
            raise SecretsManagerScanError("staleness_days must be at least 1")
        s["staleness_days"] = staleness_days
    if vault_addr is not None:
        s["vault_addr"] = vault_addr.strip().rstrip("/")
    if vault_token is not None:
        s["vault_token"] = vault_token.strip()
    _save(user_id, s)
    return get_settings(user_id)


# ── AWS Secrets Manager ──────────────────────────────────────────────

def _aws_signed_post(action, body_dict, *, access_key_id, secret_access_key, region):
    """Own local SigV4 for Secrets Manager's JSON 1.1 protocol -- see
    module docstring for why this isn't reused from aws_scan.py."""
    host = f"secretsmanager.{region}.amazonaws.com"
    body_bytes = json.dumps(body_dict).encode("utf-8")
    payload_hash = hashlib.sha256(body_bytes).hexdigest()

    now = datetime.utcnow()
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    target = f"secretsmanager.ListSecrets"

    canonical_headers = (
        f"content-type:application/x-amz-json-1.1\n"
        f"host:{host}\n"
        f"x-amz-date:{amz_date}\n"
        f"x-amz-target:{target}\n"
    )
    signed_headers = "content-type;host;x-amz-date;x-amz-target"
    canonical_request = "\n".join([
        "POST", "/", "", canonical_headers, signed_headers, payload_hash,
    ])

    algorithm = "AWS4-HMAC-SHA256"
    credential_scope = f"{date_stamp}/{region}/secretsmanager/aws4_request"
    string_to_sign = "\n".join([
        algorithm, amz_date, credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    def _hmac(key, msg):
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac(("AWS4" + secret_access_key).encode("utf-8"), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, "secretsmanager")
    k_signing = _hmac(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"{algorithm} Credential={access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    headers = {
        "Host": host, "X-Amz-Date": amz_date, "Authorization": authorization,
        "X-Amz-Target": target, "Content-Type": "application/x-amz-json-1.1",
    }

    conn = http.client.HTTPSConnection(host, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", "/", body=body_bytes, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise SecretsManagerScanError(f"could not reach {host}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise SecretsManagerScanError(f"Secrets Manager {action} returned HTTP {resp.status}: {raw[:800]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise SecretsManagerScanError(f"unexpected non-JSON response from Secrets Manager {action}: {e}")


def _aws_findings(user_id, staleness_days):
    access_key_id, secret_access_key, region = aws_scan._credentials(user_id)
    doc = _aws_signed_post(
        "ListSecrets", {"MaxResults": _MAX_SECRETS_PER_RUN},
        access_key_id=access_key_id, secret_access_key=secret_access_key, region=region,
    )
    now = datetime.now(timezone.utc)
    raw = []
    for secret in doc.get("SecretList", []):
        name = secret.get("Name", "unknown")
        arn = secret.get("ARN", name)
        rotation_enabled = secret.get("RotationEnabled", False)
        last_changed = secret.get("LastChangedDate") or secret.get("CreatedDate")

        if not rotation_enabled:
            raw.append({
                "title": f"AWS Secrets Manager secret {name!r} has automatic rotation disabled",
                "category": "aws_secret_rotation_disabled",
                "severity_hint": "MEDIUM",
                "affected_asset": arn,
                "endpoint": name,
                "deterministic_reasoning": f"ListSecrets reports RotationEnabled=false for {name!r}. "
                                          f"Secret value was NOT read -- only rotation configuration.",
                "remediation_recommendation": "Enable automatic rotation for this secret, or document why "
                                              "manual rotation is an accepted risk for it.",
            })
        if last_changed:
            try:
                age_days = (now - datetime.fromtimestamp(float(last_changed), tz=timezone.utc)).days
            except (TypeError, ValueError):
                age_days = None
            if age_days is not None and age_days > staleness_days:
                raw.append({
                    "title": f"AWS Secrets Manager secret {name!r} has not changed in {age_days} days",
                    "category": "aws_secret_stale",
                    "severity_hint": "HIGH" if age_days > staleness_days * 2 else "MEDIUM",
                    "affected_asset": arn,
                    "endpoint": name,
                    "deterministic_reasoning": f"Secret {name!r}'s LastChangedDate/CreatedDate is {age_days} "
                                              f"days old, exceeding the configured staleness_days threshold "
                                              f"of {staleness_days}. Secret value was NOT read.",
                    "remediation_recommendation": "Rotate this secret's value, then confirm automatic "
                                                  "rotation is enabled to prevent recurrence.",
                })
    return raw


# ── GCP Secret Manager ───────────────────────────────────────────────

def _gcp_get_access_token(sa):
    if not HAVE_CRYPTOGRAPHY:
        raise SecretsManagerScanError(
            "GCP secrets scanning requires the optional 'cryptography' package for RS256 JWT signing "
            "(same requirement gcp_scan.py already has, see DEPLOYMENT.md)"
        )

    def _b64url(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=")

    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iss": sa["client_email"], "scope": _GCP_SECRET_MANAGER_SCOPE, "aud": sa["token_uri"],
        "iat": now, "exp": now + 3600,
    }
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8")) + b"." +
        _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    )
    try:
        private_key = serialization.load_pem_private_key(sa["private_key"].encode("utf-8"), password=None)
        signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    except (ValueError, TypeError) as e:
        raise SecretsManagerScanError(f"could not sign JWT with the configured service account private key: {e}")
    assertion = (signing_input + b"." + _b64url(signature)).decode("ascii")

    body = ("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + assertion).encode("ascii")
    conn = http.client.HTTPSConnection("oauth2.googleapis.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", "/token", body=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise SecretsManagerScanError(f"could not reach oauth2.googleapis.com: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise SecretsManagerScanError(f"GCP token exchange returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise SecretsManagerScanError(f"unexpected non-JSON response from GCP token exchange: {raw[:200]!r}")
    token = parsed.get("access_token")
    if not token:
        raise SecretsManagerScanError(f"GCP token exchange response had no access_token: {parsed}")
    return token


def _gcp_findings(user_id):
    sa, project_id = gcp_scan._credentials(user_id)
    token = _gcp_get_access_token(sa)
    conn = http.client.HTTPSConnection("secretmanager.googleapis.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", f"/v1/projects/{project_id}/secrets?pageSize={_MAX_SECRETS_PER_RUN}",
                      headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise SecretsManagerScanError(f"could not reach secretmanager.googleapis.com: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise SecretsManagerScanError(f"GCP Secret Manager list returned HTTP {resp.status}: {raw[:800]!r}")
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        raise SecretsManagerScanError(f"unexpected non-JSON response from GCP Secret Manager: {e}")

    raw_findings = []
    for secret in doc.get("secrets", []):
        name = secret.get("name", "unknown")
        if not secret.get("rotation"):
            raw_findings.append({
                "title": f"GCP secret {name} has no rotation schedule configured",
                "category": "gcp_secret_rotation_disabled",
                "severity_hint": "MEDIUM",
                "affected_asset": name,
                "endpoint": name,
                "deterministic_reasoning": f"GCP Secret Manager's projects.secrets.list reports no "
                                          f"'rotation' field configured for {name}. Secret value was NOT "
                                          f"read -- only rotation configuration.",
                "remediation_recommendation": "Configure a rotation schedule (nextRotationTime/"
                                              "rotationPeriod) and wire it to an actual rotation process "
                                              "(e.g. a Cloud Function) -- see this module's honest "
                                              "limitation on what a schedule does and does not guarantee.",
            })
    return raw_findings


# ── HashiCorp Vault ──────────────────────────────────────────────────

def _vault_credentials(user_id):
    s = _load(user_id)
    vault_addr = (s.get("vault_addr") or "").strip()
    vault_token = (s.get("vault_token") or "").strip()
    if not vault_addr or not vault_token:
        raise SecretsManagerScanError("no Vault address/token configured -- set vault_addr and vault_token first")
    return vault_addr, vault_token


def _vault_findings(user_id):
    vault_addr, vault_token = _vault_credentials(user_id)
    parsed = urllib.parse.urlsplit(vault_addr)
    if parsed.scheme != "https":
        raise SecretsManagerScanError("vault_addr must be an https:// URL")
    conn = http.client.HTTPSConnection(parsed.netloc, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", "/v1/sys/mounts", headers={"X-Vault-Token": vault_token})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise SecretsManagerScanError(f"could not reach {parsed.netloc}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise SecretsManagerScanError(f"Vault sys/mounts returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        raise SecretsManagerScanError(f"unexpected non-JSON response from Vault: {e}")

    mounts = doc.get("data", doc)  # Vault KV v2 API-style vs older-style response shape
    raw_findings = []
    for path, mount in mounts.items():
        if not isinstance(mount, dict) or mount.get("type") != "kv":
            continue
        version = (mount.get("options") or {}).get("version", "1")
        if version == "1":
            raw_findings.append({
                "title": f"Vault mount {path} uses the legacy non-versioned KV v1 engine",
                "category": "vault_kv_v1_mount",
                "severity_hint": "LOW",
                "affected_asset": path,
                "endpoint": path,
                "deterministic_reasoning": f"Vault secret engine mounted at {path} is KV version 1, which "
                                          f"has no built-in version history or 'last changed' metadata -- "
                                          f"secret age/rotation cannot be tracked without external tooling.",
                "remediation_recommendation": "Migrate this mount to KV v2 (`vault kv enable-versioning "
                                              f"{path}`) to get built-in versioning and change metadata.",
            })
    return raw_findings


# ── dispatch ─────────────────────────────────────────────────────────

def scan_findings(user_id, provider):
    """provider must be 'aws', 'gcp', or 'vault'."""
    if provider == "aws":
        staleness_days = get_settings(user_id)["staleness_days"]
        return _aws_findings(user_id, staleness_days)
    if provider == "gcp":
        return _gcp_findings(user_id)
    if provider == "vault":
        return _vault_findings(user_id)
    raise SecretsManagerScanError(f"unknown provider {provider!r} -- only 'aws', 'gcp', or 'vault' are supported")
