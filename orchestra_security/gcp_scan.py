# -*- coding: utf-8 -*-
"""
orchestra_security/gcp_scan.py — live, read-only GCP account scanning
(v23): Cloud Storage bucket public-access checks (via IAM policy
bindings) and Compute Engine firewall rules open to the internet,
mirroring v22's `aws_scan.py` posture and honesty framing exactly —
read this module alongside that one's docstring for the shared
reasoning ("operator-configured infrastructure, not an assessment
target", why this bypasses `runner.py`'s scope pipeline, why findings
are created directly rather than through an adapter).

**The ONE optional third-party dependency in this module, and why it's
unavoidable**: unlike AWS's SigV4 (pure HMAC-SHA256, implementable from
stdlib alone), authenticating as a GCP service account requires
building and RSA-SHA256-signing a JWT assertion, then exchanging it for
an OAuth2 access token at Google's token endpoint — there is no
API-key-only or HMAC-only path for server-to-server GCP auth. RSA
signing needs a PEM private key parsed and used to sign — this
codebase has no hand-rolled ASN.1/bignum RSA implementation, and
writing one from scratch would be a much larger, much more
security-sensitive undertaking than reusing a well-audited library for
exactly this one operation. This module therefore auto-detects the
`cryptography` package at import time (same "prefer it when installed,
never assume it, degrade to a clear error otherwise" pattern
`xml_safety.py` already uses for `defusedxml`) — if it is not
installed, calling any function that needs to sign a JWT raises
`GCPScanError` with an explicit message, rather than silently doing
nothing or crashing with an unrelated ImportError deep in a stack
trace. See DEPLOYMENT.md for the one-line `pip install cryptography`
step if you want to use this feature; nothing else in this codebase
requires it.

**Every actual GCP API request (the token exchange itself, Cloud
Storage, Compute Engine) still uses only stdlib `http.client`** — the
optional dependency is scoped to the one RSA-sign operation, not to
networking.

**Read-only, by construction**: every GCP API call this module issues
is a `GET`. There is no code path capable of constructing a mutating
request (no bucket/firewall creation, deletion, or policy change).

**IAM roles actually required** (documented, not enforced): the
service account needs `roles/storage.objectViewer` (or a custom role
granting `storage.buckets.list` + `storage.buckets.getIamPolicy`) and
`roles/compute.viewer` (for `compute.firewalls.list`). A key with
broader access will simply work; this module asks for nothing beyond
these two read-only scopes when building the JWT assertion.

**v30 addition — unrestricted EGRESS**: alongside the original ingress
check, `list_firewall_rules()`/`scan_findings()` now also flag EGRESS
firewall rules open to 0.0.0.0/0 (`destinationRanges`, not
`sourceRanges`), scored MEDIUM (never CRITICAL/HIGH) since unrestricted
egress is a common, often-intentional default -- same reasoning
aws_scan.py's v30 addition documents.

**What this does NOT do** (honesty, not a roadmap): no IAM policy
analysis beyond the two storage-bucket bindings checked, no Cloud
Audit Log review, no GKE/Cloud SQL/Cloud Functions/VPC Service Controls
inspection, no multi-project scanning (one project per configured
service account key), no pagination beyond one page of buckets/
firewall rules (matching aws_scan.py's same scope caveat for
`ListBuckets`).
"""

import base64
import http.client
import json
import time

from . import storage

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    HAVE_CRYPTOGRAPHY = True
except ImportError:
    HAVE_CRYPTOGRAPHY = False

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "gcp_scan"
_REQUEST_TIMEOUT_S = 20
_TOKEN_URL_HOST = "oauth2.googleapis.com"
_TOKEN_URL_PATH = "/token"
_SCOPES = "https://www.googleapis.com/auth/devstorage.read_only https://www.googleapis.com/auth/compute.readonly"

# port -> label, same curated "sensitive service port" spirit as
# aws_scan.py's _SENSITIVE_PORTS, kept as its own independent table
# here (deliberately not imported from aws_scan.py) so this module has
# no cross-module coupling and can be tested/read in complete isolation
_SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL",
                     27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch"}

_PUBLIC_MEMBERS = {"allUsers": "allUsers (fully public)",
                    "allAuthenticatedUsers": "allAuthenticatedUsers (any Google account)"}


class GCPScanError(Exception):
    pass


# ── settings ──────────────────────────────────────────────────────────

def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    """Never returns the private key -- only whether a service account
    key is configured, plus the two non-secret identifying fields
    (project_id, client_email) that are safe to display back, same
    "configured: true/false" convention as every other credential
    settings view in this codebase."""
    s = _load(user_id)
    sa = s.get("service_account_json")
    return {
        "project_id": s.get("project_id", ""),
        "client_email": (sa or {}).get("client_email", ""),
        "configured": bool(sa),
    }


def set_settings(user_id, project_id=None, service_account_json_text=None):
    s = _load(user_id)
    if project_id is not None:
        s["project_id"] = project_id.strip()
    if service_account_json_text is not None:
        text = service_account_json_text.strip()
        if not text:
            s["service_account_json"] = None
        else:
            try:
                sa = json.loads(text)
            except json.JSONDecodeError as e:
                raise GCPScanError(f"service account key is not valid JSON: {e}")
            for field in ("private_key", "client_email", "token_uri"):
                if field not in sa:
                    raise GCPScanError(f"service account key JSON is missing required field {field!r}")
            s["service_account_json"] = sa
    _save(user_id, s)
    return get_settings(user_id)


def _credentials(user_id):
    s = _load(user_id)
    sa = s.get("service_account_json")
    project_id = (s.get("project_id") or "").strip()
    if not sa:
        raise GCPScanError("no GCP service account key configured -- set one in settings first")
    if not project_id:
        raise GCPScanError("no GCP project_id configured -- set one in settings first")
    return sa, project_id


# ── OAuth2: self-signed JWT assertion -> access token ─────────────────

def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def _build_signed_jwt(sa):
    if not HAVE_CRYPTOGRAPHY:
        raise GCPScanError(
            "GCP scanning requires the optional 'cryptography' package for RS256 JWT "
            "signing, which is not installed on this server (see DEPLOYMENT.md for the "
            "one-line `pip install cryptography` step) -- no other feature in this "
            "codebase needs it"
        )
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iss": sa["client_email"],
        "scope": _SCOPES,
        "aud": sa["token_uri"],
        "iat": now,
        "exp": now + 3600,
    }
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8")) + b"." +
        _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    )
    try:
        private_key = serialization.load_pem_private_key(sa["private_key"].encode("utf-8"), password=None)
        signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    except (ValueError, TypeError) as e:
        raise GCPScanError(f"could not sign JWT with the configured service account private key: {e}")
    return (signing_input + b"." + _b64url(signature)).decode("ascii")


def _get_access_token(sa):
    assertion = _build_signed_jwt(sa)
    body = (
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + assertion
    ).encode("ascii")
    conn = http.client.HTTPSConnection(_TOKEN_URL_HOST, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", _TOKEN_URL_PATH, body=body,
                      headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise GCPScanError(f"could not reach {_TOKEN_URL_HOST}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise GCPScanError(f"GCP token exchange returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise GCPScanError(f"unexpected non-JSON response from GCP token exchange: {raw[:200]!r}")
    token = parsed.get("access_token")
    if not token:
        raise GCPScanError(f"GCP token exchange response had no access_token: {parsed}")
    return token


def _signed_get(host, path, token):
    conn = http.client.HTTPSConnection(host, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise GCPScanError(f"could not reach {host}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise GCPScanError(f"GCP API returned HTTP {resp.status} from {host}{path}: {raw[:800]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise GCPScanError(f"unexpected non-JSON response from {host}{path}: {e}")


# ── Cloud Storage ─────────────────────────────────────────────────────

def list_buckets(user_id):
    sa, project_id = _credentials(user_id)
    token = _get_access_token(sa)
    doc = _signed_get("storage.googleapis.com", f"/storage/v1/b?project={project_id}", token)
    return [b["name"] for b in doc.get("items", []) if b.get("name")]


def get_bucket_public_bindings(user_id, bucket):
    """Returns a list of {"member": <public member description>, "role": <IAM role>}
    for any IAM policy binding granting a role to allUsers/allAuthenticatedUsers
    -- never for a binding naming a specific account, group, or domain."""
    sa, _project_id = _credentials(user_id)
    token = _get_access_token(sa)
    doc = _signed_get("storage.googleapis.com", f"/storage/v1/b/{bucket}/iam", token)
    findings = []
    for binding in doc.get("bindings", []):
        role = binding.get("role", "")
        for member in binding.get("members", []):
            if member in _PUBLIC_MEMBERS:
                findings.append({"member": _PUBLIC_MEMBERS[member], "role": role})
    return findings


# ── Compute Engine firewall rules ─────────────────────────────────────

def list_firewall_rules(user_id):
    """(v30 update: also returns EGRESS rules open to 0.0.0.0/0 -- GCP
    egress rules key off `destinationRanges`, not `sourceRanges` (which
    only applies to INGRESS), so this is a genuinely separate check,
    not a duplicate of the ingress one below.)"""
    sa, project_id = _credentials(user_id)
    token = _get_access_token(sa)
    doc = _signed_get("compute.googleapis.com", f"/compute/v1/projects/{project_id}/global/firewalls", token)
    rules = []
    for item in doc.get("items", []):
        if item.get("disabled"):
            continue
        direction = item.get("direction", "INGRESS")
        if direction == "EGRESS":
            if "0.0.0.0/0" not in (item.get("destinationRanges") or []):
                continue
        else:
            if "0.0.0.0/0" not in (item.get("sourceRanges") or []):
                continue
        open_ports = []
        for allowed in item.get("allowed", []):
            proto = allowed.get("IPProtocol", "")
            ports = allowed.get("ports") or ["all"]
            open_ports.append({"protocol": proto, "ports": ports})
        rules.append({"name": item.get("name", ""), "direction": direction, "open_ports": open_ports})
    return rules


def _rule_is_sensitive(open_ports):
    for entry in open_ports:
        for p in entry["ports"]:
            if p == "all":
                return True
            if "-" in p:
                lo, hi = p.split("-", 1)
                try:
                    lo, hi = int(lo), int(hi)
                except ValueError:
                    return True
                if any(lo <= sp <= hi for sp in _SENSITIVE_PORTS):
                    return True
            else:
                try:
                    if int(p) in _SENSITIVE_PORTS:
                        return True
                except ValueError:
                    return True
    return False


def _ports_label(open_ports):
    labels = []
    for entry in open_ports:
        for p in entry["ports"]:
            if p == "all":
                labels.append("all ports")
            else:
                labels.append(p)
    return ", ".join(labels) if labels else "all ports"


# ── finding-shaping ────────────────────────────────────────────────────

def scan_findings(user_id):
    """Runs both scans and returns a flat list of raw-finding dicts,
    same shape/division-of-labor as v22's aws_scan.scan_findings() --
    the caller (security_lab.py's route) turns these into real Finding
    records via findings.create_finding()."""
    raw = []

    buckets = list_buckets(user_id)
    for bucket in buckets:
        try:
            bindings = get_bucket_public_bindings(user_id, bucket)
        except GCPScanError:
            continue  # one bucket's IAM policy being unreadable must not abort the whole scan
        for b in bindings:
            raw.append({
                "title": f"GCS bucket '{bucket}' grants {b['role']} to {b['member']}",
                "category": "gcp_storage_public_iam",
                "severity_hint": "HIGH" if "Admin" in b["role"] or "Writer" in b["role"] else "MEDIUM",
                "affected_asset": bucket,
                "endpoint": f"gs://{bucket}",
                "deterministic_reasoning": (
                    f"Live GCP API scan (storage.buckets.getIamPolicy) found bucket '{bucket}' "
                    f"has an IAM policy binding granting role '{b['role']}' to '{b['member']}'."
                ),
                "remediation_recommendation": (
                    "Remove the allUsers/allAuthenticatedUsers IAM binding, or enable this "
                    "bucket's/project's Public Access Prevention unless public access is a "
                    "deliberate, documented requirement."
                ),
            })

    for rule in list_firewall_rules(user_id):
        if not _rule_is_sensitive(rule["open_ports"]):
            continue
        port_label = _ports_label(rule["open_ports"])
        if rule.get("direction") == "EGRESS":
            # (v30) See list_firewall_rules()'s docstring -- scored lower
            # (MEDIUM) than the ingress finding below, same reasoning as
            # aws_scan.py's v30 egress addition: unrestricted egress is a
            # far more common, often-intentional default than open ingress.
            raw.append({
                "title": f"Firewall rule '{rule['name']}' allows outbound {port_label} to 0.0.0.0/0",
                "category": "gcp_firewall_open_egress_to_internet",
                "severity_hint": "MEDIUM",
                "affected_asset": rule["name"],
                "endpoint": rule["name"],
                "deterministic_reasoning": (
                    f"Live GCP API scan (compute.firewalls.list) found EGRESS firewall rule "
                    f"'{rule['name']}' allows {port_label} to destination range 0.0.0.0/0 "
                    f"(the entire internet) -- flagged for defense-in-depth review, not "
                    f"necessarily a misconfiguration."
                ),
                "remediation_recommendation": (
                    "For instances handling sensitive data, consider restricting outbound "
                    "traffic to only the specific destinations/ports actually needed."
                ),
            })
            continue
        raw.append({
            "title": f"Firewall rule '{rule['name']}' allows {port_label} from 0.0.0.0/0",
            "category": "gcp_firewall_open_to_internet",
            "severity_hint": "CRITICAL" if port_label == "all ports" else "HIGH",
            "affected_asset": rule["name"],
            "endpoint": rule["name"],
            "deterministic_reasoning": (
                f"Live GCP API scan (compute.firewalls.list) found firewall rule "
                f"'{rule['name']}' allows {port_label} from source range 0.0.0.0/0 "
                f"(the entire internet)."
            ),
            "remediation_recommendation": (
                "Restrict this rule's source range to only the specific IP ranges that need "
                "access, or remove the rule entirely if it is unused."
            ),
        })

    return raw
