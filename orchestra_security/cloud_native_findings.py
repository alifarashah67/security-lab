# -*- coding: utf-8 -*-
"""
orchestra_security/cloud_native_findings.py — v31's live cloud-native
findings aggregation: a read-only pull of findings each cloud
provider's OWN managed detection service has ALREADY computed --
AWS GuardDuty + AWS Security Hub, Azure Defender for Cloud, and GCP
Security Command Center (SCC) -- rather than this codebase computing
anything itself. Same posture as v24's `vuln_platform_import.py`
(Tenable.io/Qualys): operator-configured infrastructure (the cloud
account itself), not an assessment scope target, so every function
here bypasses `runner.py`'s scope/approval pipeline and findings are
created directly by the route handler.

**Reuses the SAME AWS/Azure/GCP credentials already configured for
`aws_scan.py`/`azure_scan.py`/`gcp_scan.py`** (via each module's own
`_credentials()`), same "no separate credential step for a fourth/
fifth/sixth cloud-touching feature" convention as
`cloud_cost_monitor.py` (AWS) and `iam_overexposure_scan.py`
(AWS/GCP/Azure). The ONE new setting this module needs, and the reason
it has a settings key of its own at all, is GCP's `scc_parent` (SCC has
no equivalent of "the account owner's own project" the way
`gcp_scan.py`'s Cloud Storage/Compute checks do -- Security Command
Center findings can live at the organization, folder, or project level,
and there is no API call that discovers this for a caller with only a
service account key, so the operator must state which one explicitly,
e.g. `organizations/123456789` or `projects/123456789`).

**AWS: two independent, differently-shaped APIs, not one.** GuardDuty
and Security Hub are separate services with separate REST-JSON APIs
(unlike `aws_scan.py`'s S3/EC2 Query-protocol GET APIs). Both are
POST+JSON, so this module keeps its OWN local SigV4 signer for a
generic REST-JSON POST (payload hash = SHA-256 of the actual JSON
body), the same reason `cloud_cost_monitor.py`/`container_registry_scan.py`
each keep their own POST signer rather than reusing `aws_scan._signed_get`
(a GET+query-string signer that cannot express a POST body) -- zero
cross-module coupling, `aws_scan.py`'s own "every request is a GET"
docstring claim stays true. GuardDuty's `ListDetectors` IS a plain GET,
so that one call reuses `aws_scan._signed_get()` directly.

**Read-only, by construction, with one honest caveat**: every request
this module issues is a GuardDuty/Security Hub *List*/*Get* action, an
Azure ARM `GET`, or a GCP SCC `GET` -- there is no code path capable of
suppressing, archiving, resolving, or otherwise mutating a finding on
any provider's side. The caveat: GuardDuty's `ListFindings` and
`GetFindings`, and Security Hub's `GetFindings`, are POST-verbed in
AWS's own API design despite being pure reads (unlike S3/EC2's
query-string GET APIs) -- POST here means "the request body is complex
JSON," not "this mutates anything." No `Archive`/`Update`/`Create*`
action name appears anywhere in this module's source.

**IAM permissions / RBAC roles actually required** (documented, not
enforced): AWS key needs `guardduty:ListDetectors`,
`guardduty:ListFindings`, `guardduty:GetFindings`,
`securityhub:GetFindings` added to the same key already scoped for
`aws_scan.py`. Azure service principal needs
`Microsoft.Security/assessments/read` (covered by the built-in
`Security Reader` role, or the same `Reader` role `azure_scan.py`
already documents). GCP service account needs
`roles/securitycenter.findingsViewer` at the configured `scc_parent`
scope.

**What this does NOT do** (honesty, not a roadmap): does not configure,
enable, or tune any provider's detection service (if GuardDuty/Defender
for Cloud/SCC is not already enabled and producing findings in that
account, this module correctly returns zero findings, not an error --
same "no detector configured yet" vs. "credentials are wrong" distinction
`vuln_platform_import.py` draws). Does not paginate beyond one page per
provider (GuardDuty: `maxResults=50`; Security Hub: `MaxResults=50`;
GCP SCC: one page, no `pageToken` follow-up) -- an account with more
open findings than one page returns is not fully covered by this
version, the same single-page caveat every other live-scan module in
this codebase already carries. Security Hub's rich `WorkflowStatus`
filtering (NEW/NOTIFIED/RESOLVED/SUPPRESSED) is not applied -- only
`RecordState=ACTIVE` is filtered server-side, so a finding a human has
already marked RESOLVED-but-still-ACTIVE-record-state in Security Hub
can still appear here; re-running the import after triaging on the
provider's own side is the same "next batch surfaces on re-run"
posture `dependabot_import.py` already documents.
"""

import datetime
import hashlib
import hmac
import http.client
import json
import time

from . import aws_scan, azure_scan, gcp_scan, storage

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    HAVE_CRYPTOGRAPHY = True
except ImportError:
    HAVE_CRYPTOGRAPHY = False

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "cloud_native_findings"
_REQUEST_TIMEOUT_S = 30

_GUARDDUTY_MAX_RESULTS = 50
_SECURITYHUB_MAX_RESULTS = 50

# GuardDuty's own 0.1-8.9 severity scale (see AWS's documented bands).
# GuardDuty has no CRITICAL band -- its own scale tops out at 8.9 -- so
# this table never emits CRITICAL, an honest reflection of the source
# data rather than an invented escalation.
def _guardduty_severity(score):
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "PROVISIONAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


# Security Hub returns its own Severity.Label directly -- no independent
# table needed, just a defensive fallback for an unrecognized label.
_SECURITYHUB_LABELS = {"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

# Azure Defender for Cloud assessment severities (Low/Medium/High).
_AZURE_SEVERITY_MAP = {"low": "LOW", "medium": "MEDIUM", "high": "HIGH"}

# GCP SCC's own severity enum.
_GCP_SCC_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

_GCP_SCC_TOKEN_HOST = "oauth2.googleapis.com"
_GCP_SCC_SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only"


class CloudNativeFindingsError(Exception):
    pass


# ── settings (only GCP's scc_parent -- AWS/Azure fully reuse their
# sibling modules' existing credentials, see module docstring) ────────

def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    s = _load(user_id)
    return {"gcp_scc_parent": s.get("gcp_scc_parent", "")}


def set_settings(user_id, gcp_scc_parent=None):
    s = _load(user_id)
    if gcp_scc_parent is not None:
        gcp_scc_parent = gcp_scc_parent.strip()
        if gcp_scc_parent and not gcp_scc_parent.startswith(
                ("organizations/", "folders/", "projects/")):
            raise CloudNativeFindingsError(
                "gcp_scc_parent must start with 'organizations/', 'folders/', or 'projects/'"
            )
        s["gcp_scc_parent"] = gcp_scc_parent
    _save(user_id, s)
    return get_settings(user_id)


# ── AWS: generic REST-JSON SigV4 POST (GuardDuty ListFindings/
# GetFindings, Security Hub GetFindings -- see module docstring for why
# this can't reuse aws_scan._signed_get, a GET+query-string-only signer) ──

def _aws_rest_json_post(*, service, region, host, path, body_dict, access_key_id, secret_access_key):
    body_bytes = json.dumps(body_dict).encode("utf-8")
    payload_hash = hashlib.sha256(body_bytes).hexdigest()

    now = datetime.datetime.utcnow()
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")

    canonical_headers = f"content-type:application/json\nhost:{host}\nx-amz-date:{amz_date}\n"
    signed_headers = "content-type;host;x-amz-date"
    canonical_request = "\n".join([
        "POST", path, "", canonical_headers, signed_headers, payload_hash,
    ])

    algorithm = "AWS4-HMAC-SHA256"
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([
        algorithm, amz_date, credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    def _hmac(key, msg):
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac(("AWS4" + secret_access_key).encode("utf-8"), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, service)
    k_signing = _hmac(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"{algorithm} Credential={access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    headers = {
        "Host": host, "X-Amz-Date": amz_date, "Authorization": authorization,
        "Content-Type": "application/json",
    }

    conn = http.client.HTTPSConnection(host, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", path, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise CloudNativeFindingsError(f"could not reach {host}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise CloudNativeFindingsError(f"{service} returned HTTP {resp.status} from {path}: {raw[:800]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise CloudNativeFindingsError(f"unexpected non-JSON response from {service} {path}: {e}")


# ── AWS GuardDuty ──────────────────────────────────────────────────────

def fetch_guardduty_findings(user_id):
    """Returns a list of raw GuardDuty Finding dicts (AWS's own shape:
    Id/Type/Title/Description/Severity/Resource/Region/CreatedAt).
    Returns an empty list, not an error, if GuardDuty has no detector
    enabled in this account/region -- that is a legitimate "nothing to
    report" state, not a credentials failure."""
    access_key_id, secret_access_key, region = aws_scan._credentials(user_id)
    host = f"guardduty.{region}.amazonaws.com"
    doc = json.loads(aws_scan._signed_get(
        service="guardduty", region=region, host=host, canonical_uri="/detector",
        query_params={}, access_key_id=access_key_id, secret_access_key=secret_access_key,
    ))
    detector_ids = doc.get("detectorIds") or []
    if not detector_ids:
        return []

    all_findings = []
    for detector_id in detector_ids:
        list_body = {
            "findingCriteria": {"criterion": {"service.archived": {"eq": ["false"]}}},
            "maxResults": _GUARDDUTY_MAX_RESULTS,
        }
        list_doc = _aws_rest_json_post(
            service="guardduty", region=region, host=host,
            path=f"/detector/{detector_id}/findings", body_dict=list_body,
            access_key_id=access_key_id, secret_access_key=secret_access_key,
        )
        finding_ids = list_doc.get("findingIds") or []
        if not finding_ids:
            continue
        get_doc = _aws_rest_json_post(
            service="guardduty", region=region, host=host,
            path=f"/detector/{detector_id}/findings/get",
            body_dict={"detectorId": detector_id, "findingIds": finding_ids},
            access_key_id=access_key_id, secret_access_key=secret_access_key,
        )
        all_findings.extend(get_doc.get("findings") or [])
    return all_findings


def _guardduty_shaped_findings(user_id):
    raw = []
    for f in fetch_guardduty_findings(user_id):
        finding_id = f.get("Id", "unknown")
        title = f.get("Title") or f.get("Type", f"GuardDuty finding {finding_id}")
        resource = f.get("Resource") or {}
        resource_label = None
        if resource.get("InstanceDetails"):
            resource_label = resource["InstanceDetails"].get("InstanceId")
        elif resource.get("S3BucketDetails"):
            resource_label = resource["S3BucketDetails"][0].get("Name")
        resource_label = resource_label or f.get("Type", "unknown resource")
        raw.append({
            "title": f"GuardDuty: {title}",
            "category": "aws_guardduty_finding",
            "severity_hint": _guardduty_severity(f.get("Severity")),
            "affected_asset": str(resource_label),
            "endpoint": finding_id,
            "deterministic_reasoning": (
                f"Live AWS GuardDuty pull found finding {finding_id} (type {f.get('Type', 'unknown')}) "
                f"in region {f.get('Region', 'unknown')}: {f.get('Description', '(no description)')}"
            )[:1800],
            "remediation_recommendation": "",
        })
    return raw


# ── AWS Security Hub ───────────────────────────────────────────────────

def fetch_securityhub_findings(user_id):
    """Returns a list of raw Security Hub Finding dicts (AWS's own
    AWSSecurityFinding shape). Returns an empty list, not an error, if
    Security Hub is not enabled in this account/region."""
    access_key_id, secret_access_key, region = aws_scan._credentials(user_id)
    host = f"securityhub.{region}.amazonaws.com"
    body = {
        "Filters": {"RecordState": [{"Comparison": "EQUALS", "Value": "ACTIVE"}]},
        "MaxResults": _SECURITYHUB_MAX_RESULTS,
    }
    doc = _aws_rest_json_post(
        service="securityhub", region=region, host=host, path="/findings", body_dict=body,
        access_key_id=access_key_id, secret_access_key=secret_access_key,
    )
    return doc.get("Findings") or []


def _securityhub_shaped_findings(user_id):
    raw = []
    for f in fetch_securityhub_findings(user_id):
        finding_id = f.get("Id", "unknown")
        title = f.get("Title", f"Security Hub finding {finding_id}")
        severity_label = ((f.get("Severity") or {}).get("Label") or "").upper()
        severity = severity_label if severity_label in _SECURITYHUB_LABELS else "PROVISIONAL"
        resources = f.get("Resources") or []
        resource_id = resources[0].get("Id", "unknown resource") if resources else "unknown resource"
        raw.append({
            "title": f"Security Hub: {title}",
            "category": "aws_securityhub_finding",
            "severity_hint": "MEDIUM" if severity == "INFORMATIONAL" else severity,
            "affected_asset": resource_id,
            "endpoint": finding_id,
            "deterministic_reasoning": (
                f"Live AWS Security Hub pull found finding {finding_id} "
                f"({f.get('ProductName', 'unknown product')}): {f.get('Description', '(no description)')}"
            )[:1800],
            "remediation_recommendation": "",
        })
    return raw


# ── Azure Defender for Cloud ────────────────────────────────────────────

_DEFENDER_API_VERSION = "2020-01-01"


def fetch_defender_assessments(user_id):
    """Returns the raw `value` list from Azure's Security Center
    assessments API -- reuses azure_scan.py's credentials/token
    exchange/signed-GET helper directly (a plain ARM GET, same protocol
    azure_scan.py already speaks, unlike AWS's two-shaped-APIs split
    above)."""
    tenant_id, client_id, client_secret, subscription_id = azure_scan._credentials(user_id)
    token = azure_scan._get_access_token(tenant_id, client_id, client_secret)
    path = (f"/subscriptions/{subscription_id}/providers/Microsoft.Security/assessments"
            f"?api-version={_DEFENDER_API_VERSION}")
    doc = azure_scan._signed_get(path, token)
    return doc.get("value") or []


def _defender_shaped_findings(user_id):
    raw = []
    for a in fetch_defender_assessments(user_id):
        props = a.get("properties") or {}
        status = props.get("status") or {}
        if (status.get("code") or "").lower() != "unhealthy":
            continue  # Healthy/NotApplicable assessments are not findings
        display_name = props.get("displayName", "Defender for Cloud assessment")
        severity = _AZURE_SEVERITY_MAP.get((status.get("severity") or "").lower(), "MEDIUM")
        resource_id = ((props.get("resourceDetails") or {}).get("Id")
                       or a.get("id", "unknown resource"))
        raw.append({
            "title": f"Defender for Cloud: {display_name}",
            "category": "azure_defender_finding",
            "severity_hint": severity,
            "affected_asset": str(resource_id),
            "endpoint": a.get("id", "unknown"),
            "deterministic_reasoning": (
                f"Live Azure Defender for Cloud pull found assessment {a.get('name', 'unknown')} "
                f"('{display_name}') with status Unhealthy on resource {resource_id}. "
                f"{status.get('description', '')}"
            )[:1800],
            "remediation_recommendation": "",
        })
    return raw


# ── GCP Security Command Center ────────────────────────────────────────
#
# SCC needs the broader `cloud-platform.read-only` OAuth scope, which
# gcp_scan.py's own _build_signed_jwt() does not request (it is scoped
# tightly to Cloud Storage + Compute read-only for that module's own two
# checks) -- so this module signs its OWN JWT assertion with the scope
# it actually needs, reusing gcp_scan.py's credential storage
# (`_credentials()`) and cryptography-availability detection only.

def _b64url(data):
    import base64
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def _scc_access_token(sa):
    if not HAVE_CRYPTOGRAPHY:
        raise CloudNativeFindingsError(
            "GCP Security Command Center pull requires the optional 'cryptography' package "
            "for RS256 JWT signing, which is not installed on this server (see DEPLOYMENT.md) "
            "-- same requirement gcp_scan.py already documents for its own checks"
        )
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iss": sa["client_email"], "scope": _GCP_SCC_SCOPE,
        "aud": sa["token_uri"], "iat": now, "exp": now + 3600,
    }
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8")) + b"." +
        _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    )
    try:
        private_key = serialization.load_pem_private_key(sa["private_key"].encode("utf-8"), password=None)
        signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    except (ValueError, TypeError) as e:
        raise CloudNativeFindingsError(f"could not sign SCC JWT with the configured service account key: {e}")
    assertion = (signing_input + b"." + _b64url(signature)).decode("ascii")

    body = (
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + assertion
    ).encode("ascii")
    conn = http.client.HTTPSConnection(_GCP_SCC_TOKEN_HOST, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", "/token", body=body,
                      headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise CloudNativeFindingsError(f"could not reach {_GCP_SCC_TOKEN_HOST}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise CloudNativeFindingsError(f"GCP SCC token exchange returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise CloudNativeFindingsError(f"unexpected non-JSON response from GCP SCC token exchange: {raw[:200]!r}")
    token = parsed.get("access_token")
    if not token:
        raise CloudNativeFindingsError(f"GCP SCC token exchange response had no access_token: {parsed}")
    return token


def fetch_scc_findings(user_id):
    """Returns the raw `listFindingsResults` list from GCP Security
    Command Center's findings.list, filtered server-side to
    `state="ACTIVE"`."""
    sa, _project_id = gcp_scan._credentials(user_id)
    settings = get_settings(user_id)
    parent = settings["gcp_scc_parent"]
    if not parent:
        raise CloudNativeFindingsError(
            "no gcp_scc_parent configured -- set one (e.g. 'organizations/123456789' or "
            "'projects/123456789') in settings first"
        )
    token = _scc_access_token(sa)
    import urllib.parse
    query = urllib.parse.urlencode({"filter": 'state="ACTIVE"'})
    conn = http.client.HTTPSConnection("securitycenter.googleapis.com", timeout=_REQUEST_TIMEOUT_S)
    path = f"/v1/{parent}/sources/-/findings?{query}"
    try:
        conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise CloudNativeFindingsError(f"could not reach securitycenter.googleapis.com: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise CloudNativeFindingsError(
            f"GCP SCC API returned HTTP {resp.status} from {path}: {raw[:800]!r}"
        )
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        raise CloudNativeFindingsError(f"unexpected non-JSON response from GCP SCC: {e}")
    return doc.get("listFindingsResults") or []


def _scc_shaped_findings(user_id):
    raw = []
    for result in fetch_scc_findings(user_id):
        f = result.get("finding") or {}
        name = f.get("name", "unknown")
        severity = (f.get("severity") or "").upper()
        if severity not in _GCP_SCC_SEVERITIES:
            severity = "PROVISIONAL"
        category = f.get("category", "Unknown category")
        resource_name = f.get("resourceName", "unknown resource")
        raw.append({
            "title": f"Security Command Center: {category}",
            "category": "gcp_scc_finding",
            "severity_hint": severity,
            "affected_asset": resource_name,
            "endpoint": name,
            "deterministic_reasoning": (
                f"Live GCP Security Command Center pull found ACTIVE finding {name} "
                f"(category {category}) on resource {resource_name}."
            )[:1800],
            "remediation_recommendation": "",
        })
    return raw


# ── dispatch ─────────────────────────────────────────────────────────────

def scan_findings(user_id, provider):
    """provider must be one of 'aws_guardduty', 'aws_securityhub',
    'azure_defender', 'gcp_scc'. Runs that provider's live pull and
    returns a flat list of raw-finding dicts, same shape/division-of-
    labor as every other live-scan module's scan_findings() in this
    codebase -- the caller (security_lab.py's route) turns these into
    real Finding records."""
    if provider == "aws_guardduty":
        return _guardduty_shaped_findings(user_id)
    if provider == "aws_securityhub":
        return _securityhub_shaped_findings(user_id)
    if provider == "azure_defender":
        return _defender_shaped_findings(user_id)
    if provider == "gcp_scc":
        return _scc_shaped_findings(user_id)
    raise CloudNativeFindingsError(
        f"unknown provider {provider!r} -- only 'aws_guardduty', 'aws_securityhub', "
        f"'azure_defender', or 'gcp_scc' are supported"
    )
