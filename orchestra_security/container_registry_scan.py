# -*- coding: utf-8 -*-
"""
orchestra_security/container_registry_scan.py — v25's live container
registry vulnerability scanning: AWS ECR and GCP Artifact Registry,
pulling each provider's OWN NATIVE image-scan results, completing the
"live cloud account scanning" family alongside aws_scan.py/gcp_scan.py/
azure_scan.py/k8s_scan.py with the same posture and honesty framing —
operator-configured infrastructure (the registry account itself), not
an assessment scope target, so this bypasses runner.py's scope pipeline
and creates findings directly from the route handler.

**Relationship to container_scan.py (v20)**: that module is import-only
— a reviewer runs `trivy image ...`/`grype ...` themselves and uploads
the JSON report, no network/registry access at all, and every finding
lands under the single `container_vuln` category. This module is the
live counterpart for the two major cloud registries: it calls each
registry's OWN NATIVE vulnerability scanning feature (ECR's built-in
image scanning, GCP Artifact Registry's Container Analysis /
On-Demand Scanning) directly, rather than requiring a manual Trivy/
Grype run + upload. Findings use DIFFERENT category prefixes
(`container_ecr_vuln`/`container_gcr_vuln`, not `container_vuln`) so a
reviewer can always tell, from the category alone, whether a container
finding came from an uploaded Trivy/Grype report or a live registry
pull — the two paths can disagree (ECR/GCP's own scanner uses a
different vulnerability database/cadence than Trivy/Grype) and should
never be silently conflated as the same evidence source.

**Docker Hub is deliberately NOT covered** (honesty, not an oversight):
Docker Hub's free tier has no native, API-accessible vulnerability
scan equivalent to ECR's built-in scanning or GCP's Container Analysis
— Docker Scout (Docker's own scanning product) requires a paid
plan/separate product integration this codebase does not have access
to validate against. Rather than build an untested integration against
a product this project cannot verify, Docker Hub support is left out of
this version entirely.

**AWS ECR**: authenticates with the SAME access key ID + secret access
key already configured for `aws_scan.py` (this module reads those
settings directly; there is no separate ECR credential step) and calls
ECR's JSON-protocol API (`DescribeRepositories`, `DescribeImages`,
`DescribeImageScanFindings`) via a hand-rolled AWS Signature Version 4
implementation SPECIFIC TO THIS MODULE — deliberately NOT added to
`aws_scan.py`, whose module docstring makes an explicit "every request
is a GET" claim; ECR's JSON API is POST-based (AWS's JSON 1.1 protocol,
not the GET+query-string protocol S3/EC2 use), so reusing that claim
would be false. Every ECR call here is still read-only in effect —
`Describe*` actions only, nothing that creates, deletes, or triggers a
new scan — but structurally these are POST requests, an important
enough distinction that this module keeps its own signer rather than
stretching aws_scan.py's "GET-only" guarantee to cover it.

**GCP Artifact Registry / Container Analysis**: authenticates with the
SAME service account key already configured for `gcp_scan.py` (read
directly from its settings), but requests a DIFFERENT OAuth2 scope
(`cloud-platform.read-only`, for the Container Analysis API) than
gcp_scan.py's own token exchange requests (storage/compute read-only) —
so this module signs and exchanges its OWN JWT assertion for its own
access token, rather than calling gcp_scan.py's internal token-exchange
function (which is hardcoded to the wrong scope for this API). Same
optional `cryptography` dependency requirement as gcp_scan.py, same
auto-detection pattern, independently re-checked in this module (no
cross-module `HAVE_CRYPTOGRAPHY` sharing, consistent with every other
"no cross-module coupling" convention in this codebase).

**Read-only in effect, by construction**: every request either client
issues is a read (`Describe*` for ECR; `GET`/`list` for GCP's
Container Analysis `occurrences`). Neither client has a code path
capable of pushing an image, deleting a repository, or triggering a new
scan.

**What this does NOT do** (honesty, not a roadmap): Docker Hub support
(see above). Does not scan every image in every repository — capped at
the first page of repositories and the first
`_MAX_IMAGES_PER_REPOSITORY` images per repository (a registry with
more than that is not fully covered by this version, same single-page
caveat every other live-scan module in this codebase already carries).
ECR: only images whose `imageScanStatus.status == "COMPLETE"` are
queried for findings (an image ECR hasn't finished scanning yet, or
that was pushed with scan-on-push disabled, is skipped rather than
treated as clean). GCP: relies on Container Analysis occurrences
already existing for a resource (this module does not trigger an
on-demand scan itself — see the module docstring's "read-only in
effect" note above).
"""

import base64
import http.client
import json
import time
import urllib.parse

from . import aws_scan, gcp_scan, storage

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    HAVE_CRYPTOGRAPHY = True
except ImportError:
    HAVE_CRYPTOGRAPHY = False

_REQUEST_TIMEOUT_S = 30
_MAX_REPOSITORIES = 20
_MAX_IMAGES_PER_REPOSITORY = 20

_ECR_SEVERITIES = {"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNDEFINED"}
_ECR_SEVERITY_MAP = {
    "INFORMATIONAL": "INFO", "LOW": "LOW", "MEDIUM": "MEDIUM",
    "HIGH": "HIGH", "CRITICAL": "CRITICAL", "UNDEFINED": "UNKNOWN",
}

_GCP_CONTAINER_ANALYSIS_SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only"
_GCP_TOKEN_URL_HOST = "oauth2.googleapis.com"
_GCP_TOKEN_URL_PATH = "/token"
_GCP_SEVERITY_MAP = {
    "MINIMAL": "INFO", "LOW": "LOW", "MEDIUM": "MEDIUM",
    "HIGH": "HIGH", "CRITICAL": "CRITICAL", "SEVERITY_UNSPECIFIED": "UNKNOWN",
}


class ContainerRegistryScanError(Exception):
    pass


# ── AWS ECR ──────────────────────────────────────────────────────────

def _ecr_signed_post(action, body_dict, *, access_key_id, secret_access_key, region):
    """Hand-rolled SigV4 for ECR's JSON 1.1 protocol -- see module
    docstring for why this is NOT reused from/added to aws_scan.py."""
    import datetime
    import hashlib
    import hmac

    host = f"ecr.{region}.amazonaws.com"
    body_bytes = json.dumps(body_dict).encode("utf-8")
    payload_hash = hashlib.sha256(body_bytes).hexdigest()

    now = datetime.datetime.utcnow()
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    target = f"AmazonEC2ContainerRegistry_V20150921.{action}"

    canonical_uri = "/"
    canonical_querystring = ""
    canonical_headers = (
        f"content-type:application/x-amz-json-1.1\n"
        f"host:{host}\n"
        f"x-amz-date:{amz_date}\n"
        f"x-amz-target:{target}\n"
    )
    signed_headers = "content-type;host;x-amz-date;x-amz-target"
    canonical_request = "\n".join([
        "POST", canonical_uri, canonical_querystring, canonical_headers, signed_headers, payload_hash,
    ])

    algorithm = "AWS4-HMAC-SHA256"
    credential_scope = f"{date_stamp}/{region}/ecr/aws4_request"
    string_to_sign = "\n".join([
        algorithm, amz_date, credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    def _hmac(key, msg):
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac(("AWS4" + secret_access_key).encode("utf-8"), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, "ecr")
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
        raise ContainerRegistryScanError(f"could not reach {host}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise ContainerRegistryScanError(f"ECR {action} returned HTTP {resp.status}: {raw[:800]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise ContainerRegistryScanError(f"unexpected non-JSON response from ECR {action}: {e}")


def list_ecr_repositories(user_id):
    access_key_id, secret_access_key, region = aws_scan._credentials(user_id)
    doc = _ecr_signed_post(
        "DescribeRepositories", {"maxResults": _MAX_REPOSITORIES},
        access_key_id=access_key_id, secret_access_key=secret_access_key, region=region,
    )
    return [r["repositoryName"] for r in doc.get("repositories", []) if r.get("repositoryName")]


def list_ecr_images(user_id, repository_name):
    access_key_id, secret_access_key, region = aws_scan._credentials(user_id)
    doc = _ecr_signed_post(
        "DescribeImages", {"repositoryName": repository_name, "maxResults": _MAX_IMAGES_PER_REPOSITORY},
        access_key_id=access_key_id, secret_access_key=secret_access_key, region=region,
    )
    return doc.get("imageDetails", [])


def get_ecr_image_scan_findings(user_id, repository_name, image_digest):
    access_key_id, secret_access_key, region = aws_scan._credentials(user_id)
    doc = _ecr_signed_post(
        "DescribeImageScanFindings",
        {"repositoryName": repository_name, "imageId": {"imageDigest": image_digest}},
        access_key_id=access_key_id, secret_access_key=secret_access_key, region=region,
    )
    return (doc.get("imageScanFindings") or {}).get("findings", [])


def _ecr_findings(user_id):
    raw = []
    for repo in list_ecr_repositories(user_id):
        for image in list_ecr_images(user_id, repo):
            status = ((image.get("imageScanStatus") or {}).get("status") or "").upper()
            if status != "COMPLETE":
                continue  # not yet scanned by ECR, or scan-on-push disabled -- skip, don't
                # treat as clean (see module docstring)
            digest = image.get("imageDigest")
            tags = image.get("imageTags") or []
            asset = f"{repo}:{tags[0]}" if tags else f"{repo}@{digest}"
            for finding in get_ecr_image_scan_findings(user_id, repo, digest):
                name = finding.get("name", "UNKNOWN-VULN")
                severity_raw = (finding.get("severity") or "UNDEFINED").upper()
                if severity_raw not in _ECR_SEVERITIES:
                    severity_raw = "UNDEFINED"
                severity = _ECR_SEVERITY_MAP[severity_raw]
                attrs = {a.get("key"): a.get("value") for a in finding.get("attributes") or []}
                pkg = attrs.get("package_name", "")
                pkg_version = attrs.get("package_version", "")
                pkg_label = f"{pkg}@{pkg_version}" if pkg else ""
                raw.append({
                    "title": f"{name} in {asset}" + (f" ({pkg_label})" if pkg_label else ""),
                    "category": "container_ecr_vuln",
                    "severity_hint": severity,
                    "affected_asset": asset,
                    "endpoint": pkg_label or asset,
                    "cve_id": name if name.startswith("CVE-") else "",
                    "deterministic_reasoning": (
                        f"Live AWS ECR image scan (DescribeImageScanFindings) found {name} "
                        f"(severity={severity_raw}) in {asset}" + (f" for {pkg_label}" if pkg_label else "")
                        + f". {finding.get('description', '')}"
                    )[:1500],
                    "remediation_recommendation": (
                        f"Rebuild the image with an updated {pkg} package." if pkg else
                        "Rebuild the image from an updated base layer addressing this CVE."
                    )[:1500],
                })
    return raw


# ── GCP Artifact Registry / Container Analysis ──────────────────────────

def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def _gcp_build_signed_jwt(sa, scope):
    if not HAVE_CRYPTOGRAPHY:
        raise ContainerRegistryScanError(
            "GCP container registry scanning requires the optional 'cryptography' package for "
            "RS256 JWT signing (same requirement gcp_scan.py already has, see DEPLOYMENT.md)"
        )
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iss": sa["client_email"], "scope": scope, "aud": sa["token_uri"],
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
        raise ContainerRegistryScanError(f"could not sign JWT with the configured service account private key: {e}")
    return (signing_input + b"." + _b64url(signature)).decode("ascii")


def _gcp_get_access_token(sa, scope):
    assertion = _gcp_build_signed_jwt(sa, scope)
    body = ("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + assertion).encode("ascii")
    conn = http.client.HTTPSConnection(_GCP_TOKEN_URL_HOST, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", _GCP_TOKEN_URL_PATH, body=body,
                      headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise ContainerRegistryScanError(f"could not reach {_GCP_TOKEN_URL_HOST}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise ContainerRegistryScanError(f"GCP token exchange returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise ContainerRegistryScanError(f"unexpected non-JSON response from GCP token exchange: {raw[:200]!r}")
    token = parsed.get("access_token")
    if not token:
        raise ContainerRegistryScanError(f"GCP token exchange response had no access_token: {parsed}")
    return token


def list_gcp_vulnerability_occurrences(user_id):
    sa, project_id = gcp_scan._credentials(user_id)
    token = _gcp_get_access_token(sa, _GCP_CONTAINER_ANALYSIS_SCOPE)
    query = urllib.parse.urlencode({"filter": 'kind="VULNERABILITY"', "pageSize": 100})
    conn = http.client.HTTPSConnection("containeranalysis.googleapis.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", f"/v1/projects/{project_id}/occurrences?{query}",
                      headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise ContainerRegistryScanError(f"could not reach containeranalysis.googleapis.com: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise ContainerRegistryScanError(f"GCP Container Analysis API returned HTTP {resp.status}: {raw[:800]!r}")
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ContainerRegistryScanError(f"unexpected non-JSON response from Container Analysis API: {e}")
    return doc.get("occurrences", []) or []


def _gcp_findings(user_id):
    raw = []
    for occ in list_gcp_vulnerability_occurrences(user_id):
        vuln = occ.get("vulnerability") or {}
        resource_uri = (occ.get("resourceUri") or "").replace("https://", "")
        note_name = occ.get("noteName", "")
        cve_id = note_name.rsplit("/", 1)[-1] if "CVE-" in note_name else ""
        severity_raw = (vuln.get("severity") or "SEVERITY_UNSPECIFIED").upper()
        severity = _GCP_SEVERITY_MAP.get(severity_raw, "UNKNOWN")
        package_issues = vuln.get("packageIssue") or []
        pkg_label = ""
        if package_issues:
            pkg = package_issues[0].get("affectedPackage", "")
            version = (package_issues[0].get("affectedVersion") or {}).get("name", "")
            pkg_label = f"{pkg}@{version}" if version else pkg
        title = vuln.get("shortDescription") or (cve_id or "GCP Container Analysis vulnerability")
        raw.append({
            "title": f"{cve_id or title} in {resource_uri}" + (f" ({pkg_label})" if pkg_label else ""),
            "category": "container_gcr_vuln",
            "severity_hint": severity,
            "affected_asset": resource_uri,
            "endpoint": pkg_label or resource_uri,
            "cve_id": cve_id,
            "deterministic_reasoning": (
                f"Live GCP Container Analysis pull found {cve_id or title} (severity={severity_raw}) "
                f"on image {resource_uri}" + (f" for {pkg_label}" if pkg_label else "")
                + f". {vuln.get('longDescription', '')}"
            )[:1500],
            "remediation_recommendation": (
                f"Rebuild the image with an updated {pkg_label.split('@')[0]} package." if pkg_label else
                "Rebuild the image from an updated base layer addressing this vulnerability."
            )[:1500],
        })
    return raw


# ── dispatch ─────────────────────────────────────────────────────────────

def scan_findings(user_id, provider):
    """provider must be 'ecr' or 'gcr'."""
    if provider == "ecr":
        return _ecr_findings(user_id)
    if provider == "gcr":
        return _gcp_findings(user_id)
    raise ContainerRegistryScanError(f"unknown provider {provider!r} -- only 'ecr' or 'gcr' are supported")
