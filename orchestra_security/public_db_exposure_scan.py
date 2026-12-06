# -*- coding: utf-8 -*-
"""
orchestra_security/public_db_exposure_scan.py — v31's live public
DATABASE exposure scan: the managed-database half of "RDS/Cloud SQL/
Redis/MongoDB open to the internet". Checks each cloud provider's OWN
native "is this instance publicly reachable" setting directly (AWS RDS
`PubliclyAccessible`, GCP Cloud SQL `ipv4Enabled` + an
`authorizedNetworks` entry of `0.0.0.0/0`) rather than inferring
exposure indirectly from a security-group/firewall-rule scan the way
`aws_scan.py`/`gcp_scan.py` already do for EC2/Compute -- a managed
database's own public-access flag is a more direct, more precise signal
than "is *some* security group open on port 3306/5432 somewhere in this
account" (which `aws_scan.py`'s existing `_SENSITIVE_PORTS` check
already partially covers, at the network layer, for self-managed
database ports).

**The Redis/MongoDB half of this feature is a SEPARATE module**:
`adapters/db_exposure_probe.py`, a `runner.NETWORK_ADAPTERS`-style live
TCP probe against the ASSESSMENT'S SCOPE TARGET (see that module's own
docstring for why: neither AWS ElastiCache nor a self-hosted/Atlas
MongoDB instance exposes a "publicly accessible" flag through a stable,
credential-light cloud API the way RDS/Cloud SQL do, and the actual
real-world exposure pattern for Redis/MongoDB has historically been
self-hosted or hastily-deployed instances reachable directly by IP, not
a managed-service configuration flag).

**Reuses the SAME AWS/GCP credentials already configured for
`aws_scan.py`/`gcp_scan.py`** (via each module's own `_credentials()`),
same "no separate credential step" convention as
`cloud_cost_monitor.py`/`cloud_native_findings.py`. No settings of its
own.

**AWS RDS**: `rds:DescribeDBInstances`, the SAME Query-protocol GET API
shape `aws_scan.py`'s EC2 check already speaks, so this module reuses
`aws_scan._signed_get()` directly (service="rds") rather than
re-implementing SigV4 signing a third time. Flags any DB instance with
`PubliclyAccessible=true` — this is AWS's own authoritative field for
"has a publicly resolvable/routable endpoint," not an inference from
security group rules (a publicly-accessible RDS instance can still be
protected by a restrictive security group; this module flags the
POTENTIAL for public exposure, matching `azure_scan.py`'s identical
"this PERMITS, does not by itself confirm a live connection succeeds"
honesty framing for storage account public access).

**GCP Cloud SQL**: `sqladmin.googleapis.com` Cloud SQL Admin API
`instances.list`. Needs the `sqlservice.admin` OAuth scope (Cloud SQL
Admin has no narrower read-only scope), which `gcp_scan.py`'s own
`_build_signed_jwt()` does not request -- like
`cloud_native_findings.py`'s GCP SCC check, this module signs its OWN
JWT assertion reusing `gcp_scan.py`'s credential storage and
`cryptography`-availability detection only. Flags an instance whose
`settings.ipConfiguration.ipv4Enabled` is true AND whose
`authorizedNetworks` list contains an explicit `0.0.0.0/0` entry (an
`ipv4Enabled` instance with a NON-empty, NON-0.0.0.0/0 authorized
network list is not flagged — Cloud SQL still requires an explicit
authorization entry to accept a public-IP connection, unlike RDS's
simpler on/off flag, so an empty or narrowly-scoped list is not itself
a finding).

**Read-only, by construction**: every request either provider's client
issues is a `GET`. No code path here can modify a database instance's
configuration.

**What this does NOT do** (honesty, not a roadmap): does not check
Azure SQL/Cosmos DB/Azure Database for PostgreSQL/MySQL public network
access settings (a THIRD, differently-shaped ARM API surface per
service type, deferred to a future version); does not check AWS
DocumentDB, Aurora Serverless Data API exposure, or ElastiCache/MemoryDB
(neither exposes a comparable "publicly accessible" flag — AWS
managed Redis/Memcached is not internet-routable by design, unlike RDS,
which is why this module does not carry a native "AWS Redis" check at
all — see `adapters/db_exposure_probe.py` for the self-hosted/Atlas
Redis and MongoDB reachability checks instead); does not attempt to
actually CONNECT to any flagged RDS/Cloud SQL instance to confirm
reachability (same "permits, does not confirm" honesty as
`azure_scan.py`'s storage check) — confirming a live connection would
require this module to know the database's own application-layer
credentials, which it neither asks for nor stores; does not paginate
beyond one page of instances for either provider (same single-page
caveat every other live-scan module in this codebase already carries).
"""

import http.client
import json
import time

from . import aws_scan, gcp_scan, xml_safety

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    HAVE_CRYPTOGRAPHY = True
except ImportError:
    HAVE_CRYPTOGRAPHY = False

_REQUEST_TIMEOUT_S = 20
_RDS_NS = "{http://rds.amazonaws.com/doc/2014-10-31/}"
_SQLADMIN_TOKEN_HOST = "oauth2.googleapis.com"
_SQLADMIN_SCOPE = "https://www.googleapis.com/auth/sqlservice.admin"


class PublicDbExposureError(Exception):
    pass


# ── AWS RDS ──────────────────────────────────────────────────────────

def list_rds_instances(user_id):
    """Returns a list of {"identifier", "engine", "publicly_accessible",
    "endpoint"} for every DB instance in the configured account/region."""
    access_key_id, secret_access_key, region = aws_scan._credentials(user_id)
    raw = aws_scan._signed_get(
        service="rds", region=region, host=f"rds.{region}.amazonaws.com", canonical_uri="/",
        query_params={"Action": "DescribeDBInstances", "Version": "2014-10-31"},
        access_key_id=access_key_id, secret_access_key=secret_access_key,
    )
    root = xml_safety.safe_fromstring(raw)
    instances = []
    for item in root.findall(f".//{_RDS_NS}DBInstance"):
        identifier = item.findtext(f"{_RDS_NS}DBInstanceIdentifier", "")
        if not identifier:
            continue
        engine = item.findtext(f"{_RDS_NS}Engine", "")
        publicly_accessible = (item.findtext(f"{_RDS_NS}PubliclyAccessible", "false") or "false").lower() == "true"
        endpoint_el = item.find(f"{_RDS_NS}Endpoint")
        address = endpoint_el.findtext(f"{_RDS_NS}Address", "") if endpoint_el is not None else ""
        port = endpoint_el.findtext(f"{_RDS_NS}Port", "") if endpoint_el is not None else ""
        instances.append({
            "identifier": identifier, "engine": engine,
            "publicly_accessible": publicly_accessible,
            "endpoint": f"{address}:{port}" if address else identifier,
        })
    return instances


def _rds_findings(user_id):
    raw = []
    for db in list_rds_instances(user_id):
        if not db["publicly_accessible"]:
            continue
        raw.append({
            "title": f"RDS instance '{db['identifier']}' ({db['engine']}) is publicly accessible",
            "category": "aws_rds_publicly_accessible",
            "severity_hint": "HIGH",
            "affected_asset": db["identifier"],
            "endpoint": db["endpoint"],
            "deterministic_reasoning": (
                f"Live AWS API scan (rds:DescribeDBInstances) found DB instance "
                f"'{db['identifier']}' ({db['engine']}) has PubliclyAccessible=true. This PERMITS "
                f"(does not by itself confirm a successful connection) reaching this database from "
                f"outside the VPC; the actual security group attached to it may still restrict access."
            ),
            "remediation_recommendation": (
                "Set PubliclyAccessible to false unless a public endpoint is a deliberate, "
                "documented requirement, and confirm the attached security group does not allow "
                "0.0.0.0/0 on the database port regardless."
            ),
        })
    return raw


# ── GCP Cloud SQL ────────────────────────────────────────────────────

def _b64url(data):
    import base64
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def _sqladmin_access_token(sa):
    if not HAVE_CRYPTOGRAPHY:
        raise PublicDbExposureError(
            "GCP Cloud SQL scanning requires the optional 'cryptography' package for RS256 JWT "
            "signing, which is not installed on this server (see DEPLOYMENT.md) -- same "
            "requirement gcp_scan.py already documents for its own checks"
        )
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iss": sa["client_email"], "scope": _SQLADMIN_SCOPE,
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
        raise PublicDbExposureError(f"could not sign Cloud SQL JWT with the configured service account key: {e}")
    assertion = (signing_input + b"." + _b64url(signature)).decode("ascii")

    body = (
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + assertion
    ).encode("ascii")
    conn = http.client.HTTPSConnection(_SQLADMIN_TOKEN_HOST, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", "/token", body=body,
                      headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise PublicDbExposureError(f"could not reach {_SQLADMIN_TOKEN_HOST}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise PublicDbExposureError(f"Cloud SQL token exchange returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise PublicDbExposureError(f"unexpected non-JSON response from Cloud SQL token exchange: {raw[:200]!r}")
    token = parsed.get("access_token")
    if not token:
        raise PublicDbExposureError(f"Cloud SQL token exchange response had no access_token: {parsed}")
    return token


def list_cloudsql_instances(user_id):
    """Returns a list of {"name", "database_version", "ipv4_enabled",
    "public_authorized"} for every Cloud SQL instance in the configured
    project."""
    sa, project_id = gcp_scan._credentials(user_id)
    token = _sqladmin_access_token(sa)
    conn = http.client.HTTPSConnection("sqladmin.googleapis.com", timeout=_REQUEST_TIMEOUT_S)
    path = f"/sql/v1beta4/projects/{project_id}/instances"
    try:
        conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise PublicDbExposureError(f"could not reach sqladmin.googleapis.com: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise PublicDbExposureError(f"Cloud SQL API returned HTTP {resp.status} from {path}: {raw[:800]!r}")
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        raise PublicDbExposureError(f"unexpected non-JSON response from {path}: {e}")

    instances = []
    for item in doc.get("items", []):
        settings = item.get("settings") or {}
        ip_config = settings.get("ipConfiguration") or {}
        ipv4_enabled = bool(ip_config.get("ipv4Enabled"))
        authorized = ip_config.get("authorizedNetworks") or []
        public_authorized = any((n.get("value") == "0.0.0.0/0") for n in authorized)
        instances.append({
            "name": item.get("name", ""),
            "database_version": item.get("databaseVersion", ""),
            "ipv4_enabled": ipv4_enabled,
            "public_authorized": public_authorized,
        })
    return instances


def _cloudsql_findings(user_id):
    raw = []
    for instance in list_cloudsql_instances(user_id):
        if not (instance["ipv4_enabled"] and instance["public_authorized"]):
            continue
        raw.append({
            "title": f"Cloud SQL instance '{instance['name']}' authorizes 0.0.0.0/0 on its public IP",
            "category": "gcp_cloudsql_public_network",
            "severity_hint": "HIGH",
            "affected_asset": instance["name"],
            "endpoint": instance["name"],
            "deterministic_reasoning": (
                f"Live GCP API scan (sqladmin.instances.list) found Cloud SQL instance "
                f"'{instance['name']}' ({instance['database_version']}) has a public IPv4 address "
                f"enabled AND an authorizedNetworks entry of 0.0.0.0/0, permitting connections from "
                f"anywhere on the internet (subject to the database's own authentication)."
            ),
            "remediation_recommendation": (
                "Remove the 0.0.0.0/0 authorized network entry and replace it with specific IP "
                "ranges that need access, or disable the public IP and require connections via "
                "Cloud SQL Auth Proxy / private IP instead."
            ),
        })
    return raw


# ── dispatch ─────────────────────────────────────────────────────────────

def scan_findings(user_id, provider):
    """provider must be 'aws_rds' or 'gcp_cloudsql'. Runs that
    provider's live pull and returns a flat list of raw-finding dicts,
    same shape/division-of-labor as every other live-scan module's
    scan_findings() in this codebase."""
    if provider == "aws_rds":
        return _rds_findings(user_id)
    if provider == "gcp_cloudsql":
        return _cloudsql_findings(user_id)
    raise PublicDbExposureError(
        f"unknown provider {provider!r} -- only 'aws_rds' or 'gcp_cloudsql' are supported"
    )
