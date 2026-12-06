# -*- coding: utf-8 -*-
"""
orchestra_security/azure_scan.py — live, read-only Azure account
scanning (v24): Storage Account public-access settings and Network
Security Group rules open to the internet, completing the AWS
(v22)/GCP (v23)/Azure cloud-scanning trio with the exact same posture
and honesty framing — read those two modules' docstrings alongside
this one for the shared reasoning ("operator-configured infrastructure,
not an assessment target", why this bypasses `runner.py`'s scope
pipeline, why findings are created directly by the route rather than
through a `runner.py` adapter).

**No optional dependency needed, unlike v23's GCP scan**: Azure's
service-principal "client credentials" OAuth2 flow authenticates with a
plain client ID + client SECRET (a shared secret, like a password) —
there is no RSA-signed-JWT step the way GCP's service-account flow
requires, so this module needs nothing beyond stdlib `http.client` and
`urllib.parse` for the token exchange and every actual Azure Resource
Manager (ARM) API call.

**Read-only, by construction**: every Azure API call this module
issues is a `GET` (the ARM control-plane API for listing storage
accounts and NSGs). There is no code path capable of constructing a
mutating request.

**What "public access" means for Azure Storage, and its real limit**:
this module checks the STORAGE ACCOUNT's own `allowBlobPublicAccess`
property (an account-level setting controlling whether ANY container
in that account is ALLOWED to be configured for public (anonymous)
read access) — a flagged account means public access is PERMITTED at
the account level, not that any specific container is actually
configured public. Confirming an actual public container requires a
second, container-level API call authenticated with the storage
account's own access key (a different, more sensitive credential this
module does not ask for or use) — out of scope for this version. A
flagged finding here is "this account allows the possibility," not "a
container is confirmed public," and the finding text says so
explicitly.

**Azure RBAC role actually required** (documented, not enforced): the
service principal needs the built-in `Reader` role (or a custom role
granting `Microsoft.Storage/storageAccounts/read` and
`Microsoft.Network/networkSecurityGroups/read`) at the subscription or
resource-group scope being scanned. A principal with broader access
simply works; this module asks for nothing beyond these two read
operations.

**v30 addition — unrestricted egress (Outbound)**: alongside the
original inbound check, `list_nsg_rules()`/`scan_findings()` now also
flag Outbound Allow rules whose destination is the entire internet,
scored MEDIUM (never CRITICAL/HIGH) -- same reasoning aws_scan.py's/
gcp_scan.py's v30 additions document.

**What this does NOT do** (honesty, not a roadmap): no per-container
ACL/public-access confirmation (see above), no Azure AD/RBAC
assignment review, no Azure Policy/Defender for Cloud findings import,
no Key Vault/App Service/AKS/SQL configuration inspection, no
multi-subscription scanning (one subscription per configured service
principal + subscription_id), no pagination beyond one page of
storage accounts/NSGs (ARM's list APIs return all results in a single
page for most subscriptions' scale; a subscription with an extremely
large number of resources beyond one page is not fully covered by this
version).
"""

import http.client
import json
import urllib.parse

from . import storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "azure_scan"
_REQUEST_TIMEOUT_S = 20
_TOKEN_HOST = "login.microsoftonline.com"
_ARM_HOST = "management.azure.com"
_ARM_SCOPE = "https://management.azure.com/.default"
_STORAGE_API_VERSION = "2023-01-01"
_NETWORK_API_VERSION = "2023-05-01"

# port -> label, same curated "sensitive service port" spirit as
# aws_scan.py's/gcp_scan.py's own independent tables -- kept as its own
# copy here, deliberately not imported from either sibling module, so
# this module has no cross-module coupling.
_SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL",
                     27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch"}

_INTERNET_SOURCE_PREFIXES = {"*", "0.0.0.0/0", "internet", "any"}


class AzureScanError(Exception):
    pass


# ── settings ──────────────────────────────────────────────────────────

def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    """Never returns the client secret -- only whether one is
    configured, plus the non-secret identifying fields, same
    "configured: true/false" convention as every other credential
    settings view in this codebase."""
    s = _load(user_id)
    return {
        "tenant_id": s.get("tenant_id", ""),
        "client_id": s.get("client_id", ""),
        "subscription_id": s.get("subscription_id", ""),
        "secret_configured": bool(s.get("client_secret")),
    }


def set_settings(user_id, tenant_id=None, client_id=None, client_secret=None, subscription_id=None):
    s = _load(user_id)
    if tenant_id is not None:
        s["tenant_id"] = tenant_id.strip()
    if client_id is not None:
        s["client_id"] = client_id.strip()
    if client_secret is not None:
        s["client_secret"] = client_secret.strip()
    if subscription_id is not None:
        s["subscription_id"] = subscription_id.strip()
    _save(user_id, s)
    return get_settings(user_id)


def _credentials(user_id):
    s = _load(user_id)
    tenant_id = (s.get("tenant_id") or "").strip()
    client_id = (s.get("client_id") or "").strip()
    client_secret = (s.get("client_secret") or "").strip()
    subscription_id = (s.get("subscription_id") or "").strip()
    missing = [name for name, val in [("tenant_id", tenant_id), ("client_id", client_id),
                                       ("client_secret", client_secret),
                                       ("subscription_id", subscription_id)] if not val]
    if missing:
        raise AzureScanError(f"missing Azure settings: {', '.join(missing)} -- set them first")
    return tenant_id, client_id, client_secret, subscription_id


# ── OAuth2 client-credentials token exchange ──────────────────────────

def _get_access_token(tenant_id, client_id, client_secret):
    body = urllib.parse.urlencode({
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": _ARM_SCOPE,
        "grant_type": "client_credentials",
    }).encode("ascii")
    conn = http.client.HTTPSConnection(_TOKEN_HOST, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", f"/{tenant_id}/oauth2/v2.0/token", body=body,
                      headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise AzureScanError(f"could not reach {_TOKEN_HOST}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise AzureScanError(f"Azure token exchange returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise AzureScanError(f"unexpected non-JSON response from Azure token exchange: {raw[:200]!r}")
    token = parsed.get("access_token")
    if not token:
        raise AzureScanError(f"Azure token exchange response had no access_token: {parsed}")
    return token


def _signed_get(path, token):
    conn = http.client.HTTPSConnection(_ARM_HOST, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise AzureScanError(f"could not reach {_ARM_HOST}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise AzureScanError(f"Azure API returned HTTP {resp.status} from {path}: {raw[:800]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise AzureScanError(f"unexpected non-JSON response from {path}: {e}")


# ── Storage Accounts ───────────────────────────────────────────────────

def list_storage_accounts(user_id):
    tenant_id, client_id, client_secret, subscription_id = _credentials(user_id)
    token = _get_access_token(tenant_id, client_id, client_secret)
    path = (f"/subscriptions/{subscription_id}/providers/Microsoft.Storage/storageAccounts"
            f"?api-version={_STORAGE_API_VERSION}")
    doc = _signed_get(path, token)
    accounts = []
    for item in doc.get("value", []):
        props = item.get("properties", {}) or {}
        accounts.append({
            "name": item.get("name", ""),
            "allow_blob_public_access": props.get("allowBlobPublicAccess"),
            "minimum_tls_version": props.get("minimumTlsVersion", ""),
        })
    return accounts


# ── Network Security Groups ───────────────────────────────────────────

def list_nsg_rules(user_id):
    """(v30 update: also returns outbound rules whose DESTINATION is
    the entire internet, under `open_egress_rules` -- the outbound
    mirror of the existing inbound `open_rules` check.)"""
    tenant_id, client_id, client_secret, subscription_id = _credentials(user_id)
    token = _get_access_token(tenant_id, client_id, client_secret)
    path = (f"/subscriptions/{subscription_id}/providers/Microsoft.Network/networkSecurityGroups"
            f"?api-version={_NETWORK_API_VERSION}")
    doc = _signed_get(path, token)
    nsgs = []
    for item in doc.get("value", []):
        name = item.get("name", "")
        rules = (item.get("properties", {}) or {}).get("securityRules", []) or []
        open_rules = []
        open_egress_rules = []
        for rule in rules:
            rprops = rule.get("properties", {}) or {}
            if rprops.get("access") != "Allow":
                continue
            port_range = rprops.get("destinationPortRange") or ",".join(
                rprops.get("destinationPortRanges") or []) or "*"
            if rprops.get("direction") == "Inbound":
                source_prefixes = rprops.get("sourceAddressPrefixes") or (
                    [rprops["sourceAddressPrefix"]] if rprops.get("sourceAddressPrefix") else []
                )
                if any((p or "").lower() in _INTERNET_SOURCE_PREFIXES for p in source_prefixes):
                    open_rules.append({"name": rule.get("name", ""), "port_range": port_range})
            elif rprops.get("direction") == "Outbound":
                dest_prefixes = rprops.get("destinationAddressPrefixes") or (
                    [rprops["destinationAddressPrefix"]] if rprops.get("destinationAddressPrefix") else []
                )
                if any((p or "").lower() in _INTERNET_SOURCE_PREFIXES for p in dest_prefixes):
                    open_egress_rules.append({"name": rule.get("name", ""), "port_range": port_range})
        nsgs.append({"name": name, "open_rules": open_rules, "open_egress_rules": open_egress_rules})
    return nsgs


def _rule_is_sensitive(port_range):
    if port_range == "*":
        return True
    for part in port_range.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            try:
                lo, hi = int(lo), int(hi)
            except ValueError:
                return True
            if any(lo <= sp <= hi for sp in _SENSITIVE_PORTS):
                return True
        else:
            try:
                if int(part) in _SENSITIVE_PORTS:
                    return True
            except ValueError:
                return True
    return False


# ── finding-shaping ────────────────────────────────────────────────────

def scan_findings(user_id):
    """Runs both scans and returns a flat list of raw-finding dicts,
    same shape/division-of-labor as v22's aws_scan.scan_findings() /
    v23's gcp_scan.scan_findings() -- the caller (security_lab.py's
    route) turns these into real Finding records."""
    raw = []

    for account in list_storage_accounts(user_id):
        if account["allow_blob_public_access"] is not False:
            raw.append({
                "title": f"Storage account '{account['name']}' permits public blob access",
                "category": "azure_storage_public_access_allowed",
                "severity_hint": "MEDIUM",
                "affected_asset": account["name"],
                "endpoint": account["name"],
                "deterministic_reasoning": (
                    f"Live Azure API scan found storage account '{account['name']}' has "
                    f"allowBlobPublicAccess={account['allow_blob_public_access']!r} -- this "
                    f"PERMITS (does not by itself confirm) any container in this account to be "
                    f"configured for anonymous public read access. Confirming whether a specific "
                    f"container is actually public requires a separate container-level check with "
                    f"the storage account's own access key, which this scan does not perform."
                ),
                "remediation_recommendation": (
                    "Set allowBlobPublicAccess to false at the storage account level unless a "
                    "specific container's public access is a deliberate, documented requirement, "
                    "in which case scope this setting as narrowly as possible."
                ),
            })
        if account["minimum_tls_version"] and account["minimum_tls_version"] not in ("TLS1_2", "TLS1_3"):
            raw.append({
                "title": f"Storage account '{account['name']}' allows TLS below 1.2",
                "category": "azure_storage_weak_tls",
                "severity_hint": "MEDIUM",
                "affected_asset": account["name"],
                "endpoint": account["name"],
                "deterministic_reasoning": (
                    f"Storage account '{account['name']}' has minimumTlsVersion="
                    f"{account['minimum_tls_version']!r}, allowing connections using an outdated, "
                    f"weaker TLS version."
                ),
                "remediation_recommendation": "Set the storage account's minimum TLS version to 1.2 or higher.",
            })

    for nsg in list_nsg_rules(user_id):
        for rule in nsg["open_rules"]:
            if not _rule_is_sensitive(rule["port_range"]):
                continue
            raw.append({
                "title": f"NSG '{nsg['name']}' rule '{rule['name']}' allows {rule['port_range']} from the internet",
                "category": "azure_nsg_open_to_internet",
                "severity_hint": "CRITICAL" if rule["port_range"] == "*" else "HIGH",
                "affected_asset": nsg["name"],
                "endpoint": nsg["name"],
                "deterministic_reasoning": (
                    f"Live Azure API scan found NSG '{nsg['name']}' has an Allow/Inbound rule "
                    f"'{rule['name']}' for port range {rule['port_range']} with a source of the "
                    f"entire internet (*, 0.0.0.0/0, or the 'Internet' service tag)."
                ),
                "remediation_recommendation": (
                    "Restrict this rule's source to only the specific IP ranges that need access, "
                    "or remove the rule entirely if it is unused."
                ),
            })
        # (v30) Outbound mirror of the inbound check above -- see
        # list_nsg_rules()'s docstring. Scored lower (MEDIUM) than the
        # inbound finding, same reasoning as aws_scan.py's/gcp_scan.py's
        # v30 egress additions.
        for rule in nsg["open_egress_rules"]:
            if not _rule_is_sensitive(rule["port_range"]):
                continue
            raw.append({
                "title": f"NSG '{nsg['name']}' rule '{rule['name']}' allows outbound "
                         f"{rule['port_range']} to the internet",
                "category": "azure_nsg_open_egress_to_internet",
                "severity_hint": "MEDIUM",
                "affected_asset": nsg["name"],
                "endpoint": nsg["name"],
                "deterministic_reasoning": (
                    f"Live Azure API scan found NSG '{nsg['name']}' has an Allow/Outbound rule "
                    f"'{rule['name']}' for port range {rule['port_range']} with a destination of "
                    f"the entire internet (*, 0.0.0.0/0, or the 'Internet' service tag) -- flagged "
                    f"for defense-in-depth review, not necessarily a misconfiguration."
                ),
                "remediation_recommendation": (
                    "For resources handling sensitive data, consider restricting outbound traffic "
                    "to only the specific destinations/ports actually needed."
                ),
            })

    return raw
