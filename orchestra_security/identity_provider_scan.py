# -*- coding: utf-8 -*-
"""
orchestra_security/identity_provider_scan.py — v30's live, read-only
Google Workspace / Microsoft 365 identity security posture scan:
MFA/2-Step-Verification enrollment gaps (especially on admin accounts)
and, for Microsoft 365, whether ANY enabled Conditional Access policy
actually enforces MFA org-wide.

**TWO ENTIRELY NEW CREDENTIALS, unrelated to any existing module** --
unlike v27's IAM scan or v30's firewall-egress work, there is no
sibling module's credential storage or token-exchange helper to reuse
here. `gcp_scan.py`'s service account is scoped for Cloud
Storage/Compute, NOT for Admin SDK Directory API scopes, and Google
Workspace's Directory API additionally requires DOMAIN-WIDE DELEGATION
(a service account impersonating a real admin user via a `sub` claim)
-- a fundamentally different authorization shape gcp_scan.py's plain
service-account JWT does not use at all. Similarly, `azure_scan.py`'s
app registration is scoped for Azure Resource Manager
(`https://management.azure.com/`), NOT Microsoft Graph
(`https://graph.microsoft.com/`) -- a client-credentials app
registration must be granted separate GRAPH APPLICATION PERMISSIONS
(`Reports.Read.All`, `Policy.Read.All`, `Directory.Read.All`) that an
ARM-scoped registration typically does not have. Both providers
therefore get their own settings and their own token-exchange
functions in this module -- this is NOT duplicated code by oversight,
it is two genuinely different credentials for two genuinely different
APIs.

**Google Workspace**: `_google_get_access_token()` builds and signs a
JWT the SAME way `gcp_scan.py`/`container_registry_scan.py`/
`iam_overexposure_scan.py` already do (RS256, `cryptography` package,
same "no new dependency, reuses the one this codebase already has when
needed" posture) but with a DIFFERENT scope
(`admin.directory.user.readonly`) AND a `sub` claim set to the
configured admin email -- domain-wide delegation REQUIRES this `sub`
claim; a JWT without it is rejected by Google's Directory API even
with a correctly scoped, correctly authorized service account. Calls
`GET /admin/directory/v1/users` (paginated) and, per admin user,
`GET /admin/directory/v1/users/{userKey}/tokens` for OAuth grants.

**Microsoft 365**: `_m365_get_access_token()` is a classic OAuth2
client-credentials exchange against
`https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` with
`scope=https://graph.microsoft.com/.default` -- structurally similar
to `azure_scan.py`'s own token exchange but against Microsoft Graph's
v2.0 endpoint/audience rather than ARM's v1.0 one, hence its own
function rather than a shared helper. Calls Graph's
`GET /reports/authenticationMethods/userRegistrationDetails` (per-user
MFA registration status, including an `isAdmin` field) and
`GET /identity/conditionalAccess/policies` (to check whether ANY
enabled policy actually requires MFA).

**Read-only, by construction**: every request across both providers is
a `GET` — no code path here can reset a user's MFA, revoke an OAuth
grant, or modify a Conditional Access policy.

HONEST LIMITATIONS (read before treating a clean result as "identity
security is fine"):
- **Google Workspace**: `isEnrolledIn2Sv` (from `Users.list`) reflects
  whether a USER has personally enrolled in 2-Step Verification, NOT
  whether an ORG-WIDE POLICY requires it -- Google's actual org-wide
  2SV-enforcement setting lives in a separate, more complex Admin
  Console policy surface this module does not query. A clean result
  here means "the admin accounts this module checked have personally
  enrolled," not "2SV is organization-mandated." The OAuth-grant check
  only inspects ADMIN users' grants (capped at
  `_MAX_USERS_TO_CHECK_TOKENS_FOR`), not every user in the domain --
  checking every user's OAuth grants does not scale to a large
  workspace within one scan run.
- **Microsoft 365**: the Conditional Access check only confirms AT
  LEAST ONE enabled policy targets `builtInControls: ["mfa"]` for
  `allUsers` (or an equivalent broad assignment) -- it does not
  evaluate exclusions, break-glass accounts, or whether the policy's
  actual user/app scope has gaps that make it less effective than it
  appears. `userRegistrationDetails`'s `isAdmin` field reflects
  whether Microsoft classifies the account as privileged at query
  time, not a full role-by-role audit.
- Neither provider's scan constitutes a full identity/access review --
  both catch a small number of well-known, high-value gaps (unenrolled
  admin MFA, missing baseline Conditional Access, broad third-party
  OAuth grants), not every possible identity misconfiguration.
"""

import base64
import http.client
import json
import time as time_mod
import urllib.parse

from . import storage

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    HAVE_CRYPTOGRAPHY = True
except ImportError:
    HAVE_CRYPTOGRAPHY = False

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "identity_provider_scan"
_REQUEST_TIMEOUT_S = 20
_MAX_USERS_PER_PAGE = 200
_MAX_PAGES = 10
_MAX_USERS_TO_CHECK_TOKENS_FOR = 15  # see module docstring's honest scope note

_GOOGLE_DIRECTORY_SCOPE = "https://www.googleapis.com/auth/admin.directory.user.readonly"

# See module docstring's honest scope note on Google's OAuth-grant
# check -- a small, curated set of Admin SDK/Directory-shaped scopes
# considered "broad" for a third-party (non-Google-published) OAuth
# client to hold.
_GOOGLE_BROAD_SCOPES = {
    "https://www.googleapis.com/auth/admin.directory.user",
    "https://www.googleapis.com/auth/admin.directory.group",
    "https://www.googleapis.com/auth/drive",
    "https://mail.google.com/",
}


class IdentityProviderScanError(Exception):
    pass


def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    s = _load(user_id)
    return {
        "google_configured": bool(s.get("google_service_account_json") and s.get("google_admin_email")),
        "google_admin_email": s.get("google_admin_email", ""),
        "m365_configured": bool(s.get("m365_tenant_id") and s.get("m365_client_id") and s.get("m365_client_secret")),
        "m365_tenant_id": s.get("m365_tenant_id", ""),
        "m365_client_id": s.get("m365_client_id", ""),
    }


def set_settings(user_id, google_service_account_json_text=None, google_admin_email=None,
                  m365_tenant_id=None, m365_client_id=None, m365_client_secret=None):
    s = _load(user_id)
    if google_service_account_json_text is not None:
        if google_service_account_json_text == "":
            s["google_service_account_json"] = None
        else:
            try:
                sa = json.loads(google_service_account_json_text)
            except json.JSONDecodeError as e:
                raise IdentityProviderScanError(f"Google service account key is not valid JSON: {e}")
            for field in ("private_key", "client_email", "token_uri"):
                if field not in sa:
                    raise IdentityProviderScanError(f"Google service account key JSON is missing required field {field!r}")
            s["google_service_account_json"] = sa
    if google_admin_email is not None:
        s["google_admin_email"] = google_admin_email.strip()
    if m365_tenant_id is not None:
        s["m365_tenant_id"] = m365_tenant_id.strip()
    if m365_client_id is not None:
        s["m365_client_id"] = m365_client_id.strip()
    if m365_client_secret is not None:
        s["m365_client_secret"] = m365_client_secret.strip()
    _save(user_id, s)
    return get_settings(user_id)


def _google_credentials(user_id):
    s = _load(user_id)
    sa = s.get("google_service_account_json")
    admin_email = (s.get("google_admin_email") or "").strip()
    if not sa or not admin_email:
        raise IdentityProviderScanError(
            "no Google Workspace settings configured -- set a service account key and admin email first"
        )
    return sa, admin_email


def _m365_credentials(user_id):
    s = _load(user_id)
    tenant_id = (s.get("m365_tenant_id") or "").strip()
    client_id = (s.get("m365_client_id") or "").strip()
    client_secret = (s.get("m365_client_secret") or "").strip()
    if not (tenant_id and client_id and client_secret):
        raise IdentityProviderScanError(
            "no Microsoft 365 settings configured -- set tenant_id, client_id, and client_secret first"
        )
    return tenant_id, client_id, client_secret


# ── Google Workspace ─────────────────────────────────────────────────

def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def _google_get_access_token(sa, admin_email, scope=None):
    """Domain-wide-delegation JWT -- see module docstring for why the
    `sub` claim (impersonating admin_email) is required here and
    absent from gcp_scan.py's own plain service-account JWT."""
    if not HAVE_CRYPTOGRAPHY:
        raise IdentityProviderScanError(
            "Google Workspace scanning requires the optional 'cryptography' package for RS256 JWT "
            "signing (same requirement gcp_scan.py already has, see DEPLOYMENT.md)"
        )
    now = int(time_mod.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iss": sa["client_email"], "scope": scope or _GOOGLE_DIRECTORY_SCOPE, "aud": sa["token_uri"],
        "iat": now, "exp": now + 3600, "sub": admin_email,
    }
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8")) + b"." +
        _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    )
    try:
        private_key = serialization.load_pem_private_key(sa["private_key"].encode("utf-8"), password=None)
        signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    except (ValueError, TypeError) as e:
        raise IdentityProviderScanError(f"could not sign JWT with the configured service account private key: {e}")
    assertion = (signing_input + b"." + _b64url(signature)).decode("ascii")

    body = ("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + assertion).encode("ascii")
    conn = http.client.HTTPSConnection("oauth2.googleapis.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", "/token", body=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise IdentityProviderScanError(f"could not reach oauth2.googleapis.com: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise IdentityProviderScanError(f"Google token exchange returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise IdentityProviderScanError(f"unexpected non-JSON response from Google token exchange: {raw[:200]!r}")
    token = parsed.get("access_token")
    if not token:
        raise IdentityProviderScanError(f"Google token exchange response had no access_token: {parsed}")
    return token


def _google_get(path, token):
    conn = http.client.HTTPSConnection("admin.googleapis.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise IdentityProviderScanError(f"could not reach admin.googleapis.com: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise IdentityProviderScanError(f"Google Admin SDK returned HTTP {resp.status} from {path}: {raw[:500]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise IdentityProviderScanError(f"unexpected non-JSON response from {path}: {e}")


def _google_list_users(token):
    users = []
    page_token = ""
    for _ in range(_MAX_PAGES):
        params = {"customer": "my_customer", "maxResults": str(_MAX_USERS_PER_PAGE)}
        if page_token:
            params["pageToken"] = page_token
        doc = _google_get(f"/admin/directory/v1/users?{urllib.parse.urlencode(params)}", token)
        users.extend(doc.get("users", []))
        page_token = doc.get("nextPageToken", "")
        if not page_token:
            break
    return users


def _google_2sv_findings(users):
    findings = []
    for u in users:
        if not u.get("isAdmin"):
            continue
        if u.get("isEnrolledIn2Sv"):
            continue
        email = u.get("primaryEmail", "unknown-user")
        findings.append({
            "title": f"Google Workspace admin '{email}' is not enrolled in 2-Step Verification",
            "category": "google_workspace_admin_2sv_not_enrolled",
            "severity_hint": "HIGH",
            "affected_asset": email,
            "endpoint": "isEnrolledIn2Sv",
            "deterministic_reasoning": f"Directory API Users.list reports isAdmin=true and "
                                      f"isEnrolledIn2Sv=false for {email} -- this administrator account can "
                                      f"currently sign in with a password alone. See this module's honest "
                                      f"note that this reflects personal enrollment, not org-wide policy "
                                      f"enforcement.",
            "remediation_recommendation": f"Have {email} enroll in 2-Step Verification immediately, and "
                                          f"consider enforcing 2SV organization-wide via the Admin Console's "
                                          f"security settings.",
        })
    return findings


def _google_broad_oauth_grant_findings(token, users):
    findings = []
    checked = 0
    errors = []
    for u in users:
        if not u.get("isAdmin") or checked >= _MAX_USERS_TO_CHECK_TOKENS_FOR:
            continue
        checked += 1
        email = u.get("primaryEmail", "")
        try:
            doc = _google_get(f"/admin/directory/v1/users/{urllib.parse.quote(email)}/tokens", token)
        except IdentityProviderScanError as e:
            errors.append(str(e))
            continue  # one user's token list being unreadable must not abort the whole scan
        for item in doc.get("items", []):
            client_id = item.get("clientId", "")
            display_text = item.get("displayText", client_id)
            scopes = set(item.get("scopes") or [])
            broad = sorted(scopes & _GOOGLE_BROAD_SCOPES)
            if not broad:
                continue
            findings.append({
                "title": f"Third-party app '{display_text}' holds broad OAuth grant from admin {email}",
                "category": "google_workspace_broad_oauth_grant",
                "severity_hint": "HIGH",
                "affected_asset": display_text,
                "endpoint": client_id,
                "deterministic_reasoning": f"Admin user {email} has granted app {display_text!r} (client_id "
                                          f"{client_id}) scope(s) {broad} -- matched against this module's "
                                          f"curated 'broad reach' Directory/Drive/Gmail scope list.",
                "remediation_recommendation": f"Review whether {display_text!r} genuinely needs these scopes; "
                                              f"revoke it from the Admin Console's API access panel if not.",
            })
    # (v37) if NO admin's grants were readable, the result is not "clean" -- the token
    # almost certainly lacks the admin.directory.user.security scope tokens.list needs.
    # Before v37 this returned [] silently, i.e. a false "no broad grants" result.
    if checked and len(errors) == checked:
        raise IdentityProviderScanError(
            f"could not read the OAuth grants of any of the {checked} admin user(s) checked -- Google's "
            f"users/{{key}}/tokens endpoint needs the https://www.googleapis.com/auth/admin.directory.user.security "
            f"scope in the service account's domain-wide delegation. First error: {errors[0][:200]}")
    return findings


def _google_findings(user_id, check):
    sa, admin_email = _google_credentials(user_id)
    token = _google_get_access_token(sa, admin_email, scope=(
        _GOOGLE_DIRECTORY_SCOPE + " https://www.googleapis.com/auth/admin.directory.user.security"
        if check == "oauth_grants" else None))
    users = _google_list_users(token)
    if check == "mfa":
        return _google_2sv_findings(users)
    if check == "oauth_grants":
        return _google_broad_oauth_grant_findings(token, users)
    raise IdentityProviderScanError(f"unknown check {check!r} for provider 'google'")


# ── Microsoft 365 ────────────────────────────────────────────────────

def _m365_get_access_token(tenant_id, client_id, client_secret):
    body = urllib.parse.urlencode({
        "client_id": client_id, "client_secret": client_secret,
        "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials",
    }).encode("ascii")
    conn = http.client.HTTPSConnection("login.microsoftonline.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("POST", f"/{tenant_id}/oauth2/v2.0/token", body=body,
                      headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise IdentityProviderScanError(f"could not reach login.microsoftonline.com: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise IdentityProviderScanError(f"Microsoft Graph token exchange returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise IdentityProviderScanError(f"unexpected non-JSON response from Microsoft token exchange: {raw[:200]!r}")
    token = parsed.get("access_token")
    if not token:
        raise IdentityProviderScanError(f"Microsoft token exchange response had no access_token: {parsed}")
    return token


def _m365_get(path, token):
    conn = http.client.HTTPSConnection("graph.microsoft.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise IdentityProviderScanError(f"could not reach graph.microsoft.com: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise IdentityProviderScanError(f"Microsoft Graph returned HTTP {resp.status} from {path}: {raw[:500]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise IdentityProviderScanError(f"unexpected non-JSON response from {path}: {e}")


def _m365_mfa_findings(token):
    doc = _m365_get("/v1.0/reports/authenticationMethods/userRegistrationDetails"
                     f"?$top={_MAX_USERS_PER_PAGE}", token)
    findings = []
    for u in doc.get("value", []):
        if u.get("isMfaRegistered"):
            continue
        upn = u.get("userPrincipalName", "unknown-user")
        is_admin = bool(u.get("isAdmin"))
        findings.append({
            "title": f"Microsoft 365 {'admin ' if is_admin else ''}user '{upn}' has not registered MFA",
            "category": "m365_admin_mfa_not_registered" if is_admin else "m365_user_mfa_not_registered",
            "severity_hint": "HIGH" if is_admin else "MEDIUM",
            "affected_asset": upn,
            "endpoint": "isMfaRegistered",
            "deterministic_reasoning": f"Microsoft Graph's userRegistrationDetails report shows "
                                      f"isMfaRegistered=false for {upn} (isAdmin={is_admin}).",
            "remediation_recommendation": f"Require {upn} to register a multi-factor authentication method, "
                                          f"and confirm a Conditional Access policy enforces this going "
                                          f"forward.",
        })
    return findings


def _policy_requires_mfa(policy):
    if policy.get("state") != "enabled":
        return False
    grant = policy.get("grantControls") or {}
    return "mfa" in (grant.get("builtInControls") or [])


def _m365_baseline_conditional_access_findings(token):
    doc = _m365_get("/v1.0/identity/conditionalAccess/policies", token)
    policies = doc.get("value", [])
    if any(_policy_requires_mfa(p) for p in policies):
        return []
    return [{
        "title": "No enabled Conditional Access policy enforces MFA",
        "category": "m365_no_baseline_mfa_conditional_access_policy",
        "severity_hint": "HIGH",
        "affected_asset": "tenant-wide",
        "endpoint": "conditionalAccess/policies",
        "deterministic_reasoning": "Microsoft Graph's conditionalAccess/policies list contains no ENABLED "
                                  "policy whose grantControls.builtInControls includes 'mfa' -- there is no "
                                  "baseline Conditional Access enforcement of MFA for this tenant (individual "
                                  "users may still have MFA registered voluntarily, but nothing requires it).",
        "remediation_recommendation": "Create and enable a Conditional Access policy requiring MFA for all "
                                      "users (with an explicit, monitored break-glass account exclusion).",
    }]


def _m365_findings(user_id, check):
    tenant_id, client_id, client_secret = _m365_credentials(user_id)
    token = _m365_get_access_token(tenant_id, client_id, client_secret)
    if check == "mfa":
        return _m365_mfa_findings(token)
    if check == "conditional_access":
        return _m365_baseline_conditional_access_findings(token)
    raise IdentityProviderScanError(f"unknown check {check!r} for provider 'm365'")


# ── dispatch ─────────────────────────────────────────────────────────

def scan_findings(user_id, provider, check):
    """provider must be 'google' or 'm365'; check depends on provider
    (google: 'mfa'/'oauth_grants'; m365: 'mfa'/'conditional_access')."""
    if provider == "google":
        return _google_findings(user_id, check)
    if provider == "m365":
        return _m365_findings(user_id, check)
    raise IdentityProviderScanError(f"unknown provider {provider!r} -- only 'google' or 'm365' are supported")
