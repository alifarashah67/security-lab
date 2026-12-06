# -*- coding: utf-8 -*-
"""
orchestra_security/credential_age_audit.py — v38's API key / credential
ROTATION-AGE audit across the integrations Security Lab is connected to:
which long-lived keys have not been rotated for longer than policy allows
(`max_age_days`, default 90), which never expire, and which expired keys
are still lying around.

Where the provider exposes the real creation/expiry date, that is used:
- **aws** — every IAM user's access keys (`ListUsers` + `ListAccessKeys`):
  Active keys older than the limit; the key Security Lab itself uses is
  named as such.
- **m365** — every app registration's client secrets and certificates
  (Microsoft Graph `applications`, reusing identity_provider_scan's app):
  secrets older than the limit, secrets whose lifetime exceeds the limit
  (created to last years), and expired secrets never removed.
- **gcp** — user-managed service account keys (`iam.googleapis.com`):
  older than the limit (Google recommends avoiding user-managed keys at all).
- **github** — the token configured for GitHub integrations: GitHub reports
  its expiry in the `github-authentication-token-expiration` response
  header; no header = the token never expires.
For every OTHER credential stored in Security Lab's own settings (GitLab,
CircleCI, Jenkins, Snyk, Cloudflare, Slack, HIBP, Docker/Gmail app password,
…) no provider tells us its age, so **stored** mode tracks it from the
outside: a one-way fingerprint (first 16 hex chars of SHA-256) of each
stored secret and the date it was first observed; a secret whose
fingerprint is unchanged for longer than the limit is overdue. Ages are
therefore "at least N days" (counted from first observation by this module),
said so in every finding. The secret itself is never copied anywhere.

Findings: `keyage_rotation_overdue` (MEDIUM; HIGH beyond 2× the limit),
`keyage_no_expiry` (LOW — the credential never expires),
`keyage_expired_unremoved` (LOW — clutter that hides real keys).

Read-only: GETs only — nothing here rotates, disables or deletes a key.

**What this does NOT do** (honesty, not a roadmap): does not rotate
anything; AWS root-account keys are not listed by IAM (check the credential
report); at most MAX_ITEMS users/apps/accounts per provider; "stored" ages
start at the first run of this module.
"""

import datetime
import hashlib
import http.client
import json
import re

from . import (aws_scan, cloud_logging_audit as cla, cloud_native_findings, gcp_scan, github_code_scanning,
               identity_provider_scan as idp, storage, xml_safety)

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "credential_age_audit"
_STATE_KEY = "credential_age_audit_state"
DEFAULT_MAX_AGE_DAYS = 90
MAX_ITEMS = 200
PROVIDERS = ("aws", "m365", "gcp", "github", "stored")
_IAM = "{https://iam.amazonaws.com/doc/2010-05-08/}"
_SECRET_FIELD = re.compile(r"(token|secret|password|api_key|apikey|private_key|service_account_json|access_key$|"
                           r"secret_access_key|client_secret)", re.I)
_EXTRA_COLLECTIONS = ("attack_surface_scan_settings", "cloud_cost_monitor_settings", "cloudflare_scan_settings",
                      "credential_leak_check_settings", "inbound_webhook_settings", "secrets_manager_scan_settings",
                      "stale_image_scan_settings")


class CredentialAgeAuditError(Exception):
    pass


def get_settings(user_id):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    return {"max_age_days": int(s.get("max_age_days") or DEFAULT_MAX_AGE_DAYS)}


def set_settings(user_id, max_age_days=None):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    if max_age_days is not None:
        try:
            n = int(max_age_days)
        except (TypeError, ValueError):
            raise CredentialAgeAuditError("max_age_days must be an integer")
        if not 7 <= n <= 730:
            raise CredentialAgeAuditError("max_age_days must be between 7 and 730")
        s["max_age_days"] = n
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, s)
    return get_settings(user_id)


def _parse(ts):
    if not ts:
        return None
    m = re.match(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.\d+)?\s*(Z|UTC|[+-]\d{2}:?\d{2})?", str(ts).strip())
    if not m:
        return None
    tz = m.group(3) or "Z"
    tz = "+00:00" if tz in ("Z", "UTC") else (tz if ":" in tz else f"{tz[:3]}:{tz[3:]}")
    try:
        return datetime.datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}{tz}")
    except ValueError:
        return None


def _overdue(asset, endpoint, what, age_days, max_age, at_least=False, extra=""):
    sev = "HIGH" if age_days > 2 * max_age else "MEDIUM"
    age = f"{'at least ' if at_least else ''}{age_days} day(s)"
    return {"title": f"{what} has not been rotated for {age}", "category": "keyage_rotation_overdue",
            "severity_hint": sev, "affected_asset": asset, "endpoint": endpoint,
            "deterministic_reasoning": f"{what} is {age} old, above the {max_age}-day rotation limit. A long-lived "
                                       f"key that leaked once (a log, a laptop, an old CI config) keeps working "
                                       f"until it is rotated.{extra}",
            "remediation_recommendation": "Create a new key, switch the integration to it, verify, then delete the "
                                          "old one; prefer short-lived credentials (roles, OIDC federation) where possible."}


def _no_expiry(asset, endpoint, what, extra=""):
    return {"title": f"{what} never expires", "category": "keyage_no_expiry", "severity_hint": "LOW",
            "affected_asset": asset, "endpoint": endpoint,
            "deterministic_reasoning": f"{what} has no expiry date.{extra} If it leaks it stays valid until "
                                       f"someone notices and revokes it.",
            "remediation_recommendation": "Replace it with a credential that has an expiry (e.g. a fine-grained "
                                          "GitHub token with a 90-day expiry)."}


# ── providers ────────────────────────────────────────────────────────────

def _aws(user_id, max_age, now):
    akid, secret, _region = aws_scan._credentials(user_id)
    def iam(params):
        return xml_safety.safe_fromstring(aws_scan._signed_get(
            service="iam", region="us-east-1", host="iam.amazonaws.com", canonical_uri="/",
            query_params={**params, "Version": "2010-05-08"}, access_key_id=akid, secret_access_key=secret))
    users = [u.findtext(f"{_IAM}UserName") for u in iam({"Action": "ListUsers", "MaxItems": "1000"}).iter(f"{_IAM}member")
             if u.findtext(f"{_IAM}UserName")][:MAX_ITEMS]
    out, keys = [], 0
    for user in users:
        for k in iam({"Action": "ListAccessKeys", "UserName": user}).iter(f"{_IAM}member"):
            kid, status, created = k.findtext(f"{_IAM}AccessKeyId"), k.findtext(f"{_IAM}Status"), _parse(k.findtext(f"{_IAM}CreateDate"))
            keys += 1
            if status != "Active" or not created:
                continue
            age = (now - created).days
            if age > max_age:
                own = " This is the key Security Lab itself uses." if kid == akid else ""
                out.append(_overdue(f"iam-user:{user}", f"{kid[:4]}…{kid[-4:]}", f"AWS access key {kid[:4]}…{kid[-4:]} of {user}",
                                    age, max_age, extra=own))
    return out, {"provider": "aws", "users": len(users), "access_keys": keys}


def _m365(user_id, max_age, now):
    tenant, client, secret = idp._m365_credentials(user_id)
    token = idp._m365_get_access_token(tenant, client, secret)
    apps = idp._m365_get("/v1.0/applications?$select=id,appId,displayName,passwordCredentials,keyCredentials&$top=999",
                         token).get("value", [])[:MAX_ITEMS]
    out, creds = [], 0
    for app in apps:
        name = app.get("displayName") or app.get("appId")
        for kind, items in (("client secret", app.get("passwordCredentials") or []),
                            ("certificate", app.get("keyCredentials") or [])):
            for c in items:
                creds += 1
                start, end = _parse(c.get("startDateTime")), _parse(c.get("endDateTime"))
                label = c.get("displayName") or (c.get("hint") and f"{c['hint']}…") or c.get("keyId", "")[:8]
                what = f"App registration '{name}' {kind} {label}"
                if end and end < now:
                    out.append({"title": f"{what} expired {(now - end).days} day(s) ago but was never removed",
                                "category": "keyage_expired_unremoved", "severity_hint": "LOW",
                                "affected_asset": f"app:{name}", "endpoint": app.get("appId", ""),
                                "deterministic_reasoning": f"{what} expired on {end.date()} and is still registered.",
                                "remediation_recommendation": "Delete expired credentials so reviews only see live ones."})
                    continue
                if start and (now - start).days > max_age:
                    lifetime = f" It is valid until {end.date()}." if end else ""
                    out.append(_overdue(f"app:{name}", app.get("appId", ""), what, (now - start).days, max_age, extra=lifetime))
                elif start and end and (end - start).days > 2 * max_age and kind == "client secret":
                    out.append({"title": f"{what} was created to last {(end - start).days} day(s)",
                                "category": "keyage_no_expiry", "severity_hint": "LOW",
                                "affected_asset": f"app:{name}", "endpoint": app.get("appId", ""),
                                "deterministic_reasoning": f"{what} is valid from {start.date()} to {end.date()} — far "
                                                           f"longer than the {max_age}-day rotation limit.",
                                "remediation_recommendation": f"Issue secrets valid for at most {max_age} days, or use "
                                                              f"certificates / workload identity federation."})
    return out, {"provider": "m365", "applications": len(apps), "credentials": creds}


def _gcp(user_id, max_age, now):
    sa, project = gcp_scan._credentials(user_id)
    token = cloud_native_findings._scc_access_token(sa)
    accounts = cla._gcp_call("GET", "iam.googleapis.com", f"/v1/projects/{project}/serviceAccounts?pageSize=100",
                             token).get("accounts", [])[:MAX_ITEMS]
    out, keys = [], 0
    for acc in accounts:
        email = acc.get("email", "")
        doc = cla._gcp_call("GET", "iam.googleapis.com", f"/v1/projects/{project}/serviceAccounts/{email}/keys"
                                                          f"?keyTypes=USER_MANAGED", token)
        for k in doc.get("keys", []):
            keys += 1
            if k.get("disabled"):
                continue
            created = _parse(k.get("validAfterTime"))
            kid = k.get("name", "").rsplit("/", 1)[-1]
            if created and (now - created).days > max_age:
                own = " This is the key Security Lab itself uses." if kid == sa.get("private_key_id") else ""
                out.append(_overdue(f"serviceaccount:{email}", kid[:12], f"Service account key {kid[:8]}… of {email}",
                                    (now - created).days, max_age, extra=own))
    return out, {"provider": "gcp", "project": project, "service_accounts": len(accounts), "user_managed_keys": keys}


def _github(user_id, max_age, now):
    _repo, token = github_code_scanning.get_repo_and_token(user_id)
    conn = http.client.HTTPSConnection("api.github.com", timeout=20)
    try:
        conn.request("GET", "/user", headers={"Authorization": f"Bearer {token}", "User-Agent": "ai-orchestra-security-lab",
                                              "Accept": "application/vnd.github+json"})
        resp = conn.getresponse()
        resp.read()
        exp = resp.getheader("github-authentication-token-expiration")
    except (OSError, http.client.HTTPException) as e:
        raise CredentialAgeAuditError(f"could not reach api.github.com: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise CredentialAgeAuditError(f"GitHub returned HTTP {resp.status} for the configured token")
    out = []
    if not exp:
        out.append(_no_expiry("github-token", "github", "The GitHub token configured in Security Lab",
                              extra=" GitHub returned no token-expiration header (a classic token without expiry)."))
    else:
        exp_dt = _parse(exp)
        if exp_dt and (exp_dt - now).days > 2 * max_age:
            out.append(_no_expiry("github-token", "github", "The GitHub token configured in Security Lab",
                                  extra=f" It expires on {exp_dt.date()}, more than {2 * max_age} days from now."))
    return out, {"provider": "github", "expires": exp or None}


def _stored_secrets(user_id):
    """[(location, field, fingerprint)] for every non-empty secret-looking stored setting."""
    found = []
    def walk(obj, where):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(v, (dict, list)):
                    walk(v, f"{where}.{k}")
                elif isinstance(v, str) and v.strip() and _SECRET_FIELD.search(k) and len(v) >= 8:
                    found.append((where, k, hashlib.sha256(v.encode()).hexdigest()[:16]))
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                walk(v, f"{where}[{i}]")
    for coll_name in ("settings",) + _EXTRA_COLLECTIONS:
        coll = storage.Collection(user_id, coll_name)
        for rid in coll.list_ids():
            if rid in (_SETTINGS_KEY, _STATE_KEY):
                continue
            walk(coll.load(rid) or {}, rid if coll_name == "settings" else f"{coll_name}/{rid}")
    return found


def _stored(user_id, max_age, now):
    state_coll = storage.Collection(user_id, _SETTINGS_COLLECTION)
    state = state_coll.load(_STATE_KEY) or {}
    current, out = {}, []
    for where, field, fp in _stored_secrets(user_id):
        key = f"{where}:{field}"
        prev = state.get(key)
        first = prev["first_seen"] if prev and prev.get("fingerprint") == fp else now.isoformat()
        current[key] = {"fingerprint": fp, "first_seen": first}
        age = (now - _parse(first)).days
        if age > max_age:
            out.append(_overdue(f"security-lab:{where}", field, f"Stored credential '{field}' of the {where} integration",
                                age, max_age, at_least=True,
                                extra=" (Age counted from when this audit first saw this exact value.)"))
    state_coll.save(_STATE_KEY, current)  # forgets removed credentials; a changed value restarts its clock
    return out, {"provider": "stored", "credentials_tracked": len(current),
                 "note": "ages are counted from this module's first observation of each value"}


_RUN = {"aws": _aws, "m365": _m365, "gcp": _gcp, "github": _github, "stored": _stored}


def scan_findings(user_id, provider, now=None):
    if provider not in _RUN:
        raise CredentialAgeAuditError(f"unknown provider {provider!r} -- one of {', '.join(PROVIDERS)}")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return _RUN[provider](user_id, get_settings(user_id)["max_age_days"], now)
