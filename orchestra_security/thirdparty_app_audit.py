# -*- coding: utf-8 -*-
"""
orchestra_security/thirdparty_app_audit.py — v37's live third-party
OAuth app risk audit for Google Workspace and Microsoft 365: which external
apps can read your organisation's mail, files or directory, granted by
whom, and how widely.

**Relationship to identity_provider_scan.py (v30)**: its Google OAuth check
only looks at the first 15 ADMIN users and a 4-scope list, one finding per
(admin, app); its M365 side has no app check at all. This module inventories
grants across ALL users (up to MAX_USERS), aggregates them PER APP (how many
users, how many admins, which scopes), scores the scopes by what they let the
app do, and covers M365's two app-consent mechanisms. It reuses
identity_provider_scan.py's stored Google service account / admin email and
M365 app registration — no new credential — but needs one more permission on
each side (see below).

**v30 issue found while building this**: Google's `users/{key}/tokens`
endpoint requires the `admin.directory.user.security` scope, which v30's
token never requested, and v30 skipped each per-user error silently — so its
OAuth check most likely returned "no findings" every time. v37 makes that
check raise a clear error when no user's grants were readable (see
identity_provider_scan.py) instead of reporting a false clean result.

Google Workspace: domain-wide-delegated token with
`admin.directory.user.readonly` + `admin.directory.user.security` (the
second must be added to the service account's domain-wide delegation).
Microsoft 365 (Graph application permissions, typically already present for
v30: `Directory.Read.All`): `oauth2PermissionGrants` (delegated consents,
incl. tenant-wide `AllPrincipals`), the third-party service principals
behind them (publisher / verified publisher / owning tenant), and Microsoft
Graph `appRoleAssignedTo` (APPLICATION permissions — the app acts with no
user at all).

Findings (one per app):
- `thirdparty_app_risky_access` — an app holding mail / files / directory /
  admin scopes. CRITICAL for scopes that hand over the whole tenant
  (Directory/Role/Application write, full mailbox access as any user),
  HIGH for full mail or drive access, MEDIUM for read-only mail/files.
  Bumped one level when an admin granted it or the publisher is unverified.
- `thirdparty_app_tenant_wide_consent` (M365) — an admin consented on behalf
  of EVERY user (`consentType: AllPrincipals`) or granted application
  permissions, to a third-party app with risky scopes.
Apps on `trusted_apps` (client ids / app ids / names) are inventoried in the
summary but get no finding. Microsoft's and your own tenant's apps are never
"third-party".

Read-only: GETs only — nothing here can revoke or change a grant.

**What this does NOT do** (honesty, not a roadmap): cannot see Google's
verified-publisher status (the API does not expose it); Google app ids are
OAuth client ids, not marketplace listings; at most MAX_USERS Google users
and MAX_PAGES Graph pages are read; does not check app sign-in activity or
whether an app is still used.
"""

import json
import re
import urllib.parse

from . import identity_provider_scan as idp, storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "thirdparty_app_audit"
MAX_USERS = 500
MAX_PAGES = 20
GOOGLE_SCOPES = ("https://www.googleapis.com/auth/admin.directory.user.readonly "
                 "https://www.googleapis.com/auth/admin.directory.user.security")
MICROSOFT_TENANT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"  # Microsoft's own first-party apps
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
_LEVELS = ["MEDIUM", "HIGH", "CRITICAL"]

# scope -> (tier 0 MEDIUM | 1 HIGH | 2 CRITICAL, what it means)
_GOOGLE_RISK = [
    (r"^https://www\.googleapis\.com/auth/admin\.", 2, "Admin SDK (manage users/groups/devices)"),
    (r"^https://www\.googleapis\.com/auth/cloud-platform$", 2, "full Google Cloud access"),
    (r"^https://mail\.google\.com/$", 1, "full Gmail access (read, send, delete)"),
    (r"^https://www\.googleapis\.com/auth/gmail\.(modify|compose|send|insert)$", 1, "Gmail write/send"),
    (r"^https://www\.googleapis\.com/auth/gmail\.settings\.(sharing|basic)$", 1, "Gmail settings (forwarding, filters)"),
    (r"^https://www\.googleapis\.com/auth/drive$", 1, "full Google Drive access"),
    (r"^https://www\.googleapis\.com/auth/gmail\.readonly$", 0, "read all Gmail"),
    (r"^https://www\.googleapis\.com/auth/drive\.readonly$", 0, "read all Drive files"),
    (r"^https://www\.googleapis\.com/auth/(contacts|directory)\.readonly$", 0, "read contacts/directory"),
]
_M365_RISK = [
    (r"^(Directory|RoleManagement|Application|AppRoleAssignment|Policy)\.ReadWrite", 2, "tenant-administration write"),
    (r"^(full_access_as_user|full_access_as_app|EWS\.AccessAsUser\.All)$", 2, "full mailbox access"),
    (r"^Mail\.(ReadWrite|Send)", 1, "read/write/send mail"),
    (r"^(Files|Sites)\.(ReadWrite|FullControl)\.All$", 1, "write all files/sites"),
    (r"^MailboxSettings\.ReadWrite$", 1, "mailbox settings (forwarding rules)"),
    (r"^(Mail\.Read|Mail\.ReadBasic\.All|Files\.Read\.All|Sites\.Read\.All|Directory\.Read\.All|User\.Read\.All)", 0,
     "read mail/files/directory"),
]


class ThirdPartyAppAuditError(Exception):
    pass


# ── settings ───────────────────────────────────────────────────────────

def get_settings(user_id):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    return {"trusted_apps": list(s.get("trusted_apps") or [])}


def set_settings(user_id, trusted_apps=None):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    if trusted_apps is not None:
        vals = re.split(r"[\n,]+", trusted_apps) if isinstance(trusted_apps, str) else list(trusted_apps)
        s["trusted_apps"] = [v.strip() for v in vals if v and v.strip()]
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, s)
    return get_settings(user_id)


def score_scopes(scopes, table):
    """Returns (tier or None, [(scope, meaning)]) -- tier is the highest risk."""
    hits, tier = [], None
    for sc in sorted(set(scopes)):
        for pattern, t, meaning in table:
            if re.search(pattern, sc):
                hits.append((sc, meaning))
                tier = t if tier is None else max(tier, t)
                break
    return tier, hits


def _trusted(trusted, *names):
    t = {x.lower() for x in trusted}
    return any((n or "").lower() in t for n in names)


def _finding(category, tier, provider, app_name, app_id, reasoning, remediation):
    return {"title": f"{provider} app '{app_name}' " + ("has tenant-wide access" if category.endswith("consent")
                                                        else "has risky access"),
            "category": category, "severity_hint": _LEVELS[tier], "affected_asset": app_name,
            "endpoint": f"{provider.lower().replace(' ', '')}:{app_id}",
            "deterministic_reasoning": reasoning, "remediation_recommendation": remediation}


# ── Google Workspace ─────────────────────────────────────────────────────

def _google_token(sa, admin_email):
    try:
        return idp._google_get_access_token(sa, admin_email, scope=GOOGLE_SCOPES)
    except idp.IdentityProviderScanError as e:
        if "unauthorized_client" in str(e) or "HTTP 401" in str(e):
            raise ThirdPartyAppAuditError(
                "Google refused the token: add https://www.googleapis.com/auth/admin.directory.user.security to "
                "the service account's domain-wide delegation (Admin console > Security > API controls)")
        raise


def audit_google(users, tokens_by_user, trusted):
    """Pure aggregation. users: Directory users; tokens_by_user: email -> token items."""
    apps = {}
    admins = {u.get("primaryEmail") for u in users if u.get("isAdmin")}
    for email, items in tokens_by_user.items():
        for it in items:
            if it.get("nativeApp") and not it.get("scopes"):
                continue
            a = apps.setdefault(it.get("clientId", "?"), {"name": it.get("displayText") or it.get("clientId", "?"),
                                                          "users": set(), "admins": set(), "scopes": set()})
            a["users"].add(email)
            if email in admins:
                a["admins"].add(email)
            a["scopes"].update(it.get("scopes") or [])
    findings, inventory = [], []
    for cid, a in sorted(apps.items(), key=lambda kv: -len(kv[1]["users"])):
        tier, hits = score_scopes(a["scopes"], _GOOGLE_RISK)
        trusted_app = _trusted(trusted, cid, a["name"])
        inventory.append({"provider": "google", "app": a["name"], "id": cid, "users": len(a["users"]),
                          "admins": len(a["admins"]), "risk": None if tier is None else _LEVELS[tier],
                          "trusted": trusted_app})
        if tier is None or trusted_app:
            continue
        if a["admins"]:
            tier = min(2, tier + 1)
        findings.append(_finding(
            "thirdparty_app_risky_access", tier, "Google Workspace", a["name"], cid,
            f"'{a['name']}' (OAuth client {cid}) holds {', '.join(m for _, m in hits)} via "
            f"{', '.join(s for s, _ in hits)}, granted by {len(a['users'])} user(s)"
            + (f" including {len(a['admins'])} admin(s): {', '.join(sorted(a['admins'])[:5])}" if a["admins"] else "")
            + ". A compromise of this vendor, or a malicious app, gets this access to your data.",
            "Confirm the app is needed and vetted; if not, revoke it (Admin console > Security > API controls > "
            "App access control) and block it; if it is, add it to trusted_apps."))
    return findings, inventory


def _google(user_id, trusted):
    sa, admin_email = idp._google_credentials(user_id)
    token = _google_token(sa, admin_email)
    users = idp._google_list_users(token)[:MAX_USERS]
    tokens, errors = {}, []
    for u in users:
        email = u.get("primaryEmail", "")
        try:
            tokens[email] = idp._google_get(f"/admin/directory/v1/users/{urllib.parse.quote(email)}/tokens",
                                            token).get("items", [])
        except idp.IdentityProviderScanError as e:
            errors.append(str(e)[:160])
    if users and not tokens:
        raise ThirdPartyAppAuditError("no user's OAuth grants were readable -- the token lacks "
                                      "admin.directory.user.security (first error: " + errors[0] + ")")
    findings, inventory = audit_google(users, tokens, trusted)
    return findings, {"provider": "google", "users_checked": len(tokens), "apps": inventory[:200],
                      "unreadable_users": len(errors)}


# ── Microsoft 365 ────────────────────────────────────────────────────────

def _graph_all(path, token):
    items, url = [], path
    for _ in range(MAX_PAGES):
        doc = idp._m365_get(url, token)
        items += doc.get("value", [])
        nxt = doc.get("@odata.nextLink")
        if not nxt:
            break
        parts = urllib.parse.urlsplit(nxt)
        if parts.hostname != "graph.microsoft.com":
            break  # never follow a pagination link off Graph
        url = parts.path + (f"?{parts.query}" if parts.query else "")
    return items


def audit_m365(tenant_id, grants, sps, app_role_assignments, graph_roles, trusted):
    """Pure aggregation. sps: service principal id -> object."""
    per_app = {}
    for g in grants:
        a = per_app.setdefault(g.get("clientId"), {"delegated": set(), "all_users": False, "users": set(), "app_perms": set()})
        a["delegated"].update((g.get("scope") or "").split())
        if g.get("consentType") == "AllPrincipals":
            a["all_users"] = True
        elif g.get("principalId"):
            a["users"].add(g["principalId"])
    for ra in app_role_assignments:
        a = per_app.setdefault(ra.get("principalId"), {"delegated": set(), "all_users": False, "users": set(), "app_perms": set()})
        a["app_perms"].add(graph_roles.get(ra.get("appRoleId"), ra.get("appRoleId", "?")))
    findings, inventory = [], []
    for sp_id, a in per_app.items():
        sp = sps.get(sp_id) or {}
        owner = (sp.get("appOwnerOrganizationId") or "").lower()
        if owner in (tenant_id.lower(), MICROSOFT_TENANT):
            continue  # your own or Microsoft's first-party apps
        name = sp.get("displayName") or sp_id
        verified = bool((sp.get("verifiedPublisher") or {}).get("displayName"))
        d_tier, d_hits = score_scopes(a["delegated"], _M365_RISK)
        p_tier, p_hits = score_scopes(a["app_perms"], _M365_RISK)
        trusted_app = _trusted(trusted, sp.get("appId"), name, sp_id)
        tiers = [t for t in (d_tier, p_tier) if t is not None]
        inventory.append({"provider": "m365", "app": name, "id": sp.get("appId", sp_id),
                          "users": "all" if a["all_users"] else len(a["users"]),
                          "application_permissions": sorted(a["app_perms"]), "verified_publisher": verified,
                          "risk": _LEVELS[max(tiers)] if tiers else None, "trusted": trusted_app})
        if not tiers or trusted_app:
            continue
        pub = (sp.get("verifiedPublisher") or {}).get("displayName") or sp.get("publisherName") or "unknown publisher"
        bump = 0 if verified else 1
        if p_tier is not None or (a["all_users"] and d_tier is not None):
            tier = min(2, max(tiers) + bump)
            what = []
            if p_tier is not None:
                what.append(f"APPLICATION permissions {', '.join(s for s, _ in p_hits)} (acts with no user, on every "
                            f"mailbox/file it can reach)")
            if a["all_users"] and d_tier is not None:
                what.append(f"tenant-wide delegated consent for {', '.join(s for s, _ in d_hits)} (every user)")
            findings.append(_finding(
                "thirdparty_app_tenant_wide_consent", tier, "Microsoft 365", name, sp.get("appId", sp_id),
                f"Third-party app '{name}' ({pub}{'' if verified else ', publisher NOT verified'}) has "
                + "; ".join(what) + ".",
                "Confirm an admin intentionally granted this and the vendor is vetted; otherwise remove the consent / "
                "app role assignments (Entra admin center > Enterprise applications > Permissions)."))
        else:
            tier = min(2, d_tier + bump)
            findings.append(_finding(
                "thirdparty_app_risky_access", tier, "Microsoft 365", name, sp.get("appId", sp_id),
                f"Third-party app '{name}' ({pub}{'' if verified else ', publisher NOT verified'}) was granted "
                f"{', '.join(m for _, m in d_hits)} ({', '.join(s for s, _ in d_hits)}) by {len(a['users'])} user(s).",
                "Review the app; consider restricting user consent to verified publishers and low-risk permissions."))
    return findings, inventory


def _m365(user_id, trusted):
    tenant, client, secret = idp._m365_credentials(user_id)
    token = idp._m365_get_access_token(tenant, client, secret)
    grants = _graph_all("/v1.0/oauth2PermissionGrants?$top=999", token)
    graph_sp = idp._m365_get(f"/v1.0/servicePrincipals(appId='{GRAPH_APP_ID}')?$select=id,appRoles", token)
    roles = {r.get("id"): r.get("value") for r in graph_sp.get("appRoles", [])}
    assignments = _graph_all(f"/v1.0/servicePrincipals/{graph_sp.get('id')}/appRoleAssignedTo?$top=999", token)
    sps = {}
    for sp_id in sorted({g.get("clientId") for g in grants} | {a.get("principalId") for a in assignments} - {None}):
        try:
            sps[sp_id] = idp._m365_get(f"/v1.0/servicePrincipals/{sp_id}?$select=id,appId,displayName,"
                                       f"appOwnerOrganizationId,verifiedPublisher,publisherName", token)
        except idp.IdentityProviderScanError:
            sps[sp_id] = {}
    findings, inventory = audit_m365(tenant, grants, sps, assignments, roles, trusted)
    return findings, {"provider": "m365", "grants": len(grants), "application_assignments": len(assignments),
                      "apps": inventory[:200]}


def scan_findings(user_id, provider):
    trusted = get_settings(user_id)["trusted_apps"]
    if provider == "google":
        return _google(user_id, trusted)
    if provider == "m365":
        return _m365(user_id, trusted)
    raise ThirdPartyAppAuditError(f"unknown provider {provider!r} -- only 'google' or 'm365'")
