# -*- coding: utf-8 -*-
"""
orchestra_security/mail_forwarding_audit.py — v39's live mailbox
FORWARDING-RULE ABUSE detection for Google Workspace and Microsoft 365.

Silent forwarding is the classic persistence step after a mailbox
compromise (business e-mail compromise): the attacker adds a rule that
copies every message — or just the ones about invoices and payments — to an
outside address, often together with a rule that hides the bank's or IT's
replies from the real user. This module reads every user's mailbox
settings and reports:

- `mailfwd_external_auto_forward` (HIGH) — Google: mailbox-level automatic
  forwarding enabled to an address outside your domains (CRITICAL when the
  original is then trashed / archived / marked read, so the user never sees it).
- `mailfwd_external_forward_rule` (HIGH) — a Gmail filter or an Outlook inbox
  rule that forwards / redirects matching mail to an outside address.
- `mailfwd_hiding_rule` (MEDIUM) — a rule that deletes, archives or marks as
  read mail whose conditions mention payments, invoices, passwords, security
  alerts etc. (the "hide the evidence" half of the same attack).

"Outside" = not one of your organisation's domains (Google: the domains of
the listed users; Microsoft 365: the tenant's verified domains) and not in
the `allowed_forward_domains` setting (e.g. a partner you forward to on purpose).

Credentials: reuses identity_provider_scan.py's Google Workspace / M365
settings. **Google** additionally needs the scope
`https://www.googleapis.com/auth/gmail.settings.basic` in the service
account's domain-wide delegation (each user's settings are read by
impersonating that user — Gmail settings are only readable as the mailbox
owner); **M365** needs the `MailboxSettings.Read` application permission.
When NO mailbox is readable the run fails with a message naming the missing
permission instead of returning a false "clean" result.

Read-only: GETs only — no rule is changed or removed.

**What this does NOT do** (honesty, not a roadmap): Exchange Online's
mailbox-level `ForwardingSmtpAddress` (set by admins / PowerShell) is not
exposed by Microsoft Graph and is not checked — use the Exchange admin
center's "mailflow → forwarding" report; Exchange transport rules are not
checked; at most MAX_USERS mailboxes per run.
"""

import http.client
import json
import re
import urllib.parse

from . import identity_provider_scan as idp, storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "mail_forwarding_audit"
GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.settings.basic"
MAX_USERS = 300
PROVIDERS = ("google", "m365")
_SENSITIVE = re.compile(r"invoice|payment|pay\b|wire|transfer|bank|iban|remittance|payroll|salary|password|"
                        r"passcode|security|alert|verify|verification|mfa|2fa|sign-?in|login|phish|suspicious|"
                        r"helpdesk|it support|fraud|ceo|urgent", re.I)


class MailForwardingAuditError(Exception):
    pass


def get_settings(user_id):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    return {"allowed_forward_domains": list(s.get("allowed_forward_domains") or [])}


def set_settings(user_id, allowed_forward_domains=None):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    if allowed_forward_domains is not None:
        vals = (re.split(r"[\s,]+", allowed_forward_domains) if isinstance(allowed_forward_domains, str)
                else list(allowed_forward_domains))
        vals = [v.strip().lower().lstrip("@") for v in vals if v and v.strip()]
        bad = [v for v in vals if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", v)]
        if bad:
            raise MailForwardingAuditError(f"not a domain: {bad[0]!r}")
        if len(vals) > 100:
            raise MailForwardingAuditError("at most 100 allowed domains")
        s["allowed_forward_domains"] = vals
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, s)
    return get_settings(user_id)


def _domain(addr):
    return (addr or "").rsplit("@", 1)[-1].strip().lower().rstrip(">")


def _is_internal(addr, internal):
    d = _domain(addr)
    return any(d == x or d.endswith("." + x) for x in internal)


def _f(category, severity, user, endpoint, title, reasoning, remediation):
    return {"title": title, "category": category, "severity_hint": severity, "affected_asset": f"mailbox:{user}",
            "endpoint": endpoint, "deterministic_reasoning": reasoning, "remediation_recommendation": remediation}


_REMEDIATE_FWD = ("Confirm with the user (by phone, not e-mail) whether they created it. If not: remove it, reset the "
                  "password, revoke sessions and app passwords, review sign-in logs, and treat the mailbox as "
                  "compromised. Consider blocking automatic external forwarding organisation-wide.")


# ── pure evaluators (unit-tested directly) ───────────────────────────────

def evaluate_gmail(user, auto, filters, internal):
    out = []
    if (auto or {}).get("enabled") and not _is_internal(auto.get("emailAddress"), internal):
        disp = auto.get("disposition") or "leaveInInbox"
        hidden = disp in ("trash", "archive", "markRead")
        out.append(_f("mailfwd_external_auto_forward", "CRITICAL" if hidden else "HIGH", user, auto.get("emailAddress", ""),
                      f"{user} automatically forwards ALL mail to {auto.get('emailAddress')}",
                      f"Gmail automatic forwarding is on for {user}, to an address outside your domains"
                      + (f", and the original is then handled as '{disp}' so the user may never see it." if hidden else "."),
                      _REMEDIATE_FWD))
    for flt in filters or []:
        crit, act = flt.get("criteria") or {}, flt.get("action") or {}
        cond = " ".join(str(v) for v in crit.values() if isinstance(v, (str, int)))
        fwd = act.get("forward")
        if fwd and not _is_internal(fwd, internal):
            out.append(_f("mailfwd_external_forward_rule", "HIGH", user, fwd,
                          f"Gmail filter of {user} forwards matching mail to {fwd}",
                          f"Filter {flt.get('id', '')} forwards mail matching [{cond or 'everything'}] to an address "
                          f"outside your domains.", _REMEDIATE_FWD))
        hides = "INBOX" in (act.get("removeLabelIds") or []) or "TRASH" in (act.get("addLabelIds") or []) \
            or "UNREAD" in (act.get("removeLabelIds") or [])
        if hides and _SENSITIVE.search(cond):
            out.append(_f("mailfwd_hiding_rule", "MEDIUM", user, flt.get("id", ""),
                          f"Gmail filter of {user} hides mail about [{cond[:80]}]",
                          f"Filter {flt.get('id', '')} archives, trashes or marks as read mail matching [{cond}] — "
                          f"the pattern attackers use to hide payment, password or security-alert replies.",
                          "Confirm the user created it on purpose; otherwise remove it and investigate the mailbox."))
    return out


def _addrs(recips):
    return [((r or {}).get("emailAddress") or {}).get("address", "") for r in recips or []]


def evaluate_outlook(user, rules, internal):
    out = []
    for r in rules or []:
        if r.get("isEnabled") is False:
            continue
        cond, act = r.get("conditions") or {}, r.get("actions") or {}
        words = " ".join(" ".join(v) if isinstance(v, list) and all(isinstance(x, str) for x in v) else ""
                         for v in cond.values())
        words += " " + " ".join(_addrs(cond.get("fromAddresses")))
        ext = [a for k in ("forwardTo", "redirectTo", "forwardAsAttachmentTo") for a in _addrs(act.get(k))
               if a and not _is_internal(a, internal)]
        name = r.get("displayName") or r.get("id", "")
        if ext:
            out.append(_f("mailfwd_external_forward_rule", "HIGH", user, ", ".join(ext[:3]),
                          f"Inbox rule '{name}' of {user} forwards mail to {', '.join(ext[:3])}",
                          f"The rule forwards/redirects mail matching [{words.strip() or 'everything'}] to address(es) "
                          f"outside your domains" + (" and then deletes it." if act.get("delete") or act.get("permanentDelete") else "."),
                          _REMEDIATE_FWD))
        hides = act.get("delete") or act.get("permanentDelete") or (act.get("moveToFolder") and act.get("markAsRead"))
        if hides and _SENSITIVE.search(words):
            out.append(_f("mailfwd_hiding_rule", "MEDIUM", user, name,
                          f"Inbox rule '{name}' of {user} hides mail about [{words.strip()[:80]}]",
                          f"The rule deletes or silently files away mail matching [{words.strip()}] — the pattern "
                          f"attackers use to hide payment, password or security-alert replies.",
                          "Confirm the user created it on purpose; otherwise remove it and investigate the mailbox."))
    return out


# ── providers ────────────────────────────────────────────────────────────

def _gmail_get(path, token):
    conn = http.client.HTTPSConnection("gmail.googleapis.com", timeout=20)
    try:
        conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise MailForwardingAuditError(f"could not reach gmail.googleapis.com: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise MailForwardingAuditError(f"Gmail API returned HTTP {resp.status} from {path}: {raw[:200]!r}")
    return json.loads(raw or b"{}")


def _google(user_id, allowed):
    sa, admin_email = idp._google_credentials(user_id)
    users = [u for u in idp._google_list_users(idp._google_get_access_token(sa, admin_email))
             if not u.get("suspended") and u.get("primaryEmail")][:MAX_USERS]
    internal = sorted({_domain(u["primaryEmail"]) for u in users} | {_domain(admin_email)} | set(allowed))
    out, errors, read = [], [], 0
    for u in users:
        email = u["primaryEmail"]
        try:
            tok = idp._google_get_access_token(sa, email, scope=GMAIL_SCOPE)
            auto = _gmail_get("/gmail/v1/users/me/settings/autoForwarding", tok)
            filters = _gmail_get("/gmail/v1/users/me/settings/filters", tok).get("filter", [])
        except (MailForwardingAuditError, idp.IdentityProviderScanError) as e:
            errors.append(f"{email}: {e}")
            continue
        read += 1
        out += evaluate_gmail(email, auto, filters, internal)
    if users and not read:
        raise MailForwardingAuditError(
            f"no mailbox's Gmail settings were readable -- add {GMAIL_SCOPE} to the service account's domain-wide "
            f"delegation. First error: {errors[0][:200]}")
    return out, {"provider": "google", "mailboxes": len(users), "mailboxes_read": read, "internal_domains": internal,
                 "errors": errors[:10]}


def _m365(user_id, allowed):
    tenant, client, secret = idp._m365_credentials(user_id)
    token = idp._m365_get_access_token(tenant, client, secret)
    try:
        domains = [d["id"].lower() for d in idp._m365_get("/v1.0/domains", token).get("value", []) if d.get("isVerified")]
    except idp.IdentityProviderScanError:
        domains = []
    users, path = [], "/v1.0/users?$select=id,userPrincipalName,mail,accountEnabled&$top=999"
    while path and len(users) < MAX_USERS:
        doc = idp._m365_get(path, token)
        users += [u for u in doc.get("value", []) if u.get("accountEnabled") is not False]
        nxt = urllib.parse.urlsplit(doc.get("@odata.nextLink") or "")
        path = (nxt.path + "?" + nxt.query) if nxt.hostname == "graph.microsoft.com" else ""
    users = users[:MAX_USERS]
    internal = sorted(set(domains or {_domain(u.get("userPrincipalName")) for u in users}) | set(allowed))
    out, errors, read = [], [], 0
    for u in users:
        upn = u.get("mail") or u.get("userPrincipalName", "")
        try:
            rules = idp._m365_get(f"/v1.0/users/{u['id']}/mailFolders/inbox/messageRules", token).get("value", [])
        except idp.IdentityProviderScanError as e:
            if "HTTP 404" not in str(e):  # 404 = user without an Exchange mailbox
                errors.append(f"{upn}: {e}")
            continue
        read += 1
        out += evaluate_outlook(upn, rules, internal)
    if errors and not read:
        raise MailForwardingAuditError(
            f"no mailbox's inbox rules were readable -- grant the app registration the MailboxSettings.Read "
            f"application permission (with admin consent). First error: {errors[0][:200]}")
    return out, {"provider": "m365", "mailboxes": len(users), "mailboxes_read": read, "internal_domains": internal,
                 "errors": errors[:10], "notes": ["mailbox-level ForwardingSmtpAddress is not exposed by Graph and was not checked"]}


def scan_findings(user_id, provider):
    allowed = get_settings(user_id)["allowed_forward_domains"]
    if provider == "google":
        return _google(user_id, allowed)
    if provider == "m365":
        return _m365(user_id, allowed)
    raise MailForwardingAuditError(f"unknown provider {provider!r} -- only 'google' or 'm365'")
