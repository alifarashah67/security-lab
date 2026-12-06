# -*- coding: utf-8 -*-
"""
orchestra_security/inbound_webhooks.py — real-time inbound ticket
status sync from GitHub/Jira webhooks (v18).

Complements, does NOT replace, v11's polling-based sync
(`ticketing.get_ticket_status()`, the "Refresh status" button, and
`findings.record_ticket_status()`, which this module calls too, as its
sole write path -- same exclusive-owner function, just a second
trigger for it). Polling still works exactly as before; this module
lets a ticket-tracker's OWN webhook push a status change the moment it
happens, instead of waiting for a human to click "Refresh status" or an
external cron to call the (not-yet-existing) bulk poll.

**CRITICAL DEPLOYMENT CAVEAT -- READ THIS BEFORE ASSUMING THIS WORKS**:
this codebase has verified, empirically, since v7 (see api_tokens.py's
own module docstring and SECURITY_MODEL.md's "API tokens do not bypass
the host application's own login gate" limitation) that AI Orchestra's
own `app.py` redirects any request with no valid session cookie to
`/login` BEFORE it ever reaches this blueprint's routes. GitHub and
Jira send webhook POSTs with no session cookie at all -- so on the
CURRENT production deployment, an inbound webhook from GitHub or Jira
will be redirected to `/login` and NEVER reach the routes this module
implements, exactly the same blocking mechanism v7's bearer tokens hit.
This module is built and fully tested at the function level (signature
verification, payload parsing, `record_ticket_status()` wiring all work
correctly in isolation), but it is NOT USABLE end-to-end on this
deployment unless/until the host app's own login gate is modified to
exempt this feature's webhook path -- a change outside this package's
scope (this package's one and only allowed touch point on `app.py`
remains the single `mount_security_lab()` call). See
SECURITY_MODEL.md for the full honest framing.

Authentication model (since there is no session to rely on): the
target `user_id` is embedded directly in the webhook URL path
(`/security/api/webhooks/inbound/<user_id>/github`), the same "a URL
IS the credential" pattern v9's `public_links.py` already established
for shareable read-only links -- security comes from a PER-PROVIDER
SHARED SECRET the operator configures both here (via
`set_inbound_webhook_secret()`) and on the ticket tracker's own webhook
setup page, not from the user_id being unguessable.

- **GitHub**: verified via the standard `X-Hub-Signature-256: sha256=<hex>`
  HMAC-SHA256-over-the-raw-body header GitHub always sends when a
  webhook secret is configured on the GitHub side -- same HMAC
  construction v6's `notifications.sign_payload()` already uses for
  OUTBOUND webhook signing, applied here to an INBOUND signature
  instead. Verified with `hmac.compare_digest()` (constant-time).
- **Jira**: Jira Server/Cloud webhooks have NO standardized signing
  scheme the way GitHub does. This module uses a simple shared-token
  scheme instead: the operator picks a secret token, puts it in the
  webhook URL's query string on the Jira side
  (`?token=<the-shared-secret>`), and this module compares it with
  `hmac.compare_digest()`. This is weaker than HMAC-over-body (a query
  string can end up in a proxy access log), which is an honest
  limitation, not an oversight -- there is no better standard option
  Jira itself offers.

Matching a webhook event to a finding: this module looks up ALL of the
user's findings whose `ticket_provider`/`ticket_id` match the event's
provider and issue identifier (GitHub issue number as a string; Jira
issue key like `PROJ-123`) and calls
`findings.record_ticket_status()` on EVERY match -- the same ticket can
legitimately be attached to more than one finding (e.g. a single
tracking issue covering several related findings), so this deliberately
updates all of them rather than assuming a 1:1 mapping.
"""

import hashlib
import hmac

from . import findings as findings_mod, storage

_SETTINGS_COLLECTION = "inbound_webhook_settings"
_SETTINGS_KEY = "config"


class InboundWebhookError(Exception):
    pass


class InvalidSignature(InboundWebhookError):
    pass


def _load_settings(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY, default={}) or {}


def _save_settings(user_id, updates):
    settings = _load_settings(user_id)
    settings.update(updates)
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)
    return settings


def get_inbound_webhook_secret(user_id, provider):
    """provider is "github" or "jira". Returns "" if never configured
    -- an unconfigured provider's webhook route always rejects with
    InvalidSignature (see verify_* below), never silently accepts."""
    settings = _load_settings(user_id)
    return (settings.get(f"{provider}_secret") or "").strip()


def set_inbound_webhook_secret(user_id, provider, secret):
    if provider not in ("github", "jira"):
        raise InboundWebhookError(f"unknown provider {provider!r}")
    _save_settings(user_id, {f"{provider}_secret": (secret or "").strip()})


def has_inbound_webhook_secret(user_id, provider):
    """Same "never echo the secret back, only whether one is
    configured" convention as notifications.get_webhook_url()'s own
    settings route."""
    return bool(get_inbound_webhook_secret(user_id, provider))


def verify_github_signature(secret, body_bytes, signature_header):
    """signature_header is the raw `X-Hub-Signature-256` header value,
    e.g. "sha256=abcdef...". Returns True/False; never raises on a
    malformed header (treated as a failed verification, not an error)."""
    if not secret or not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    provided = signature_header[len("sha256="):].strip()
    return hmac.compare_digest(expected, provided)


def verify_shared_token(secret, provided_token):
    if not secret or not provided_token:
        return False
    return hmac.compare_digest(secret, provided_token)


def _sync_matching_findings(user_id, provider, ticket_id, *, status, resolved):
    matches = [
        f for f in findings_mod.list_findings(user_id)
        if f.get("ticket_provider") == provider and f.get("ticket_id") == ticket_id
    ]
    updated = []
    for f in matches:
        updated.append(findings_mod.record_ticket_status(user_id, f["id"], status=status, resolved=resolved))
    return updated


def handle_github_event(user_id, payload):
    """`payload` is the already-JSON-decoded GitHub webhook body.
    Handles `issues` events (opened/closed/reopened/edited/...) --
    anything else (a `ping` event, a non-issue event type the operator
    subscribed to by mistake) is a no-op, not an error, since GitHub
    lets an operator subscribe to more event types than this module
    knows how to use. Returns the list of updated finding dicts (may be
    empty if no finding references this issue yet)."""
    issue = payload.get("issue")
    if not isinstance(issue, dict):
        return []  # not an issues-shaped event -- nothing to do
    ticket_id = str(issue.get("number", ""))
    if not ticket_id:
        return []
    state = issue.get("state", "open")
    return _sync_matching_findings(user_id, "github", ticket_id, status=state, resolved=(state == "closed"))


def handle_jira_event(user_id, payload):
    """`payload` is the already-JSON-decoded Jira webhook body (a Jira
    `jira:issue_updated` event). Same no-op-on-unrecognized-shape
    posture as handle_github_event()."""
    issue = payload.get("issue")
    if not isinstance(issue, dict):
        return []
    ticket_id = issue.get("key", "")
    if not ticket_id:
        return []
    status_field = (issue.get("fields") or {}).get("status") or {}
    name = status_field.get("name", "")
    category = (status_field.get("statusCategory") or {}).get("key", "")
    return _sync_matching_findings(user_id, "jira", ticket_id, status=name, resolved=(category == "done"))
