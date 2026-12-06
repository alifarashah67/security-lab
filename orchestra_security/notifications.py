# -*- coding: utf-8 -*-
"""
orchestra_security/notifications.py — opt-in outbound webhook
notification on new CRITICAL findings (v5), extended in v7 with two
more opt-in notification types over the same webhook URL: a
per-assessment state-change notification, and a periodic weekly
digest.

(v7) BOTH new notification types are opt-in and off by default, same
posture as the original CRITICAL-finding notification -- nothing new
is sent unless the user explicitly turns it on in the Notifications
panel. The weekly digest has the SAME "no background worker" honesty
caveat as v6's recurring assessment schedules: nothing in this process
wakes up on a timer to send it. `send_weekly_digest_if_due()` only
sends anything when something calls it (the dashboard's "send digest
now" button, or an external cron / Cowork scheduled task hitting
`POST /security/api/notifications/digest/send-if-due` on its own
weekly cadence) AND at least 7 days have passed since the last digest
actually sent -- calling it more often than that is harmless (it's a
no-op the rest of the time), calling it less often just means the
digest is more overdue when it finally runs, matching v6's schedule
catch-up posture. See SECURITY_MODEL.md.

Fully opt-in: no webhook URL configured (per-user setting, falling back
to the SECURITY_LAB_WEBHOOK_URL environment variable if the user hasn't
set one) means this module never makes an outbound request at all --
notify_critical_finding() returns immediately. This is a genuinely
different posture from every network adapter in this package: those are
scope-gated requests TO the target the user is assessing; this is a
request FROM the server TO wherever the user points it (their own Slack
workspace, typically), so the safety model here is "never send secrets,
never block, never retry-storm" rather than SSRF/scope validation --
webhook URLs are operator-configured infrastructure, not
untrusted-target input, so scope.py's target-validation machinery
doesn't apply here and isn't used.

Payload format matches Slack's incoming-webhook convention
(`{"text": "..."}`), which most other chat webhook receivers (Discord,
Mattermost, Teams via a compatible connector, generic HTTP endpoints
that just want a POST) can also consume or adapt to trivially -- kept
deliberately generic rather than adding a Slack-specific client
dependency.

Fire-and-forget by design: runs in a short-lived daemon thread so a
slow or unreachable webhook endpoint can NEVER add latency to the
request that created the finding, and any failure (timeout, DNS
failure, non-2xx response, malformed URL) is caught and logged nowhere
louder than a best-effort in-memory counter -- it must never raise back
into the caller. No retries: a dropped notification stays dropped
rather than risking a retry storm against a misconfigured or
rate-limiting endpoint.

(v9) Optional HMAC-SHA256 request signing: if a user has generated a
signing secret (see generate_webhook_secret()), every outbound webhook
POST (critical-finding alert, state-change alert, weekly digest,
retest-due reminder -- every payload this module ever sends) carries
an `X-Security-Lab-Signature: sha256=<hex hmac>` header computed over
the exact raw JSON body bytes, plus an `X-Security-Lab-Signature-Timestamp`
header (informational only -- see the HONEST LIMITATION below) so a
receiver can verify the payload actually came from this deployment and
was not forged or tampered with in transit, the same shared-secret
verification model Stripe/GitHub/Slack use for their own outgoing
webhooks. Off by default: no secret generated means no signature
header at all, byte-for-byte the same unsigned payload as pre-v9.

HONEST LIMITATION: there is no nonce or replay window enforced on the
RECEIVING end by this module (it doesn't run a receiver, only a
sender) -- the timestamp header is provided so a receiver CAN reject
an old replayed request if it chooses to, but this module cannot force
that. The secret itself is stored in plaintext in this user's own
SQLite settings record, same posture as the webhook URL and the v8
ticket-tracker credentials -- see SECURITY_MODEL.md's "Known
limitations".
"""

import hashlib
import hmac
import http.client
import json
import os
import secrets
import smtplib
import threading
import time
import urllib.parse
from email.mime.text import MIMEText

from . import audit, storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "notifications"
_EMAIL_SETTINGS_KEY = "email_channel"
_WEBHOOK_TIMEOUT_S = 5
_SMTP_TIMEOUT_S = 10

# Best-effort, in-memory only (never persisted, never a source of
# truth) -- purely so a route can report "N notifications sent /
# M failed this process" without pretending to be a real delivery log.
_stats_lock = threading.Lock()
_stats = {"sent": 0, "failed": 0}


def get_webhook_url(user_id):
    settings = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY, default={}) or {}
    url = (settings.get("webhook_url") or "").strip()
    if url:
        return url
    return os.environ.get("SECURITY_LAB_WEBHOOK_URL", "").strip()


def _load_settings(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY, default={}) or {}


def _save_settings(user_id, updates):
    settings = _load_settings(user_id)
    settings.update(updates)
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)
    return settings


def set_webhook_url(user_id, url):
    _save_settings(user_id, {"webhook_url": (url or "").strip()})


def get_notification_preferences(user_id):
    """(v7) Returns the opt-in toggles, all defaulting to False (off)
    -- turning on the webhook URL alone still only sends
    CRITICAL-finding alerts, exactly as in v5, unless these are also
    explicitly enabled. (v9) adds notify_retest_due. (v12) adds
    notify_sla_breach."""
    settings = _load_settings(user_id)
    return {
        "notify_on_state_change": bool(settings.get("notify_on_state_change", False)),
        "notify_weekly_digest": bool(settings.get("notify_weekly_digest", False)),
        "notify_retest_due": bool(settings.get("notify_retest_due", False)),
        "notify_sla_breach": bool(settings.get("notify_sla_breach", False)),
    }


def set_notification_preferences(user_id, notify_on_state_change=None, notify_weekly_digest=None,
                                  notify_retest_due=None, notify_sla_breach=None):
    updates = {}
    if notify_on_state_change is not None:
        updates["notify_on_state_change"] = bool(notify_on_state_change)
    if notify_weekly_digest is not None:
        updates["notify_weekly_digest"] = bool(notify_weekly_digest)
    if notify_retest_due is not None:
        updates["notify_retest_due"] = bool(notify_retest_due)
    if notify_sla_breach is not None:
        updates["notify_sla_breach"] = bool(notify_sla_breach)
    return _save_settings(user_id, updates)


# ── SMTP email notification channel (v11) ───────────────────────────
#
# An ADDITIONAL channel alongside the webhook, not a replacement --
# each of the four existing notification triggers (critical finding,
# state change, weekly digest, retest due) now fires BOTH the webhook
# (if configured) AND email (if configured/enabled), independently.
# Either, both, or neither can be active; nothing changes for a user
# who never touches these new settings. Same fire-and-forget,
# never-raises-into-the-caller posture as the webhook poster, using a
# separate stats counter so email delivery success/failure is never
# conflated with webhook delivery success/failure.

_email_stats_lock = threading.Lock()
_email_stats = {"sent": 0, "failed": 0}


def _load_full_email_config(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_EMAIL_SETTINGS_KEY, default={}) or {}


def get_email_config(user_id):
    """Never returns smtp_password -- same "hidden like a password
    field" convention as the webhook URL and every other credential in
    this codebase."""
    full = _load_full_email_config(user_id)
    return {
        "enabled": bool(full.get("enabled", False)),
        "smtp_host": full.get("smtp_host", ""),
        "smtp_port": int(full.get("smtp_port") or 587),
        "smtp_username": full.get("smtp_username", ""),
        "use_tls": bool(full.get("use_tls", True)),
        "from_addr": full.get("from_addr", ""),
        "to_addr": full.get("to_addr", ""),
        "configured": bool(full.get("smtp_host") and full.get("to_addr")),
    }


def set_email_config(user_id, **fields):
    current = _load_full_email_config(user_id)
    for key in ("enabled", "smtp_host", "smtp_port", "smtp_username", "smtp_password",
                "use_tls", "from_addr", "to_addr"):
        if key in fields and fields[key] is not None:
            current[key] = fields[key]
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_EMAIL_SETTINGS_KEY, current)
    return get_email_config(user_id)


def get_email_stats():
    with _email_stats_lock:
        return dict(_email_stats)


def _send_email_sync(config, subject, body_text):
    host = config.get("smtp_host")
    to_addr = config.get("to_addr")
    from_addr = config.get("from_addr") or config.get("smtp_username") or to_addr
    port = int(config.get("smtp_port") or 587)
    msg = MIMEText(body_text, "plain", "utf-8")
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = to_addr
    server = smtplib.SMTP(host, port, timeout=_SMTP_TIMEOUT_S)
    try:
        if config.get("use_tls", True):
            server.starttls()
        if config.get("smtp_username"):
            server.login(config["smtp_username"], config.get("smtp_password", ""))
        server.sendmail(from_addr, [to_addr], msg.as_string())
    finally:
        server.quit()


def _send_email(user_id, subject, body_text):
    """Fire-and-forget, mirroring _post_webhook()'s posture exactly:
    runs in a daemon thread so a slow/unreachable SMTP server can
    never add latency to the request that triggered the notification,
    and ANY failure (auth error, connection refused, timeout,
    malformed address) is caught and counted, never raised back into
    the caller. No-op if email isn't enabled or isn't fully
    configured (host + destination address)."""
    config = _load_full_email_config(user_id)
    if not config.get("enabled"):
        return
    if not (config.get("smtp_host") and config.get("to_addr")):
        return

    def _run():
        try:
            _send_email_sync(config, subject, body_text)
            with _email_stats_lock:
                _email_stats["sent"] += 1
        except Exception:
            with _email_stats_lock:
                _email_stats["failed"] += 1

    threading.Thread(target=_run, daemon=True).start()


# ── HMAC webhook signing (v9) ────────────────────────────────────────

def get_signing_status(user_id):
    """Never returns the secret itself -- only whether one is
    currently configured, same convention as get_webhook_setting()'s
    route never echoing back the webhook URL."""
    return {"signing_enabled": bool(_get_webhook_secret(user_id))}


def _get_webhook_secret(user_id):
    return (_load_settings(user_id).get("webhook_secret") or "").strip()


def generate_webhook_secret(user_id):
    """Generates a brand-new signing secret, overwriting any previous
    one (immediately invalidating it -- a receiver still verifying
    against the old secret will start seeing signature mismatches,
    same as rotating any other shared secret). Returns the raw secret
    exactly once; like the webhook URL and v8's ticket-tracker
    credentials, it is never echoed back by get_signing_status()."""
    new_secret = secrets.token_hex(32)
    _save_settings(user_id, {"webhook_secret": new_secret})
    return new_secret


def clear_webhook_secret(user_id):
    _save_settings(user_id, {"webhook_secret": ""})


def sign_payload(secret, body_bytes):
    return hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()


def get_stats():
    with _stats_lock:
        return dict(_stats)


def _post_webhook(url, payload, secret=None):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        with _stats_lock:
            _stats["failed"] += 1
        return
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if secret:
        # (v9) Sign the exact bytes being sent -- computed here, right
        # before the request, rather than earlier, so there's no risk
        # of signing a different payload than what actually goes out.
        headers["X-Security-Lab-Signature"] = "sha256=" + sign_payload(secret, body)
        headers["X-Security-Lab-Signature-Timestamp"] = str(int(time.time()))
    try:
        conn = conn_cls(parsed.hostname, parsed.port, timeout=_WEBHOOK_TIMEOUT_S)
        try:
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            resp.read()
            with _stats_lock:
                if 200 <= resp.status < 300:
                    _stats["sent"] += 1
                else:
                    _stats["failed"] += 1
        finally:
            conn.close()
    except Exception:
        # Deliberately broad: ANY failure here (timeout, DNS, refused
        # connection, TLS error, etc.) must be swallowed, never raised
        # -- this runs in a background thread with no caller left to
        # catch it, and a webhook failure must never look like or
        # cause a failure of the finding-creation request that
        # triggered it.
        with _stats_lock:
            _stats["failed"] += 1


def notify_critical_finding(user_id, assessment, finding):
    """Fires an opt-in notification for a new (or newly re-scored to)
    CRITICAL finding over BOTH the webhook (v5) and email (v11)
    channels -- each independently, either/both/neither may be
    configured. No-op entirely if neither is set up. Never raises,
    never blocks -- both actual sends happen in daemon threads."""
    if finding.get("severity") != "CRITICAL":
        return
    url = get_webhook_url(user_id)
    email_enabled = get_email_config(user_id)["enabled"]
    if not url and not email_enabled:
        return

    # Redact through the same boundary the audit log and the LLM
    # snapshot use, even though these fields are ordinary metadata, not
    # raw evidence -- consistent "never send anything secret-shaped"
    # discipline applied uniformly rather than assumed safe here.
    safe = audit.redact({
        "assessment_name": assessment.get("name"),
        "assessment_id": assessment.get("id"),
        "finding_id": finding.get("id"),
        "title": finding.get("title"),
        "category": finding.get("category"),
        "affected_asset": finding.get("affected_asset"),
        "endpoint": finding.get("endpoint"),
        "severity": finding.get("severity"),
    })
    text = (
        f":rotating_light: *CRITICAL finding* in assessment "
        f"\"{safe['assessment_name']}\": {safe['title']}\n"
        f"Asset: {safe['affected_asset']}  |  Category: {safe['category']}\n"
        f"Finding ID: {safe['finding_id']}"
    )
    if url:
        secret = _get_webhook_secret(user_id)
        threading.Thread(target=_post_webhook, args=(url, {"text": text}, secret or None), daemon=True).start()
    if email_enabled:
        _send_email(user_id, f"[Security Lab] CRITICAL finding: {safe['title']}", text)


def notify_state_change(user_id, assessment, from_state, to_state):
    """(v7) Opt-in notification on EVERY assessment state transition,
    not just new CRITICAL findings -- off by default; only fires if the
    user has enabled `notify_on_state_change` AND has the webhook
    and/or email (v11) channel configured. Same fire-and-forget,
    never-raises, never-retries posture as notify_critical_finding()."""
    prefs = get_notification_preferences(user_id)
    if not prefs["notify_on_state_change"]:
        return
    url = get_webhook_url(user_id)
    email_enabled = get_email_config(user_id)["enabled"]
    if not url and not email_enabled:
        return

    safe = audit.redact({
        "assessment_name": assessment.get("name"),
        "assessment_id": assessment.get("id"),
        "from_state": from_state,
        "to_state": to_state,
    })
    text = (
        f":arrows_counterclockwise: Assessment \"{safe['assessment_name']}\" moved "
        f"{safe['from_state']} → {safe['to_state']}\n"
        f"Assessment ID: {safe['assessment_id']}"
    )
    if url:
        secret = _get_webhook_secret(user_id)
        threading.Thread(target=_post_webhook, args=(url, {"text": text}, secret or None), daemon=True).start()
    if email_enabled:
        _send_email(user_id, f"[Security Lab] {safe['assessment_name']}: {safe['from_state']} -> {safe['to_state']}", text)


def notify_retest_due(user_id, entry):
    """(v9) Opt-in reminder that a REMEDIATED finding's scheduled
    retest is now due -- off by default; only fires if the user has
    enabled notify_retest_due AND has the webhook and/or email (v11)
    channel configured. Called by retest.send_reminders_if_due(),
    never called for a finding that hasn't actually been marked
    REMEDIATED (see retest.py). Returns True if at least one channel
    was fired this call, False otherwise."""
    prefs = get_notification_preferences(user_id)
    if not prefs["notify_retest_due"]:
        return False
    url = get_webhook_url(user_id)
    email_enabled = get_email_config(user_id)["enabled"]
    if not url and not email_enabled:
        return False

    safe = audit.redact({
        "finding_id": entry.get("finding_id"),
        "assessment_id": entry.get("assessment_id"),
    })
    due_str = time.strftime("%Y-%m-%d", time.gmtime(entry.get("due_at", 0)))
    text = (
        f":alarm_clock: Retest due for finding {safe['finding_id']} "
        f"(assessment {safe['assessment_id']}) — was due {due_str}."
    )
    if url:
        secret = _get_webhook_secret(user_id)
        threading.Thread(target=_post_webhook, args=(url, {"text": text}, secret or None), daemon=True).start()
    if email_enabled:
        _send_email(user_id, f"[Security Lab] Retest due: finding {safe['finding_id']}", text)
    return True


_WEEKLY_DIGEST_INTERVAL_S = 7 * 24 * 60 * 60


def build_weekly_digest_text(user_id, trend_rows):
    """Pure function (no I/O, no webhook) so the digest's actual
    content is independently testable -- takes reporting.trend_data()'s
    output directly rather than re-deriving it, keeping this module
    free of a hard dependency on reporting.py's internals beyond that
    one call site in send_weekly_digest_if_due()."""
    if not trend_rows:
        return ":bar_chart: Weekly Security Lab digest: no assessments yet."

    total_findings = sum(r["total_findings"] for r in trend_rows)
    total_critical_high = sum(
        r["by_severity"].get("CRITICAL", 0) + r["by_severity"].get("HIGH", 0) for r in trend_rows
    )
    lines = [
        f":bar_chart: *Weekly Security Lab digest* — {len(trend_rows)} assessment(s), "
        f"{total_findings} finding(s) total, {total_critical_high} CRITICAL/HIGH.",
    ]
    for r in trend_rows[-10:]:  # most recent 10, avoid an unbounded message for a long-lived account
        lines.append(
            f"• {r['name']}: {r['total_findings']} findings "
            f"(verified high/critical: {r['verified_high_risk_count']}) — state {r['state']}"
        )
    return "\n".join(lines)


def send_weekly_digest_if_due(user_id, trend_rows, now=None):
    """(v7) Sends the weekly digest AT MOST once per
    `_WEEKLY_DIGEST_INTERVAL_S`, tracked via a `last_weekly_digest_sent_at`
    timestamp in this user's own settings record -- safe to call as
    often as an external caller likes (see module docstring). No-op if
    `notify_weekly_digest` isn't enabled or no webhook URL is
    configured. Returns True if a digest was actually sent this call,
    False otherwise (already sent recently, or not enabled)."""
    now = now if now is not None else time.time()
    prefs = get_notification_preferences(user_id)
    if not prefs["notify_weekly_digest"]:
        return False
    url = get_webhook_url(user_id)
    email_enabled = get_email_config(user_id)["enabled"]
    if not url and not email_enabled:
        return False

    settings = _load_settings(user_id)
    last_sent = settings.get("last_weekly_digest_sent_at", 0.0)
    # last_sent == 0 means "never sent" -- treat as immediately due
    # rather than requiring a full interval to elapse since the Unix
    # epoch, which would otherwise delay the very first digest by
    # (interval - now) instead of sending it right away.
    if last_sent and (now - last_sent < _WEEKLY_DIGEST_INTERVAL_S):
        return False

    text = build_weekly_digest_text(user_id, trend_rows)
    if url:
        secret = _get_webhook_secret(user_id)
        threading.Thread(target=_post_webhook, args=(url, {"text": text}, secret or None), daemon=True).start()
    if email_enabled:
        _send_email(user_id, "[Security Lab] Weekly digest", text)
    _save_settings(user_id, {"last_weekly_digest_sent_at": now})
    return True


def send_arbitrary_notification(user_id, subject, text):
    """(v15) A generic send used by modules that compose their own
    message and don't need a dedicated notify_* function with its own
    opt-in preference (digest.py's executive digest is the first
    caller) -- fires over the webhook (if configured) and email (if
    enabled) channels, identically to every other notification in this
    module: fire-and-forget, never raises, HMAC-signs the webhook
    payload if a signing secret is configured. Unlike
    notify_critical_finding()/notify_state_change()/etc., this function
    has no opt-in toggle of its own in get_notification_preferences() --
    the CALLER is responsible for its own gating logic (digest.py gates
    on its own `enabled` + interval settings before ever reaching this
    call). Returns True if at least one channel was fired, False if
    neither a webhook URL nor email is configured at all."""
    url = get_webhook_url(user_id)
    email_enabled = get_email_config(user_id)["enabled"]
    if not url and not email_enabled:
        return False
    if url:
        secret = _get_webhook_secret(user_id)
        threading.Thread(target=_post_webhook, args=(url, {"text": text}, secret or None), daemon=True).start()
    if email_enabled:
        _send_email(user_id, subject, text)
    return True


def notify_sla_breach(user_id, overdue_findings):
    """(v12) Opt-in ONE-SHOT digest notification for a batch of
    currently-overdue findings — off by default; only fires if the user
    has enabled notify_sla_breach AND has the webhook and/or email (v11)
    channel configured. Called by sla.send_escalation_if_due(), which is
    itself only ever invoked when something explicitly calls
    POST /security/api/sla/escalate-due (the dashboard button, or an
    external cron/scheduled task) -- same no-self-trigger honesty as
    v6's schedules, v7's digest, and v9's retest reminders. Deliberately
    a single digest message per call rather than one notification per
    overdue finding, to avoid a large overdue backlog generating a wall
    of individual alerts. Returns True if at least one channel was
    fired this call, False otherwise."""
    if not overdue_findings:
        return False
    prefs = get_notification_preferences(user_id)
    if not prefs["notify_sla_breach"]:
        return False
    url = get_webhook_url(user_id)
    email_enabled = get_email_config(user_id)["enabled"]
    if not url and not email_enabled:
        return False

    safe_rows = [
        audit.redact({
            "finding_id": f.get("id"), "title": f.get("title"), "severity": f.get("severity"),
            "assessment_id": f.get("assessment_id"), "sla_due_at": f.get("sla_due_at"),
        })
        for f in overdue_findings[:15]  # cap the message length, same reasoning as the weekly digest's top-10
    ]
    lines = [f":rotating_light: *SLA breach* — {len(overdue_findings)} finding(s) past their SLA due date:"]
    for row in safe_rows:
        due_str = time.strftime("%Y-%m-%d", time.gmtime(row.get("sla_due_at") or 0))
        lines.append(f"• [{row['severity']}] {row['title']} (finding {row['finding_id']}) — due {due_str}")
    if len(overdue_findings) > len(safe_rows):
        lines.append(f"...and {len(overdue_findings) - len(safe_rows)} more.")
    text = "\n".join(lines)

    if url:
        secret = _get_webhook_secret(user_id)
        threading.Thread(target=_post_webhook, args=(url, {"text": text}, secret or None), daemon=True).start()
    if email_enabled:
        _send_email(user_id, f"[Security Lab] SLA breach: {len(overdue_findings)} finding(s) overdue", text)
    return True
