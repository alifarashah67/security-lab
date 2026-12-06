# -*- coding: utf-8 -*-
"""
AI Orchestra Security Lab — Flask blueprint, mounted the exact same way
market.py/swarm.py are: one standalone file, one mount call from app.py,
nothing in app.py itself touched beyond that one line.

AUTHORIZED DEFENSIVE ASSESSMENT WORKSPACE ONLY. Not an autonomous
hacking system. See SECURITY_MODEL.md for the full safety model:
mandatory scope confirmation, server-side scope re-validation on every
action, a deterministic-evidence/AI-explanation separation, human-only
finding verification, and parameter-bound approvals for every action
that touches the network.

This file is intentionally thin: it validates request shape, resolves
the current user and the target assessment, and delegates every actual
decision to orchestra_security/*. No adapter, no scope check, and no
state transition happens directly in a route handler.
"""

import functools
import json
import secrets
import time

from flask import Blueprint, jsonify, redirect, request, session, url_for, Response

from orchestra_security import (
    api_tokens,
    approvals as approvals_mod,
    asset_criticality,
    attack_path,
    attack_surface_drift,
    audit,
    authorization,
    aws_scan,
    azure_scan,
    gcp_scan,
    build_gate,
    bulk_ops,
    charts,
    cloud_remediation,
    cloud_cost_monitor,
    attack_surface_scan,
    iam_overexposure_scan,
    cloudflare_scan,
    credential_leak_check,
    secrets_manager_scan,
    github_org_security_scan,
    incident_alerting,
    stale_image_scan,
    auto_ticketing,
    slack_workspace_scan,
    supply_chain_risk,
    github_actions_scan,
    identity_provider_scan,
    comments as comments_mod,
    cloud_rescan,
    container_registry_scan,
    cross_cloud_risk,
    csrf,
    oauth_login,
    pdf_signing,
    slack_teams_alerts,
    cve_enrichment,
    dependabot_import,
    ghsa_enrichment,
    github_code_scanning,
    osv_enrichment,
    inbound_webhooks,
    k8s_scan,
    dedup,
    digest as digest_mod,
    evidence as evidence_mod,
    findings as findings_mod,
    metrics,
    notifications,
    permissions,
    playbooks,
    policy,
    public_links,
    remediation_pr,
    risk_score,
    ratelimit,
    regression,
    retention,
    retest as retest_mod,
    schedules as schedules_mod,
    search as search_mod,
    reporting,
    risk,
    risk_acceptance,
    runner,
    scope as scope_mod,
    shares as shares_mod,
    team_access as team_access_mod,
    siem_export,
    sla,
    state_machine,
    storage,
    ticketing,
    vex_export,
    vuln_platform_import,
    cloud_native_findings,
    public_db_exposure_scan,
    vuln_feed_import,
    iac_drift_scan,
    k8s_rbac_audit,
    lookalike_domain_monitor,
    dockerhub_exposure_scan,
    cicd_audit,
    email_policy_audit,
    ct_monitor,
    k8s_netpol_audit,
    dmarc_report_analyzer,
    cloud_logging_audit,
    thirdparty_app_audit,
    resource_tagging_audit,
    serverless_permission_audit,
    credential_age_audit,
    mail_forwarding_audit,
    snapshot_exposure_audit,
    git_history_secrets_scan,
    waf_audit,
    backup_dr,
    vpn_audit,
    mobile_secrets,
)
from orchestra_security import analysis as analysis_mod
from orchestra_security.adapters import ADAPTERS
from orchestra_security.analysis import build_snapshot
from orchestra_security.models import Assessment, AssessmentState as AS, new_id

MAX_UPLOAD_BYTES = 25 * 1024 * 1024

# (v30 fix) Short-lived process-wide cache for adapter is_available()
# results used ONLY by the /security/api/defaults tools listing below --
# NOT by runner.py's execute_action() (which always calls is_available()
# live, uncached, as a real pre-execution gate) or by any adapter test
# calling is_available() directly. Some adapters' is_available() does a
# real network probe with a multi-second timeout (zap_scanner.py's
# ZAP-daemon reachability check, bounded by policy.ZAP_API_PROBE_TIMEOUT_S)
# -- with no cache, every single load of this dashboard-info endpoint
# (hit on essentially every page load, and every test's CSRF-token
# bootstrap) pays that full probe cost even when ZAP isn't installed,
# the common case per DEPLOYMENT.md. A short TTL keeps the "detected,
# never assumed" listing honestly live (re-probes at least this often)
# without taxing every request.
_TOOLS_AVAILABILITY_CACHE = {}
_TOOLS_AVAILABILITY_CACHE_TTL_S = 30


def _cached_tool_availability(tool_id, adapter_cls):
    cached = _TOOLS_AVAILABILITY_CACHE.get(tool_id)
    now = time.time()
    if cached is not None and (now - cached[1]) < _TOOLS_AVAILABILITY_CACHE_TTL_S:
        return cached[0]
    available = adapter_cls.is_available()
    _TOOLS_AVAILABILITY_CACHE[tool_id] = (available, now)
    return available


def _bearer_token():
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        return header[len("Bearer "):].strip()
    return None


def current_user_id():
    """Keys every assessment/finding/approval/audit-log entry off the
    app's OWN existing login system (session["user"], set by the app's
    own /login route — see the `guard()` before_request in app.py),
    exactly like market.py and swarm.py already do. Falls back to a
    single shared bucket only if the site's login is switched off.

    (v7) Also accepts an `Authorization: Bearer <token>` header minted
    via POST /security/api/tokens, resolved through
    api_tokens.authenticate() -- checked BEFORE the session, so a
    request carrying a valid token is scoped to that token's owner
    regardless of whose session cookie (if any) also happens to be
    present. See api_tokens.py's module docstring for the honest
    caveat about what this can and can't bypass on this deployment."""
    token = _bearer_token()
    if token:
        user_id = api_tokens.authenticate(token, caller_ip=request.remote_addr)
        if user_id:
            return user_id
    return session.get("user") or "shared"


def current_role():
    """(v7) See permissions.py's module docstring for the full honest
    framing. A request authenticated via the real browser session is
    always "admin" -- the account owner. A request authenticated via a
    bearer token gets exactly that token's own role, letting the
    account owner hand out a narrower credential without granting full
    access to whatever holds it."""
    token = _bearer_token()
    if token:
        role = api_tokens.get_role(token, caller_ip=request.remote_addr)
        if role:
            return role
    return permissions.ADMIN


def require_role(minimum_role):
    """Route decorator -- stack UNDER @csrf.require_csrf (i.e. list it
    second/closer to the function) so a request is CSRF-checked before
    its role is evaluated, matching this codebase's existing layering
    of cheap/structural checks before the more specific ones."""
    def decorator(view_fn):
        @functools.wraps(view_fn)
        def wrapper(*args, **kwargs):
            if not permissions.meets_minimum(current_role(), minimum_role):
                return jsonify({"ok": False, "error": f"requires the '{minimum_role}' role or higher"}), 403
            return view_fn(*args, **kwargs)
        return wrapper
    return decorator


bp = Blueprint("security_lab", __name__)
_router = None  # set by mount_security_lab(), reserved for future AI Orchestra router integration


def mount_security_lab(app, router=None, enable_scheduler=False, scheduler_interval_s=None):
    """`enable_scheduler` (v20, default False -- opt-in, does not
    change any existing deployment's behavior unless explicitly turned
    on) starts scheduler.py's in-process background thread, which
    periodically calls every *_if_due() mechanism (schedules, weekly
    digest, executive digest, retest reminders, retest digest, SLA
    escalation) for every known user itself -- removing the need for an
    external cron/Cowork scheduled task for those six mechanisms
    specifically. Read scheduler.py's own module docstring in full
    before enabling on a multi-worker (`gunicorn -w N` with N>1)
    deployment -- it documents a real, non-hypothetical duplicate-
    notification risk in that specific configuration and how this
    module mitigates (not eliminates) it. The returned handle is stored
    on `app.config["SECURITY_LAB_SCHEDULER"]` so it can be stopped
    later (`app.config["SECURITY_LAB_SCHEDULER"].stop()`), primarily
    for tests and graceful-shutdown hooks -- there is no route exposing
    this, since starting/stopping the in-process thread is a deployment-
    time decision, not a per-request one."""
    global _router
    _router = router
    app.register_blueprint(bp)
    if enable_scheduler:
        from orchestra_security import scheduler
        kwargs = {} if scheduler_interval_s is None else {"interval_s": scheduler_interval_s}
        app.config["SECURITY_LAB_SCHEDULER"] = scheduler.start(**kwargs)


@bp.before_request
def _enforce_api_token_admission():
    """(v8) Admission control for API-token-authenticated requests
    ONLY -- a plain session-authenticated request (no Authorization
    header) is untouched by this hook and falls straight through, same
    behavior as every version before v8. When a bearer token IS
    present:
      1. An unknown/invalid/revoked token is NOT rejected here -- it
         falls through to the existing per-route CSRF/role checks,
         which already handle that case consistently (falling back to
         the session, or failing CSRF/role checks). This hook only
         acts on a token that resolves to a real, IP-permitted record.
      2. A token whose ip_allowlist doesn't include this request's
         source IP is rejected with 403 here, before any route logic
         runs.
      3. Otherwise, this token's OWN rate-limit bucket (independent of
         its owner's session-based network/AI budgets, and independent
         of every other token) is charged one unit; exceeding it
         returns 429."""
    token = _bearer_token()
    if not token:
        return None
    record = api_tokens.get_active_record(token)
    if not record:
        return None  # unknown/invalid/revoked -- let existing CSRF/role checks handle it
    if not api_tokens.ip_allowed(record, request.remote_addr):
        return jsonify({"ok": False, "error": "source IP not permitted for this API token"}), 403
    try:
        ratelimit.try_consume(
            record["owner_user_id"], record["id"],
            max_per_min=policy.API_TOKEN_DEFAULT_RATE_LIMIT_PER_MIN,
            bucket_name=ratelimit.API_TOKEN_BUCKET_COLLECTION,
        )
    except ratelimit.RateLimitExceeded as e:
        return jsonify({"ok": False, "error": f"API token rate limit exceeded, retry after {e.retry_after_s:.1f}s"}), 429
    return None


# ── OAuth2 sign-in (v26) — Google / GitHub ──────────────────────────
#
# See oauth_login.py's module docstring for the honest "this needs a
# one-time app.py login-guard exemption to be reachable pre-login" note
# and the "per-provider identity, not unified" limitation. These three
# routes are the ONLY ones in this whole blueprint meant to be reached
# by a visitor with NO existing session.

@bp.route("/security/api/auth/oauth/providers", methods=["GET"])
def list_oauth_providers():
    return jsonify({"ok": True, "providers": oauth_login.configured_providers()})


@bp.route("/security/api/auth/oauth/<provider>/start", methods=["GET"])
def oauth_login_start(provider):
    try:
        state = oauth_login.new_state()
        redirect_uri = url_for("security_lab.oauth_login_callback", provider=provider, _external=True)
        authorize_url = oauth_login.build_authorize_url(provider, redirect_uri, state)
    except oauth_login.OAuthLoginError as e:
        return _err(str(e))
    session["oauth_state"] = state
    session["oauth_provider"] = provider
    return redirect(authorize_url)


@bp.route("/security/api/auth/oauth/<provider>/callback", methods=["GET"])
def oauth_login_callback(provider):
    """Deliberately does NOT require CSRF token / role checks -- there
    is no session yet for those to apply to. Its own CSRF protection is
    the `state` round-trip below (see module docstring)."""
    idp_error = request.args.get("error")
    if idp_error:
        return _err(f"OAuth provider returned an error: {idp_error}", 400)
    state = request.args.get("state", "")
    code = request.args.get("code", "")
    expected_state = session.pop("oauth_state", None)
    expected_provider = session.pop("oauth_provider", None)
    if (not state or not expected_state or provider != expected_provider
            or not secrets.compare_digest(state, expected_state)):
        return _err("OAuth state mismatch -- possible CSRF attempt, or an expired/already-used login link", 400)
    if not code:
        return _err("no authorization code returned", 400)
    try:
        redirect_uri = url_for("security_lab.oauth_login_callback", provider=provider, _external=True)
        user_id = oauth_login.complete_login(provider, code, redirect_uri)
    except oauth_login.OAuthLoginError as e:
        return _err(str(e))
    session["user"] = user_id
    audit.append_event(user_id, "-", action="oauth_login", target=provider, parameters={}, outcome="ok")
    return redirect("/security")


# ── small helpers ─────────────────────────────────────────────────────

def _assessments():
    return storage.Collection(current_user_id(), "assessments")


def _get_assessment_or_404(assessment_id):
    a = _assessments().load(assessment_id)
    if not a:
        return None
    try:
        authorization.assert_owner(a, current_user_id())
    except authorization.NotOwner:
        return None
    return a


def _err(message, code=400):
    return jsonify({"ok": False, "error": message}), code


def _bad_state(message):
    return jsonify({"ok": False, "error": message}), 409


# ── page ─────────────────────────────────────────────────────────────

@bp.route("/security")
def page():
    return Response(_PAGE_HTML, mimetype="text/html")


# ── defaults / tool availability ────────────────────────────────────

@bp.route("/security/api/defaults")
def api_defaults():
    tools = [
        {"id": k, "category": v.category, "available": _cached_tool_availability(k, v), "version": v.version}
        for k, v in ADAPTERS.items()
    ]
    return jsonify({"ok": True, "defaults": {
        "states": AS.ALL,
        "tools": tools,
        "banner": "Authorized defensive testing only. No action runs outside the confirmed scope.",
        "csrf_token": csrf.get_or_create_token(),
    }})


# ── notifications (v5) ───────────────────────────────────────────────

@bp.route("/security/api/settings/webhook", methods=["GET"])
def get_webhook_setting():
    """Never returns the stored URL itself (a Slack incoming-webhook URL
    is effectively a bearer credential) -- only whether one is
    currently configured, same convention as a password field that
    shows dots instead of round-tripping the value back."""
    url = notifications.get_webhook_url(current_user_id())
    return jsonify({"ok": True, "configured": bool(url)})


@bp.route("/security/api/settings/webhook", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_webhook_setting():
    body = request.get_json(silent=True) or {}
    url = (body.get("webhook_url") or "").strip()
    if url and not (url.startswith("http://") or url.startswith("https://")):
        return _err("webhook_url must start with http:// or https://")
    notifications.set_webhook_url(current_user_id(), url)
    audit.append_event(current_user_id(), "-", action="set_webhook_url", target="-",
                        parameters={"configured": bool(url)}, outcome="ok")
    return jsonify({"ok": True, "configured": bool(url)})


@bp.route("/security/api/settings/webhook/stats", methods=["GET"])
def get_webhook_stats():
    return jsonify({"ok": True, "stats": notifications.get_stats()})


# ── inbound ticket-tracker webhooks (v18) ─────────────────────────────
#
# See inbound_webhooks.py's module docstring for the CRITICAL honest
# caveat: on this specific deployment, the host app's own login gate
# very likely redirects an inbound GitHub/Jira POST to /login before it
# ever reaches the receiver routes below, since those requests carry no
# session cookie -- same limitation v7's bearer tokens document. These
# routes are still fully implemented and tested at the function level.

@bp.route("/security/api/settings/inbound-webhook", methods=["GET"])
def get_inbound_webhook_setting():
    """Never returns the stored secret itself -- only whether one is
    currently configured per provider, same convention as the outbound
    webhook URL setting above."""
    user_id = current_user_id()
    base = request.host_url.rstrip("/")
    return jsonify({"ok": True, "configured": {
        "github": inbound_webhooks.has_inbound_webhook_secret(user_id, "github"),
        "jira": inbound_webhooks.has_inbound_webhook_secret(user_id, "jira"),
    }, "urls": {
        "github": f"{base}/security/api/webhooks/inbound/{user_id}/github",
        "jira": f"{base}/security/api/webhooks/inbound/{user_id}/jira?token=<your-shared-token>",
    }})


@bp.route("/security/api/settings/inbound-webhook", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_inbound_webhook_setting():
    body = request.get_json(silent=True) or {}
    provider = body.get("provider", "")
    secret = body.get("secret", "")
    try:
        inbound_webhooks.set_inbound_webhook_secret(current_user_id(), provider, secret)
    except inbound_webhooks.InboundWebhookError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_inbound_webhook_secret", target=provider,
                        parameters={"configured": bool(secret)}, outcome="ok")
    return jsonify({"ok": True, "configured": bool(secret)})


@bp.route("/security/api/webhooks/inbound/<user_id>/github", methods=["POST"])
def inbound_webhook_github(user_id):
    """No @csrf.require_csrf / @require_role -- an external webhook
    caller has no session and no CSRF token; authentication here is
    entirely the HMAC signature check below. See module docstring for
    why `user_id` is embedded in the URL path itself (the same "URL IS
    the credential, secured by a shared secret rather than an
    unguessable path" pattern v9's public_links.py established)."""
    raw_body = request.get_data()
    secret = inbound_webhooks.get_inbound_webhook_secret(user_id, "github")
    signature = request.headers.get("X-Hub-Signature-256", "")
    if not inbound_webhooks.verify_github_signature(secret, raw_body, signature):
        return jsonify({"ok": False, "error": "invalid or missing signature"}), 401
    payload = request.get_json(silent=True) or {}
    updated = inbound_webhooks.handle_github_event(user_id, payload)
    audit.append_event(user_id, "-", action="inbound_webhook_github", target="-",
                        parameters={"updated_count": len(updated)}, outcome="ok")
    return jsonify({"ok": True, "updated_count": len(updated)})


@bp.route("/security/api/webhooks/inbound/<user_id>/jira", methods=["POST"])
def inbound_webhook_jira(user_id):
    """Same no-CSRF/no-role posture as the GitHub receiver above, for
    the same reason. Jira has no native webhook signing, so this uses a
    shared token passed as a query parameter -- see module docstring's
    honest limitation about that being weaker than HMAC-over-body."""
    secret = inbound_webhooks.get_inbound_webhook_secret(user_id, "jira")
    token = request.args.get("token", "")
    if not inbound_webhooks.verify_shared_token(secret, token):
        return jsonify({"ok": False, "error": "invalid or missing token"}), 401
    payload = request.get_json(silent=True) or {}
    updated = inbound_webhooks.handle_jira_event(user_id, payload)
    audit.append_event(user_id, "-", action="inbound_webhook_jira", target="-",
                        parameters={"updated_count": len(updated)}, outcome="ok")
    return jsonify({"ok": True, "updated_count": len(updated)})


# ── webhook HMAC signing (v9) ─────────────────────────────────────────

@bp.route("/security/api/settings/webhook/signing", methods=["GET"])
def get_webhook_signing():
    return jsonify({"ok": True, **notifications.get_signing_status(current_user_id())})


@bp.route("/security/api/settings/webhook/signing/generate", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def generate_webhook_signing_secret():
    """Returns the raw secret exactly once -- copy it into whatever
    verifies X-Security-Lab-Signature on the receiving end; it is never
    shown again after this response (get_webhook_signing() only
    reports whether one is configured)."""
    secret = notifications.generate_webhook_secret(current_user_id())
    audit.append_event(current_user_id(), "-", action="generate_webhook_signing_secret", target="-",
                        parameters={}, outcome="ok")
    return jsonify({"ok": True, "secret": secret})


@bp.route("/security/api/settings/webhook/signing/revoke", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def revoke_webhook_signing_secret():
    notifications.clear_webhook_secret(current_user_id())
    audit.append_event(current_user_id(), "-", action="revoke_webhook_signing_secret", target="-",
                        parameters={}, outcome="ok")
    return jsonify({"ok": True, "signing_enabled": False})


# ── email notification channel (v11) ────────────────────────────────

@bp.route("/security/api/settings/email", methods=["GET"])
def get_email_setting():
    return jsonify({"ok": True, "config": notifications.get_email_config(current_user_id())})


@bp.route("/security/api/settings/email", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_email_setting():
    """Every field is optional/partial-update -- omitting
    smtp_password leaves the previously stored one untouched, same
    "don't clobber a secret you didn't intend to change" behavior as
    the ticketing settings route."""
    body = request.get_json(silent=True) or {}
    config = notifications.set_email_config(
        current_user_id(),
        enabled=body.get("enabled"), smtp_host=body.get("smtp_host"),
        smtp_port=body.get("smtp_port"), smtp_username=body.get("smtp_username"),
        smtp_password=body.get("smtp_password"), use_tls=body.get("use_tls"),
        from_addr=body.get("from_addr"), to_addr=body.get("to_addr"),
    )
    audit.append_event(current_user_id(), "-", action="set_email_config", target="-",
                        parameters={"enabled": config["enabled"], "configured": config["configured"]}, outcome="ok")
    return jsonify({"ok": True, "config": config})


@bp.route("/security/api/settings/email/stats", methods=["GET"])
def get_email_stats():
    return jsonify({"ok": True, "stats": notifications.get_email_stats()})


# ── notification preferences (v7) ───────────────────────────────────

@bp.route("/security/api/settings/notifications", methods=["GET"])
def get_notification_settings():
    return jsonify({"ok": True, "preferences": notifications.get_notification_preferences(current_user_id())})


@bp.route("/security/api/settings/notifications", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_notification_settings():
    body = request.get_json(silent=True) or {}
    prefs = notifications.set_notification_preferences(
        current_user_id(),
        notify_on_state_change=body.get("notify_on_state_change"),
        notify_weekly_digest=body.get("notify_weekly_digest"),
        notify_retest_due=body.get("notify_retest_due"),
    )
    audit.append_event(current_user_id(), "-", action="set_notification_preferences", target="-",
                        parameters={"notify_on_state_change": prefs.get("notify_on_state_change"),
                                    "notify_weekly_digest": prefs.get("notify_weekly_digest"),
                                    "notify_retest_due": prefs.get("notify_retest_due")}, outcome="ok")
    return jsonify({"ok": True, "preferences": notifications.get_notification_preferences(current_user_id())})


@bp.route("/security/api/settings/ticketing", methods=["GET"])
def get_ticketing_settings():
    return jsonify({"ok": True, "config": ticketing.get_config(current_user_id())})


@bp.route("/security/api/settings/ticketing", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_ticketing_settings():
    body = request.get_json(silent=True) or {}
    provider = body.get("provider", "")
    try:
        ticketing.set_config(
            current_user_id(), provider,
            github_repo=body.get("github_repo"), github_token=body.get("github_token"),
            jira_base_url=body.get("jira_base_url"), jira_project_key=body.get("jira_project_key"),
            jira_email=body.get("jira_email"), jira_api_token=body.get("jira_api_token"),
            servicenow_instance=body.get("servicenow_instance"),
            servicenow_username=body.get("servicenow_username"),
            servicenow_password=body.get("servicenow_password"),
            linear_api_key=body.get("linear_api_key"), linear_team_id=body.get("linear_team_id"),
        )
    except ticketing.TicketingError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_ticketing_config", target=provider or "(disabled)",
                        parameters={"provider": provider}, outcome="ok")
    return jsonify({"ok": True, "config": ticketing.get_config(current_user_id())})


@bp.route("/security/api/settings/report-theme", methods=["GET"])
def get_report_theme_setting():
    return jsonify({"ok": True, "theme": reporting.get_report_theme(current_user_id())})


@bp.route("/security/api/settings/report-theme", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_report_theme_setting():
    """(v9) accent_color must be a #RRGGBB hex string (or "" to clear
    it); org_name is free text, truncated to 120 chars. Applied to
    every future PDF export for this user -- see reporting.py's
    technical_report_pdf()."""
    body = request.get_json(silent=True) or {}
    try:
        theme = reporting.set_report_theme(
            current_user_id(),
            accent_color=body.get("accent_color"),
            org_name=body.get("org_name"),
        )
    except reporting.InvalidReportTheme as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_report_theme", target="-",
                        parameters=theme, outcome="ok")
    return jsonify({"ok": True, "theme": theme})


@bp.route("/security/api/findings/<finding_id>/ticket", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def create_finding_ticket(finding_id):
    """Synchronous — the human clicking this button is waiting to see
    the resulting ticket URL (or a clear error), unlike the
    fire-and-forget webhook notifications. See ticketing.py."""
    f = findings_mod.get_finding(current_user_id(), finding_id)
    if not f:
        return _err("finding not found", 404)
    a = _get_assessment_or_404(f["assessment_id"])
    if not a:
        return _err("assessment not found", 404)
    try:
        result = ticketing.create_ticket_for_finding(current_user_id(), f, a)
    except ticketing.NotConfigured as e:
        return _err(str(e), 409)
    except ticketing.TicketingError as e:
        return _err(str(e), 502)
    updated = findings_mod.attach_ticket(current_user_id(), finding_id, provider=result["provider"],
                                          ticket_id=result["id"], ticket_url=result["url"])
    audit.append_event(current_user_id(), f["assessment_id"], action="create_ticket", target=finding_id,
                        parameters={"provider": result["provider"], "ticket_id": result["id"]}, outcome="ok")
    return jsonify({"ok": True, "finding": updated, "ticket": result})


@bp.route("/security/api/findings/<finding_id>/ticket/refresh-status", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def refresh_finding_ticket_status(finding_id):
    """(v11) Synchronous poll of the finding's linked ticket's current
    status -- see ticketing.get_ticket_status()'s docstring. Never
    changes the finding's own status/confidence; only records what the
    tracker currently reports via findings.record_ticket_status()."""
    f = findings_mod.get_finding(current_user_id(), finding_id)
    if not f:
        return _err("finding not found", 404)
    try:
        result = ticketing.get_ticket_status(current_user_id(), f)
    except ticketing.NotConfigured as e:
        return _err(str(e), 409)
    except ticketing.TicketingError as e:
        return _err(str(e), 502)
    updated = findings_mod.record_ticket_status(
        current_user_id(), finding_id, status=result["status"], resolved=result["resolved"])
    audit.append_event(current_user_id(), f["assessment_id"], action="refresh_ticket_status",
                        target=finding_id, parameters=result, outcome="ok")
    return jsonify({"ok": True, "finding": updated, "ticket_status": result})


@bp.route("/security/api/tickets/refresh-due", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def refresh_all_ticket_statuses():
    """(v11) Batch poll: every finding across every assessment this
    user owns that has a linked ticket. Mirrors v6/v7/v9's run-due
    pattern -- nothing self-triggers; this must be called explicitly
    (a dashboard button, or an external cron/scheduled task) for
    statuses to actually refresh on a cadence. Best-effort per
    finding, same as bulk_ops.py -- one ticket's API error never
    aborts the batch."""
    user_id = current_user_id()
    checked, errors = [], []
    for f in reporting.all_findings_for_user(user_id):
        if not f.get("ticket_provider") or not f.get("ticket_id"):
            continue
        try:
            result = ticketing.get_ticket_status(user_id, f)
            findings_mod.record_ticket_status(user_id, f["id"], status=result["status"], resolved=result["resolved"])
            checked.append({"finding_id": f["id"], "status": result["status"], "resolved": result["resolved"]})
        except ticketing.TicketingError as e:
            errors.append({"finding_id": f["id"], "error": str(e)})
    return jsonify({"ok": True, "checked": checked, "errors": errors})


@bp.route("/security/api/notifications/digest/send-if-due", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def send_weekly_digest_if_due():
    """Safe to call as often as you like (an external cron / Cowork
    scheduled task on any cadence) -- a no-op unless the digest is both
    enabled AND at least a week overdue. Same posture as v6's
    schedules/run-due. See notifications.py."""
    trend_rows = reporting.trend_data(current_user_id())
    sent = notifications.send_weekly_digest_if_due(current_user_id(), trend_rows)
    return jsonify({"ok": True, "sent": sent})


# ── scheduled executive digest (v15) ────────────────────────────────

@bp.route("/security/api/settings/digest", methods=["GET"])
def get_digest_settings():
    return jsonify({"ok": True, "settings": digest_mod.get_digest_settings(current_user_id())})


@bp.route("/security/api/settings/digest", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_digest_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = digest_mod.set_digest_settings(
            current_user_id(), enabled=body.get("enabled"), interval_days=body.get("interval_days"))
    except digest_mod.DigestError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_digest_settings", target="-",
                        parameters=settings, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/digest/send", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def send_digest_now():
    """Bypasses the due-interval check -- the dashboard's "Send digest
    now" button, or a human who just wants to see the current digest
    delivered right away regardless of when the last one went out."""
    body = request.get_json(silent=True) or {}
    assessment_id = body.get("assessment_id") or None
    sent = digest_mod.send_executive_digest_now(current_user_id(), assessment_id=assessment_id)
    audit.append_event(current_user_id(), assessment_id or "-", action="send_executive_digest",
                        target=assessment_id or "workspace", parameters={"sent": sent}, outcome="ok")
    return jsonify({"ok": True, "sent": sent})


@bp.route("/security/api/digest/send-if-due", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def send_digest_if_due():
    """Safe to call as often as you like (an external cron / Cowork
    scheduled task) -- a no-op unless enabled AND the configured
    interval has elapsed since the last send. See digest.py."""
    body = request.get_json(silent=True) or {}
    assessment_id = body.get("assessment_id") or None
    sent = digest_mod.send_executive_digest_if_due(current_user_id(), assessment_id=assessment_id)
    return jsonify({"ok": True, "sent": sent})


# ── assessments ──────────────────────────────────────────────────────

@bp.route("/security/api/assessments", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def create_assessment():
    body = request.get_json(silent=True) or {}
    name = (body.get("name") or "").strip()
    if not name:
        return _err("name is required")
    a = Assessment(
        id=new_id("asm"), owner_user_id=current_user_id(), name=name,
        demo_mode=bool(body.get("demo_mode", True)),
        scope=body.get("scope") or {},
    )
    _assessments().save(a.id, a.to_dict())
    audit.append_event(current_user_id(), a.id, action="create_assessment", target=name,
                        parameters={"demo_mode": a.demo_mode}, outcome="ok")
    return jsonify({"ok": True, "assessment": a.to_dict()})


@bp.route("/security/api/assessments", methods=["GET"])
def list_assessments():
    items = _assessments().list_all()
    items = [a for a in items if a.get("owner_user_id") == current_user_id()]
    items.sort(key=lambda a: a.get("created_at", 0), reverse=True)
    return jsonify({"ok": True, "assessments": items})


@bp.route("/security/api/assessments/<assessment_id>", methods=["GET"])
def get_assessment(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    return jsonify({"ok": True, "assessment": a})


@bp.route("/security/api/assessments/<assessment_id>/confirm-scope", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def confirm_scope(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if a["state"] != AS.DRAFT:
        return _bad_state(f"scope can only be confirmed from DRAFT (current: {a['state']})")

    scope_dict = request.get_json(silent=True) or {}
    missing = authorization.validate_scope_completeness(scope_dict)
    if missing:
        return _err(f"scope incomplete: {', '.join(missing)}")

    try:
        host = scope_mod.normalize_host(scope_dict["target_host"])
        resolved_ips = scope_mod.resolve_all_ips(host)
        for ip in resolved_ips:
            scope_mod.check_ip_allowed(scope_dict, ip)
    except scope_mod.ScopeViolation as e:
        return _err(f"scope validation failed: {e}")

    authorization.confirm_scope(a, scope_dict, resolved_ips)
    state_machine.transition(a, AS.SCOPE_CONFIRMED, current_user_id(), reason="scope confirmed")
    _assessments().save(assessment_id, a)
    audit.append_event(current_user_id(), assessment_id, action="confirm_scope", target=host,
                        parameters={"resolved_ips": resolved_ips}, outcome="ok")
    notifications.notify_state_change(current_user_id(), a, AS.DRAFT, AS.SCOPE_CONFIRMED)
    return jsonify({"ok": True, "assessment": a})


@bp.route("/security/api/assessments/<assessment_id>/transition", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def transition_assessment(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    body = request.get_json(silent=True) or {}
    to_state = body.get("to_state")
    if to_state not in AS.ALL:
        return _err(f"unknown state {to_state!r}")
    from_state = a.get("state")
    try:
        state_machine.transition(a, to_state, current_user_id(), reason=body.get("reason", ""))
    except state_machine.IllegalTransition as e:
        return _bad_state(str(e))
    _assessments().save(assessment_id, a)
    audit.append_event(current_user_id(), assessment_id, action="transition", target=to_state,
                        parameters={}, outcome="ok")
    notifications.notify_state_change(current_user_id(), a, from_state, to_state)
    return jsonify({"ok": True, "assessment": a})


@bp.route("/security/api/assessments/<assessment_id>/plan", methods=["POST"])
def plan(assessment_id):
    """Returns the sanitized analysis snapshot (see analysis.py) plus a
    deterministic list of legal next states, for the AI Orchestra router
    (or this page's own UI) to reason about. Recommends nothing itself
    and mutates nothing — purely informational."""
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    snapshot = build_snapshot(current_user_id(), a)
    legal_next = sorted(state_machine.ALLOWED_TRANSITIONS.get(a["state"], set()))
    return jsonify({"ok": True, "snapshot": snapshot, "legal_next_states": legal_next})


# ── AI Orchestra router integration (v3) ────────────────────────────
#
# Both routes below are the only places this feature ever calls an LLM.
# Neither touches the target network (so they're not subject to the
# scope/approval machinery runner.py enforces for adapters) and neither
# can mutate a finding's status or an assessment's state — they only
# attach labeled, additive text fields. Each still gets its own CSRF
# check (mutates stored data) and its own, separately-tracked rate
# limit (real API cost, distinct budget from network actions).

@bp.route("/security/api/assessments/<assessment_id>/ai/narrative", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def generate_ai_narrative(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    try:
        ratelimit.try_consume(
            current_user_id(), assessment_id,
            max_per_min=policy.DEFAULT_AI_RATE_LIMIT_PER_MIN,
            bucket_name=ratelimit.AI_BUCKET_COLLECTION,
        )
    except ratelimit.RateLimitExceeded as e:
        return _err(str(e), 429)
    try:
        narrative = analysis_mod.generate_assessment_narrative(_router, current_user_id(), a)
    except analysis_mod.RouterNotConfigured as e:
        return _err(str(e), 503)
    a = analysis_mod.attach_ai_narrative(current_user_id(), assessment_id, narrative)
    audit.append_event(current_user_id(), assessment_id, action="ai_narrative", target=assessment_id,
                        parameters={}, outcome="ok")
    return jsonify({"ok": True, "assessment": a})


@bp.route("/security/api/findings/<finding_id>/ai/explain", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def generate_ai_finding_explanation(finding_id):
    f = findings_mod.get_finding(current_user_id(), finding_id)
    if not f:
        return _err("not found", 404)
    a = _get_assessment_or_404(f["assessment_id"])
    if not a:
        return _err("not found", 404)
    try:
        ratelimit.try_consume(
            current_user_id(), f["assessment_id"],
            max_per_min=policy.DEFAULT_AI_RATE_LIMIT_PER_MIN,
            bucket_name=ratelimit.AI_BUCKET_COLLECTION,
        )
    except ratelimit.RateLimitExceeded as e:
        return _err(str(e), 429)
    try:
        explanation, recommendation = analysis_mod.generate_finding_explanation(_router, current_user_id(), a, f)
    except analysis_mod.RouterNotConfigured as e:
        return _err(str(e), 503)
    except KeyError as e:
        return _err(str(e), 404)
    f = analysis_mod.attach_ai_content(current_user_id(), finding_id,
                                        ai_explanation=explanation, ai_recommendation=recommendation)
    audit.append_event(current_user_id(), f["assessment_id"], action="ai_finding_explanation",
                        target=finding_id, parameters={}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/assessments/<assessment_id>/ai/ratelimit", methods=["GET"])
def ai_ratelimit_status(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    status = ratelimit.peek(current_user_id(), assessment_id, policy.DEFAULT_AI_RATE_LIMIT_PER_MIN,
                             bucket_name=ratelimit.AI_BUCKET_COLLECTION)
    return jsonify({"ok": True, "ratelimit": status})


# ── actions (declare -> approve -> run) ─────────────────────────────

@bp.route("/security/api/assessments/<assessment_id>/actions", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def declare_action(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    body = request.get_json(silent=True) or {}
    tool_name = body.get("tool_name")
    target = body.get("target")
    params = body.get("params") or {}
    if tool_name not in ADAPTERS:
        return _err(f"unknown tool {tool_name!r}")
    if not target:
        return _err("target is required")
    action_id = new_id("act")
    spec = {"id": action_id, "assessment_id": assessment_id, "tool_name": tool_name,
            "target": target, "params": params, "created_at": time.time()}
    storage.Collection(current_user_id(), "action_specs").save(action_id, spec)
    return jsonify({"ok": True, "action": spec})


@bp.route("/security/api/assessments/<assessment_id>/approvals", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def create_approval(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    body = request.get_json(silent=True) or {}
    action_id = body.get("action_id")
    spec = storage.Collection(current_user_id(), "action_specs").load(action_id)
    if not spec or spec.get("assessment_id") != assessment_id:
        return _err("unknown action_id for this assessment")

    scope_snapshot = a.get("scope_snapshot") or {}
    approval = approvals_mod.create_approval_request(
        current_user_id(), assessment_id,
        action_id=action_id, tool_name=spec["tool_name"], target=spec["target"],
        purpose=body.get("purpose", f"Run {spec['tool_name']} against {spec['target']}"),
        expected_traffic=body.get("expected_traffic", "A small number of read-only requests to the target."),
        risk_level=body.get("risk_level", "low"),
        timeout_s=int(spec["params"].get("timeout_s", 10)),
        rate_limit_per_min=scope_snapshot.get("max_request_rate_per_min", 30),
        data_to_store=body.get("data_to_store", "Response headers/certificate metadata as evidence."),
        action_params=spec["params"],
        requested_by=current_user_id(),
        expires_in_s=body.get("expires_in_s"),  # v17: optional -- see approvals.py's module docstring
    )
    audit.append_event(current_user_id(), assessment_id, action="create_approval",
                        target=spec["target"], parameters={"tool_name": spec["tool_name"]},
                        approval_id=approval["id"], outcome="ok")
    return jsonify({"ok": True, "approval": approval})


@bp.route("/security/api/assessments/<assessment_id>/approvals", methods=["GET"])
def list_approvals(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    return jsonify({"ok": True, "approvals": approvals_mod.list_approvals(current_user_id(), assessment_id)})


@bp.route("/security/api/approvals/<approval_id>/decide", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def decide_approval(approval_id):
    """v5: `approver_name` is an optional, self-attested identity field
    for the person making THIS decision — separate from the
    authenticated session user, which stays whoever is logged into this
    account. This exists specifically so a required_approvals=2
    (risk_level="high") approval can record two DIFFERENT names for its
    two required approvals. This is honesty-dependent, not a
    cryptographic guarantee: this feature has no multi-user account
    system, so it cannot verify two different PEOPLE acted, only that
    two different self-reported NAMES were recorded under one
    authenticated session — see SECURITY_MODEL.md for the full caveat.
    Falls back to the session's own user id when omitted, preserving
    exact prior behavior for ordinary (required_approvals=1) approvals."""
    body = request.get_json(silent=True) or {}
    approve = bool(body.get("approve"))
    approver_name = (body.get("approver_name") or "").strip() or current_user_id()
    try:
        approval = approvals_mod.decide_approval(current_user_id(), approval_id, approve=approve,
                                                  decided_by=approver_name)
    except (KeyError, ValueError) as e:
        return _err(str(e), 404 if isinstance(e, KeyError) else 409)
    audit.append_event(current_user_id(), approval["assessment_id"], action="decide_approval",
                        target=approval["target"], parameters={"approve": approve, "approver_name": approver_name},
                        approval_id=approval_id, outcome="ok")
    return jsonify({"ok": True, "approval": approval})


@bp.route("/security/api/assessments/<assessment_id>/actions/<action_id>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def run_action(assessment_id, action_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    spec = storage.Collection(current_user_id(), "action_specs").load(action_id)
    if not spec or spec.get("assessment_id") != assessment_id:
        return _err("unknown action_id for this assessment")
    body = request.get_json(silent=True) or {}
    approval_id = body.get("approval_id")

    try:
        exec_record, created_findings = runner.execute_action(
            current_user_id(), a, actor_user_id=current_user_id(),
            tool_name=spec["tool_name"], target=spec["target"], params=spec["params"],
            approval_id=approval_id,
        )
    except runner.ActionNotAllowed as e:
        return _err(str(e), 403)
    except runner.RateLimited as e:
        return _err(str(e), 429)
    except scope_mod.ScopeViolation as e:
        return _err(f"scope violation: {e}", 403)
    except (KeyError, ValueError) as e:
        return _err(str(e), 400)

    return jsonify({"ok": True, "execution": exec_record, "findings": created_findings})


# ── evidence import (no network action, no approval required) ──────

@bp.route("/security/api/assessments/<assessment_id>/evidence/import", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def import_evidence(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if "file" not in request.files:
        return _err("multipart file field 'file' is required")
    tool_name = request.form.get("tool_name")
    if tool_name not in ("zap_importer", "burp_importer", "nuclei_importer",
                          "nessus_importer", "qualys_importer", "sbom_importer", "secrets_scan",
                          "k8s_importer", "license_scan", "iac_scan", "container_scan", "mobile_scan",
                          "pcap_import", "mobile_secrets"):
        return _err("tool_name must be one of zap_importer, burp_importer, nuclei_importer, "
                    "nessus_importer, qualys_importer, sbom_importer, secrets_scan, k8s_importer, "
                    "license_scan, iac_scan, container_scan, mobile_scan, pcap_import, mobile_secrets")

    f = request.files["file"]
    raw_bytes = f.read(MAX_UPLOAD_BYTES + 1)
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        return _err(f"file exceeds {MAX_UPLOAD_BYTES} byte limit", 413)

    default_format = "cyclonedx" if tool_name in ("sbom_importer", "license_scan") else \
        "kube-bench" if tool_name == "k8s_importer" else \
        "terraform-plan-json" if tool_name == "iac_scan" else \
        "trivy" if tool_name == "container_scan" else \
        "mobsf" if tool_name == "mobile_scan" else \
        "pcap" if tool_name == "pcap_import" else \
        "auto" if tool_name == "mobile_secrets" else "xml"
    params = {"raw_bytes": raw_bytes, "format": request.form.get("format", default_format),
              "filename": f.filename or "uploaded evidence"}
    try:
        exec_record, created_findings = runner.execute_action(
            current_user_id(), a, actor_user_id=current_user_id(),
            tool_name=tool_name, target=(a.get("scope_snapshot") or {}).get("target_host", "imported"),
            params=params, approval_id=None,
        )
    except runner.ActionNotAllowed as e:
        return _err(str(e), 403)
    except (KeyError, ValueError) as e:
        return _err(str(e), 400)

    return jsonify({"ok": True, "execution": exec_record, "findings": created_findings})


# ── findings ─────────────────────────────────────────────────────────

@bp.route("/security/api/assessments/<assessment_id>/findings", methods=["GET"])
def list_findings(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    tag = request.args.get("tag") or None
    return jsonify({"ok": True, "findings": findings_mod.list_findings(current_user_id(), assessment_id, tag=tag)})


@bp.route("/security/api/findings/<finding_id>", methods=["GET"])
def get_finding(finding_id):
    f = findings_mod.get_finding(current_user_id(), finding_id)
    if not f:
        return _err("not found", 404)
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/findings/<finding_id>/tags", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def set_finding_tags(finding_id):
    """(v10) `tags` is a list of free-form strings; see
    findings.set_tags()'s docstring for normalization rules."""
    body = request.get_json(silent=True) or {}
    try:
        f = findings_mod.set_tags(current_user_id(), finding_id, body.get("tags") or [])
    except KeyError as e:
        return _err(str(e), 404)
    audit.append_event(current_user_id(), f["assessment_id"], action="set_finding_tags",
                        target=finding_id, parameters={"tags": f["tags"]}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/findings/<finding_id>/comments", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def add_finding_comment(finding_id):
    """(v12) Adds one comment to this finding's discussion thread --
    see comments.py's module docstring. The author is always the
    current session's own user_id for this owner-side route (a shared
    user commenting goes through add_shared_finding_comment() instead,
    which is what actually varies author_user_id from the storage
    owner)."""
    body = request.get_json(silent=True) or {}
    try:
        f = comments_mod.add_comment(current_user_id(), finding_id,
                                      author_user_id=current_user_id(), text=body.get("text", ""))
    except KeyError as e:
        return _err(str(e), 404)
    except comments_mod.CommentError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), f["assessment_id"], action="add_finding_comment",
                        target=finding_id, parameters={"comment_count": len(f.get("comments", []))}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/findings/<finding_id>/comments/<comment_id>", methods=["DELETE"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def delete_finding_comment(finding_id, comment_id):
    try:
        f = comments_mod.delete_comment(current_user_id(), finding_id, comment_id,
                                         requesting_user_id=current_user_id())
    except KeyError as e:
        return _err(str(e), 404)
    except comments_mod.CommentError as e:
        return _err(str(e), 403)
    audit.append_event(current_user_id(), f["assessment_id"], action="delete_finding_comment",
                        target=finding_id, parameters={"comment_id": comment_id}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/findings/<finding_id>/cve", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def set_finding_cve(finding_id):
    """(v13) Records (or clears, with an empty string) this finding's
    CVE ID -- see findings.set_cve_id()'s docstring for why setting a
    NEW id wipes any previous enrichment data."""
    body = request.get_json(silent=True) or {}
    try:
        f = findings_mod.set_cve_id(current_user_id(), finding_id, body.get("cve_id", ""),
                                     actor_user_id=current_user_id())
    except KeyError as e:
        return _err(str(e), 404)
    except ValueError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), f["assessment_id"], action="set_finding_cve",
                        target=finding_id, parameters={"cve_id": f["cve_id"]}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/findings/<finding_id>/cve/enrich", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def enrich_finding_cve(finding_id):
    """(v13) Live NVD + EPSS lookup for this finding's already-set
    cve_id -- see cve_enrichment.py's module docstring for the honest
    caveats (live network call to two external services, cached
    thereafter unless force=True)."""
    body = request.get_json(silent=True) or {}
    force = bool(body.get("force"))
    try:
        f = cve_enrichment.enrich_finding(current_user_id(), finding_id, force=force)
    except KeyError as e:
        return _err(str(e), 404)
    except cve_enrichment.EnrichmentError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), f["assessment_id"], action="enrich_finding_cve",
                        target=finding_id, parameters={"cve_id": f.get("cve_id")}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/assessments/<assessment_id>/cve/enrich-due", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def enrich_due_cves(assessment_id):
    """(v13) Bulk (re-)enrichment across every finding in this
    assessment that has a cve_id due for a refresh -- see
    cve_enrichment.enrich_due()'s per-call cap."""
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    results = cve_enrichment.enrich_due(current_user_id(), assessment_id)
    audit.append_event(current_user_id(), assessment_id, action="enrich_due_cves",
                        target=assessment_id, parameters={"count": len(results)}, outcome="ok")
    return jsonify({"ok": True, "results": results})


@bp.route("/security/api/kev/check", methods=["GET"])
def check_kev_status():
    """(v16) Ad-hoc CISA KEV catalog lookup for a single CVE ID,
    independent of any finding -- useful for a quick check before
    deciding whether to even create/tag a finding with that CVE.
    Degrades gracefully to `{is_kev: false}` on any catalog-fetch
    failure, same as the enrichment path -- see cve_enrichment.py."""
    cve_id = request.args.get("cve_id", "")
    if not cve_enrichment.is_valid_cve_id(cve_id):
        return _err(f"not a valid CVE ID: {cve_id!r}")
    is_kev, date_added = cve_enrichment.check_kev(cve_id)
    return jsonify({"ok": True, "cve_id": cve_id.strip().upper(), "is_kev": is_kev, "date_added": date_added})


@bp.route("/security/api/findings/<finding_id>/ghsa", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def set_finding_ghsa(finding_id):
    """(v17) Records (or clears, with an empty string) this finding's
    GHSA ID -- see findings.set_ghsa_id()'s docstring for why setting a
    NEW id wipes any previous enrichment data. Independent of cve_id."""
    body = request.get_json(silent=True) or {}
    try:
        f = findings_mod.set_ghsa_id(current_user_id(), finding_id, body.get("ghsa_id", ""),
                                      actor_user_id=current_user_id())
    except KeyError as e:
        return _err(str(e), 404)
    except ValueError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), f["assessment_id"], action="set_finding_ghsa",
                        target=finding_id, parameters={"ghsa_id": f["ghsa_id"]}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/findings/<finding_id>/ghsa/enrich", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def enrich_finding_ghsa(finding_id):
    """(v17) Live GitHub Advisory API lookup for this finding's
    already-set ghsa_id -- see ghsa_enrichment.py's module docstring for
    the honest caveats (live network call, cached thereafter unless
    force=True)."""
    body = request.get_json(silent=True) or {}
    force = bool(body.get("force"))
    try:
        f = ghsa_enrichment.enrich_finding(current_user_id(), finding_id, force=force)
    except KeyError as e:
        return _err(str(e), 404)
    except ghsa_enrichment.EnrichmentError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), f["assessment_id"], action="enrich_finding_ghsa",
                        target=finding_id, parameters={"ghsa_id": f.get("ghsa_id")}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/assessments/<assessment_id>/ghsa/enrich-due", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def enrich_due_ghsas(assessment_id):
    """(v17) Bulk (re-)enrichment across every finding in this
    assessment that has a ghsa_id due for a refresh -- see
    ghsa_enrichment.enrich_due()'s per-call cap."""
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    results = ghsa_enrichment.enrich_due(current_user_id(), assessment_id)
    audit.append_event(current_user_id(), assessment_id, action="enrich_due_ghsas",
                        target=assessment_id, parameters={"count": len(results)}, outcome="ok")
    return jsonify({"ok": True, "results": results})


@bp.route("/security/api/findings/<finding_id>/osv", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def set_finding_osv(finding_id):
    """(v18) Records (or clears, with an empty string) this finding's
    OSV.dev ID -- see findings.set_osv_id()'s docstring for why setting
    a NEW id wipes any previous enrichment data. Independent of
    cve_id/ghsa_id."""
    body = request.get_json(silent=True) or {}
    try:
        f = findings_mod.set_osv_id(current_user_id(), finding_id, body.get("osv_id", ""),
                                     actor_user_id=current_user_id())
    except KeyError as e:
        return _err(str(e), 404)
    except ValueError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), f["assessment_id"], action="set_finding_osv",
                        target=finding_id, parameters={"osv_id": f["osv_id"]}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/findings/<finding_id>/osv/enrich", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def enrich_finding_osv(finding_id):
    """(v18) Live OSV.dev lookup for this finding's already-set osv_id
    -- see osv_enrichment.py's module docstring for the honest caveats
    (live network call, cached thereafter unless force=True)."""
    body = request.get_json(silent=True) or {}
    force = bool(body.get("force"))
    try:
        f = osv_enrichment.enrich_finding(current_user_id(), finding_id, force=force)
    except KeyError as e:
        return _err(str(e), 404)
    except osv_enrichment.EnrichmentError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), f["assessment_id"], action="enrich_finding_osv",
                        target=finding_id, parameters={"osv_id": f.get("osv_id")}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/assessments/<assessment_id>/osv/enrich-due", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def enrich_due_osvs(assessment_id):
    """(v18) Bulk (re-)enrichment across every finding in this
    assessment that has an osv_id due for a refresh -- see
    osv_enrichment.enrich_due()'s per-call cap."""
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    results = osv_enrichment.enrich_due(current_user_id(), assessment_id)
    audit.append_event(current_user_id(), assessment_id, action="enrich_due_osvs",
                        target=assessment_id, parameters={"count": len(results)}, outcome="ok")
    return jsonify({"ok": True, "results": results})


@bp.route("/security/api/findings/<finding_id>/assignee", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def set_finding_assignee(finding_id):
    """(v18) Records (or clears, with an empty string) this finding's
    free-form assignee label -- see findings.set_assignee()'s
    docstring. Purely organizational, never gates any other check."""
    body = request.get_json(silent=True) or {}
    try:
        f = findings_mod.set_assignee(current_user_id(), finding_id, body.get("assignee", ""),
                                       actor_user_id=current_user_id())
    except KeyError as e:
        return _err(str(e), 404)
    audit.append_event(current_user_id(), f["assessment_id"], action="set_finding_assignee",
                        target=finding_id, parameters={"assignee": f["assignee"]}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/assessments/<assessment_id>/workload", methods=["GET"])
def get_assessment_workload(assessment_id):
    """(v18) Per-assignee open-finding counts for one assessment -- see
    findings.workload_by_assignee()'s docstring."""
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    return jsonify({"ok": True, "workload": findings_mod.workload_by_assignee(current_user_id(), assessment_id)})


@bp.route("/security/api/workload", methods=["GET"])
def get_workspace_workload():
    """(v18) Per-assignee open-finding counts across this user's WHOLE
    workspace (every assessment), for a workload view that isn't
    scoped to just one assessment -- same "whole workspace" framing as
    v8's risk_score.py and v13's dedup.py scans."""
    return jsonify({"ok": True, "workload": findings_mod.workload_by_assignee(current_user_id(), None)})


# ── remediation playbook library (v16, read-only reference) ─────────

@bp.route("/security/api/playbooks", methods=["GET"])
def list_playbooks():
    return jsonify({"ok": True, "playbooks": playbooks.list_playbooks()})


# ── duplicate finding detection (v13) ────────────────────────────────

@bp.route("/security/api/assessments/<assessment_id>/duplicates/candidates", methods=["GET"])
def get_duplicate_candidates(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    return jsonify({"ok": True, "candidates": dedup.find_duplicate_candidates(current_user_id(), assessment_id)})


@bp.route("/security/api/findings/<finding_id>/duplicate", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def confirm_finding_duplicate(finding_id):
    body = request.get_json(silent=True) or {}
    duplicate_of = body.get("duplicate_of", "")
    try:
        f = dedup.confirm_duplicate(current_user_id(), finding_id, duplicate_of, actor_user_id=current_user_id())
    except KeyError as e:
        return _err(str(e), 404)
    except dedup.DedupError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), f["assessment_id"], action="confirm_finding_duplicate",
                        target=finding_id, parameters={"duplicate_of": duplicate_of}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/findings/<finding_id>/duplicate", methods=["DELETE"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def reject_finding_duplicate(finding_id):
    try:
        f = dedup.reject_duplicate(current_user_id(), finding_id, actor_user_id=current_user_id())
    except KeyError as e:
        return _err(str(e), 404)
    audit.append_event(current_user_id(), f["assessment_id"], action="reject_finding_duplicate",
                        target=finding_id, parameters={}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


# ── regression detection (v16) ───────────────────────────────────────

@bp.route("/security/api/assessments/<assessment_id>/regressions/candidates", methods=["GET"])
def get_regression_candidates(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    return jsonify({"ok": True, "candidates": regression.find_regression_candidates(current_user_id(), assessment_id)})


@bp.route("/security/api/findings/<finding_id>/regression", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def confirm_finding_regression(finding_id):
    body = request.get_json(silent=True) or {}
    regression_of = body.get("regression_of", "")
    try:
        f = regression.confirm_regression(current_user_id(), finding_id, regression_of, actor_user_id=current_user_id())
    except KeyError as e:
        return _err(str(e), 404)
    except regression.RegressionError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), f["assessment_id"], action="confirm_finding_regression",
                        target=finding_id, parameters={"regression_of": regression_of}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/findings/<finding_id>/regression", methods=["DELETE"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def reject_finding_regression(finding_id):
    try:
        f = regression.reject_regression(current_user_id(), finding_id, actor_user_id=current_user_id())
    except KeyError as e:
        return _err(str(e), 404)
    audit.append_event(current_user_id(), f["assessment_id"], action="reject_finding_regression",
                        target=finding_id, parameters={}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/findings/<finding_id>/risk-acceptance", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def accept_finding_risk(finding_id):
    """(v14) Records a formal risk acceptance -- see
    risk_acceptance.py's module docstring for why this is independent
    of status/severity, not a new finding status."""
    body = request.get_json(silent=True) or {}
    try:
        f = risk_acceptance.accept_risk(
            current_user_id(), finding_id, justification=body.get("justification", ""),
            accepted_by=current_user_id(), expires_at=body.get("expires_at"),
        )
    except KeyError as e:
        return _err(str(e), 404)
    except risk_acceptance.RiskAcceptanceError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), f["assessment_id"], action="accept_finding_risk",
                        target=finding_id, parameters={"expires_at": f.get("risk_acceptance_expires_at")}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/findings/<finding_id>/risk-acceptance", methods=["DELETE"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def revoke_finding_risk_acceptance(finding_id):
    try:
        f = risk_acceptance.revoke_acceptance(current_user_id(), finding_id, actor_user_id=current_user_id())
    except KeyError as e:
        return _err(str(e), 404)
    audit.append_event(current_user_id(), f["assessment_id"], action="revoke_finding_risk_acceptance",
                        target=finding_id, parameters={}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/risk-acceptance/expired", methods=["GET"])
def get_expired_risk_acceptances():
    assessment_id = request.args.get("assessment_id") or None
    return jsonify({"ok": True, "expired": risk_acceptance.list_expired_acceptances(current_user_id(), assessment_id)})


@bp.route("/security/api/findings/<finding_id>/review", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def review_finding(finding_id):
    body = request.get_json(silent=True) or {}
    new_status = body.get("status")
    actor = body.get("actor", "human")
    try:
        f = findings_mod.review_finding(
            current_user_id(), finding_id, new_status=new_status, actor=actor,
            actor_user_id=current_user_id(), reviewer_notes=body.get("reviewer_notes", ""),
            evidence_ids_to_add=body.get("evidence_ids_to_add"), reason=body.get("reason", ""),
        )
    except KeyError as e:
        return _err(str(e), 404)
    except (findings_mod.IllegalFindingTransition, findings_mod.VerificationRequiresEvidence,
            findings_mod.VerificationRequiresHuman) as e:
        return _bad_state(str(e))
    audit.append_event(current_user_id(), f["assessment_id"], action="review_finding",
                        target=finding_id, parameters={"new_status": new_status}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/findings/<finding_id>/cvss", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def set_finding_cvss(finding_id):
    """Human-submitted full CVSS v3.1 base-metric scoring (v5). Body
    must include all 8 fields in risk.REQUIRED_CVSS_FIELDS (upper-case
    CVSS enum strings) to produce a non-provisional score; a partial
    submission is accepted too and simply reports back which fields are
    still missing, same as the provisional-by-default path at finding
    creation time."""
    body = request.get_json(silent=True) or {}
    cvss_fields = {k: (body.get(k) or "").strip().upper() for k in risk.REQUIRED_CVSS_FIELDS}
    try:
        f = findings_mod.set_cvss_score(current_user_id(), finding_id, cvss_fields=cvss_fields,
                                         actor_user_id=current_user_id())
    except KeyError as e:
        return _err(str(e), 404)
    audit.append_event(current_user_id(), f["assessment_id"], action="set_cvss_score",
                        target=finding_id, parameters=cvss_fields, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/findings/<finding_id>/retest", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def retest_finding(finding_id):
    body = request.get_json(silent=True) or {}
    outcome = body.get("outcome")
    if outcome not in ("fixed", "still_present"):
        return _err("outcome must be 'fixed' or 'still_present'")
    try:
        f = findings_mod.record_retest(current_user_id(), finding_id, actor_user_id=current_user_id(),
                                        outcome=outcome, notes=body.get("notes", ""))
    except KeyError as e:
        return _err(str(e), 404)
    except findings_mod.IllegalFindingTransition as e:
        return _bad_state(str(e))
    audit.append_event(current_user_id(), f["assessment_id"], action="retest_finding",
                        target=finding_id, parameters={"outcome": outcome}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


# ── bulk finding operations (v11) ───────────────────────────────────
#
# Every route below is a thin wrapper over bulk_ops.py, which itself
# is a thin loop over the exact same single-finding functions used
# everywhere else in this file -- see bulk_ops.py's module docstring.
# All three require REVIEWER (matching the per-finding review/tag/
# ticket routes they batch) and cap the batch size to keep one request
# from becoming an unbounded-duration operation.

_MAX_BULK_ITEMS = 200


@bp.route("/security/api/findings/bulk/status", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def bulk_set_finding_status():
    body = request.get_json(silent=True) or {}
    finding_ids = body.get("finding_ids") or []
    if not isinstance(finding_ids, list) or not finding_ids:
        return _err("finding_ids must be a non-empty list")
    if len(finding_ids) > _MAX_BULK_ITEMS:
        return _err(f"at most {_MAX_BULK_ITEMS} findings per bulk operation")
    new_status = body.get("status")
    results = bulk_ops.bulk_set_status(
        current_user_id(), finding_ids, new_status=new_status, actor=body.get("actor", "human"),
        actor_user_id=current_user_id(), reviewer_notes=body.get("reviewer_notes", ""),
    )
    audit.append_event(current_user_id(), "-", action="bulk_set_finding_status", target="-",
                        parameters={"count": len(finding_ids), "new_status": new_status}, outcome="ok")
    return jsonify({"ok": True, "results": results})


@bp.route("/security/api/findings/bulk/tags", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def bulk_set_finding_tags():
    body = request.get_json(silent=True) or {}
    finding_ids = body.get("finding_ids") or []
    if not isinstance(finding_ids, list) or not finding_ids:
        return _err("finding_ids must be a non-empty list")
    if len(finding_ids) > _MAX_BULK_ITEMS:
        return _err(f"at most {_MAX_BULK_ITEMS} findings per bulk operation")
    results = bulk_ops.bulk_set_tags(current_user_id(), finding_ids, body.get("tags") or [])
    audit.append_event(current_user_id(), "-", action="bulk_set_finding_tags", target="-",
                        parameters={"count": len(finding_ids), "tags": body.get("tags") or []}, outcome="ok")
    return jsonify({"ok": True, "results": results})


@bp.route("/security/api/findings/bulk/tickets", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def bulk_create_finding_tickets():
    body = request.get_json(silent=True) or {}
    finding_ids = body.get("finding_ids") or []
    if not isinstance(finding_ids, list) or not finding_ids:
        return _err("finding_ids must be a non-empty list")
    if len(finding_ids) > _MAX_BULK_ITEMS:
        return _err(f"at most {_MAX_BULK_ITEMS} findings per bulk operation")
    assessments_by_id = {a["id"]: a for a in storage.Collection(current_user_id(), "assessments").list_all()}
    results = bulk_ops.bulk_create_tickets(current_user_id(), finding_ids, assessments_by_id)
    audit.append_event(current_user_id(), "-", action="bulk_create_finding_tickets", target="-",
                        parameters={"count": len(finding_ids)}, outcome="ok")
    return jsonify({"ok": True, "results": results})


# ── retest queue (v9) ────────────────────────────────────────────────

@bp.route("/security/api/retests", methods=["GET"])
def list_retest_queue():
    """Every REMEDIATED finding still awaiting an actual retest,
    soonest-due first -- auto-populated by findings.review_finding()'s
    hook, not something a route creates directly."""
    return jsonify({"ok": True, "retests": retest_mod.list_all(current_user_id())})


@bp.route("/security/api/retests/run-due", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_due_retest_reminders():
    """Mirrors v6's /security/api/schedules/run-due and v7's
    /security/api/notifications/digest/send-if-due pattern: this app
    has no background worker, so an external cron / Cowork scheduled
    task must call this on its own cadence for reminders to actually
    go out on a schedule. Safe to call as often as liked -- see
    retest.send_reminders_if_due()'s docstring."""
    reminded = retest_mod.send_reminders_if_due(current_user_id())
    return jsonify({"ok": True, "reminded_finding_ids": reminded})


# ── retest digest (v19) — one summary message for ALL due retests ───
# Additive alongside the per-finding reminders above -- see
# retest.py's module docstring for why both exist independently.

@bp.route("/security/api/settings/retest-digest", methods=["GET"])
def get_retest_digest_settings():
    return jsonify({"ok": True, "settings": retest_mod.get_retest_digest_settings(current_user_id())})


@bp.route("/security/api/settings/retest-digest", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_retest_digest_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = retest_mod.set_retest_digest_settings(
            current_user_id(), enabled=body.get("enabled"), interval_days=body.get("interval_days"))
    except retest_mod.RetestDigestError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_retest_digest_settings", target="-",
                        parameters=settings, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/retest-digest/send", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def send_retest_digest_now():
    """Bypasses the due-interval check -- the dashboard's "Send now"
    button, or a human who wants the current retest digest delivered
    right away regardless of when the last one went out."""
    result = retest_mod.send_retest_digest_now(current_user_id())
    audit.append_event(current_user_id(), "-", action="send_retest_digest",
                        target="workspace", parameters={"sent": result["sent"]}, outcome="ok")
    return jsonify({"ok": True, "digest": result["digest"], "sent": result["sent"]})


@bp.route("/security/api/retest-digest/send-if-due", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def send_retest_digest_if_due():
    """Safe to call as often as liked (an external cron / Cowork
    scheduled task) -- a no-op unless enabled AND the configured
    interval has elapsed since the last send. Same "no background
    worker" posture as every other send-if-due route in this app. See
    retest.send_retest_digest_if_due()."""
    result = retest_mod.send_retest_digest_if_due(current_user_id())
    return jsonify({"ok": True, **result})


# ── SLA tracking + escalation (v12) ─────────────────────────────────

@bp.route("/security/api/settings/sla", methods=["GET"])
def get_sla_policy_setting():
    return jsonify({"ok": True, "policy": sla.get_sla_policy(current_user_id())})


@bp.route("/security/api/settings/sla", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_sla_policy_setting():
    body = request.get_json(silent=True) or {}
    days = {k: v for k, v in body.items() if k in sla.DEFAULT_SLA_DAYS}
    try:
        policy = sla.set_sla_policy(current_user_id(), **days)
    except ValueError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_sla_policy", target="-",
                        parameters=policy, outcome="ok")
    return jsonify({"ok": True, "policy": policy})


@bp.route("/security/api/sla/overdue", methods=["GET"])
def get_sla_overdue():
    """Every currently-overdue finding across every assessment this
    user owns, most-overdue first -- see sla.list_overdue()."""
    return jsonify({"ok": True, "overdue": sla.list_overdue(current_user_id())})


@bp.route("/security/api/sla/escalate-due", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_sla_escalation():
    """Mirrors v6/v7/v9/v11's run-due/send-if-due/refresh-due pattern:
    this app has no background worker, so an external cron / Cowork
    scheduled task must call this on its own cadence for SLA-breach
    notifications to actually go out on a schedule. Safe to call as
    often as liked -- see sla.send_escalation_if_due()'s docstring."""
    escalated = sla.send_escalation_if_due(current_user_id())
    return jsonify({"ok": True, "escalated_finding_ids": escalated})


# ── MTTR / SLA-compliance metrics (v13) ──────────────────────────────

@bp.route("/security/api/metrics/mttr", methods=["GET"])
def get_mttr_metrics():
    assessment_id = request.args.get("assessment_id") or None
    return jsonify({"ok": True, "mttr_by_severity": metrics.mttr_by_severity(current_user_id(), assessment_id)})


@bp.route("/security/api/metrics/sla-compliance", methods=["GET"])
def get_sla_compliance_metrics():
    assessment_id = request.args.get("assessment_id") or None
    return jsonify({"ok": True, "compliance": metrics.sla_compliance(current_user_id(), assessment_id)})


@bp.route("/security/api/metrics/burndown", methods=["GET"])
def get_burndown_metrics():
    assessment_id = request.args.get("assessment_id") or None
    months = request.args.get("months", 6, type=int)
    return jsonify({"ok": True, "burndown": metrics.monthly_burndown(current_user_id(), assessment_id, months=months)})


# ── attack path / kill-chain graph (v20) ──────────────────────────────

@bp.route("/security/api/assessments/<assessment_id>/attack-path", methods=["GET"])
def get_attack_path(assessment_id):
    """Deterministic, no-network, no-AI graph over this assessment's
    existing findings -- see attack_path.py's module docstring for the
    full honest scope of what an edge here does and does not mean."""
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    findings = findings_mod.list_findings(current_user_id(), assessment_id)
    graph = attack_path.build_attack_path(findings)
    graph["mermaid"] = attack_path.build_mermaid_diagram(graph)  # v21
    return jsonify({"ok": True, "graph": graph})


# ── charts (v14, dependency-free SVG) ────────────────────────────────

@bp.route("/security/api/assessments/<assessment_id>/charts/severity.svg", methods=["GET"])
def get_severity_chart_svg(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    by_severity = {}
    for f in findings_mod.list_findings(current_user_id(), assessment_id):
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
    return Response(charts.severity_bar_chart_svg(by_severity), mimetype="image/svg+xml")


@bp.route("/security/api/assessments/<assessment_id>/charts/burndown.svg", methods=["GET"])
def get_burndown_chart_svg(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    months = request.args.get("months", 6, type=int)
    rows = metrics.monthly_burndown(current_user_id(), assessment_id, months=months)
    return Response(charts.burndown_trend_svg(rows), mimetype="image/svg+xml")


# ── CI/CD build gate (v15) ───────────────────────────────────────────

@bp.route("/security/api/assessments/<assessment_id>/build-gate", methods=["GET"])
def get_build_gate(assessment_id):
    """Read-only, no CSRF/mutation -- safe for a CI pipeline to call
    with a plain GET (optionally with an `Authorization: Bearer` viewer
    token, see api_tokens.py). Returns HTTP 200 when the gate passes and
    412 (Precondition Failed) when it doesn't, in addition to the JSON
    body's own "pass" boolean -- so a pipeline step can just check the
    HTTP status code (`curl -f`) without parsing JSON if that is more
    convenient for its tooling."""
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    fail_on = request.args.get("fail_on", build_gate.DEFAULT_FAIL_ON)
    max_open = request.args.get("max_open", None)
    try:
        result = build_gate.evaluate_gate(current_user_id(), assessment_id, fail_on=fail_on, max_open=max_open)
    except build_gate.BuildGateError as e:
        return _err(str(e))
    status_code = 200 if result["pass"] else 412
    return jsonify({"ok": True, "gate": result}), status_code


# ── SIEM export: CEF + Syslog (v13) ──────────────────────────────────

@bp.route("/security/api/settings/siem", methods=["GET"])
def get_siem_setting():
    return jsonify({"ok": True, "config": siem_export.get_siem_config(current_user_id())})


@bp.route("/security/api/settings/siem", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_siem_setting():
    body = request.get_json(silent=True) or {}
    try:
        config = siem_export.set_siem_config(
            current_user_id(), host=body.get("host"), port=body.get("port"), protocol=body.get("protocol"))
    except ValueError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_siem_config", target="-",
                        parameters={"configured": config["configured"], "protocol": config["protocol"]}, outcome="ok")
    return jsonify({"ok": True, "config": config})


@bp.route("/security/api/assessments/<assessment_id>/export/cef", methods=["GET"])
def export_assessment_cef(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    text = siem_export.cef_export(current_user_id(), assessment_id, assessment_name=a.get("name", ""))
    return Response(text, mimetype="text/plain")


@bp.route("/security/api/assessments/<assessment_id>/export/cef/send", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def send_assessment_cef(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    try:
        count = siem_export.send_syslog(current_user_id(), assessment_id, assessment_name=a.get("name", ""))
    except siem_export.SiemExportError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), assessment_id, action="send_assessment_cef",
                        target=assessment_id, parameters={"count": count}, outcome="ok")
    return jsonify({"ok": True, "sent": count})


# ── attack surface (derived view over findings/evidence) ────────────

@bp.route("/security/api/assessments/<assessment_id>/ratelimit", methods=["GET"])
def get_ratelimit(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    scope_snapshot = a.get("scope_snapshot") or {}
    max_rate = scope_snapshot.get("max_request_rate_per_min", 30)
    return jsonify({"ok": True, "bucket": ratelimit.peek(current_user_id(), assessment_id, max_rate)})


@bp.route("/security/api/assessments/<assessment_id>/attack-surface", methods=["GET"])
def attack_surface(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    scope_snapshot = a.get("scope_snapshot") or {}
    findings = findings_mod.list_findings(current_user_id(), assessment_id)
    assets = {}
    for f in findings:
        asset = f.get("affected_asset") or "unknown"
        entry = assets.setdefault(asset, {"asset": asset, "endpoints": set(), "categories": set(), "evidence_count": 0})
        entry["endpoints"].add(f.get("endpoint", ""))
        entry["categories"].add(f.get("category", ""))
        entry["evidence_count"] += len(f.get("evidence_ids", []))
    surface = [
        {"asset": v["asset"], "endpoints": sorted(v["endpoints"]), "categories": sorted(v["categories"]),
         "evidence_count": v["evidence_count"]}
        for v in assets.values()
    ]
    return jsonify({"ok": True, "target_host": scope_snapshot.get("target_host"),
                     "resolved_ips": scope_snapshot.get("resolved_ips", []),
                     "allowed_ports": scope_snapshot.get("allowed_ports", []),
                     "attack_surface": surface})


# ── attack surface drift tracking (v23) ──────────────────────────────

@bp.route("/security/api/assessments/<assessment_id>/attack-surface/baseline", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def save_attack_surface_baseline(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    surface = attack_surface_drift.save_baseline(current_user_id(), assessment_id)
    audit.append_event(current_user_id(), assessment_id, action="save_attack_surface_baseline",
                        target=assessment_id, parameters={"asset_count": len(surface)}, outcome="ok")
    return jsonify({"ok": True, "baseline": surface})


@bp.route("/security/api/assessments/<assessment_id>/attack-surface/drift", methods=["GET"])
def get_attack_surface_drift(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    baseline = attack_surface_drift.get_baseline(current_user_id(), assessment_id)
    current = attack_surface_drift.compute_surface(current_user_id(), assessment_id)
    if baseline is None:
        return jsonify({"ok": True, "has_baseline": False, "drift": None})
    drift = attack_surface_drift.compute_drift(baseline, current)
    return jsonify({"ok": True, "has_baseline": True, "drift": drift})


@bp.route("/security/api/assessments/<assessment_id>/attack-surface/drift/check", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_attack_surface_drift_check(assessment_id):
    """Explicit, single human-initiated check that (unlike the GET
    preview above) actually creates a finding if drift is detected, and
    advances the baseline -- same action the v20 scheduler's opt-in
    tick performs automatically for every assessment, exposed here for
    an on-demand check without waiting for the next scheduler tick."""
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    finding = attack_surface_drift.check_and_flag_drift(current_user_id(), assessment_id,
                                                          actor_user_id=current_user_id())
    return jsonify({"ok": True, "drift_detected": finding is not None, "finding": finding})


# ── team sharing (v9) — owner-side grant management ────────────────

@bp.route("/security/api/assessments/<assessment_id>/shares", methods=["GET"])
@require_role(permissions.ADMIN)
def list_assessment_shares(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    return jsonify({"ok": True, "shares": shares_mod.list_shares(current_user_id(), assessment_id)})


@bp.route("/security/api/assessments/<assessment_id>/shares", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def create_assessment_share(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    body = request.get_json(silent=True) or {}
    try:
        record = shares_mod.create_share(
            current_user_id(), assessment_id,
            body.get("user_id", ""), body.get("role", permissions.VIEWER),
        )
    except shares_mod.InvalidShare as e:
        return _err(str(e))
    audit.append_event(current_user_id(), assessment_id, action="share_assessment",
                        target=record["shared_with_user_id"], parameters={"role": record["role"]}, outcome="ok")
    return jsonify({"ok": True, "share": record})


@bp.route("/security/api/assessments/<assessment_id>/shares/<shared_user_id>/revoke", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def revoke_assessment_share(assessment_id, shared_user_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    shares_mod.revoke_share(current_user_id(), assessment_id, shared_user_id)
    audit.append_event(current_user_id(), assessment_id, action="revoke_share",
                        target=shared_user_id, parameters={}, outcome="ok")
    return jsonify({"ok": True})


# ── team sharing (v9) — accessing an assessment shared with you ─────

def _require_share_grant(owner_user_id, assessment_id, minimum_role):
    """(v22) Checks a per-assessment share (v9) first, and FALLS BACK to
    a whole-workspace grant (v22's team_access.py) if no per-assessment
    share matches. This is the one change that makes every existing
    /security/api/shared/<owner_user_id>/<assessment_id>/... route
    (view, list findings, report, review, comment, retest) already work
    for a workspace-level grant, with zero duplicated route logic. The
    returned dict's "role" is what the caller checks against
    minimum_role either way, so both grant kinds are indistinguishable
    to every route below this point."""
    grant = shares_mod.get_grant(owner_user_id, assessment_id, current_user_id())
    if grant and permissions.meets_minimum(grant.get("role"), minimum_role):
        return grant
    workspace_grant = team_access_mod.get_workspace_grant(owner_user_id, current_user_id())
    if workspace_grant and permissions.meets_minimum(workspace_grant.get("role"), minimum_role):
        return workspace_grant
    return None


@bp.route("/security/api/shared-with-me", methods=["GET"])
def list_shared_with_me():
    grants = shares_mod.list_shared_with_me(current_user_id())
    out = []
    for g in grants:
        a = storage.Collection(g["owner_user_id"], "assessments").load(g["assessment_id"])
        out.append({
            **g,
            "assessment_name": (a or {}).get("name", "(deleted assessment)"),
            "assessment_state": (a or {}).get("state", ""),
        })
    return jsonify({"ok": True, "shared": out})


@bp.route("/security/api/shared/<owner_user_id>/<assessment_id>", methods=["GET"])
def get_shared_assessment(owner_user_id, assessment_id):
    grant = _require_share_grant(owner_user_id, assessment_id, permissions.VIEWER)
    if not grant:
        return _err("not found or not shared with you", 404)
    a = storage.Collection(owner_user_id, "assessments").load(assessment_id)
    if not a:
        return _err("not found", 404)
    return jsonify({"ok": True, "assessment": a, "your_role": grant["role"]})


@bp.route("/security/api/shared/<owner_user_id>/<assessment_id>/findings", methods=["GET"])
def list_shared_findings(owner_user_id, assessment_id):
    grant = _require_share_grant(owner_user_id, assessment_id, permissions.VIEWER)
    if not grant:
        return _err("not found or not shared with you", 404)
    return jsonify({"ok": True, "findings": findings_mod.list_findings(owner_user_id, assessment_id),
                     "your_role": grant["role"]})


@bp.route("/security/api/shared/<owner_user_id>/<assessment_id>/report", methods=["GET"])
def get_shared_report(owner_user_id, assessment_id):
    grant = _require_share_grant(owner_user_id, assessment_id, permissions.VIEWER)
    if not grant:
        return _err("not found or not shared with you", 404)
    a = storage.Collection(owner_user_id, "assessments").load(assessment_id)
    if not a:
        return _err("not found", 404)
    report_type = request.args.get("type", "technical")
    if report_type == "executive":
        return jsonify({"ok": True, "report": reporting.executive_summary(owner_user_id, a)})
    return jsonify({"ok": True, "report": reporting.technical_report(owner_user_id, a)})


def _get_shared_finding_or_404(owner_user_id, assessment_id, finding_id):
    """Loads the finding AND confirms it actually belongs to the one
    assessment the requester's grant covers -- without this check, a
    reviewer grant scoped to assessment A could otherwise be used to
    review/retest a finding from the owner's assessment B just by
    guessing its finding_id, since findings are only keyed by
    finding_id, not by (assessment_id, finding_id)."""
    f = findings_mod.get_finding(owner_user_id, finding_id)
    if not f or f.get("assessment_id") != assessment_id:
        return None
    return f


@bp.route("/security/api/shared/<owner_user_id>/<assessment_id>/findings/<finding_id>/review", methods=["POST"])
@csrf.require_csrf
def review_shared_finding(owner_user_id, assessment_id, finding_id):
    grant = _require_share_grant(owner_user_id, assessment_id, permissions.REVIEWER)
    if not grant:
        return _err("not found, not shared with you, or requires reviewer access", 404)
    if not _get_shared_finding_or_404(owner_user_id, assessment_id, finding_id):
        return _err("not found", 404)
    body = request.get_json(silent=True) or {}
    new_status = body.get("status")
    try:
        f = findings_mod.review_finding(
            owner_user_id, finding_id, new_status=new_status, actor="human",
            actor_user_id=current_user_id(), reviewer_notes=body.get("reviewer_notes", ""),
            evidence_ids_to_add=body.get("evidence_ids_to_add"), reason=body.get("reason", ""),
        )
    except KeyError as e:
        return _err(str(e), 404)
    except (findings_mod.IllegalFindingTransition, findings_mod.VerificationRequiresEvidence,
            findings_mod.VerificationRequiresHuman) as e:
        return _bad_state(str(e))
    audit.append_event(owner_user_id, assessment_id, action="review_finding_via_share",
                        target=finding_id, parameters={"new_status": new_status, "shared_actor": current_user_id()},
                        outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/shared/<owner_user_id>/<assessment_id>/findings/<finding_id>/comments", methods=["POST"])
@csrf.require_csrf
def add_shared_finding_comment(owner_user_id, assessment_id, finding_id):
    """(v12) A shared reviewer can comment on a finding they have
    access to -- a shared VIEWER cannot (commenting is treated as a
    review-adjacent action, same threshold as review/retest). The
    comment's author is always the actual shared user's own
    current_user_id(), never the owner -- this is the whole reason this
    route exists as a separate one from add_finding_comment() rather
    than the two sharing one implementation."""
    grant = _require_share_grant(owner_user_id, assessment_id, permissions.REVIEWER)
    if not grant:
        return _err("not found, not shared with you, or requires reviewer access", 404)
    if not _get_shared_finding_or_404(owner_user_id, assessment_id, finding_id):
        return _err("not found", 404)
    body = request.get_json(silent=True) or {}
    try:
        f = comments_mod.add_comment(owner_user_id, finding_id,
                                      author_user_id=current_user_id(), text=body.get("text", ""))
    except KeyError as e:
        return _err(str(e), 404)
    except comments_mod.CommentError as e:
        return _err(str(e))
    audit.append_event(owner_user_id, assessment_id, action="add_finding_comment_via_share",
                        target=finding_id, parameters={"shared_actor": current_user_id()}, outcome="ok")
    return jsonify({"ok": True, "finding": f})


@bp.route("/security/api/shared/<owner_user_id>/<assessment_id>/findings/<finding_id>/retest", methods=["POST"])
@csrf.require_csrf
def retest_shared_finding(owner_user_id, assessment_id, finding_id):
    grant = _require_share_grant(owner_user_id, assessment_id, permissions.REVIEWER)
    if not grant:
        return _err("not found, not shared with you, or requires reviewer access", 404)
    if not _get_shared_finding_or_404(owner_user_id, assessment_id, finding_id):
        return _err("not found", 404)
    body = request.get_json(silent=True) or {}
    outcome = body.get("outcome")
    if outcome not in ("fixed", "still_present"):
        return _err("outcome must be 'fixed' or 'still_present'")
    try:
        f = findings_mod.record_retest(owner_user_id, finding_id, actor_user_id=current_user_id(),
                                        outcome=outcome, notes=body.get("notes", ""))
    except KeyError as e:
        return _err(str(e), 404)
    except findings_mod.IllegalFindingTransition as e:
        return _bad_state(str(e))
    audit.append_event(owner_user_id, assessment_id, action="retest_finding_via_share",
                        target=finding_id, parameters={"outcome": outcome, "shared_actor": current_user_id()},
                        outcome="ok")
    return jsonify({"ok": True, "finding": f})


# ── team access (v22) — whole-workspace grants, owner-side management ─
#
# Extends v9's per-assessment shares.py with a broader, opt-in grant:
# the owner names a second real user_id who then gets VIEWER or
# REVIEWER access across the OWNER'S ENTIRE WORKSPACE (every assessment
# they own, including future ones), instead of one grant per
# assessment. Never grants ADMIN -- same restriction as v9's shares.

@bp.route("/security/api/team", methods=["GET"])
@require_role(permissions.ADMIN)
def list_team_workspace_grants():
    return jsonify({"ok": True, "grants": team_access_mod.list_workspace_grants(current_user_id())})


@bp.route("/security/api/team", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def create_team_workspace_grant():
    body = request.get_json(silent=True) or {}
    try:
        record = team_access_mod.create_workspace_grant(
            current_user_id(), body.get("user_id", ""), body.get("role", permissions.VIEWER),
        )
    except team_access_mod.InvalidWorkspaceGrant as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="create_workspace_grant",
                        target=record["member_user_id"], parameters={"role": record["role"]}, outcome="ok")
    return jsonify({"ok": True, "grant": record})


@bp.route("/security/api/team/<member_user_id>/revoke", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def revoke_team_workspace_grant(member_user_id):
    team_access_mod.revoke_workspace_grant(current_user_id(), member_user_id)
    audit.append_event(current_user_id(), "-", action="revoke_workspace_grant",
                        target=member_user_id, parameters={}, outcome="ok")
    return jsonify({"ok": True})


# ── team access (v22) — member-side: discover workspaces shared with you ─

@bp.route("/security/api/team/workspaces-shared-with-me", methods=["GET"])
def list_workspaces_shared_with_me():
    grants = team_access_mod.list_workspaces_shared_with_me(current_user_id())
    return jsonify({"ok": True, "workspaces": grants})


@bp.route("/security/api/team/<owner_user_id>/assessments", methods=["GET"])
def list_team_owner_assessments(owner_user_id):
    """(v22) The one genuinely new capability a workspace grant adds
    over a per-assessment share: a member can list ALL of an owner's
    assessments without already knowing individual assessment_ids --
    per-assessment sharing alone has no way to do this."""
    grant = team_access_mod.get_workspace_grant(owner_user_id, current_user_id())
    if not grant:
        return _err("no workspace access granted to you by this user", 404)
    assessments = storage.Collection(owner_user_id, "assessments").list_all()
    assessments.sort(key=lambda a: a.get("created_at", 0), reverse=True)
    return jsonify({"ok": True, "assessments": assessments, "your_role": grant["role"]})


# ── public report links (v10) — owner-side management ───────────────

@bp.route("/security/api/assessments/<assessment_id>/public-links", methods=["GET"])
@require_role(permissions.ADMIN)
def list_assessment_public_links(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    return jsonify({"ok": True, "links": public_links.list_links(current_user_id(), assessment_id)})


@bp.route("/security/api/assessments/<assessment_id>/public-links", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def create_assessment_public_link(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    body = request.get_json(silent=True) or {}
    try:
        record = public_links.create_link(
            current_user_id(), assessment_id,
            report_type=body.get("report_type", "executive"),
            expires_in_days=body.get("expires_in_days"),
        )
    except public_links.InvalidPublicLink as e:
        return _err(str(e))
    audit.append_event(current_user_id(), assessment_id, action="create_public_link",
                        target=record["id"], parameters={"report_type": record["report_type"]}, outcome="ok")
    return jsonify({"ok": True, "link": record})


@bp.route("/security/api/assessments/<assessment_id>/public-links/<link_id>/revoke", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def revoke_assessment_public_link(assessment_id, link_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    revoked = public_links.revoke_link(current_user_id(), link_id)
    if not revoked:
        return _err("not found", 404)
    audit.append_event(current_user_id(), assessment_id, action="revoke_public_link",
                        target=link_id, parameters={}, outcome="ok")
    return jsonify({"ok": True})


# ── public report links (v10) — the actual no-login view ────────────
#
# IMPORTANT: see public_links.py's module docstring for the critical
# honest caveat -- on this deployment, the HOST app's own login gate
# intercepts an unauthenticated request before it ever reaches this
# route, so this is NOT currently reachable without a host-app
# session, despite the route itself requiring neither a session nor a
# CSRF token. It's implemented and tested in full so it's ready the
# moment that host-side exemption exists.

@bp.route("/security/public/<token>", methods=["GET"])
def view_public_report(token):
    record = public_links.resolve_link(token)
    if not record:
        return _err("link not found, expired, or revoked", 404)
    owner_user_id = record["owner_user_id"]
    a = storage.Collection(owner_user_id, "assessments").load(record["assessment_id"])
    if not a:
        return _err("not found", 404)
    if record["report_type"] == "technical":
        report = reporting.technical_report(owner_user_id, a)
    elif record["report_type"] == "status":
        report = reporting.status_page_summary(owner_user_id, a)
        return Response(_render_status_page_html(report), mimetype="text/html")
    else:
        report = reporting.executive_summary(owner_user_id, a)
    return jsonify({"ok": True, "report": report, "report_type": record["report_type"]})


def _render_status_page_html(report):
    """(v19) A minimal, self-contained, no-JS HTML page for the
    "status" public link type -- see reporting.status_page_summary()'s
    docstring for why this shows counts only, nothing sensitive. Kept
    intentionally simple (no external CSS/JS dependency at all) since
    this is served with no session/CSRF context to an arbitrary
    recipient's browser."""
    import html as _html
    name = _html.escape(report.get("assessment_name") or "Assessment")
    sev_rows = "".join(
        f"<tr><td>{_html.escape(k)}</td><td>{v}</td></tr>"
        for k, v in sorted((report.get("by_severity") or {}).items())
    )
    last_updated = (
        time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(report["last_updated_at"]))
        if report.get("last_updated_at") else "no findings yet"
    )
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>{name} — Status</title>
<style>
body {{ font-family: -apple-system, Segoe UI, Arial, sans-serif; max-width: 640px; margin: 40px auto; padding: 0 16px; color: #1a1a1a; }}
h1 {{ font-size: 20px; }}
table {{ border-collapse: collapse; width: 100%; margin-top: 12px; }}
td, th {{ text-align: left; padding: 6px 10px; border-bottom: 1px solid #ddd; }}
.sub {{ color: #666; font-size: 13px; margin-top: 4px; }}
.big {{ font-size: 15px; margin-top: 16px; }}
</style></head>
<body>
<h1>{name} — Security Status</h1>
<div class="sub">Generated {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(report['generated_at']))} &middot; last finding activity: {last_updated}</div>
<div class="big">Total findings: {report['total_findings']} &middot; open: {report['open_count']} &middot; resolved: {report['resolved_count']}</div>
<table><tr><th>Severity</th><th>Count</th></tr>{sev_rows or '<tr><td colspan="2">no findings</td></tr>'}</table>
<div class="sub" style="margin-top:20px">{_html.escape(report.get('note', ''))}</div>
</body></html>"""


# ── data retention policy + purge (v10) ─────────────────────────────

@bp.route("/security/api/settings/retention", methods=["GET"])
def get_retention_setting():
    return jsonify({"ok": True, "policy": retention.get_policy(current_user_id())})


@bp.route("/security/api/settings/retention", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_retention_setting():
    body = request.get_json(silent=True) or {}
    try:
        policy_out = retention.set_policy(current_user_id(), body.get("retention_days", 0))
    except retention.InvalidRetentionPolicy as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_retention_policy", target="-",
                        parameters=policy_out, outcome="ok")
    return jsonify({"ok": True, "policy": policy_out})


@bp.route("/security/api/retention/purge-due", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def run_retention_purge():
    """Dry run by default -- ALWAYS a safe, read-only preview unless
    the request body explicitly includes {"confirm": true}. Mirrors
    v6/v7/v9's run-due/send-if-due pattern for the "when does this
    actually run" side (nothing self-triggers), plus an extra explicit
    confirmation gate on top because this one is destructive."""
    body = request.get_json(silent=True) or {}
    result = retention.purge_due(current_user_id(), confirm=bool(body.get("confirm")))
    if result["dry_run"] is False:
        for a in result["purged"]:
            audit.append_event(current_user_id(), a["id"], action="purge_assessment",
                                target=a["id"], parameters={"name": a.get("name")}, outcome="ok")
    return jsonify({"ok": True, **result})


# ── audit ────────────────────────────────────────────────────────────

@bp.route("/security/api/assessments/<assessment_id>/audit", methods=["GET"])
def get_audit(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    events = audit.read_events(current_user_id(), assessment_id)
    ok, broken_at = audit.verify_chain(current_user_id())
    return jsonify({"ok": True, "events": events, "chain_verified": ok, "chain_broken_at": broken_at})


@bp.route("/security/api/audit/verify", methods=["GET"])
def verify_audit_chain():
    """On-demand, explicit hash-chain re-verification (v4) — the same
    audit.verify_chain() get_audit() already runs on every load, exposed
    as its own dedicated, clearly-named endpoint so the dashboard can
    offer a "re-verify now" action independent of any one assessment
    (the chain covers this user's WHOLE audit log, not one assessment)."""
    user_id = current_user_id()
    ok, broken_at = audit.verify_chain(user_id)
    total_events = len(audit.read_events(user_id, assessment_id=None, limit=10**9))
    return jsonify({"ok": True, "chain_verified": ok, "chain_broken_at": broken_at,
                     "total_events": total_events, "checked_at": time.time()})


# ── reports ──────────────────────────────────────────────────────────

@bp.route("/security/api/assessments/<assessment_id>/report", methods=["GET"])
def get_report(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    report_type = request.args.get("type", "technical")
    user_id = current_user_id()
    if report_type == "technical":
        return jsonify({"ok": True, "report": reporting.technical_report(user_id, a)})
    if report_type == "executive":
        return jsonify({"ok": True, "report": reporting.executive_summary(user_id, a)})
    if report_type == "findings_json":
        return jsonify({"ok": True, "report": reporting.findings_json(user_id, a)})
    if report_type == "evidence_manifest":
        return jsonify({"ok": True, "report": reporting.evidence_manifest(user_id, a)})
    if report_type == "csv":
        csv_text = reporting.findings_csv(user_id, a)
        return Response(csv_text, mimetype="text/csv",
                         headers={"Content-Disposition": f'attachment; filename="{assessment_id}_findings.csv"'})
    if report_type == "pdf":
        pdf_bytes = reporting.technical_report_pdf(user_id, a)
        return Response(pdf_bytes, mimetype="application/pdf",
                         headers={"Content-Disposition": f'attachment; filename="{assessment_id}_report.pdf"'})
    if report_type == "pdf_signed":
        try:
            bundle_bytes = reporting.signed_pdf_bundle_zip(user_id, a)
        except pdf_signing.PDFSigningError as e:
            return _err(str(e))
        audit.append_event(user_id, assessment_id, action="download_signed_pdf_report", target=assessment_id,
                            parameters={}, outcome="ok")
        return Response(
            bundle_bytes, mimetype="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{assessment_id}_report_signed.zip"'})
    if report_type == "compliance":
        return jsonify({"ok": True, "report": reporting.compliance_mapping(user_id, a)})
    if report_type == "sarif":
        sarif_doc = reporting.technical_report_sarif(user_id, a)
        return Response(
            json.dumps(sarif_doc, indent=2), mimetype="application/sarif+json",
            headers={"Content-Disposition": f'attachment; filename="{assessment_id}.sarif"'})
    if report_type == "audit_bundle":
        bundle_bytes = reporting.audit_bundle_zip(user_id, a)
        return Response(
            bundle_bytes, mimetype="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{assessment_id}_audit_bundle.zip"'})
    if report_type == "vex":
        vex_doc = vex_export.build_vex_document(user_id, a)
        return Response(
            json.dumps(vex_doc, indent=2), mimetype="application/json",
            headers={"Content-Disposition": f'attachment; filename="{assessment_id}.vex.json"'})
    return _err(f"unknown report type {report_type!r}")


# ── GitHub Code Scanning push (v21) ───────────────────────────────────

@bp.route("/security/api/settings/github-code-scanning", methods=["GET"])
def get_github_code_scanning_settings():
    return jsonify({"ok": True, "settings": github_code_scanning.get_settings(current_user_id())})


@bp.route("/security/api/settings/github-code-scanning", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_github_code_scanning_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = github_code_scanning.set_settings(
            current_user_id(), repo=body.get("repo"), token=body.get("token"))
    except github_code_scanning.GithubCodeScanningError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_github_code_scanning_settings", target="-",
                        parameters={"repo": settings["repo"]}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/github-code-scanning/push", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def push_github_code_scanning(assessment_id):
    """Explicit, single human-initiated push -- never automatic, never
    triggered by import/scan completion. See github_code_scanning.py's
    module docstring for what GitHub's API requires (commit_sha, ref)
    and does not silently work around (payload size limit, required
    repo permissions)."""
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    body = request.get_json(silent=True) or {}
    commit_sha = body.get("commit_sha", "")
    ref = body.get("ref", "refs/heads/main")
    sarif_doc = reporting.technical_report_sarif(current_user_id(), a)
    try:
        result = github_code_scanning.push_sarif(
            current_user_id(), sarif_doc, commit_sha=commit_sha, ref=ref)
    except github_code_scanning.GithubCodeScanningError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), assessment_id, action="push_github_code_scanning",
                        target=assessment_id, parameters={"commit_sha": commit_sha, "ref": ref},
                        outcome="ok")
    return jsonify({"ok": True, "result": result})


# ── automated remediation suggestion PR (v22) ───────────────────────
#
# Reuses the SAME repo+token settings as the v21 GitHub Code Scanning
# push (github_code_scanning.get_settings()/get_repo_and_token()) --
# no second GitHub credential configuration step. See
# remediation_pr.py's module docstring for the honest scope: this opens
# a real PR with a markdown remediation write-up, it does not patch any
# actual source code (this tool has no access to the repo's source).

@bp.route("/security/api/assessments/<assessment_id>/findings/<finding_id>/remediation-pr", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def open_finding_remediation_pr(assessment_id, finding_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    f = findings_mod.get_finding(current_user_id(), finding_id)
    if not f or f.get("assessment_id") != assessment_id:
        return _err("finding not found", 404)
    body = request.get_json(silent=True) or {}
    base_branch = body.get("base_branch") or "main"
    try:
        result = remediation_pr.open_remediation_pr(current_user_id(), f, base_branch=base_branch)
    except remediation_pr.RemediationPRError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), assessment_id, action="open_remediation_pr",
                        target=finding_id, parameters={"pr_number": result["pr_number"], "branch": result["branch"]},
                        outcome="ok")
    return jsonify({"ok": True, "pr": result})


# ── Azure live account scanning (v24) — Storage + NSG rules ─────────
#
# Same posture as v22's AWS scan / v23's GCP scan sections -- see
# azure_scan.py's module docstring.

@bp.route("/security/api/settings/azure-scan", methods=["GET"])
def get_azure_scan_settings():
    return jsonify({"ok": True, "settings": azure_scan.get_settings(current_user_id())})


@bp.route("/security/api/settings/azure-scan", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_azure_scan_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = azure_scan.set_settings(
            current_user_id(), tenant_id=body.get("tenant_id"), client_id=body.get("client_id"),
            client_secret=body.get("client_secret"), subscription_id=body.get("subscription_id"),
        )
    except azure_scan.AzureScanError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_azure_scan_settings", target="-",
                        parameters={"subscription_id": settings["subscription_id"]}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/azure-scan/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_azure_scan(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"Azure scan is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = azure_scan.scan_findings(current_user_id())
    except azure_scan.AzureScanError as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool="azure_scan",
        content_type="raw_stdout", summary="Live Azure account scan (Storage + NSG rules)",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool="azure_scan",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action="run:azure_scan", target="azure_subscription",
                        parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Real automated cloud remediation (v24) — mutating, two-person
# approved ──────────────────────────────────────────────────────────
#
# See cloud_remediation.py's module docstring for the full safety
# reasoning. Propose creates a risk_level="high" approval via the SAME
# approvals.py mechanism every other high-risk action already uses;
# execute refuses to run unless that approval has been decided APPROVED
# by two DIFFERENT people (approvals.decide_approval / the existing
# POST /security/api/approvals/<id>/decide route above, unchanged).

@bp.route("/security/api/cloud-remediation/actions", methods=["GET"])
def list_cloud_remediation_actions():
    return jsonify({"ok": True, "actions": cloud_remediation.list_curated_actions()})


@bp.route("/security/api/assessments/<assessment_id>/cloud-remediation/propose", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def propose_cloud_remediation(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    body = request.get_json(silent=True) or {}
    action_type = body.get("action_type")
    target = body.get("target")
    finding_id = body.get("finding_id")
    try:
        approval = cloud_remediation.propose_remediation(
            current_user_id(), assessment_id,
            action_type=action_type, target=target, finding_id=finding_id,
            requested_by=current_user_id(), expires_in_s=body.get("expires_in_s"),
        )
    except cloud_remediation.RemediationError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), assessment_id, action="propose_cloud_remediation",
                        target=target, parameters={"action_type": action_type, "finding_id": finding_id or ""},
                        approval_id=approval["id"], outcome="ok")
    return jsonify({"ok": True, "approval": approval})


@bp.route("/security/api/cloud-remediation/<approval_id>/execute", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def execute_cloud_remediation(approval_id):
    body = request.get_json(silent=True) or {}
    assessment_id = body.get("assessment_id")
    if not assessment_id:
        return _err("assessment_id is required")
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    try:
        result = cloud_remediation.execute_remediation(
            current_user_id(), assessment_id, approval_id, actor_user_id=current_user_id(),
        )
    except KeyError as e:
        return _err(str(e), 404)
    except (ValueError, cloud_remediation.RemediationError) as e:
        return _err(str(e), 409)
    audit.append_event(current_user_id(), assessment_id, action="execute_cloud_remediation",
                        target=result["record"]["target"],
                        parameters={"action_type": result["record"]["action_type"]},
                        approval_id=approval_id, outcome="ok", evidence_hash=result["evidence"].content_hash)
    return jsonify({
        "ok": True,
        "record": result["record"],
        "evidence": result["evidence"].to_dict(),
        "finding": result["finding"],
    })


# ── Kubernetes live cluster scanning (v24) — pods, RBAC, NetworkPolicies
#
# Same posture as v22's AWS scan / v23's GCP scan / v24's Azure scan
# sections above -- see k8s_scan.py's module docstring, especially its
# distinction from the existing (import-only) adapters/k8s_importer.py.

@bp.route("/security/api/settings/k8s-scan", methods=["GET"])
def get_k8s_scan_settings():
    return jsonify({"ok": True, "settings": k8s_scan.get_settings(current_user_id())})


@bp.route("/security/api/settings/k8s-scan", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_k8s_scan_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = k8s_scan.set_settings(
            current_user_id(), api_server=body.get("api_server"), bearer_token=body.get("bearer_token"),
            insecure_skip_tls_verify=body.get("insecure_skip_tls_verify"),
        )
    except k8s_scan.K8sScanError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_k8s_scan_settings", target="-",
                        parameters={"api_server": settings["api_server"]}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/k8s-scan/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_k8s_scan(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"Kubernetes scan is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = k8s_scan.scan_findings(current_user_id())
    except k8s_scan.K8sScanError as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool="k8s_scan",
        content_type="raw_stdout", summary="Live Kubernetes cluster scan (pods, RBAC, NetworkPolicies)",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool="k8s_scan",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action="run:k8s_scan", target="k8s_cluster",
                        parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Live Tenable.io / Qualys API connection (v24) ───────────────────
#
# Same posture as v22's AWS scan / v23's GCP scan / v24's Azure and
# Kubernetes scans above -- see vuln_platform_import.py's module
# docstring, especially its relationship to the existing (import-only)
# adapters/nessus_importer.py and adapters/qualys_importer.py.

@bp.route("/security/api/settings/tenable-scan", methods=["GET"])
def get_tenable_scan_settings():
    return jsonify({"ok": True, "settings": vuln_platform_import.get_tenable_settings(current_user_id())})


@bp.route("/security/api/settings/tenable-scan", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_tenable_scan_settings():
    body = request.get_json(silent=True) or {}
    settings = vuln_platform_import.set_tenable_settings(
        current_user_id(), access_key=body.get("access_key"), secret_key=body.get("secret_key"),
    )
    audit.append_event(current_user_id(), "-", action="set_tenable_scan_settings", target="-",
                        parameters={"access_key": settings["access_key"]}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/settings/qualys-live-scan", methods=["GET"])
def get_qualys_live_scan_settings():
    return jsonify({"ok": True, "settings": vuln_platform_import.get_qualys_settings(current_user_id())})


@bp.route("/security/api/settings/qualys-live-scan", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_qualys_live_scan_settings():
    body = request.get_json(silent=True) or {}
    settings = vuln_platform_import.set_qualys_settings(
        current_user_id(), username=body.get("username"), password=body.get("password"),
    )
    audit.append_event(current_user_id(), "-", action="set_qualys_live_scan_settings", target="-",
                        parameters={"username": settings["username"]}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/vuln-platform/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_vuln_platform_scan(assessment_id, provider):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if provider not in ("tenable", "qualys"):
        return _err(f"unknown provider {provider!r} -- only 'tenable' or 'qualys' are supported")
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"{provider} pull is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = vuln_platform_import.scan_findings(current_user_id(), provider)
    except vuln_platform_import.VulnPlatformError as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool=f"vuln_platform_import:{provider}",
        content_type="raw_stdout", summary=f"Live {provider} API pull of existing scan results",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool=f"vuln_platform_import:{provider}",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action=f"run:vuln_platform_import:{provider}",
                        target=provider, parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Live cloud-native findings aggregation (v31): AWS GuardDuty +
# Security Hub, Azure Defender for Cloud, GCP Security Command Center ──
#
# Same posture as v24's vuln_platform_import.py section above -- see
# cloud_native_findings.py's module docstring, especially why AWS needs
# TWO differently-shaped API calls (GuardDuty/Security Hub) behind one
# dispatch, and why the GCP branch needs its own `scc_parent` setting.

@bp.route("/security/api/settings/cloud-native-findings", methods=["GET"])
def get_cloud_native_findings_settings():
    return jsonify({"ok": True, "settings": cloud_native_findings.get_settings(current_user_id())})


@bp.route("/security/api/settings/cloud-native-findings", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_cloud_native_findings_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = cloud_native_findings.set_settings(
            current_user_id(), gcp_scc_parent=body.get("gcp_scc_parent"),
        )
    except cloud_native_findings.CloudNativeFindingsError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_cloud_native_findings_settings", target="-",
                        parameters={"gcp_scc_parent": settings["gcp_scc_parent"]}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/cloud-native-findings/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_cloud_native_findings(assessment_id, provider):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if provider not in ("aws_guardduty", "aws_securityhub", "azure_defender", "gcp_scc"):
        return _err(f"unknown provider {provider!r}")
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"{provider} pull is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = cloud_native_findings.scan_findings(current_user_id(), provider)
    except (cloud_native_findings.CloudNativeFindingsError, aws_scan.AWSScanError,
            azure_scan.AzureScanError, gcp_scan.GCPScanError) as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool=f"cloud_native_findings:{provider}",
        content_type="raw_stdout", summary=f"Live {provider} cloud-native findings pull",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool=f"cloud_native_findings:{provider}",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action=f"run:cloud_native_findings:{provider}",
                        target=provider, parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Live public database exposure scan (v31): AWS RDS + GCP Cloud SQL ──
#
# See public_db_exposure_scan.py's module docstring for why Redis/
# MongoDB are handled separately by adapters/db_exposure_probe.py (a
# runner.NETWORK_ADAPTERS-style tool reachable through the existing
# generic actions/approvals routes, not a bespoke route here).

@bp.route("/security/api/assessments/<assessment_id>/public-db-exposure/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_public_db_exposure_scan(assessment_id, provider):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if provider not in ("aws_rds", "gcp_cloudsql"):
        return _err(f"unknown provider {provider!r} -- only 'aws_rds' or 'gcp_cloudsql' are supported")
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"{provider} scan is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = public_db_exposure_scan.scan_findings(current_user_id(), provider)
    except (public_db_exposure_scan.PublicDbExposureError, aws_scan.AWSScanError, gcp_scan.GCPScanError) as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool=f"public_db_exposure_scan:{provider}",
        content_type="raw_stdout", summary=f"Live {provider} public database exposure scan",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool=f"public_db_exposure_scan:{provider}",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action=f"run:public_db_exposure_scan:{provider}",
                        target=provider, parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Live Snyk / Dependabot vulnerability feed ingestion (v31) ────────
#
# Snyk is new; 'dependabot' here is a thin pass-through to v23's
# EXISTING dependabot_import.py (its own dedicated route above is
# untouched) -- see vuln_feed_import.py's module docstring.

@bp.route("/security/api/settings/snyk-import", methods=["GET"])
def get_snyk_import_settings():
    return jsonify({"ok": True, "settings": vuln_feed_import.get_snyk_settings(current_user_id())})


@bp.route("/security/api/settings/snyk-import", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_snyk_import_settings():
    body = request.get_json(silent=True) or {}
    settings = vuln_feed_import.set_snyk_settings(
        current_user_id(), org_id=body.get("org_id"), project_id=body.get("project_id"),
        api_token=body.get("api_token"),
    )
    audit.append_event(current_user_id(), "-", action="set_snyk_import_settings", target="-",
                        parameters={"org_id": settings["org_id"], "project_id": settings["project_id"]},
                        outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/vuln-feed/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_vuln_feed_import(assessment_id, provider):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if provider not in ("snyk", "dependabot"):
        return _err(f"unknown provider {provider!r} -- only 'snyk' or 'dependabot' are supported")
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"{provider} import is not allowed while assessment is in state {a.get('state')!r}")
    body = request.get_json(silent=True) or {}
    try:
        raw_findings = vuln_feed_import.scan_findings(
            current_user_id(), provider, dependabot_state=body.get("state", "open"),
        )
    except (vuln_feed_import.VulnFeedImportError, dependabot_import.DependabotImportError) as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool=f"vuln_feed_import:{provider}",
        content_type="raw_stdout", summary=f"{provider} vulnerability feed import",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool=f"vuln_feed_import:{provider}",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
        cve_id = rf.get("cve_id")
        if cve_id:
            try:
                f = findings_mod.set_cve_id(current_user_id(), f["id"], cve_id, actor_user_id=current_user_id())
            except ValueError:
                pass
    audit.append_event(current_user_id(), assessment_id, action=f"run:vuln_feed_import:{provider}",
                        target=provider, parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── v33: live IaC drift, Kubernetes RBAC audit, look-alike domain
# monitoring, Docker Hub public exposure ─────────────────────────────
#
# All four follow the same flow as the v31 routes above (evidence blob ->
# provisional findings -> audit event); the shared tail is factored into
# _record_live_scan() rather than repeated a fifth/sixth/seventh time.
# The three that return a (findings, summary) pair store the summary in
# the evidence blob too -- for IaC drift that is the ONLY trace of the
# uploaded state file that is ever stored (see iac_drift_scan.py's
# docstring: Terraform state routinely contains plaintext secrets).

def _record_live_scan(assessment_id, tool, summary_text, raw_findings, summary=None, audit_target="-"):
    blob = {"summary": summary, "findings": raw_findings} if summary is not None else raw_findings
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, json.dumps(blob, default=str).encode("utf-8"), source_tool=tool,
        content_type="raw_stdout", summary=summary_text,
    )
    created = []
    for rf in raw_findings:
        created.append(findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool=tool,
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        ))
    audit.append_event(current_user_id(), assessment_id, action=f"run:{tool}", target=audit_target,
                        parameters={"finding_count": len(created)}, outcome="ok", evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created, "summary": summary})


def _assessment_for_live_scan(assessment_id, what):
    """Returns (assessment, None) or (None, error_response)."""
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return None, _err("not found", 404)
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return None, _bad_state(f"{what} is not allowed while assessment is in state {a.get('state')!r}")
    return a, None


@bp.route("/security/api/assessments/<assessment_id>/iac-drift/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_iac_drift_scan(assessment_id, provider):
    if provider not in iac_drift_scan.PROVIDER_TYPES:
        return _err(f"unknown provider {provider!r} -- only 'aws', 'gcp' or 'azure' are supported")
    _a, error = _assessment_for_live_scan(assessment_id, f"{provider} IaC drift scan")
    if error:
        return error
    body = request.get_json(silent=True) or {}
    if not body.get("state"):
        return _err("missing 'state' -- paste or upload a Terraform state file (terraform state pull)")
    try:
        raw_findings, summary = iac_drift_scan.scan_findings(
            current_user_id(), provider, body["state"], report_unmanaged=bool(body.get("report_unmanaged")),
        )
    except (iac_drift_scan.IacDriftError, aws_scan.AWSScanError, gcp_scan.GCPScanError,
            azure_scan.AzureScanError) as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, f"iac_drift_scan:{provider}", f"Live {provider} Terraform drift scan",
                             raw_findings, summary, audit_target=provider)


@bp.route("/security/api/assessments/<assessment_id>/k8s-rbac-audit/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_k8s_rbac_audit(assessment_id):
    _a, error = _assessment_for_live_scan(assessment_id, "Kubernetes RBAC audit")
    if error:
        return error
    try:
        raw_findings = k8s_rbac_audit.scan_findings(current_user_id())
    except (k8s_rbac_audit.K8sRbacAuditError, k8s_scan.K8sScanError) as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, "k8s_rbac_audit", "Live Kubernetes RBAC over-permission audit",
                             raw_findings)


@bp.route("/security/api/settings/lookalike-domains", methods=["GET"])
def get_lookalike_domain_settings():
    return jsonify({"ok": True, "settings": lookalike_domain_monitor.get_settings(current_user_id())})


@bp.route("/security/api/settings/lookalike-domains", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_lookalike_domain_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = lookalike_domain_monitor.set_settings(
            current_user_id(), brand_domains=body.get("brand_domains"), owned_domains=body.get("owned_domains"),
            newly_registered_window_days=body.get("newly_registered_window_days"),
        )
    except lookalike_domain_monitor.LookalikeDomainError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_lookalike_domain_settings", target="-",
                        parameters=settings, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/lookalike-domains/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_lookalike_domain_monitor(assessment_id):
    _a, error = _assessment_for_live_scan(assessment_id, "look-alike domain monitoring")
    if error:
        return error
    try:
        raw_findings, summary = lookalike_domain_monitor.scan_findings(current_user_id())
    except lookalike_domain_monitor.LookalikeDomainError as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, "lookalike_domain_monitor", "Live look-alike domain monitoring",
                             raw_findings, summary)


@bp.route("/security/api/settings/dockerhub-exposure", methods=["GET"])
def get_dockerhub_exposure_settings():
    return jsonify({"ok": True, "settings": dockerhub_exposure_scan.get_settings(current_user_id())})


@bp.route("/security/api/settings/dockerhub-exposure", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_dockerhub_exposure_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = dockerhub_exposure_scan.set_settings(
            current_user_id(), namespace=body.get("namespace"),
            expected_private_repos=body.get("expected_private_repos"),
            allowed_public_repos=body.get("allowed_public_repos"),
        )
    except dockerhub_exposure_scan.DockerHubExposureError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_dockerhub_exposure_settings", target="-",
                        parameters=settings, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/dockerhub-exposure/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_dockerhub_exposure_scan(assessment_id):
    _a, error = _assessment_for_live_scan(assessment_id, "Docker Hub exposure scan")
    if error:
        return error
    try:
        raw_findings, summary = dockerhub_exposure_scan.scan_findings(current_user_id())
    except dockerhub_exposure_scan.DockerHubExposureError as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, "dockerhub_exposure_scan", "Live Docker Hub public exposure scan",
                             raw_findings, summary)


# ── v35: live CI/CD config audit, DMARC/SPF policy strength, CT log
# monitoring, Kubernetes NetworkPolicy audit (same _record_live_scan flow) ──

@bp.route("/security/api/settings/cicd-audit", methods=["GET"])
def get_cicd_audit_settings():
    return jsonify({"ok": True, "settings": cicd_audit.get_settings(current_user_id())})


@bp.route("/security/api/settings/cicd-audit", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_cicd_audit_settings():
    body = request.get_json(silent=True) or {}
    keys = ("gitlab_url", "gitlab_projects", "gitlab_token", "circleci_projects", "circleci_token",
            "jenkins_url", "jenkins_user", "jenkins_token")
    try:
        settings = cicd_audit.set_settings(current_user_id(), **{k: body.get(k) for k in keys})
    except cicd_audit.CicdAuditError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_cicd_audit_settings", target="-",
                        parameters={k: v for k, v in settings.items() if not k.endswith("_configured")}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/cicd-audit/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_cicd_audit(assessment_id, provider):
    if provider not in cicd_audit.PROVIDERS:
        return _err(f"unknown provider {provider!r} -- only 'gitlab', 'circleci' or 'jenkins' are supported")
    _a, error = _assessment_for_live_scan(assessment_id, f"{provider} CI/CD audit")
    if error:
        return error
    try:
        raw_findings, summary = cicd_audit.scan_findings(current_user_id(), provider)
    except cicd_audit.CicdAuditError as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, f"cicd_audit:{provider}", f"Live {provider} CI/CD secrets & config audit",
                             raw_findings, summary, audit_target=provider)


@bp.route("/security/api/settings/email-policy", methods=["GET"])
def get_email_policy_settings():
    return jsonify({"ok": True, "settings": email_policy_audit.get_settings(current_user_id())})


@bp.route("/security/api/settings/email-policy", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_email_policy_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = email_policy_audit.set_settings(current_user_id(), domains=body.get("domains"))
    except email_policy_audit.EmailPolicyAuditError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_email_policy_settings", target="-",
                        parameters=settings, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/email-policy/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_email_policy_audit(assessment_id):
    _a, error = _assessment_for_live_scan(assessment_id, "DMARC/SPF policy audit")
    if error:
        return error
    try:
        raw_findings, summary = email_policy_audit.scan_findings(current_user_id())
    except email_policy_audit.EmailPolicyAuditError as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, "email_policy_audit", "Live DMARC/SPF policy strength audit",
                             raw_findings, summary)


@bp.route("/security/api/settings/ct-monitor", methods=["GET"])
def get_ct_monitor_settings():
    return jsonify({"ok": True, "settings": ct_monitor.get_settings(current_user_id())})


@bp.route("/security/api/settings/ct-monitor", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_ct_monitor_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = ct_monitor.set_settings(
            current_user_id(), domains=body.get("domains"), expected_subdomains=body.get("expected_subdomains"),
            expected_issuers=body.get("expected_issuers"), lookback_days=body.get("lookback_days"))
    except ct_monitor.CtMonitorError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_ct_monitor_settings", target="-",
                        parameters=settings, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/ct-monitor/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_ct_monitor(assessment_id):
    _a, error = _assessment_for_live_scan(assessment_id, "Certificate Transparency monitoring")
    if error:
        return error
    try:
        raw_findings, summary = ct_monitor.scan_findings(current_user_id())
    except ct_monitor.CtMonitorError as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, "ct_monitor", "Live Certificate Transparency monitoring",
                             raw_findings, summary)


@bp.route("/security/api/assessments/<assessment_id>/k8s-netpol-audit/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_k8s_netpol_audit(assessment_id):
    _a, error = _assessment_for_live_scan(assessment_id, "Kubernetes NetworkPolicy audit")
    if error:
        return error
    try:
        raw_findings, summary = k8s_netpol_audit.scan_findings(current_user_id())
    except (k8s_netpol_audit.K8sNetpolAuditError, k8s_scan.K8sScanError) as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, "k8s_netpol_audit", "Live Kubernetes NetworkPolicy audit",
                             raw_findings, summary)


# ── v36: DMARC aggregate-report analyzer (Gmail IMAP read-only, or upload) ──

@bp.route("/security/api/settings/dmarc-reports", methods=["GET"])
def get_dmarc_reports_settings():
    return jsonify({"ok": True, "settings": dmarc_report_analyzer.get_settings(current_user_id())})


@bp.route("/security/api/settings/dmarc-reports", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_dmarc_reports_settings():
    body = request.get_json(silent=True) or {}
    keys = ("gmail_address", "app_password", "report_address", "mailbox", "known_senders", "window_days",
            "enabled", "interval_s")
    try:
        settings = dmarc_report_analyzer.set_settings(current_user_id(), **{k: body.get(k) for k in keys})
    except (dmarc_report_analyzer.DmarcReportError, ValueError, TypeError) as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_dmarc_reports_settings", target="-",
                        parameters={k: v for k, v in settings.items() if k != "app_password_configured"},
                        outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/dmarc-reports/upload", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def upload_dmarc_report():
    up = request.files.get("file")
    if up is None:
        return _err("no file uploaded (field 'file')")
    data = up.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        return _err("file too large")
    try:
        new, dup = dmarc_report_analyzer.import_upload(current_user_id(), up.filename or "report", data)
    except dmarc_report_analyzer.DmarcReportError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="upload_dmarc_report", target=up.filename or "-",
                        parameters={"new": new, "duplicates": dup}, outcome="ok")
    return jsonify({"ok": True, "new_reports": new, "duplicates": dup})


@bp.route("/security/api/assessments/<assessment_id>/dmarc-reports/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_dmarc_report_analysis(assessment_id):
    _a, error = _assessment_for_live_scan(assessment_id, "DMARC aggregate-report analysis")
    if error:
        return error
    try:
        raw_findings, summary = dmarc_report_analyzer.scan_findings(current_user_id())
    except dmarc_report_analyzer.DmarcReportError as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, "dmarc_report_analyzer", "DMARC aggregate-report analysis",
                             raw_findings, summary)


# ── v37: live cloud audit-logging coverage, live third-party OAuth app audit ──

@bp.route("/security/api/settings/cloud-logging-audit", methods=["GET"])
def get_cloud_logging_audit_settings():
    return jsonify({"ok": True, "settings": cloud_logging_audit.get_settings(current_user_id())})


@bp.route("/security/api/settings/cloud-logging-audit", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_cloud_logging_audit_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = cloud_logging_audit.set_settings(current_user_id(), **{k: body.get(k) for k in ('min_retention_days',)})
    except (cloud_logging_audit.CloudLoggingAuditError, ValueError, TypeError) as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_cloud_logging_audit_settings", target="-",
                        parameters={k: v for k, v in settings.items() if not k.endswith("_configured")}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})

@bp.route("/security/api/assessments/<assessment_id>/cloud-logging-audit/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_cloud_logging_audit(assessment_id, provider):
    if provider not in ('aws', 'azure', 'gcp'):
        return _err(f"unknown provider {provider!r} -- only aws, azure, gcp")
    _a, error = _assessment_for_live_scan(assessment_id, f"{provider} Live cloud audit-logging coverage")
    if error:
        return error
    try:
        raw_findings, summary = cloud_logging_audit.scan_findings(current_user_id(), provider)
    except (cloud_logging_audit.CloudLoggingAuditError, aws_scan.AWSScanError, azure_scan.AzureScanError, gcp_scan.GCPScanError, cloud_native_findings.CloudNativeFindingsError) as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, f"cloud_logging_audit:{provider}", f"Live {provider} Live cloud audit-logging coverage",
                             raw_findings, summary, audit_target=provider)

@bp.route("/security/api/settings/thirdparty-apps", methods=["GET"])
def get_thirdparty_app_audit_settings():
    return jsonify({"ok": True, "settings": thirdparty_app_audit.get_settings(current_user_id())})


@bp.route("/security/api/settings/thirdparty-apps", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_thirdparty_app_audit_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = thirdparty_app_audit.set_settings(current_user_id(), **{k: body.get(k) for k in ('trusted_apps',)})
    except (thirdparty_app_audit.ThirdPartyAppAuditError, ValueError, TypeError) as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_thirdparty_app_audit_settings", target="-",
                        parameters={k: v for k, v in settings.items() if not k.endswith("_configured")}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})

@bp.route("/security/api/assessments/<assessment_id>/thirdparty-apps/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_thirdparty_app_audit(assessment_id, provider):
    if provider not in ('google', 'm365'):
        return _err(f"unknown provider {provider!r} -- only google, m365")
    _a, error = _assessment_for_live_scan(assessment_id, f"{provider} Live third-party OAuth app audit — Google Workspace / Microsoft 365")
    if error:
        return error
    try:
        raw_findings, summary = thirdparty_app_audit.scan_findings(current_user_id(), provider)
    except (thirdparty_app_audit.ThirdPartyAppAuditError, identity_provider_scan.IdentityProviderScanError) as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, f"thirdparty_app_audit:{provider}", f"Live {provider} Live third-party OAuth app audit — Google Workspace / Microsoft 365",
                             raw_findings, summary, audit_target=provider)

# ── v38: live cloud resource tagging/ownership audit, live serverless over-permission audit, live credential rotation-age audit ──

@bp.route("/security/api/settings/resource-tagging", methods=["GET"])
def get_resource_tagging_audit_settings():
    return jsonify({"ok": True, "settings": resource_tagging_audit.get_settings(current_user_id())})


@bp.route("/security/api/settings/resource-tagging", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_resource_tagging_audit_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = resource_tagging_audit.set_settings(current_user_id(), **{k: body.get(k) for k in ('required_tags',)})
    except (resource_tagging_audit.ResourceTaggingAuditError, ValueError, TypeError) as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_resource_tagging_audit_settings", target="-",
                        parameters={k: v for k, v in settings.items() if not k.endswith("_configured")}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})

@bp.route("/security/api/assessments/<assessment_id>/resource-tagging/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_resource_tagging_audit(assessment_id, provider):
    if provider not in ('aws', 'azure', 'gcp'):
        return _err(f"unknown provider {provider!r} -- only aws, azure, gcp")
    _a, error = _assessment_for_live_scan(assessment_id, f"{provider} Live cloud resource tagging / ownership audit")
    if error:
        return error
    try:
        raw_findings, summary = resource_tagging_audit.scan_findings(current_user_id(), provider)
    except (resource_tagging_audit.ResourceTaggingAuditError, aws_scan.AWSScanError, azure_scan.AzureScanError, gcp_scan.GCPScanError, cloud_native_findings.CloudNativeFindingsError, cloud_logging_audit.CloudLoggingAuditError) as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, f"resource_tagging_audit:{provider}", f"Live {provider} Live cloud resource tagging / ownership audit",
                             raw_findings, summary, audit_target=provider)

@bp.route("/security/api/assessments/<assessment_id>/serverless-permissions/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_serverless_permission_audit(assessment_id, provider):
    if provider not in ('aws', 'gcp'):
        return _err(f"unknown provider {provider!r} -- only aws, gcp")
    _a, error = _assessment_for_live_scan(assessment_id, f"{provider} Live serverless over-permission audit — Lambda / Cloud Functions")
    if error:
        return error
    try:
        raw_findings, summary = serverless_permission_audit.scan_findings(current_user_id(), provider)
    except (serverless_permission_audit.ServerlessAuditError, aws_scan.AWSScanError, gcp_scan.GCPScanError, cloud_native_findings.CloudNativeFindingsError, cloud_logging_audit.CloudLoggingAuditError) as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, f"serverless_permission_audit:{provider}", f"Live {provider} Live serverless over-permission audit — Lambda / Cloud Functions",
                             raw_findings, summary, audit_target=provider)

@bp.route("/security/api/settings/credential-age", methods=["GET"])
def get_credential_age_audit_settings():
    return jsonify({"ok": True, "settings": credential_age_audit.get_settings(current_user_id())})


@bp.route("/security/api/settings/credential-age", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_credential_age_audit_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = credential_age_audit.set_settings(current_user_id(), **{k: body.get(k) for k in ('max_age_days',)})
    except (credential_age_audit.CredentialAgeAuditError, ValueError, TypeError) as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_credential_age_audit_settings", target="-",
                        parameters={k: v for k, v in settings.items() if not k.endswith("_configured")}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})

@bp.route("/security/api/assessments/<assessment_id>/credential-age/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_credential_age_audit(assessment_id, provider):
    if provider not in ('aws', 'm365', 'gcp', 'github', 'stored'):
        return _err(f"unknown provider {provider!r} -- only aws, m365, gcp, github, stored")
    _a, error = _assessment_for_live_scan(assessment_id, f"{provider} Live API key / credential rotation-age audit")
    if error:
        return error
    try:
        raw_findings, summary = credential_age_audit.scan_findings(current_user_id(), provider)
    except (credential_age_audit.CredentialAgeAuditError, aws_scan.AWSScanError, gcp_scan.GCPScanError, cloud_native_findings.CloudNativeFindingsError, cloud_logging_audit.CloudLoggingAuditError, identity_provider_scan.IdentityProviderScanError, github_code_scanning.GithubCodeScanningError) as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, f"credential_age_audit:{provider}", f"Live {provider} Live API key / credential rotation-age audit",
                             raw_findings, summary, audit_target=provider)

# ── v39: live mailbox forwarding-rule abuse detection, live snapshot / machine-image public-exposure scan, secrets-in-git-history scan ──

@bp.route("/security/api/settings/mail-forwarding", methods=["GET"])
def get_mail_forwarding_audit_settings():
    return jsonify({"ok": True, "settings": mail_forwarding_audit.get_settings(current_user_id())})


@bp.route("/security/api/settings/mail-forwarding", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_mail_forwarding_audit_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = mail_forwarding_audit.set_settings(current_user_id(), **{k: body.get(k) for k in ('allowed_forward_domains',)})
    except (mail_forwarding_audit.MailForwardingAuditError, ValueError, TypeError) as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_mail_forwarding_audit_settings", target="-",
                        parameters={k: v for k, v in settings.items() if not k.endswith("_configured")}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})

@bp.route("/security/api/assessments/<assessment_id>/mail-forwarding/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_mail_forwarding_audit(assessment_id, provider):
    if provider not in ('google', 'm365'):
        return _err(f"unknown provider {provider!r} -- only google, m365")
    _a, error = _assessment_for_live_scan(assessment_id, f"{provider} Live mailbox forwarding-rule abuse detection — Google Workspace / Microsoft 365")
    if error:
        return error
    try:
        raw_findings, summary = mail_forwarding_audit.scan_findings(current_user_id(), provider)
    except (mail_forwarding_audit.MailForwardingAuditError, identity_provider_scan.IdentityProviderScanError) as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, f"mail_forwarding_audit:{provider}", f"Live {provider} Live mailbox forwarding-rule abuse detection — Google Workspace / Microsoft 365",
                             raw_findings, summary, audit_target=provider)

@bp.route("/security/api/settings/snapshot-exposure", methods=["GET"])
def get_snapshot_exposure_audit_settings():
    return jsonify({"ok": True, "settings": snapshot_exposure_audit.get_settings(current_user_id())})


@bp.route("/security/api/settings/snapshot-exposure", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_snapshot_exposure_audit_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = snapshot_exposure_audit.set_settings(current_user_id(), **{k: body.get(k) for k in ('trusted_account_ids',)})
    except (snapshot_exposure_audit.SnapshotExposureAuditError, ValueError, TypeError) as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_snapshot_exposure_audit_settings", target="-",
                        parameters={k: v for k, v in settings.items() if not k.endswith("_configured")}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})

@bp.route("/security/api/assessments/<assessment_id>/snapshot-exposure/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_snapshot_exposure_audit(assessment_id, provider):
    if provider not in ('aws', 'azure', 'gcp'):
        return _err(f"unknown provider {provider!r} -- only aws, azure, gcp")
    _a, error = _assessment_for_live_scan(assessment_id, f"{provider} Live snapshot / machine-image public-exposure scan")
    if error:
        return error
    try:
        raw_findings, summary = snapshot_exposure_audit.scan_findings(current_user_id(), provider)
    except (snapshot_exposure_audit.SnapshotExposureAuditError, aws_scan.AWSScanError, azure_scan.AzureScanError, gcp_scan.GCPScanError, cloud_native_findings.CloudNativeFindingsError, cloud_logging_audit.CloudLoggingAuditError) as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, f"snapshot_exposure_audit:{provider}", f"Live {provider} Live snapshot / machine-image public-exposure scan",
                             raw_findings, summary, audit_target=provider)

# ── v40: live WAF coverage audit, live backup / DR readiness audit, VPN configuration audit (offline text),
#         mobile app secrets / extras importer (see the evidence-import route above) ──

_CLOUD_AUDIT_ERRORS = (aws_scan.AWSScanError, azure_scan.AzureScanError, gcp_scan.GCPScanError,
                       cloud_native_findings.CloudNativeFindingsError, cloud_logging_audit.CloudLoggingAuditError)


@bp.route("/security/api/assessments/<assessment_id>/waf-audit/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_waf_audit(assessment_id, provider):
    if provider not in ('aws', 'azure', 'gcp'):
        return _err(f"unknown provider {provider!r} -- only aws, azure, gcp")
    _a, error = _assessment_for_live_scan(assessment_id, f"{provider} WAF coverage audit")
    if error:
        return error
    try:
        raw_findings, summary = waf_audit.scan_findings(current_user_id(), provider)
    except (waf_audit.WafAuditError,) + _CLOUD_AUDIT_ERRORS as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, f"waf_audit:{provider}", f"Live {provider} WAF coverage and configuration audit",
                             raw_findings, summary, audit_target=provider)


@bp.route("/security/api/settings/backup-dr", methods=["GET"])
def get_backup_dr_settings():
    return jsonify({"ok": True, "settings": backup_dr.get_settings(current_user_id())})


@bp.route("/security/api/settings/backup-dr", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_backup_dr_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = backup_dr.set_settings(current_user_id(), **{k: body.get(k) for k in ('min_retention_days', 'max_backup_age_hours')})
    except (backup_dr.BackupDrError, ValueError, TypeError) as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_backup_dr_settings", target="-",
                        parameters=settings, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/backup-dr/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_backup_dr_audit(assessment_id, provider):
    if provider not in ('aws', 'azure', 'gcp'):
        return _err(f"unknown provider {provider!r} -- only aws, azure, gcp")
    _a, error = _assessment_for_live_scan(assessment_id, f"{provider} backup / DR readiness audit")
    if error:
        return error
    try:
        raw_findings, summary = backup_dr.scan_findings(current_user_id(), provider)
    except (backup_dr.BackupDrError,) + _CLOUD_AUDIT_ERRORS as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, f"backup_dr:{provider}", f"Live {provider} backup and disaster-recovery readiness audit",
                             raw_findings, summary, audit_target=provider)


@bp.route("/security/api/assessments/<assessment_id>/vpn-audit/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_vpn_audit(assessment_id):
    # offline text analysis -- same state gate as the live scans so findings are recorded the same way
    _a, error = _assessment_for_live_scan(assessment_id, "VPN configuration audit")
    if error:
        return error
    body = request.get_json(silent=True) or {}
    try:
        raw_findings, summary = vpn_audit.scan_findings(current_user_id(), body.get("config_text"),
                                                         body.get("format") or "auto", body.get("label") or "")
    except vpn_audit.VpnAuditError as e:
        return _err(str(e))
    # the configuration text itself is never stored: evidence = redacted findings only (see vpn_audit.py)
    return _record_live_scan(assessment_id, f"vpn_audit:{summary['format']}", f"VPN configuration audit ({summary['format']})",
                             raw_findings, summary, audit_target=summary["format"])


@bp.route("/security/api/settings/git-history-secrets", methods=["GET"])
def get_git_history_secrets_scan_settings():
    return jsonify({"ok": True, "settings": git_history_secrets_scan.get_settings(current_user_id())})


@bp.route("/security/api/settings/git-history-secrets", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_git_history_secrets_scan_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = git_history_secrets_scan.set_settings(current_user_id(), **{k: body.get(k) for k in ('max_commits', 'repo', 'branch')})
    except (git_history_secrets_scan.GitHistorySecretsScanError, ValueError, TypeError) as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_git_history_secrets_scan_settings", target="-",
                        parameters={k: v for k, v in settings.items() if not k.endswith("_configured")}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})

@bp.route("/security/api/assessments/<assessment_id>/git-history-secrets/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_git_history_secrets_scan(assessment_id):
    _a, error = _assessment_for_live_scan(assessment_id, "Secrets-in-git-history scan")
    if error:
        return error
    try:
        raw_findings, summary = git_history_secrets_scan.scan_findings(current_user_id())
    except (git_history_secrets_scan.GitHistorySecretsScanError) as e:
        return _err(str(e))
    return _record_live_scan(assessment_id, "git_history_secrets_scan", "Live Secrets-in-git-history scan", raw_findings, summary)

# ── Real digital signing of PDF reports (v26) ────────────────────────
#
# See pdf_signing.py's module docstring for exactly what "signed" does
# and does not mean here (detached RSA signature + manifest, not an
# embedded Adobe-native PDF signature; no CA trust chain; no trusted
# timestamp).

@bp.route("/security/api/settings/pdf-signing", methods=["GET"])
def get_pdf_signing_settings():
    return jsonify({"ok": True, "settings": pdf_signing.get_settings(current_user_id())})


@bp.route("/security/api/settings/pdf-signing/rotate-keypair", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def rotate_pdf_signing_keypair():
    """Deliberately explicit and separate from just downloading a
    signed report (which auto-generates a keypair on first use via
    get_or_create_keypair()) -- rotating replaces the key used for ALL
    FUTURE signatures; existing signature manifests remain verifiable
    against the OLD public key they actually named, unaffected by
    rotation (see pdf_signing.py's docstring)."""
    try:
        s = pdf_signing.rotate_keypair(current_user_id())
    except pdf_signing.PDFSigningError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="rotate_pdf_signing_keypair", target="-",
                        parameters={"public_key_fingerprint": pdf_signing._fingerprint(s["public_key_pem"])},
                        outcome="ok")
    return jsonify({"ok": True, "settings": pdf_signing.get_settings(current_user_id())})


# ── Live Slack/Teams alerting for CRITICAL findings (v25) ───────────
#
# ADDITIVE alongside v5's existing generic webhook
# (GET/POST /security/api/webhook already above) -- see
# slack_teams_alerts.py's module docstring for why this is a separate
# feature, not a config option on that one.

@bp.route("/security/api/settings/slack-teams-alerts", methods=["GET"])
def get_slack_teams_alerts_settings():
    return jsonify({"ok": True, "settings": slack_teams_alerts.get_settings(current_user_id())})


@bp.route("/security/api/settings/slack-teams-alerts", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_slack_teams_alerts_settings():
    body = request.get_json(silent=True) or {}
    settings = slack_teams_alerts.set_settings(
        current_user_id(), slack_webhook_url=body.get("slack_webhook_url"),
        teams_webhook_url=body.get("teams_webhook_url"),
    )
    audit.append_event(current_user_id(), "-", action="set_slack_teams_alerts_settings", target="-",
                        parameters={"slack_configured": bool(settings["slack_webhook_url"]),
                                    "teams_configured": bool(settings["teams_webhook_url"])}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


# ── Live PagerDuty/Opsgenie incident alerting (v28) ─────────────────
#
# A THIRD, ADDITIVE CRITICAL-finding alert channel alongside the
# generic webhook (v5) and Slack/Teams (v25). See
# incident_alerting.py's module docstring.

@bp.route("/security/api/settings/incident-alerting", methods=["GET"])
def get_incident_alerting_settings():
    return jsonify({"ok": True, "settings": incident_alerting.get_settings(current_user_id())})


@bp.route("/security/api/settings/incident-alerting", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_incident_alerting_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = incident_alerting.set_settings(
            current_user_id(), pagerduty_routing_key=body.get("pagerduty_routing_key"),
            opsgenie_api_key=body.get("opsgenie_api_key"), opsgenie_region=body.get("opsgenie_region"),
        )
    except ValueError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_incident_alerting_settings", target="-",
                        parameters=settings, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


# ── Automatic ticket creation for new CRITICAL/HIGH findings (v29) ──
#
# Opt-in trigger built on top of the EXISTING (v8) ticketing.py --
# see auto_ticketing.py's module docstring for why this is a separate
# module rather than an inline call, and why it only fires at finding
# CREATION time.

@bp.route("/security/api/settings/auto-ticketing", methods=["GET"])
def get_auto_ticketing_settings():
    return jsonify({"ok": True, "settings": auto_ticketing.get_settings(current_user_id())})


@bp.route("/security/api/settings/auto-ticketing", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_auto_ticketing_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = auto_ticketing.set_settings(
            current_user_id(), enabled=body.get("enabled"),
            trigger_severities=body.get("trigger_severities"),
        )
    except auto_ticketing.AutoTicketingError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_auto_ticketing_settings", target="-",
                        parameters=settings, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


# ── Automatic scheduled cloud rescans (v25) ──────────────────────────
#
# Opt-in, on the SAME v20 internal scheduler as v23's attack surface
# drift -- see cloud_rescan.py's module docstring for exactly which
# assessment gets rescanned and why, and why a missing-credential
# provider is silently skipped rather than an error.

@bp.route("/security/api/settings/cloud-rescan", methods=["GET"])
def get_cloud_rescan_settings():
    return jsonify({"ok": True, "settings": cloud_rescan.get_settings(current_user_id())})


@bp.route("/security/api/settings/cloud-rescan", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_cloud_rescan_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = cloud_rescan.set_settings(
            current_user_id(), enabled=body.get("enabled"), interval_s=body.get("interval_s"),
        )
    except ValueError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_cloud_rescan_settings", target="-",
                        parameters=settings, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/cloud-rescan/run-now", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_cloud_rescan_now():
    """Manual trigger, bypassing the interval gate -- same
    "Send now"/"Check now" convention every other *_if_due() mechanism
    in this codebase already offers alongside its automatic path."""
    results = cloud_rescan.run_rescan_for_user(current_user_id(), now=time.time(), force=True)
    audit.append_event(current_user_id(), "-", action="run_cloud_rescan_now", target="-",
                        parameters=results, outcome="ok")
    return jsonify({"ok": True, "results": results})


# ── Live container registry scanning (v25) — AWS ECR / GCP Artifact
# Registry ──────────────────────────────────────────────────────────
#
# Same posture as the other live cloud scanners above -- see
# container_registry_scan.py's module docstring, especially its
# relationship to the existing (import-only) container_scan.py and why
# Docker Hub is deliberately not covered.

@bp.route("/security/api/assessments/<assessment_id>/container-registry/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_container_registry_scan(assessment_id, provider):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if provider not in ("ecr", "gcr"):
        return _err(f"unknown provider {provider!r} -- only 'ecr' or 'gcr' are supported")
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"{provider} scan is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = container_registry_scan.scan_findings(current_user_id(), provider)
    except (container_registry_scan.ContainerRegistryScanError, aws_scan.AWSScanError, gcp_scan.GCPScanError) as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool=f"container_registry_scan:{provider}",
        content_type="raw_stdout", summary=f"Live {provider} container registry vulnerability scan",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool=f"container_registry_scan:{provider}",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        if rf.get("cve_id"):
            try:
                f = findings_mod.set_cve_id(current_user_id(), f["id"], rf["cve_id"], actor_user_id=current_user_id())
            except ValueError:
                pass  # same "best-effort auto-link, never fail the whole import over it" posture
                # as v23's dependabot_import route
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action=f"run:container_registry_scan:{provider}",
                        target=provider, parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Live AWS Cost Explorer monitoring (v26) ─────────────────────────
#
# Read-only, reuses the SAME AWS credentials already configured for
# aws_scan.py -- see cloud_cost_monitor.py's module docstring for the
# hand-rolled SigV4 JSON POST (same reason as ECR's, not reused from
# aws_scan.py) and exactly what "anomaly" means here (a simple,
# auditable threshold check, not ML-based anomaly detection).

@bp.route("/security/api/settings/cloud-cost-monitor", methods=["GET"])
def get_cloud_cost_monitor_settings():
    return jsonify({"ok": True, "settings": cloud_cost_monitor.get_settings(current_user_id())})


@bp.route("/security/api/settings/cloud-cost-monitor", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_cloud_cost_monitor_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = cloud_cost_monitor.set_settings(
            current_user_id(),
            lookback_days=body.get("lookback_days"),
            anomaly_multiplier=body.get("anomaly_multiplier"),
            min_absolute_increase_usd=body.get("min_absolute_increase_usd"),
        )
    except cloud_cost_monitor.CloudCostMonitorError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_cloud_cost_monitor_settings", target="-",
                        parameters=settings, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/cloud-cost-monitor/daily", methods=["GET"])
def get_cloud_cost_monitor_daily():
    """Read-only dashboard pull -- no finding is created by this route,
    just the raw daily cost series for display."""
    try:
        daily = cloud_cost_monitor.get_daily_cost(current_user_id())
    except (cloud_cost_monitor.CloudCostMonitorError, aws_scan.AWSScanError) as e:
        return _err(str(e))
    return jsonify({"ok": True, "daily": daily})


@bp.route("/security/api/assessments/<assessment_id>/cloud-cost-monitor/check", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_cloud_cost_monitor_check(assessment_id):
    """Pulls the current daily cost series, runs the anomaly check, and
    -- ONLY if an anomaly is detected -- creates a single INFORMATIONAL
    finding (never higher severity, see module docstring: unexpected
    spend is a signal worth investigating, not itself a vulnerability).
    Always returns the anomaly-check result even when no finding is
    created, so the dashboard can show "checked, nothing found" instead
    of looking like nothing happened."""
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"cost anomaly check is not allowed while assessment is in state {a.get('state')!r}")
    try:
        result = cloud_cost_monitor.detect_anomaly(current_user_id())
    except (cloud_cost_monitor.CloudCostMonitorError, aws_scan.AWSScanError) as e:
        return _err(str(e))

    created = None
    if result["anomaly"]:
        evidence_blob = json.dumps(result, default=str).encode("utf-8")
        ev = evidence_mod.store_raw(
            current_user_id(), assessment_id, evidence_blob, source_tool="cloud_cost_monitor",
            content_type="raw_stdout", summary="AWS Cost Explorer spend anomaly check",
        )
        created = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=f"Unexpected AWS spend increase on {result['latest_date']}: "
                  f"${result['latest_amount_usd']:.2f} (prior avg ${result['mean_prior_days_usd']:.2f})",
            category="aws_cost_anomaly", severity="INFO",
            affected_asset="AWS account (Cost Explorer)", endpoint="GetCostAndUsage",
            evidence_ids=[ev.id], generated_by_tool="cloud_cost_monitor",
            deterministic_reasoning=(
                f"Live AWS Cost Explorer pull found {result['latest_date']}'s unblended daily spend "
                f"(${result['latest_amount_usd']:.2f}) exceeded {result['multiplier_used']}x the mean of the "
                f"prior days (${result['mean_prior_days_usd']:.2f}), an absolute increase of "
                f"${result['absolute_increase_usd']:.2f}."
            ),
            remediation_recommendation=(
                "Unexpected spend is a SIGNAL, not itself a vulnerability -- investigate which service/"
                "resource drove the increase (AWS Cost Explorer console -> group by service) before assuming "
                "either a security incident or a benign business reason."
            ),
            severity_is_provisional=False,
        )
    audit.append_event(current_user_id(), assessment_id, action="run:cloud_cost_monitor_check",
                        target="cost_explorer", parameters={"anomaly": result["anomaly"]}, outcome="ok")
    return jsonify({"ok": True, "result": result, "finding": created})


# ── Live internet attack-surface scanning (v27) — Shodan / Censys ──
#
# Bypasses runner.py's pipeline (credential-passing reasons, see
# attack_surface_scan.py's module docstring) but still explicitly
# scope-validates the target at this route, unlike the account-level
# scanners above. See SECURITY_MODEL.md for the honest gap relative to
# ct_recon/dns_security_check's full approval-chokepoint coverage.

@bp.route("/security/api/settings/attack-surface-scan", methods=["GET"])
def get_attack_surface_scan_settings():
    return jsonify({"ok": True, "settings": attack_surface_scan.get_settings(current_user_id())})


@bp.route("/security/api/settings/attack-surface-scan", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_attack_surface_scan_settings():
    body = request.get_json(silent=True) or {}
    settings = attack_surface_scan.set_settings(
        current_user_id(), shodan_api_key=body.get("shodan_api_key"),
        censys_api_id=body.get("censys_api_id"), censys_api_secret=body.get("censys_api_secret"),
    )
    audit.append_event(current_user_id(), "-", action="set_attack_surface_scan_settings", target="-",
                        parameters={"shodan_key_configured": settings["shodan_key_configured"],
                                    "censys_secret_configured": settings["censys_secret_configured"]},
                        outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/attack-surface-scan/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_attack_surface_scan(assessment_id, provider):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if provider not in ("shodan", "censys"):
        return _err(f"unknown provider {provider!r} -- only 'shodan' or 'censys' are supported")
    if a.get("state") not in state_machine.STATES_ALLOWING_PASSIVE_RECON:
        return _bad_state(f"{provider} attack-surface scan is not allowed while assessment is in state {a.get('state')!r}")
    body = request.get_json(silent=True) or {}
    scope_snapshot = a.get("scope_snapshot") or {}
    target = (body.get("target") or scope_snapshot.get("target_host") or "").strip()
    if not target:
        return _err("no target provided and assessment scope has no target_host")
    try:
        scope_mod.validate_target(scope_snapshot, target, recheck_dns=False)
    except scope_mod.ScopeViolation as e:
        return _err(str(e), 403)
    try:
        raw_findings = attack_surface_scan.scan_findings(current_user_id(), target, provider, scope_snapshot)
    except attack_surface_scan.AttackSurfaceScanError as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool=f"attack_surface_scan:{provider}",
        content_type="raw_stdout", summary=f"Live {provider} internet attack-surface lookup for {target}",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool=f"attack_surface_scan:{provider}",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        if rf.get("cve_id"):
            try:
                f = findings_mod.set_cve_id(current_user_id(), f["id"], rf["cve_id"], actor_user_id=current_user_id())
            except ValueError:
                pass
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action=f"run:attack_surface_scan:{provider}",
                        target=target, parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Live IAM over-permission analysis (v27) — AWS / GCP / Azure ────
#
# Reuses the SAME credentials already configured for the three live
# cloud scanners above -- see iam_overexposure_scan.py's module
# docstring for what additional read permissions each provider needs.

@bp.route("/security/api/assessments/<assessment_id>/iam-overexposure-scan/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_iam_overexposure_scan(assessment_id, provider):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if provider not in ("aws", "gcp", "azure"):
        return _err(f"unknown provider {provider!r} -- only 'aws', 'gcp', or 'azure' are supported")
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"IAM over-exposure scan is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = iam_overexposure_scan.scan_findings(current_user_id(), provider)
    except (iam_overexposure_scan.IamOverexposureScanError, aws_scan.AWSScanError,
            gcp_scan.GCPScanError, azure_scan.AzureScanError) as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool=f"iam_overexposure_scan:{provider}",
        content_type="raw_stdout", summary=f"Live {provider} IAM over-permission analysis",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool=f"iam_overexposure_scan:{provider}",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action=f"run:iam_overexposure_scan:{provider}",
                        target=provider, parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Live Cloudflare security config scanning (v27) ──────────────────
#
# Account-level scan (a Cloudflare account, like an AWS/GCP/Azure
# account) -- bypasses runner.py's pipeline, same reasoning as the
# other live cloud scanners. See cloudflare_scan.py's module docstring.

@bp.route("/security/api/settings/cloudflare-scan", methods=["GET"])
def get_cloudflare_scan_settings():
    return jsonify({"ok": True, "settings": cloudflare_scan.get_settings(current_user_id())})


@bp.route("/security/api/settings/cloudflare-scan", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_cloudflare_scan_settings():
    body = request.get_json(silent=True) or {}
    settings = cloudflare_scan.set_settings(current_user_id(), api_token=body.get("api_token"))
    audit.append_event(current_user_id(), "-", action="set_cloudflare_scan_settings", target="-",
                        parameters=settings, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/cloudflare-scan/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_cloudflare_scan(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"Cloudflare scan is not allowed while assessment is in state {a.get('state')!r}")
    body = request.get_json(silent=True) or {}
    zone_name = (body.get("zone_name") or "").strip() or None
    try:
        raw_findings = cloudflare_scan.scan_findings(current_user_id(), zone_name=zone_name)
    except cloudflare_scan.CloudflareScanError as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool="cloudflare_scan",
        content_type="raw_stdout", summary="Live Cloudflare security configuration scan",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool="cloudflare_scan",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action="run:cloudflare_scan",
                        target=zone_name or "(all zones)", parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Live employee credential-leak check (v27) — HaveIBeenPwned ─────
#
# Account-level scan (a configured list of employee emails, not
# anything derived from assessment scope) -- bypasses runner.py's
# pipeline. See credential_leak_check.py's module docstring for the
# rate-limiting posture (sequential, deliberately slow).

@bp.route("/security/api/settings/credential-leak-check", methods=["GET"])
def get_credential_leak_check_settings():
    return jsonify({"ok": True, "settings": credential_leak_check.get_settings(current_user_id())})


@bp.route("/security/api/settings/credential-leak-check", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_credential_leak_check_settings():
    body = request.get_json(silent=True) or {}
    settings = credential_leak_check.set_settings(
        current_user_id(), api_key=body.get("api_key"), employee_emails=body.get("employee_emails"),
    )
    audit.append_event(current_user_id(), "-", action="set_credential_leak_check_settings", target="-",
                        parameters={"api_key_configured": settings["api_key_configured"],
                                    "employee_count": len(settings["employee_emails"])},
                        outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/credential-leak-check/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_credential_leak_check(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"credential leak check is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = credential_leak_check.scan_findings(current_user_id())
    except credential_leak_check.CredentialLeakCheckError as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool="credential_leak_check",
        content_type="raw_stdout", summary="Live HaveIBeenPwned employee credential-leak check",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool="credential_leak_check",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action="run:credential_leak_check",
                        target="(configured employee list)", parameters={"finding_count": len(created)},
                        outcome="ok", evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Live secrets manager scanning (v28) — AWS/GCP/Vault ─────────────
#
# NEVER reads a secret's value -- only rotation/versioning metadata.
# See secrets_manager_scan.py's module docstring.

@bp.route("/security/api/settings/secrets-manager-scan", methods=["GET"])
def get_secrets_manager_scan_settings():
    return jsonify({"ok": True, "settings": secrets_manager_scan.get_settings(current_user_id())})


@bp.route("/security/api/settings/secrets-manager-scan", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_secrets_manager_scan_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = secrets_manager_scan.set_settings(
            current_user_id(), staleness_days=body.get("staleness_days"),
            vault_addr=body.get("vault_addr"), vault_token=body.get("vault_token"),
        )
    except secrets_manager_scan.SecretsManagerScanError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_secrets_manager_scan_settings", target="-",
                        parameters={"staleness_days": settings["staleness_days"],
                                    "vault_token_configured": settings["vault_token_configured"]},
                        outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/secrets-manager-scan/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_secrets_manager_scan(assessment_id, provider):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if provider not in ("aws", "gcp", "vault"):
        return _err(f"unknown provider {provider!r} -- only 'aws', 'gcp', or 'vault' are supported")
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"secrets manager scan is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = secrets_manager_scan.scan_findings(current_user_id(), provider)
    except (secrets_manager_scan.SecretsManagerScanError, aws_scan.AWSScanError, gcp_scan.GCPScanError) as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool=f"secrets_manager_scan:{provider}",
        content_type="raw_stdout", summary=f"Live {provider} secrets manager rotation-posture scan",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool=f"secrets_manager_scan:{provider}",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action=f"run:secrets_manager_scan:{provider}",
                        target=provider, parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Live GitHub org security posture scan (v28) ─────────────────────
#
# Reuses the SAME repo+token already configured for v21's GitHub Code
# Scanning push. See github_org_security_scan.py's module docstring.

@bp.route("/security/api/assessments/<assessment_id>/github-org-security-scan/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_github_org_security_scan(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"GitHub org security scan is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = github_org_security_scan.scan_findings(current_user_id())
    except github_org_security_scan.GithubOrgSecurityScanError as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool="github_org_security_scan",
        content_type="raw_stdout", summary="Live GitHub org/repo security posture scan",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool="github_org_security_scan",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action="run:github_org_security_scan",
                        target="-", parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Live GitHub Actions workflow security scan (v30) ─────────────────
#
# Reuses the SAME repo+token as v21's GitHub Code Scanning push and
# v28's GitHub org security scan above. See github_actions_scan.py's
# module docstring for the no-YAML-library-dependency design and its
# honest heuristic-based limitations.

@bp.route("/security/api/assessments/<assessment_id>/github-actions-scan/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_github_actions_scan(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"GitHub Actions scan is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = github_actions_scan.scan_findings(current_user_id())
    except github_actions_scan.GithubActionsScanError as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool="github_actions_scan",
        content_type="raw_stdout", summary="Live GitHub Actions workflow security scan",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool="github_actions_scan",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action="run:github_actions_scan",
                        target="-", parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Live Google Workspace / Microsoft 365 identity posture scan (v30) ──
#
# TWO entirely new credentials -- see identity_provider_scan.py's
# module docstring for why neither reuses gcp_scan.py's/azure_scan.py's
# existing settings (different OAuth scopes/authorization shapes
# entirely, not just "needs one more permission").

@bp.route("/security/api/settings/identity-provider-scan", methods=["GET"])
def get_identity_provider_scan_settings():
    return jsonify({"ok": True, "settings": identity_provider_scan.get_settings(current_user_id())})


@bp.route("/security/api/settings/identity-provider-scan", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_identity_provider_scan_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = identity_provider_scan.set_settings(
            current_user_id(),
            google_service_account_json_text=body.get("google_service_account_json_text"),
            google_admin_email=body.get("google_admin_email"),
            m365_tenant_id=body.get("m365_tenant_id"), m365_client_id=body.get("m365_client_id"),
            m365_client_secret=body.get("m365_client_secret"),
        )
    except identity_provider_scan.IdentityProviderScanError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_identity_provider_scan_settings", target="-",
                        parameters=settings, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/identity-provider-scan/<provider>/<check>/run",
          methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_identity_provider_scan(assessment_id, provider, check):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"identity provider scan is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = identity_provider_scan.scan_findings(current_user_id(), provider, check)
    except identity_provider_scan.IdentityProviderScanError as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool=f"identity_provider_scan:{provider}:{check}",
        content_type="raw_stdout", summary=f"Live {provider} identity posture scan ({check})",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool=f"identity_provider_scan:{provider}:{check}",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action=f"run:identity_provider_scan:{provider}:{check}",
                        target=f"{provider}:{check}", parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Live stale/EOL container image scan (v29) — K8s / ECR ──────────
#
# Reuses existing K8s/AWS credentials, no new settings beyond a
# staleness threshold for ECR's real imagePushedAt timestamp. See
# stale_image_scan.py's module docstring for the curated-list honesty.

@bp.route("/security/api/settings/stale-image-scan", methods=["GET"])
def get_stale_image_scan_settings():
    return jsonify({"ok": True, "settings": stale_image_scan.get_settings(current_user_id())})


@bp.route("/security/api/settings/stale-image-scan", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_stale_image_scan_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = stale_image_scan.set_settings(current_user_id(), staleness_days=body.get("staleness_days"))
    except stale_image_scan.StaleImageScanError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_stale_image_scan_settings", target="-",
                        parameters=settings, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/stale-image-scan/<provider>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_stale_image_scan(assessment_id, provider):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if provider not in ("k8s", "ecr"):
        return _err(f"unknown provider {provider!r} -- only 'k8s' or 'ecr' are supported")
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"stale image scan is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = stale_image_scan.scan_findings(current_user_id(), provider)
    except (stale_image_scan.StaleImageScanError, k8s_scan.K8sScanError, aws_scan.AWSScanError,
            container_registry_scan.ContainerRegistryScanError) as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool=f"stale_image_scan:{provider}",
        content_type="raw_stdout", summary=f"Live {provider} stale/EOL container image scan",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool=f"stale_image_scan:{provider}",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action=f"run:stale_image_scan:{provider}",
                        target=provider, parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Live Slack workspace security scan (v29) ─────────────────────────
#
# A new credential (Slack Bot User OAuth Token) -- no existing Slack
# integration to reuse (v25's slack_teams_alerts.py is outbound-only,
# no token, no read access). Two account-level checks; see
# slack_workspace_scan.py's module docstring for the honest limitation
# on the broad-OAuth-scope check (requires Enterprise Grid admin scope
# the configured bot token will usually not have -- silently skipped,
# not flagged, when unavailable).

@bp.route("/security/api/settings/slack-workspace-scan", methods=["GET"])
def get_slack_workspace_scan_settings():
    return jsonify({"ok": True, "settings": slack_workspace_scan.get_settings(current_user_id())})


@bp.route("/security/api/settings/slack-workspace-scan", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_slack_workspace_scan_settings():
    body = request.get_json(silent=True) or {}
    settings = slack_workspace_scan.set_settings(current_user_id(), bot_token=body.get("bot_token"))
    audit.append_event(current_user_id(), "-", action="set_slack_workspace_scan_settings", target="-",
                        parameters=settings, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/slack-workspace-scan/<check>/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_slack_workspace_scan(assessment_id, check):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if check not in ("external_sharing", "broad_scope_apps"):
        return _err(f"unknown check {check!r} -- only 'external_sharing' or 'broad_scope_apps'")
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"Slack workspace scan is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = slack_workspace_scan.scan_findings(current_user_id(), check)
    except slack_workspace_scan.SlackWorkspaceScanError as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool=f"slack_workspace_scan:{check}",
        content_type="raw_stdout", summary=f"Live Slack workspace scan ({check})",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool=f"slack_workspace_scan:{check}",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action=f"run:slack_workspace_scan:{check}",
                        target=check, parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── Software supply chain risk score (v29) — SBOM typosquat ────────
#
# No new credential, no network call -- re-reads the SAME SBOM evidence
# v14's sbom_importer.py already stored, re-parsing its `components`
# array (which sbom_importer.py itself never looks at) for a package-
# name typosquat check. See supply_chain_risk.py's module docstring for
# the curated-allowlist honesty and what this does NOT check.

@bp.route("/security/api/assessments/<assessment_id>/supply-chain-risk/score", methods=["GET"])
def get_supply_chain_risk_score(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    live_registry_check = request.args.get("live_registry_check", "").lower() in ("1", "true", "yes")
    try:
        score = supply_chain_risk.compute_risk_score(
            current_user_id(), assessment_id, live_registry_check=live_registry_check)
    except supply_chain_risk.SupplyChainRiskError as e:
        return _err(str(e))
    return jsonify({"ok": True, "supply_chain_risk_score": score})


@bp.route("/security/api/assessments/<assessment_id>/supply-chain-risk/scan", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_supply_chain_risk_scan(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"supply chain risk scan is not allowed while assessment is in state {a.get('state')!r}")
    body = request.get_json(silent=True) or {}
    live_registry_check = bool(body.get("live_registry_check", False))
    try:
        raw_findings = supply_chain_risk.scan_findings(
            current_user_id(), assessment_id, live_registry_check=live_registry_check)
    except supply_chain_risk.SupplyChainRiskError as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool="supply_chain_risk",
        content_type="raw_stdout", summary="Software supply chain typosquat scan (SBOM re-parse)",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool="supply_chain_risk",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action="run:supply_chain_risk",
                        target="supply_chain_risk", parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── GitHub Dependabot alerts import (v23) ───────────────────────────
#
# Reuses the SAME repo+token settings as v21's GitHub Code Scanning
# push and v22's remediation PR. Read-only (GET only) -- the mirror
# image of v21's push, pulling GitHub's own existing Dependabot alerts
# in rather than pushing this tool's findings out. See
# dependabot_import.py's module docstring.

@bp.route("/security/api/assessments/<assessment_id>/dependabot-import/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_dependabot_import(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"Dependabot import is not allowed while assessment is in state {a.get('state')!r}")
    body = request.get_json(silent=True) or {}
    alert_state = body.get("state", "open")
    try:
        alerts = dependabot_import.fetch_alerts(current_user_id(), state=alert_state)
        raw_findings = dependabot_import.parse_alerts(alerts)
    except dependabot_import.DependabotImportError as e:
        return _err(str(e))

    evidence_blob = json.dumps(alerts, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool="dependabot_import",
        content_type="raw_stdout", summary="GitHub Dependabot alerts import",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool="dependabot_import",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        # (v20-established pattern) auto-link a CVE ID the import already
        # knows through the SAME exclusive-owner function every other
        # CVE-ID write path uses
        cve_id = rf.get("cve_id")
        if cve_id:
            try:
                f = findings_mod.set_cve_id(current_user_id(), f["id"], cve_id, actor_user_id=current_user_id())
            except ValueError:
                pass
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action="run:dependabot_import", target="github_repo",
                        parameters={"finding_count": len(created), "state": alert_state}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── AWS live account scanning (v22) — S3 ACL + Security Groups ──────
#
# See aws_scan.py's module docstring for why this bypasses runner.py's
# NETWORK_ADAPTERS/scope-validation pathway entirely (there is no
# assessment-scope "target" here -- the target is the account owner's
# own AWS account, authenticated with their own credentials, same
# "operator-configured infrastructure" exemption as GHSA/OSV/NVD lookups
# and the v21 GitHub Code Scanning push).

@bp.route("/security/api/settings/aws-scan", methods=["GET"])
def get_aws_scan_settings():
    return jsonify({"ok": True, "settings": aws_scan.get_settings(current_user_id())})


@bp.route("/security/api/settings/aws-scan", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_aws_scan_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = aws_scan.set_settings(
            current_user_id(), access_key_id=body.get("access_key_id"),
            secret_access_key=body.get("secret_access_key"), region=body.get("region"),
        )
    except aws_scan.AWSScanError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_aws_scan_settings", target="-",
                        parameters={"region": settings["region"]}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/aws-scan/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_aws_scan(assessment_id):
    """Explicit, single human-initiated live scan of the account's own
    S3 buckets and EC2 security groups -- never automatic, never
    triggered by the scheduler or by import/scan completion elsewhere.
    Findings land on THIS assessment purely as an organizational choice
    (so they show up alongside everything else being tracked); they are
    not otherwise "about" this assessment's declared scope target."""
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"AWS scan is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = aws_scan.scan_findings(current_user_id())
    except aws_scan.AWSScanError as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool="aws_scan",
        content_type="raw_stdout", summary="Live AWS account scan (S3 ACL + Security Groups)",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool="aws_scan",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action="run:aws_scan", target="aws_account",
                        parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── GCP live account scanning (v23) — Cloud Storage + Firewall rules ─
#
# Same posture and same bypass-of-runner.py's scope pipeline as v22's
# AWS scan section above -- see gcp_scan.py's module docstring.

@bp.route("/security/api/settings/gcp-scan", methods=["GET"])
def get_gcp_scan_settings():
    return jsonify({"ok": True, "settings": gcp_scan.get_settings(current_user_id())})


@bp.route("/security/api/settings/gcp-scan", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_gcp_scan_settings():
    body = request.get_json(silent=True) or {}
    try:
        settings = gcp_scan.set_settings(
            current_user_id(), project_id=body.get("project_id"),
            service_account_json_text=body.get("service_account_json"),
        )
    except gcp_scan.GCPScanError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_gcp_scan_settings", target="-",
                        parameters={"project_id": settings["project_id"]}, outcome="ok")
    return jsonify({"ok": True, "settings": settings})


@bp.route("/security/api/assessments/<assessment_id>/gcp-scan/run", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def run_gcp_scan(assessment_id):
    a = _get_assessment_or_404(assessment_id)
    if not a:
        return _err("not found", 404)
    if a.get("state") not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
        return _bad_state(f"GCP scan is not allowed while assessment is in state {a.get('state')!r}")
    try:
        raw_findings = gcp_scan.scan_findings(current_user_id())
    except gcp_scan.GCPScanError as e:
        return _err(str(e))

    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        current_user_id(), assessment_id, evidence_blob, source_tool="gcp_scan",
        content_type="raw_stdout", summary="Live GCP account scan (Cloud Storage + Firewall rules)",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            current_user_id(), assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool="gcp_scan",
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    audit.append_event(current_user_id(), assessment_id, action="run:gcp_scan", target="gcp_project",
                        parameters={"finding_count": len(created)}, outcome="ok",
                        evidence_hash=ev.content_hash)
    return jsonify({"ok": True, "findings": created})


# ── cross-assessment views (v6) ─────────────────────────────────────

@bp.route("/security/api/trends", methods=["GET"])
def get_trends():
    return jsonify({"ok": True, "trends": reporting.trend_data(current_user_id())})


@bp.route("/security/api/compare", methods=["GET"])
def get_compare():
    id_a = request.args.get("a")
    id_b = request.args.get("b")
    if not id_a or not id_b:
        return _err("both 'a' and 'b' assessment IDs are required")
    try:
        return jsonify({"ok": True, "comparison": reporting.compare_assessments(current_user_id(), id_a, id_b)})
    except KeyError as e:
        return _err(str(e), 404)


@bp.route("/security/api/export/findings.csv", methods=["GET"])
def export_all_findings_csv():
    """(v8) Combined CSV across every assessment the current user owns
    -- see reporting.combined_findings_csv()."""
    csv_text = reporting.combined_findings_csv(current_user_id())
    return Response(csv_text, mimetype="text/csv",
                     headers={"Content-Disposition": 'attachment; filename="all_findings.csv"'})


@bp.route("/security/api/export/findings.xlsx", methods=["GET"])
def export_all_findings_xlsx():
    """(v8) Same combined data as the CSV export above, as a real
    dependency-free-generated .xlsx file — see xlsx_writer.py."""
    xlsx_bytes = reporting.combined_findings_xlsx(current_user_id())
    return Response(xlsx_bytes, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                     headers={"Content-Disposition": 'attachment; filename="all_findings.xlsx"'})


@bp.route("/security/api/risk-score", methods=["GET"])
def get_risk_score():
    """Computes the current composite score fresh on every call (cheap
    — just reading already-fetched findings, no new I/O beyond what
    trend_data()/etc. already do) and records at most one snapshot per
    UTC calendar day so repeated page loads don't grow the history
    unboundedly. See risk_score.py for the honest scoring methodology."""
    all_findings = reporting.all_findings_for_user(current_user_id())
    tags = asset_criticality.list_criticality(current_user_id())
    result = risk_score.compute_score(all_findings, asset_criticality=tags)
    risk_score.record_snapshot(current_user_id(), result["score"])
    result["history"] = risk_score.get_history(current_user_id())
    return jsonify({"ok": True, "risk_score": result})


@bp.route("/security/api/cross-cloud-risk-score", methods=["GET"])
def get_cross_cloud_risk_score():
    """(v25) Same composite scoring function as the workspace-wide risk
    score above, restricted to findings from live AWS/GCP/Azure/
    Kubernetes scanners only -- see cross_cloud_risk.py's module
    docstring for exactly which categories that includes/excludes."""
    tags = asset_criticality.list_criticality(current_user_id())
    result = cross_cloud_risk.compute_cross_cloud_score(current_user_id(), asset_criticality=tags)
    return jsonify({"ok": True, "cross_cloud_risk_score": result})


@bp.route("/security/api/asset-inventory", methods=["GET"])
def get_asset_inventory():
    """(v11) Cross-assessment asset/CMDB-style view — see
    reporting.asset_inventory()'s docstring. (v21) Each row now also
    carries its `criticality` tag (see asset_criticality.py)."""
    return jsonify({"ok": True, "inventory": reporting.asset_inventory(current_user_id())})


# ── asset criticality tagging (v21) ───────────────────────────────────

@bp.route("/security/api/asset-criticality", methods=["GET"])
def get_asset_criticality_tags():
    return jsonify({"ok": True, "tags": asset_criticality.list_criticality(current_user_id()),
                     "tiers": asset_criticality.CRITICALITY_TIERS})


@bp.route("/security/api/asset-criticality", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.REVIEWER)
def set_asset_criticality_tag():
    body = request.get_json(silent=True) or {}
    try:
        result = asset_criticality.set_criticality(
            current_user_id(), body.get("asset", ""), body.get("tier", ""))
    except asset_criticality.AssetCriticalityError as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="set_asset_criticality", target=result["asset"],
                        parameters=result, outcome="ok")
    return jsonify({"ok": True, "tag": result})


@bp.route("/security/api/search", methods=["GET"])
def get_search():
    q = request.args.get("q", "")
    return jsonify({"ok": True, "query": q, "results": search_mod.search_all(current_user_id(), q)})


# ── recurring assessment scheduling (v6) ─────────────────────────────
# NOTE: this app has no background worker. A schedule only ever runs
# when something calls POST .../schedules/run-due -- see schedules.py's
# module docstring and SECURITY_MODEL.md. Nothing here self-triggers.

@bp.route("/security/api/schedules", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def create_schedule():
    body = request.get_json(silent=True) or {}
    name = (body.get("name") or "").strip()
    cadence = (body.get("cadence") or "").strip()
    source_scope = body.get("source_scope") or {}
    if not name:
        return _err("name is required")
    try:
        sched = schedules_mod.create_schedule(current_user_id(), name, source_scope, cadence)
    except schedules_mod.InvalidCadence as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="create_schedule", target=name,
                        parameters={"cadence": cadence}, outcome="ok")
    return jsonify({"ok": True, "schedule": sched})


@bp.route("/security/api/schedules", methods=["GET"])
def list_schedules():
    return jsonify({"ok": True, "schedules": schedules_mod.list_schedules(current_user_id())})


@bp.route("/security/api/schedules/<schedule_id>/active", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def set_schedule_active(schedule_id):
    body = request.get_json(silent=True) or {}
    s = schedules_mod.set_active(current_user_id(), schedule_id, bool(body.get("active", True)))
    if not s:
        return _err("schedule not found", 404)
    return jsonify({"ok": True, "schedule": s})


@bp.route("/security/api/tokens", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def create_api_token():
    """Minting a token itself still requires a normal logged-in session
    + CSRF token — you can't bootstrap a token using only a token (there
    has to be a first, human-authenticated step). See api_tokens.py for
    the honest caveat about what this token can and can't bypass."""
    body = request.get_json(silent=True) or {}
    name = (body.get("name") or "").strip()
    role = (body.get("role") or permissions.ADMIN).strip()
    if not permissions.is_valid_role(role):
        return _err(f"role must be one of {permissions.ROLES}")
    ip_allowlist = body.get("ip_allowlist") or []
    if isinstance(ip_allowlist, str):
        # dashboard sends a newline/comma-separated textarea value as one
        # string -- accept that directly so the route matches what a
        # human would naturally type, in addition to a real JSON array
        ip_allowlist = [p.strip() for p in ip_allowlist.replace(",", "\n").splitlines() if p.strip()]
    try:
        result = api_tokens.create_token(current_user_id(), name, role=role, ip_allowlist=ip_allowlist,
                                          expires_in_days=body.get("expires_in_days"))
    except api_tokens.InvalidIPAllowlist as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="create_api_token", target=result["name"],
                        parameters={"token_id": result["id"], "role": role,
                                    "ip_allowlist_count": len(result.get("ip_allowlist", []))}, outcome="ok")
    return jsonify({"ok": True, "token": result})


@bp.route("/security/api/tokens", methods=["GET"])
def list_api_tokens():
    return jsonify({"ok": True, "tokens": api_tokens.list_tokens(current_user_id())})


# ── external auditor access (v15) ────────────────────────────────────
# A viewer-role, time-limited API token, tagged kind="auditor" purely
# for the dashboard's own grouping -- functionally identical to any
# other v7 API token minted with role="viewer" and an expiry. See
# api_tokens.create_auditor_token()'s docstring for the honest
# limitation about what this can and can't actually bypass on this
# deployment (same caveat as every other bearer-token feature).

@bp.route("/security/api/auditor-tokens", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def create_auditor_token():
    body = request.get_json(silent=True) or {}
    name = (body.get("name") or "").strip()
    try:
        result = api_tokens.create_auditor_token(
            current_user_id(), name, expires_in_days=body.get("expires_in_days"))
    except api_tokens.InvalidIPAllowlist as e:
        return _err(str(e))
    audit.append_event(current_user_id(), "-", action="create_auditor_token", target=result["name"],
                        parameters={"token_id": result["id"], "expires_at": result["expires_at"]}, outcome="ok")
    return jsonify({"ok": True, "token": result})


@bp.route("/security/api/tokens/<token_id>/revoke", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def revoke_api_token(token_id):
    t = api_tokens.revoke_token(current_user_id(), token_id)
    if not t:
        return _err("token not found", 404)
    audit.append_event(current_user_id(), "-", action="revoke_api_token", target=t.get("name", "-"),
                        parameters={"token_id": token_id}, outcome="ok")
    t.pop("token_hash", None)
    return jsonify({"ok": True, "token": t})


@bp.route("/security/api/schedules/run-due", methods=["POST"])
@csrf.require_csrf
@require_role(permissions.ADMIN)
def run_due_schedules():
    """Safe to call as often as you like (e.g. an external cron hitting
    this every few minutes) -- a schedule only produces a new assessment
    once its next_run_at has actually passed, and next_run_at is
    advanced as part of the same call, so this is a no-op when nothing
    is due. See schedules.run_due()'s docstring."""
    created = schedules_mod.run_due(current_user_id())
    for c in created:
        audit.append_event(current_user_id(), c["assessment_id"], action="scheduled_assessment_created",
                            target=c["schedule_name"], parameters={"schedule_id": c["schedule_id"]}, outcome="ok")
    return jsonify({"ok": True, "created": created})


_PAGE_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Orchestra Security Lab</title>
<style>
/* Colours, fonts and radii: the shared AI Orchestra design tokens
   (ui_tokens.css, the same file the main chat uses), inlined here at
   import time -- or, on a standalone Security Lab install without
   ui_tokens.py, the legacy v1-v33 palette (see _LEGACY_UI_TOKENS). */
/*@@UI_TOKENS@@*/
  *{box-sizing:border-box}
  body{background:var(--bg) radial-gradient(1200px 520px at 50% -160px,var(--bg-glow),transparent 70%) no-repeat;
       color:var(--text);font-family:var(--font-sans);margin:0;-webkit-font-smoothing:antialiased;min-height:100vh}
  .wrap{max-width:1280px;margin:0 auto;padding:18px}
  .topbar{display:flex;align-items:center;gap:14px;padding-bottom:12px;border-bottom:1px solid var(--line);margin-bottom:16px}
  h1{font-size:20px;margin:0;letter-spacing:.2px}
  h1::before{content:"";display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:10px;vertical-align:2px;
             background:var(--grad-primary);box-shadow:0 0 12px var(--accent)}
  .banner{background:var(--warn-soft);border:1px solid color-mix(in srgb,var(--warn) 45%,transparent);color:var(--warn);
          padding:8px 12px;border-radius:var(--radius-md);font-size:13px;margin-bottom:14px}
  .grid{display:grid;grid-template-columns:280px 1fr;gap:16px}
  .panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius-lg);padding:14px;margin-bottom:14px}
  .sechead{font-weight:600;margin-bottom:8px;font-size:14px}
  .sub2{color:var(--muted);font-size:12px;margin-bottom:8px}
  input,select,textarea{background:var(--panel2);border:1px solid var(--o-line2);color:var(--text);border-radius:var(--radius-md);
                        padding:6px 9px;font-size:13px;width:100%;font-family:inherit}
  input:focus,select:focus,textarea:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
  label{display:block;font-size:12px;color:var(--muted);margin-bottom:8px}
  .row{display:flex;gap:8px;margin-bottom:8px}
  .row > div{flex:1}
  .btn{background:var(--grad-primary);color:#fff;border:none;border-radius:var(--radius-md);padding:7px 13px;cursor:pointer;
       font-size:13px;font-weight:600;font-family:inherit}
  .btn:hover{filter:brightness(1.1)}
  .btn2{background:var(--grad-soft);color:var(--text);border:1px solid var(--o-line2);border-radius:var(--radius-md);
        padding:7px 12px;cursor:pointer;font-size:13px;font-family:inherit}
  .btn2:hover{background:var(--grad-soft-hover);border-color:var(--accent-line)}
  .btn.danger{background:var(--crit)}
  .btn.ok{background:var(--ok);color:#06281a}
  .tabbar{display:flex;gap:4px;margin-bottom:12px;flex-wrap:wrap}
  .tabbtn{background:none;border:1px solid var(--o-line2);color:var(--muted);padding:6px 12px;border-radius:var(--radius-md);
          cursor:pointer;font-size:13px;font-family:inherit}
  .tabbtn:hover{color:var(--text);border-color:var(--accent-line)}
  .tabbtn.active{background:var(--grad-primary);color:#fff;border-color:transparent}
  table{width:100%;border-collapse:collapse;font-size:12px}
  th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}
  th{color:var(--muted);font-weight:500}
  .badge{display:inline-block;padding:2px 8px;border-radius:var(--radius-pill);font-size:11px;font-weight:600}
  .sev-CRITICAL{background:var(--crit-soft);color:var(--crit)}
  .sev-HIGH{background:var(--high-soft);color:var(--high)}
  .sev-MEDIUM{background:var(--warn-soft);color:var(--warn)}
  .sev-LOW{background:var(--ok-soft);color:var(--ok)}
  .sev-INFO{background:var(--info-soft);color:var(--info)}
  .sev-PROVISIONAL{background:var(--prov-soft);color:var(--prov)}
  .st-OBSERVED{background:var(--info-soft);color:var(--info)}
  .st-SUSPECTED{background:var(--warn-soft);color:var(--warn)}
  .st-VERIFIED{background:var(--crit-soft);color:var(--crit)}
  .st-FALSE_POSITIVE{background:var(--info-soft);color:var(--muted)}
  .st-REMEDIATED{background:var(--ok-soft);color:var(--ok)}
  .st-RETESTED{background:var(--ok-soft);color:var(--ok)}
  .ai-label{display:inline-block;background:var(--prov-soft);color:var(--prov);font-size:10px;padding:1px 6px;border-radius:var(--radius-sm);margin-right:6px}
  .assessment-row{padding:8px;border-radius:var(--radius-md);cursor:pointer;border:1px solid transparent;font-size:13px}
  .assessment-row:hover{border-color:var(--o-line2)}
  .assessment-row.active{background:var(--accent-soft);border-color:var(--accent-line)}
  .state-chip{font-size:10px;color:var(--muted)}
  .mono{font-family:var(--font-mono);font-size:11px;white-space:pre-wrap;word-break:break-all;background:var(--panel2);
        padding:8px;border-radius:var(--radius-sm);max-height:240px;overflow:auto}
  .empty{color:var(--muted);font-size:13px;padding:12px 0}
  .flowline{font-size:11px;color:var(--muted);margin-bottom:10px}
  .rep-actions{flex-wrap:wrap}
  .rep-actions > *{white-space:nowrap}
  .mono:empty{display:none}
  /* (v34) Reports view: integrations grouped into collapsible domains */
  .rgroups-bar{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:18px 0 10px}
  .rgroups-bar .sechead{margin:0;flex:1}
  .rgroups-bar input{width:220px}
  .rgroup{border:1px solid var(--line);border-radius:var(--radius-lg);background:var(--panel2);margin-bottom:10px;overflow:hidden}
  .rgroup > summary{list-style:none;cursor:pointer;padding:11px 14px;display:flex;align-items:center;gap:10px;font-weight:600;font-size:14px}
  .rgroup > summary::-webkit-details-marker{display:none}
  .rgroup > summary::before{content:"\25B8";color:var(--accent);transition:transform .15s;display:inline-block}
  .rgroup[open] > summary::before{transform:rotate(90deg)}
  .rgroup > summary:hover{background:var(--accent-soft)}
  .rgroup > summary .rcount{margin-left:auto;font-size:11px;font-weight:500;color:var(--muted);background:var(--panel);
                            border:1px solid var(--o-line2);border-radius:var(--radius-pill);padding:1px 9px}
  .rgroup > summary .rdesc{font-size:12px;font-weight:400;color:var(--muted)}
  .rgroup-body{padding:4px 14px 14px;border-top:1px solid var(--line)}
  .rgroup-body .rsection{padding-top:6px}
  .rgroup-body .rsection:not(.rhidden) ~ .rsection:not(.rhidden){border-top:1px dashed var(--line);margin-top:14px;padding-top:12px}
  .rgroup-body .rsection > .sechead:first-child{margin-top:4px!important}
  .rsection.rhidden,.rgroup.rhidden{display:none}
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <h1>AI Orchestra Security Lab</h1>
    <span class="sub2" style="margin:0">authorized defensive assessment workspace</span>
  </div>
  <div class="banner" id="banner"></div>

  <div class="grid">
    <div>
      <div class="panel">
        <div class="sechead">New assessment</div>
        <label>Name <input id="newName" placeholder="e.g. Q3 staging review"></label>
        <label><input type="checkbox" id="newDemo" checked style="width:auto;display:inline-block;margin-right:6px">Demo mode (localhost/.local only)</label>
        <button class="btn" id="createBtn" style="width:100%">Create</button>
      </div>
      <div class="panel">
        <div class="sechead">Assessments</div>
        <div id="assessmentList"><div class="empty">none yet</div></div>
      </div>
      <div class="panel">
        <div class="sechead">Workspace</div>
        <button class="btn2" id="wsRiskScoreBtn" style="width:100%;margin-bottom:6px">Risk score</button>
        <button class="btn2" id="wsTrendsBtn" style="width:100%;margin-bottom:6px">Trends &amp; comparison</button>
        <button class="btn2" id="wsSearchBtn" style="width:100%;margin-bottom:6px">Search all assessments</button>
        <button class="btn2" id="wsSchedulesBtn" style="width:100%;margin-bottom:6px">Recurring schedules</button>
        <button class="btn2" id="wsTokensBtn" style="width:100%;margin-bottom:6px">API tokens</button>
        <button class="btn2" id="wsRetestsBtn" style="width:100%;margin-bottom:6px">Retest queue</button>
        <button class="btn2" id="wsSharedBtn" style="width:100%;margin-bottom:6px">Shared with me</button>
        <button class="btn2" id="wsTeamBtn" style="width:100%;margin-bottom:6px">Team access</button>
        <button class="btn2" id="wsRetentionBtn" style="width:100%;margin-bottom:6px">Data retention</button>
        <button class="btn2" id="wsAssetsBtn" style="width:100%;margin-bottom:6px">Asset inventory</button>
        <a class="btn2" style="width:100%;text-decoration:none;display:block;text-align:center;box-sizing:border-box;margin-bottom:6px" href="/security/api/export/findings.csv">Export all findings (CSV)</a>
        <a class="btn2" style="width:100%;text-decoration:none;display:block;text-align:center;box-sizing:border-box" href="/security/api/export/findings.xlsx">Export all findings (Excel)</a>
      </div>
      <div class="panel" id="englishCoachCard">
        <div class="sechead">AI Orchestra Live English Coach</div>
        <div class="sub2">A separate Chrome extension (not part of Security Lab or this Flask app): a live English-class assistant for Google Meet. It is installed and run on your own machine, not from this dashboard.</div>
        <div class="sub2" style="margin-bottom:4px">To install:</div>
        <ol class="sub2" style="padding-left:18px;margin-top:0">
          <li>Open <span class="mono" style="padding:1px 4px">chrome://extensions</span> in Chrome.</li>
          <li>Turn on <b>Developer mode</b>.</li>
          <li>Click <b>Load unpacked</b>.</li>
          <li>Select the <span class="mono" style="padding:1px 4px">chrome_extension</span> folder inside the separate <span class="mono" style="padding:1px 4px">ai-orchestra-live-english-coach</span> project (<span class="mono" style="padding:1px 4px">ai-orchestra-live-english-coach/chrome_extension</span>), not the project's parent folder.</li>
          <li>Start its local backend (<span class="mono" style="padding:1px 4px">python language_coach.py</span>, listens on <span class="mono" style="padding:1px 4px">ws://localhost:8765</span>) before clicking Start in the extension.</li>
        </ol>
      </div>
    </div>

    <div id="detailPane">
      <div class="empty">Select or create an assessment to begin.</div>
    </div>
  </div>
</div>

<script>
const $ = id => document.getElementById(id);
let current = null;   // full assessment object
let tab = "overview";
let toolDefaults = [];
let csrfToken = null;

async function fetchJSON(url, opts) {
  opts = opts || {};
  if (opts.method && opts.method !== "GET" && csrfToken) {
    opts.headers = Object.assign({}, opts.headers, {"X-CSRF-Token": csrfToken});
  }
  const r = await fetch(url, opts);
  const j = await r.json();
  if (!j.ok) throw new Error(j.error || ("HTTP " + r.status));
  return j;
}

async function init() {
  const d = await fetchJSON("/security/api/defaults");
  toolDefaults = d.defaults.tools;
  csrfToken = d.defaults.csrf_token;
  $("banner").textContent = d.defaults.banner;
  await refreshList();
  $("wsRiskScoreBtn").onclick = () => { current = null; renderRiskScoreView(); };
  $("wsTrendsBtn").onclick = () => { current = null; renderTrendsView(); };
  $("wsSearchBtn").onclick = () => { current = null; renderSearchView(); };
  $("wsSchedulesBtn").onclick = () => { current = null; renderSchedulesView(); };
  $("wsTokensBtn").onclick = () => { current = null; renderTokensView(); };
  $("wsRetestsBtn").onclick = () => { current = null; renderRetestQueueView(); };
  $("wsSharedBtn").onclick = () => { current = null; renderSharedWithMeView(); };
  $("wsTeamBtn").onclick = () => { current = null; renderTeamAccessView(); };
  $("wsRetentionBtn").onclick = () => { current = null; renderRetentionView(); };
  $("wsAssetsBtn").onclick = () => { current = null; renderAssetInventoryView(); };
}

function riskScoreColor(score) {
  if (score >= 80) return "var(--ok)";
  if (score >= 50) return "var(--warn)";
  return "var(--crit)";
}

async function renderRiskScoreView() {
  document.querySelectorAll(".assessment-row").forEach(el => el.classList.remove("active"));
  const pane = $("detailPane");
  pane.innerHTML = '<div class="panel"><div class="empty">computing score...</div></div>';
  const j = await fetchJSON("/security/api/risk-score");
  const r = j.risk_score;
  const sevKeys = ["CRITICAL","HIGH","MEDIUM","LOW","INFO","PROVISIONAL"];
  pane.innerHTML = `
    <div class="panel">
      <div class="sechead">Workspace risk score</div>
      <div style="font-size:48px;font-weight:700;color:${riskScoreColor(r.score)}">${r.score}<span style="font-size:20px;color:var(--muted)">/100</span></div>
      <div class="sub2">${r.total_findings} finding(s) across all assessments, total penalty ${r.total_penalty}</div>
      <div class="sub2" style="margin-top:8px">By severity: ${sevKeys.map(s=>`${s}: ${r.by_severity[s]||0}`).join("  ")}</div>
      <div class="banner" style="margin-top:12px">Heuristic composite, not a certified risk rating — weighted by severity
        and how resolved each finding is (verified counts more than unreviewed, remediated/retested counts much less,
        false positives count zero). See SECURITY_MODEL.md for the exact weights.</div>
    </div>
    <div class="panel">
      <div class="sechead">History (last ${r.history.length} day(s) recorded)</div>
      ${r.history.length ? `<table><tr><th>date</th><th>score</th></tr>
        ${r.history.slice().reverse().map(h=>`<tr><td>${h.date}</td><td style="color:${riskScoreColor(h.score)}">${h.score}</td></tr>`).join("")}
        </table>` : '<div class="empty">no history yet</div>'}
    </div>
  `;
}

async function renderTrendsView() {
  document.querySelectorAll(".assessment-row").forEach(el => el.classList.remove("active"));
  const pane = $("detailPane");
  pane.innerHTML = '<div class="panel"><div class="empty">loading trends...</div></div>';
  const j = await fetchJSON("/security/api/trends");
  const rows = j.trends;
  if (!rows.length) {
    pane.innerHTML = '<div class="panel"><div class="sechead">Trends &amp; comparison</div><div class="empty">no assessments yet</div></div>';
    return;
  }
  const sevKeys = ["CRITICAL","HIGH","MEDIUM","LOW","INFO","PROVISIONAL"];
  pane.innerHTML = `
    <div class="panel">
      <div class="sechead">Trends across assessments</div>
      <table><tr><th>assessment</th><th>created</th><th>state</th><th>target</th><th>total</th>${sevKeys.map(s=>`<th>${s}</th>`).join("")}<th>verified high/crit</th></tr>
      ${rows.map(r=>`<tr>
        <td>${r.name}</td><td>${new Date(r.created_at*1000).toLocaleDateString()}</td><td>${stateBadge(r.state)}</td>
        <td>${r.target_host||''}</td><td>${r.total_findings}</td>
        ${sevKeys.map(s=>`<td>${r.by_severity[s]||0}</td>`).join("")}
        <td>${r.verified_high_risk_count}</td>
      </tr>`).join("")}
      </table>
    </div>
    <div class="panel">
      <div class="sechead">Compare two assessments</div>
      <div class="row">
        <div><label>A <select id="cmp_a">${rows.map(r=>`<option value="${r.assessment_id}">${r.name}</option>`).join("")}</select></label></div>
        <div><label>B <select id="cmp_b">${rows.map(r=>`<option value="${r.assessment_id}">${r.name}</option>`).join("")}</select></label></div>
      </div>
      <button class="btn2" id="cmp_run">Compare</button>
      <div id="cmp_out" style="margin-top:10px"></div>
    </div>
  `;
  $("cmp_run").onclick = async () => {
    const a = $("cmp_a").value, b = $("cmp_b").value;
    const j2 = await fetchJSON(`/security/api/compare?a=${a}&b=${b}`);
    const c = j2.comparison;
    $("cmp_out").innerHTML = `
      <div class="row">
        <div><div class="sub2">${c.assessment_a.name}</div>total: ${c.assessment_a.total_findings}</div>
        <div><div class="sub2">${c.assessment_b.name}</div>total: ${c.assessment_b.total_findings}</div>
      </div>
      <div class="sub2" style="margin-top:8px">Common (by category/asset/endpoint): ${c.common_count}</div>
      <div class="sechead" style="margin-top:10px">Only in ${c.assessment_a.name}</div>
      ${c.only_in_a.length ? `<table><tr><th>title</th><th>severity</th><th>category</th></tr>${c.only_in_a.map(f=>`<tr><td>${f.title}</td><td>${sevBadge(f.severity)}</td><td>${f.category}</td></tr>`).join("")}</table>` : '<span class="empty">none</span>'}
      <div class="sechead" style="margin-top:10px">Only in ${c.assessment_b.name}</div>
      ${c.only_in_b.length ? `<table><tr><th>title</th><th>severity</th><th>category</th></tr>${c.only_in_b.map(f=>`<tr><td>${f.title}</td><td>${sevBadge(f.severity)}</td><td>${f.category}</td></tr>`).join("")}</table>` : '<span class="empty">none</span>'}
    `;
  };
}

async function renderSearchView() {
  document.querySelectorAll(".assessment-row").forEach(el => el.classList.remove("active"));
  const pane = $("detailPane");
  pane.innerHTML = `
    <div class="panel">
      <div class="sechead">Search all assessments</div>
      <input id="gsearch_q" placeholder="search finding titles, assets, endpoints, assessment names...">
      <div id="gsearch_out" style="margin-top:10px"></div>
    </div>
  `;
  const runSearch = async () => {
    const q = $("gsearch_q").value.trim();
    if (!q) { $("gsearch_out").innerHTML = '<span class="empty">type to search</span>'; return; }
    const j = await fetchJSON(`/security/api/search?q=${encodeURIComponent(q)}`);
    if (!j.results.length) { $("gsearch_out").innerHTML = '<span class="empty">no matches</span>'; return; }
    $("gsearch_out").innerHTML = j.results.map(r => `
      <div class="sechead" style="margin-top:10px">
        <a href="#" data-open="${r.assessment_id}" style="color:var(--accent)">${r.assessment_name}</a>
        ${r.matched_assessment_name ? '<span class="ai-label">name match</span>' : ''}
      </div>
      ${r.findings.length ? `<table><tr><th>title</th><th>severity</th><th>status</th><th>asset</th></tr>
        ${r.findings.map(f=>`<tr><td>${f.title}</td><td>${sevBadge(f.severity)}</td><td>${stateBadge(f.status)}</td><td>${f.affected_asset}</td></tr>`).join("")}
        </table>` : ''}
    `).join("");
    $("gsearch_out").querySelectorAll("a[data-open]").forEach(a => {
      a.onclick = (ev) => { ev.preventDefault(); openAssessment(a.dataset.open); };
    });
  };
  let debounceTimer = null;
  $("gsearch_q").addEventListener("input", () => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(runSearch, 250);
  });
}

async function renderSchedulesView() {
  document.querySelectorAll(".assessment-row").forEach(el => el.classList.remove("active"));
  const pane = $("detailPane");
  pane.innerHTML = '<div class="panel"><div class="empty">loading schedules...</div></div>';
  await refreshSchedulesView();
}

async function refreshSchedulesView() {
  const pane = $("detailPane");
  const j = await fetchJSON("/security/api/schedules");
  const rows = j.schedules;
  pane.innerHTML = `
    <div class="panel">
      <div class="sechead">Recurring assessment schedules</div>
      <div class="banner" style="margin-bottom:12px">This app has no background worker: a schedule only runs when
        something calls the "run due schedules now" endpoint below. Point an external cron job, or a Cowork
        scheduled task, at <code>POST /security/api/schedules/run-due</code> on whatever cadence you want it
        checked — clicking the button here does the same thing manually.</div>
      <div class="row">
        <div><label>Name <input id="sch_name" placeholder="e.g. Weekly staging recon"></label></div>
        <div><label>Cadence <select id="sch_cadence"><option value="daily">daily</option><option value="weekly" selected>weekly</option><option value="monthly">monthly (~30 days)</option></select></label></div>
        <div><label>Target host <input id="sch_target" placeholder="e.g. staging.example.local"></label></div>
      </div>
      <button class="btn" id="sch_create">Create schedule</button>
      <button class="btn2" id="sch_rundue" style="margin-left:8px">Run due schedules now</button>
      <div id="sch_msg" class="sub2" style="margin-top:8px"></div>
    </div>
    <div class="panel">
      <div class="sechead">Existing schedules</div>
      ${rows.length ? `<table><tr><th>name</th><th>cadence</th><th>next run</th><th>last run</th><th>runs</th><th>active</th><th></th></tr>
        ${rows.map(s=>`<tr>
          <td>${s.name}</td><td>${s.cadence}</td>
          <td>${new Date(s.next_run_at*1000).toLocaleString()}</td>
          <td>${s.last_run_at ? new Date(s.last_run_at*1000).toLocaleString() : '—'}</td>
          <td>${s.run_count||0}</td>
          <td>${s.active ? 'yes' : 'no'}</td>
          <td><button class="btn2" data-toggle="${s.id}" data-active="${s.active}">${s.active ? 'pause' : 'resume'}</button></td>
        </tr>`).join("")}
        </table>` : '<div class="empty">no schedules yet</div>'}
    </div>
  `;
  $("sch_create").onclick = async () => {
    const name = $("sch_name").value.trim();
    const cadence = $("sch_cadence").value;
    const target = $("sch_target").value.trim();
    if (!name) { $("sch_msg").textContent = "name is required"; return; }
    await fetchJSON("/security/api/schedules", { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({
      name, cadence, source_scope: target ? { target_host: target } : {}
    })});
    $("sch_msg").textContent = "schedule created.";
    await refreshSchedulesView();
  };
  $("sch_rundue").onclick = async () => {
    const j2 = await fetchJSON("/security/api/schedules/run-due", { method: "POST", headers: {"Content-Type":"application/json"}, body: "{}" });
    $("sch_msg").textContent = j2.created.length
      ? `created ${j2.created.length} assessment(s) from due schedules.`
      : "nothing due right now.";
    await refreshSchedulesView();
  };
  pane.querySelectorAll("button[data-toggle]").forEach(btn => {
    btn.onclick = async () => {
      const id = btn.dataset.toggle;
      const nowActive = btn.dataset.active === "true";
      await fetchJSON(`/security/api/schedules/${id}/active`, { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({ active: !nowActive }) });
      await refreshSchedulesView();
    };
  });
}

async function renderTokensView() {
  document.querySelectorAll(".assessment-row").forEach(el => el.classList.remove("active"));
  const pane = $("detailPane");
  pane.innerHTML = '<div class="panel"><div class="empty">loading tokens...</div></div>';
  await refreshTokensView();
}

async function refreshTokensView() {
  const pane = $("detailPane");
  const j = await fetchJSON("/security/api/tokens");
  const rows = j.tokens.filter(t => (t.kind || "standard") !== "auditor");
  const auditorRows = j.tokens.filter(t => t.kind === "auditor");
  const fmtExpiry = t => t.expires_at ? new Date(t.expires_at*1000).toLocaleString() : 'never';
  pane.innerHTML = `
    <div class="panel">
      <div class="sechead">API tokens</div>
      <div class="banner" style="margin-bottom:12px">A token lets an external script call this feature's own API with
        <code>Authorization: Bearer &lt;token&gt;</code> instead of a browser session + CSRF token. Honest limit:
        whether a request with ONLY a token (no session cookie) can reach this feature at all still depends on this
        site's own login gate — see SECURITY_MODEL.md. The raw token is shown once, right after you create it —
        copy it immediately, it cannot be shown again.</div>
      <div class="row">
        <div><label>Name <input id="tok_name" placeholder="e.g. nightly cron"></label></div>
        <div><label>Role <select id="tok_role">
          <option value="viewer">viewer (read-only)</option>
          <option value="reviewer">reviewer (+ review/score findings, decide approvals)</option>
          <option value="admin" selected>admin (full access, same as your own account)</option>
        </select></label></div>
        <div><label>Expires in days (optional) <input id="tok_expires" type="number" style="width:90px" placeholder="never"></label></div>
      </div>
      <label>IP allowlist (optional — one IP or CIDR per line, e.g. 203.0.113.7 or 203.0.113.0/24; leave blank for no restriction)
        <textarea id="tok_ip_allowlist" rows="2" placeholder="leave blank = no IP restriction"></textarea>
      </label>
      <div class="sub2" style="margin-top:4px">Token requests are also capped at 20 req/min per token, separate from your own session's limits.</div>
      <button class="btn" id="tok_create" style="margin-top:8px">Create token</button>
      <div id="tok_new" style="margin-top:10px"></div>
    </div>
    <div class="panel">
      <div class="sechead">Existing tokens</div>
      ${rows.length ? `<table><tr><th>name</th><th>role</th><th>IP allowlist</th><th>created</th><th>expires</th><th>last used</th><th>active</th><th></th></tr>
        ${rows.map(t=>`<tr>
          <td>${t.name}</td>
          <td>${t.role || 'admin'}</td>
          <td>${(t.ip_allowlist && t.ip_allowlist.length) ? t.ip_allowlist.join(", ") : '<span class="empty">any</span>'}</td>
          <td>${new Date(t.created_at*1000).toLocaleString()}</td>
          <td>${fmtExpiry(t)}</td>
          <td>${t.last_used_at ? new Date(t.last_used_at*1000).toLocaleString() : 'never'}</td>
          <td>${t.active ? 'yes' : 'no'}</td>
          <td>${t.active ? `<button class="btn2" data-revoke="${t.id}">revoke</button>` : ''}</td>
        </tr>`).join("")}
        </table>` : '<div class="empty">no tokens yet</div>'}
    </div>
    <div class="panel">
      <div class="sechead">External auditor access (v15)</div>
      <div class="banner" style="margin-bottom:12px">A read-only (viewer-role), time-limited token for handing to
        someone outside your organization — an external auditor, a client — without creating them a real account.
        Unlike v10's public report links (which share ONE report), this grants read-only access to the whole
        dashboard's viewer-level API. Same honest login-gate limitation as any bearer token — see the banner above.</div>
      <div class="row">
        <div><label>Name <input id="aud_name" placeholder="e.g. Q3 external audit"></label></div>
        <div><label>Expires in days <input id="aud_expires" type="number" value="14" style="width:90px"></label></div>
      </div>
      <button class="btn" id="aud_create" style="margin-top:8px">Create auditor token</button>
      <div id="aud_new" style="margin-top:10px"></div>
      ${auditorRows.length ? `<table style="margin-top:10px"><tr><th>name</th><th>created</th><th>expires</th><th>last used</th><th>active</th><th></th></tr>
        ${auditorRows.map(t=>`<tr>
          <td>${t.name}</td>
          <td>${new Date(t.created_at*1000).toLocaleString()}</td>
          <td>${fmtExpiry(t)}</td>
          <td>${t.last_used_at ? new Date(t.last_used_at*1000).toLocaleString() : 'never'}</td>
          <td>${t.active ? 'yes' : 'no'}</td>
          <td>${t.active ? `<button class="btn2" data-revoke="${t.id}">revoke</button>` : ''}</td>
        </tr>`).join("")}
        </table>` : '<div class="empty" style="margin-top:8px">no auditor tokens yet</div>'}
    </div>
  `;
  $("tok_create").onclick = async () => {
    const name = $("tok_name").value.trim();
    const role = $("tok_role").value;
    const ip_allowlist = $("tok_ip_allowlist").value;
    const expires_in_days = $("tok_expires").value ? parseFloat($("tok_expires").value) : null;
    const j2 = await fetchJSON("/security/api/tokens", { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({ name, role, ip_allowlist, expires_in_days }) });
    const rawToken = j2.token.token;
    await refreshTokensView();
    $("tok_new").innerHTML = `<div class="banner" style="border-color:var(--ok);color:var(--ok)">
      Token created — copy it now, it will not be shown again:<br>
      <span class="mono" style="user-select:all">${rawToken}</span></div>`;
  };
  $("aud_create").onclick = async () => {
    const name = $("aud_name").value.trim();
    const expires_in_days = parseFloat($("aud_expires").value || "14");
    const j2 = await fetchJSON("/security/api/auditor-tokens", { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({ name, expires_in_days }) });
    const rawToken = j2.token.token;
    await refreshTokensView();
    $("aud_new").innerHTML = `<div class="banner" style="border-color:var(--ok);color:var(--ok)">
      Auditor token created — copy it now, it will not be shown again:<br>
      <span class="mono" style="user-select:all">${rawToken}</span></div>`;
  };
  pane.querySelectorAll("button[data-revoke]").forEach(btn => {
    btn.onclick = async () => {
      await fetchJSON(`/security/api/tokens/${btn.dataset.revoke}/revoke`, { method: "POST", headers: {"Content-Type":"application/json"}, body: "{}" });
      await refreshTokensView();
    };
  });
}

async function renderRetestQueueView() {
  document.querySelectorAll(".assessment-row").forEach(el => el.classList.remove("active"));
  const pane = $("detailPane");
  pane.innerHTML = '<div class="panel"><div class="empty">loading retest queue...</div></div>';
  const j = await fetchJSON("/security/api/retests");
  const rows = j.retests;
  const now = Date.now() / 1000;
  pane.innerHTML = `
    <div class="panel">
      <div class="sechead">Retest queue</div>
      <div class="banner" style="margin-bottom:12px">A finding lands here automatically the moment it's marked
        REMEDIATED — no background worker runs this on its own; click "Check due retests now" (or point an
        external cron / scheduled task at POST /security/api/retests/run-due) to send opt-in webhook reminders
        for anything past its due date (see Notifications settings).</div>
      <button class="btn2" id="rq_run_due" style="margin-bottom:10px">Check due retests now</button>
      ${rows.length ? `<table><tr><th>finding</th><th>assessment</th><th>due</th><th>status</th></tr>
        ${rows.map(r=>`<tr>
          <td class="mono">${r.finding_id}</td>
          <td class="mono">${r.assessment_id}</td>
          <td style="${r.due_at <= now ? 'color:var(--crit)' : ''}">${new Date(r.due_at*1000).toLocaleDateString()}</td>
          <td>${r.due_at <= now ? 'due' : 'scheduled'}</td>
        </tr>`).join("")}
        </table>` : '<div class="empty">nothing awaiting retest</div>'}
    </div>
    <div class="panel" style="margin-top:12px">
      <div class="sechead">Scheduled retest digest (v19)</div>
      <div class="banner" style="margin-bottom:12px">A SEPARATE, opt-in reminder style from the "Check due
        retests now" button above: instead of one webhook/email per overdue finding, this bundles ALL currently
        due retests into a single summary message. Also has no background worker of its own — point an external
        cron / Cowork scheduled task at <code>POST /security/api/retest-digest/send-if-due</code> for a recurring
        cadence, or use "Send now" below any time.</div>
      <label><input type="checkbox" id="rqd_enabled"> Enabled (for the recurring send-if-due cadence)</label>
      <div><label>Interval (days) <input id="rqd_interval" type="number" value="7" style="width:70px"></label></div>
      <div style="margin-top:8px">
        <button class="btn2" id="rqd_save">Save digest settings</button>
        <button class="btn2" id="rqd_send_now">Send digest now</button>
      </div>
      <div id="rqd_msg" class="sub2" style="margin-top:6px"></div>
    </div>
  `;
  $("rq_run_due").onclick = async () => {
    const j2 = await fetchJSON("/security/api/retests/run-due", { method: "POST", headers: {"Content-Type":"application/json"}, body: "{}" });
    alert(j2.reminded_finding_ids.length ? `Sent reminders for: ${j2.reminded_finding_ids.join(", ")}` : "Nothing due, or no webhook/preference configured yet.");
  };
  const jd = await fetchJSON("/security/api/settings/retest-digest");
  $("rqd_enabled").checked = jd.settings.enabled;
  $("rqd_interval").value = jd.settings.interval_days;
  $("rqd_save").onclick = async () => {
    await fetchJSON("/security/api/settings/retest-digest", {method: "POST", body: JSON.stringify({
      enabled: $("rqd_enabled").checked, interval_days: parseInt($("rqd_interval").value || "7", 10),
    })});
    $("rqd_msg").textContent = "Saved.";
  };
  $("rqd_send_now").onclick = async () => {
    $("rqd_msg").textContent = "Sending...";
    const j3 = await fetchJSON("/security/api/retest-digest/send", {method: "POST", body: "{}"});
    $("rqd_msg").textContent = j3.sent ? `Digest sent (${j3.digest.due_count} due).` : "No webhook or email channel is configured — nothing was sent.";
  };
}

async function renderSharedWithMeView() {
  document.querySelectorAll(".assessment-row").forEach(el => el.classList.remove("active"));
  const pane = $("detailPane");
  pane.innerHTML = '<div class="panel"><div class="empty">loading shared assessments...</div></div>';
  const j = await fetchJSON("/security/api/shared-with-me");
  const rows = j.shared;
  pane.innerHTML = `
    <div class="panel">
      <div class="sechead">Shared with me</div>
      <div class="banner" style="margin-bottom:12px">Assessments another account's owner has explicitly granted you
        access to — "viewer" is read-only; "reviewer" also lets you review/retest findings on that ONE assessment.
        You never see any of that owner's other assessments.</div>
      ${rows.length ? rows.map(s=>`
        <div class="panel" style="margin-bottom:8px">
          <div><b>${s.assessment_name}</b> <span class="state-chip">${s.assessment_state}</span></div>
          <div class="sub2">owner: ${s.owner_user_id} &middot; your role: ${s.role}</div>
          <button class="btn2" data-open-shared="${s.owner_user_id}|${s.assessment_id}" style="margin-top:6px">Open</button>
        </div>
      `).join("") : '<div class="empty">nothing shared with you yet</div>'}
    </div>
  `;
  pane.querySelectorAll("button[data-open-shared]").forEach(btn => {
    btn.onclick = async () => {
      const [ownerId, assessmentId] = btn.dataset.openShared.split("|");
      const [aj, fj] = await Promise.all([
        fetchJSON(`/security/api/shared/${ownerId}/${assessmentId}`),
        fetchJSON(`/security/api/shared/${ownerId}/${assessmentId}/findings`),
      ]);
      pane.innerHTML = `
        <div class="panel">
          <div class="sechead">${aj.assessment.name} <span class="sub2">(shared, your role: ${aj.your_role})</span></div>
          <div class="sub2">state: ${aj.assessment.state}</div>
        </div>
        <div class="panel">
          <div class="sechead">Findings (${fj.findings.length})</div>
          ${fj.findings.length ? fj.findings.map(f=>`
            <div class="panel" style="margin-bottom:8px">
              <div><b>[${f.severity}]</b> ${f.title} — <span class="state-chip">${f.status}</span></div>
              <div class="sub2">${f.category} &middot; ${f.affected_asset}</div>
              ${aj.your_role === 'reviewer' ? `<button class="btn2" data-review="${f.id}" data-status="VERIFIED" style="margin-top:6px">Mark VERIFIED</button>` : ''}
            </div>
          `).join("") : '<div class="empty">no findings yet</div>'}
        </div>
      `;
      pane.querySelectorAll("button[data-review]").forEach(rbtn => {
        rbtn.onclick = async () => {
          await fetchJSON(`/security/api/shared/${ownerId}/${assessmentId}/findings/${rbtn.dataset.review}/review`, {
            method: "POST", headers: {"Content-Type":"application/json"},
            body: JSON.stringify({ status: rbtn.dataset.status, actor: "human" }),
          });
          btn.click();
        };
      });
    };
  });
}

async function renderTeamAccessView() {
  document.querySelectorAll(".assessment-row").forEach(el => el.classList.remove("active"));
  const pane = $("detailPane");
  pane.innerHTML = '<div class="panel"><div class="empty">loading team access...</div></div>';
  const [granted, receivedByMe] = await Promise.all([
    fetchJSON("/security/api/team"),
    fetchJSON("/security/api/team/workspaces-shared-with-me"),
  ]);
  pane.innerHTML = `
    <div class="panel">
      <div class="sechead">Team access</div>
      <div class="banner" style="margin-bottom:12px">Grants another real, logged-in account "viewer" or "reviewer"
        access to your ENTIRE workspace (every assessment you own, including ones you create later) instead of
        one assessment at a time. Never grants admin -- a workspace member still cannot create/delete
        assessments, manage shares or team access, or change settings.</div>
      <div style="display:flex;gap:8px;margin-bottom:12px">
        <input class="input" id="team_user_id" placeholder="user_id to grant" style="flex:1">
        <select class="input" id="team_role" style="width:140px">
          <option value="viewer">viewer</option>
          <option value="reviewer">reviewer</option>
        </select>
        <button class="btn2" id="team_grant">Grant</button>
      </div>
      <div class="sechead">Granted by you</div>
      ${granted.grants.length ? granted.grants.map(g=>`
        <div class="panel" style="margin-bottom:8px">
          <div><b>${g.member_user_id}</b> &middot; role: ${g.role}</div>
          <button class="btn2" data-revoke-team="${g.member_user_id}" style="margin-top:6px">Revoke</button>
        </div>
      `).join("") : '<div class="empty">you have not granted anyone workspace access yet</div>'}
      <div class="sechead" style="margin-top:16px">Workspaces shared with you</div>
      ${receivedByMe.workspaces.length ? receivedByMe.workspaces.map(w=>`
        <div class="panel" style="margin-bottom:8px">
          <div><b>${w.owner_user_id}</b> &middot; your role: ${w.role}</div>
          <button class="btn2" data-open-team-owner="${w.owner_user_id}" style="margin-top:6px">Browse assessments</button>
        </div>
      `).join("") : '<div class="empty">no one has granted you workspace access yet</div>'}
    </div>
  `;
  $("team_grant").onclick = async () => {
    await fetchJSON("/security/api/team", {method: "POST", body: JSON.stringify({
      user_id: $("team_user_id").value, role: $("team_role").value,
    })});
    renderTeamAccessView();
  };
  pane.querySelectorAll("button[data-revoke-team]").forEach(btn => {
    btn.onclick = async () => {
      await fetchJSON(`/security/api/team/${btn.dataset.revokeTeam}/revoke`, {method: "POST", body: "{}"});
      renderTeamAccessView();
    };
  });
  pane.querySelectorAll("button[data-open-team-owner]").forEach(btn => {
    btn.onclick = async () => {
      const ownerId = btn.dataset.openTeamOwner;
      const aj = await fetchJSON(`/security/api/team/${ownerId}/assessments`);
      pane.innerHTML = `
        <div class="panel">
          <div class="sechead">${ownerId}'s assessments <span class="sub2">(your role: ${aj.your_role})</span></div>
          ${aj.assessments.length ? aj.assessments.map(a=>`
            <div class="panel" style="margin-bottom:8px">
              <div><b>${a.name}</b> <span class="state-chip">${a.state}</span></div>
              <button class="btn2" data-open-shared="${ownerId}|${a.id}" style="margin-top:6px">Open</button>
            </div>
          `).join("") : '<div class="empty">this owner has no assessments yet</div>'}
        </div>
      `;
      pane.querySelectorAll("button[data-open-shared]").forEach(obtn => {
        obtn.onclick = async () => {
          const [oid, assessmentId] = obtn.dataset.openShared.split("|");
          const [aj2, fj] = await Promise.all([
            fetchJSON(`/security/api/shared/${oid}/${assessmentId}`),
            fetchJSON(`/security/api/shared/${oid}/${assessmentId}/findings`),
          ]);
          pane.innerHTML = `
            <div class="panel">
              <div class="sechead">${aj2.assessment.name} <span class="sub2">(via team access, your role: ${aj2.your_role})</span></div>
              <div class="sub2">state: ${aj2.assessment.state}</div>
            </div>
            <div class="panel">
              <div class="sechead">Findings (${fj.findings.length})</div>
              ${fj.findings.length ? fj.findings.map(f=>`
                <div class="panel" style="margin-bottom:8px">
                  <div><b>[${f.severity}]</b> ${f.title} — <span class="state-chip">${f.status}</span></div>
                  <div class="sub2">${f.category} &middot; ${f.affected_asset}</div>
                </div>
              `).join("") : '<div class="empty">no findings yet</div>'}
            </div>
          `;
        };
      });
    };
  });
}

async function renderRetentionView() {
  document.querySelectorAll(".assessment-row").forEach(el => el.classList.remove("active"));
  const pane = $("detailPane");
  pane.innerHTML = '<div class="panel"><div class="empty">loading retention policy...</div></div>';
  const j = await fetchJSON("/security/api/settings/retention");
  pane.innerHTML = `
    <div class="panel">
      <div class="sechead">Data retention</div>
      <div class="banner" style="margin-bottom:12px">Only CLOSED assessments older than this many days are ever
        purge candidates — an active/in-progress assessment is never deleted just because it's old. 0 disables
        retention entirely (default). Purging is irreversible: it deletes the assessment, its findings, evidence
        (including on-disk blobs), approvals, tool-execution records, retest-queue entries, and sharing grants —
        but never your audit log, which permanently records that the purge happened.</div>
      <label>Retention window (days, 0 = disabled) <input id="ret_days" type="number" min="0" value="${j.policy.retention_days}" style="width:120px"></label>
      <button class="btn2" id="ret_save">Save policy</button>
      <div id="ret_msg" class="sub2" style="margin-top:6px"></div>
      <div class="sechead" style="margin-top:12px">Preview / purge</div>
      <button class="btn2" id="ret_preview">Preview candidates (dry run)</button>
      <div id="ret_preview_out" style="margin-top:8px"></div>
    </div>
  `;
  $("ret_save").onclick = async () => {
    $("ret_msg").textContent = "";
    try {
      await fetchJSON("/security/api/settings/retention", {
        method: "POST", headers: {"Content-Type":"application/json"},
        body: JSON.stringify({ retention_days: parseInt($("ret_days").value, 10) || 0 }),
      });
      $("ret_msg").textContent = "saved.";
    } catch (e) { $("ret_msg").textContent = e.message; }
  };
  $("ret_preview").onclick = async () => {
    const j2 = await fetchJSON("/security/api/retention/purge-due", {
      method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({ confirm: false }),
    });
    const out = $("ret_preview_out");
    if (!j2.candidates.length) { out.innerHTML = '<div class="empty">nothing eligible right now</div>'; return; }
    out.innerHTML = `<table><tr><th>assessment</th><th>created</th></tr>
      ${j2.candidates.map(c=>`<tr><td>${c.name}</td><td>${new Date(c.created_at*1000).toLocaleDateString()}</td></tr>`).join("")}
      </table>
      <button class="btn2" id="ret_confirm_purge" style="margin-top:8px;border-color:var(--crit);color:var(--crit)">Permanently purge these ${j2.candidates.length} assessment(s)</button>`;
    $("ret_confirm_purge").onclick = async () => {
      if (!confirm(`This permanently deletes ${j2.candidates.length} assessment(s) and everything in them. This cannot be undone. Continue?`)) return;
      const j3 = await fetchJSON("/security/api/retention/purge-due", {
        method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({ confirm: true }),
      });
      out.innerHTML = `<div class="banner">Purged: ${j3.purged_assessment_ids.join(", ") || "(none)"}</div>`;
      await refreshList();
    };
  };
}

async function renderAssetInventoryView() {
  document.querySelectorAll(".assessment-row").forEach(el => el.classList.remove("active"));
  const pane = $("detailPane");
  pane.innerHTML = '<div class="panel"><div class="empty">loading asset inventory...</div></div>';
  const [j, jt] = await Promise.all([
    fetchJSON("/security/api/asset-inventory"),
    fetchJSON("/security/api/asset-criticality"),
  ]);
  const rows = j.inventory;
  const tiers = jt.tiers;
  pane.innerHTML = `
    <div class="panel">
      <div class="sechead">Asset inventory</div>
      <div class="banner" style="margin-bottom:12px">One row per distinct asset seen across every assessment you
        own, with an aggregated risk score (same 0-100 methodology as the workspace risk score, scoped to just
        that asset's own findings). Sorted worst-first. (v21) Tag an asset's criticality below — this feeds into
        the workspace risk score too (a crown-jewel asset's findings weigh more; see SECURITY_MODEL.md).</div>
      ${rows.length ? `<table><tr><th>asset</th><th>risk</th><th>findings</th><th>assessments</th><th>categories</th><th>criticality</th></tr>
        ${rows.map(r=>`<tr>
          <td class="mono">${r.asset}</td>
          <td style="color:${riskScoreColor(r.risk_score)}">${r.risk_score}</td>
          <td>${r.finding_count}</td>
          <td>${r.assessment_count}</td>
          <td>${r.categories.join(", ") || '<span class="empty">none</span>'}</td>
          <td><select data-asset-tier="${r.asset}">
            ${tiers.map(t => `<option value="${t}" ${t === r.criticality ? "selected" : ""}>${t}</option>`).join("")}
          </select></td>
        </tr>`).join("")}
        </table>` : '<div class="empty">no findings yet</div>'}
    </div>
  `;
  pane.querySelectorAll("select[data-asset-tier]").forEach(sel => {
    sel.onchange = async () => {
      await fetchJSON("/security/api/asset-criticality", {
        method: "POST", body: JSON.stringify({ asset: sel.dataset.assetTier, tier: sel.value }),
      });
    };
  });
}

async function refreshList() {
  const j = await fetchJSON("/security/api/assessments");
  const box = $("assessmentList");
  if (!j.assessments.length) { box.innerHTML = '<div class="empty">none yet</div>'; return; }
  box.innerHTML = j.assessments.map(a => `
    <div class="assessment-row ${current && current.id===a.id ? 'active':''}" data-id="${a.id}">
      <div>${a.name}</div>
      <div class="state-chip">${a.state}${a.demo_mode ? ' · demo' : ''}</div>
    </div>`).join("");
  box.querySelectorAll(".assessment-row").forEach(el => {
    el.onclick = () => openAssessment(el.dataset.id);
  });
}

$("createBtn").onclick = async () => {
  const name = $("newName").value.trim();
  if (!name) return;
  const j = await fetchJSON("/security/api/assessments", {
    method: "POST", headers: {"Content-Type":"application/json"},
    body: JSON.stringify({name, demo_mode: $("newDemo").checked}),
  });
  $("newName").value = "";
  await refreshList();
  openAssessment(j.assessment.id);
};

async function openAssessment(id) {
  const j = await fetchJSON("/security/api/assessments/" + id);
  current = j.assessment;
  tab = "overview";
  await refreshList();
  renderDetail();
}

function stateBadge(s) {
  return `<span class="badge st-${s}">${s}</span>`;
}
function sevBadge(s) {
  return `<span class="badge sev-${s}">${s}</span>`;
}

function wireWebhookSettings() {
  fetchJSON("/security/api/settings/webhook").then(j => {
    $("wh_status").textContent = j.configured ? "webhook configured (URL hidden)" : "no webhook configured";
  });
  $("wh_save").onclick = async () => {
    $("wh_err").textContent = "";
    const url = $("wh_url").value.trim();
    try {
      const j = await fetchJSON("/security/api/settings/webhook", {
        method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({webhook_url: url}),
      });
      $("wh_status").textContent = j.configured ? "webhook configured (URL hidden)" : "no webhook configured";
      $("wh_url").value = "";
    } catch (e) { $("wh_err").textContent = e.message; }
  };
  $("wh_clear").onclick = async () => {
    $("wh_err").textContent = "";
    try {
      const j = await fetchJSON("/security/api/settings/webhook", {
        method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({webhook_url: ""}),
      });
      $("wh_status").textContent = "no webhook configured";
      $("wh_url").value = "";
    } catch (e) { $("wh_err").textContent = e.message; }
  };
}

function wireNotificationPreferences() {
  fetchJSON("/security/api/settings/notifications").then(j => {
    $("notif_state_change").checked = j.preferences.notify_on_state_change;
    $("notif_weekly_digest").checked = j.preferences.notify_weekly_digest;
    $("notif_retest_due").checked = j.preferences.notify_retest_due;
  });
  $("notif_save_prefs").onclick = async () => {
    $("notif_msg").textContent = "";
    try {
      await fetchJSON("/security/api/settings/notifications", {
        method: "POST", headers: {"Content-Type":"application/json"},
        body: JSON.stringify({
          notify_on_state_change: $("notif_state_change").checked,
          notify_weekly_digest: $("notif_weekly_digest").checked,
          notify_retest_due: $("notif_retest_due").checked,
        }),
      });
      $("notif_msg").textContent = "preferences saved.";
    } catch (e) { $("notif_msg").textContent = e.message; }
  };
  $("notif_send_digest_now").onclick = async () => {
    $("notif_msg").textContent = "";
    try {
      const j = await fetchJSON("/security/api/notifications/digest/send-if-due", {
        method: "POST", headers: {"Content-Type":"application/json"}, body: "{}",
      });
      $("notif_msg").textContent = j.sent ? "digest sent." : "not due yet (or not enabled) — nothing sent.";
    } catch (e) { $("notif_msg").textContent = e.message; }
  };
}

function wireWebhookSigning() {
  const refresh = () => fetchJSON("/security/api/settings/webhook/signing").then(j => {
    $("sig_status").textContent = j.signing_enabled ? "signing enabled" : "signing disabled (payloads unsigned)";
  });
  refresh();
  $("sig_generate").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/webhook/signing/generate", {
      method: "POST", headers: {"Content-Type":"application/json"}, body: "{}",
    });
    await refresh();
    $("sig_secret").innerHTML = `<div class="banner" style="border-color:var(--ok);color:var(--ok)">
      New secret — copy it now, it will not be shown again:<br>
      <span class="mono" style="user-select:all">${j.secret}</span></div>`;
  };
  $("sig_revoke").onclick = async () => {
    await fetchJSON("/security/api/settings/webhook/signing/revoke", {
      method: "POST", headers: {"Content-Type":"application/json"}, body: "{}",
    });
    $("sig_secret").innerHTML = "";
    await refresh();
  };
}

function wireEmailSettings() {
  fetchJSON("/security/api/settings/email").then(j => {
    const c = j.config;
    $("email_enabled").checked = c.enabled;
    $("email_host").value = c.smtp_host || "";
    $("email_port").value = c.smtp_port || 587;
    $("email_tls").checked = c.use_tls;
    $("email_username").value = c.smtp_username || "";
    $("email_from").value = c.from_addr || "";
    $("email_to").value = c.to_addr || "";
  });
  $("email_save").onclick = async () => {
    $("email_msg").textContent = "";
    try {
      await fetchJSON("/security/api/settings/email", {
        method: "POST", headers: {"Content-Type":"application/json"},
        body: JSON.stringify({
          enabled: $("email_enabled").checked, smtp_host: $("email_host").value,
          smtp_port: parseInt($("email_port").value,10)||587, smtp_username: $("email_username").value,
          smtp_password: $("email_password").value || undefined, use_tls: $("email_tls").checked,
          from_addr: $("email_from").value, to_addr: $("email_to").value,
        }),
      });
      $("email_msg").textContent = "saved.";
      $("email_password").value = "";
    } catch (e) { $("email_msg").textContent = e.message; }
  };
}

function wireReportTheme() {
  fetchJSON("/security/api/settings/report-theme").then(j => {
    if (j.theme.accent_color) $("theme_accent").value = j.theme.accent_color;
    $("theme_org").value = j.theme.org_name || "";
  });
  $("theme_save").onclick = async () => {
    $("theme_msg").textContent = "";
    try {
      await fetchJSON("/security/api/settings/report-theme", {
        method: "POST", headers: {"Content-Type":"application/json"},
        body: JSON.stringify({ accent_color: $("theme_accent").value, org_name: $("theme_org").value }),
      });
      $("theme_msg").textContent = "saved — applies to the next PDF export.";
    } catch (e) { $("theme_msg").textContent = e.message; }
  };
}

function wireSharing() {
  const refresh = async () => {
    const j = await fetchJSON(`/security/api/assessments/${current.id}/shares`);
    $("share_list").innerHTML = j.shares.length ? `<table><tr><th>user</th><th>role</th><th></th></tr>
      ${j.shares.map(s=>`<tr><td class="mono">${s.shared_with_user_id}</td><td>${s.role}</td>
        <td><button class="btn2" data-revoke-share="${s.shared_with_user_id}">revoke</button></td></tr>`).join("")}
      </table>` : '<div class="empty">not shared with anyone</div>';
    $("share_list").querySelectorAll("button[data-revoke-share]").forEach(btn => {
      btn.onclick = async () => {
        await fetchJSON(`/security/api/assessments/${current.id}/shares/${btn.dataset.revokeShare}/revoke`,
          { method: "POST", headers: {"Content-Type":"application/json"}, body: "{}" });
        await refresh();
      };
    });
  };
  refresh();
  $("share_add").onclick = async () => {
    $("share_err").textContent = "";
    try {
      await fetchJSON(`/security/api/assessments/${current.id}/shares`, {
        method: "POST", headers: {"Content-Type":"application/json"},
        body: JSON.stringify({ user_id: $("share_user_id").value.trim(), role: $("share_role").value }),
      });
      $("share_user_id").value = "";
      await refresh();
    } catch (e) { $("share_err").textContent = e.message; }
  };
}

function wireInboundWebhooks() {
  const refresh = () => fetchJSON("/security/api/settings/inbound-webhook").then(j => {
    $("inhook_github_status").textContent = j.configured.github
      ? `configured — webhook URL: ${j.urls.github}` : "not configured";
    $("inhook_jira_status").textContent = j.configured.jira
      ? `configured — webhook URL: ${j.urls.jira}` : "not configured";
  });
  refresh();
  $("inhook_github_save").onclick = async () => {
    $("inhook_err").textContent = "";
    try {
      await fetchJSON("/security/api/settings/inbound-webhook", {
        method: "POST", headers: {"Content-Type":"application/json"},
        body: JSON.stringify({ provider: "github", secret: $("inhook_github_secret").value }),
      });
      $("inhook_github_secret").value = "";
      refresh();
    } catch (e) { $("inhook_err").textContent = e.message; }
  };
  $("inhook_jira_save").onclick = async () => {
    $("inhook_err").textContent = "";
    try {
      await fetchJSON("/security/api/settings/inbound-webhook", {
        method: "POST", headers: {"Content-Type":"application/json"},
        body: JSON.stringify({ provider: "jira", secret: $("inhook_jira_secret").value }),
      });
      $("inhook_jira_secret").value = "";
      refresh();
    } catch (e) { $("inhook_err").textContent = e.message; }
  };
}

function wireTicketingSettings() {
  const toggleFields = (provider) => {
    $("tix_github_fields").style.display = provider === "github" ? "block" : "none";
    $("tix_jira_fields").style.display = provider === "jira" ? "block" : "none";
    $("tix_servicenow_fields").style.display = provider === "servicenow" ? "block" : "none";
    $("tix_linear_fields").style.display = provider === "linear" ? "block" : "none";
  };
  fetchJSON("/security/api/settings/ticketing").then(j => {
    const c = j.config;
    $("tix_status").textContent = c.configured ? `${c.provider} configured` : "no ticket tracker configured";
    $("tix_provider").value = c.provider || "";
    $("tix_github_repo").value = c.github_repo || "";
    $("tix_jira_base_url").value = c.jira_base_url || "";
    $("tix_jira_project_key").value = c.jira_project_key || "";
    $("tix_jira_email").value = c.jira_email || "";
    $("tix_servicenow_instance").value = c.servicenow_instance || "";
    $("tix_servicenow_username").value = c.servicenow_username || "";
    $("tix_linear_team_id").value = c.linear_team_id || "";
    toggleFields(c.provider);
  });
  $("tix_provider").onchange = () => toggleFields($("tix_provider").value);
  $("tix_save").onclick = async () => {
    $("tix_err").textContent = "";
    try {
      const j = await fetchJSON("/security/api/settings/ticketing", {
        method: "POST", headers: {"Content-Type":"application/json"},
        body: JSON.stringify({
          provider: $("tix_provider").value,
          github_repo: $("tix_github_repo").value, github_token: $("tix_github_token").value,
          jira_base_url: $("tix_jira_base_url").value, jira_project_key: $("tix_jira_project_key").value,
          jira_email: $("tix_jira_email").value, jira_api_token: $("tix_jira_api_token").value,
          servicenow_instance: $("tix_servicenow_instance").value,
          servicenow_username: $("tix_servicenow_username").value,
          servicenow_password: $("tix_servicenow_password").value || undefined,
          linear_api_key: $("tix_linear_api_key").value || undefined,
          linear_team_id: $("tix_linear_team_id").value,
        }),
      });
      $("tix_status").textContent = j.config.configured ? `${j.config.provider} configured` : "no ticket tracker configured";
      $("tix_github_token").value = ""; $("tix_jira_api_token").value = ""; $("tix_servicenow_password").value = "";
      $("tix_linear_api_key").value = "";
    } catch (e) { $("tix_err").textContent = e.message; }
  };
}

function wireSiemExport() {
  fetchJSON("/security/api/settings/siem").then(j => {
    const c = j.config;
    $("siem_host").value = c.host || "";
    $("siem_port").value = c.port || 514;
    $("siem_protocol").value = c.protocol || "udp";
  });
  $("siem_save").onclick = async () => {
    $("siem_msg").textContent = "";
    try {
      await fetchJSON("/security/api/settings/siem", {
        method: "POST", headers: {"Content-Type":"application/json"},
        body: JSON.stringify({
          host: $("siem_host").value, port: parseInt($("siem_port").value, 10) || 514,
          protocol: $("siem_protocol").value,
        }),
      });
      $("siem_msg").textContent = "saved.";
    } catch (e) { $("siem_msg").textContent = e.message; }
  };
  $("siem_export_btn").onclick = () => {
    window.open(`/security/api/assessments/${current.id}/export/cef`, "_blank");
  };
  $("siem_send_btn").onclick = async () => {
    $("siem_msg").textContent = "";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/export/cef/send`, {method:"POST"});
      $("siem_msg").textContent = `sent ${j.sent} message(s).`;
    } catch (e) { $("siem_msg").textContent = e.message; }
  };
}

function wireDedup() {
  const renderCandidates = (candidates) => {
    if (!candidates.length) { $("dedup_list").innerHTML = '<div class="empty">no likely duplicates found</div>'; return; }
    $("dedup_list").innerHTML = `<table><tr><th>A</th><th>B</th><th>score</th><th>reason</th><th></th></tr>
      ${candidates.map(c => `<tr>
        <td>${c.title_a}</td><td>${c.title_b}</td><td>${c.score}</td><td>${c.reason}</td>
        <td><button class="btn2" data-confirm-dup="${c.finding_id_b}" data-of="${c.finding_id_a}">mark B as duplicate of A</button></td>
      </tr>`).join("")}</table>`;
    $("dedup_list").querySelectorAll("button[data-confirm-dup]").forEach(btn => {
      btn.onclick = async () => {
        await fetchJSON(`/security/api/findings/${btn.dataset.confirmDup}/duplicate`, {
          method: "POST", headers: {"Content-Type":"application/json"},
          body: JSON.stringify({ duplicate_of: btn.dataset.of }),
        });
        $("dedup_scan_btn").click();
      };
    });
  };
  $("dedup_scan_btn").onclick = async () => {
    $("dedup_list").innerHTML = '<div class="empty">scanning&hellip;</div>';
    const j = await fetchJSON(`/security/api/assessments/${current.id}/duplicates/candidates`);
    renderCandidates(j.candidates);
  };
}

function wireRegression() {
  const renderCandidates = (candidates) => {
    if (!candidates.length) { $("regression_list").innerHTML = '<div class="empty">no likely regressions found</div>'; return; }
    $("regression_list").innerHTML = `<table><tr><th>new finding</th><th>previously fixed finding</th><th>fixed on</th><th></th></tr>
      ${candidates.map(c => `<tr>
        <td>${c.new_title}</td><td>${c.old_title}</td><td>${new Date(c.old_remediated_at*1000).toLocaleDateString()}</td>
        <td><button class="btn2" data-confirm-regr="${c.new_finding_id}" data-of="${c.old_finding_id}">confirm regression</button></td>
      </tr>`).join("")}</table>`;
    $("regression_list").querySelectorAll("button[data-confirm-regr]").forEach(btn => {
      btn.onclick = async () => {
        await fetchJSON(`/security/api/findings/${btn.dataset.confirmRegr}/regression`, {
          method: "POST", headers: {"Content-Type":"application/json"},
          body: JSON.stringify({ regression_of: btn.dataset.of }),
        });
        $("regression_scan_btn").click();
      };
    });
  };
  $("regression_scan_btn").onclick = async () => {
    $("regression_list").innerHTML = '<div class="empty">scanning&hellip;</div>';
    const j = await fetchJSON(`/security/api/assessments/${current.id}/regressions/candidates`);
    renderCandidates(j.candidates);
  };
}

function wireWorkload() {
  $("workload_load_btn").onclick = async () => {
    $("workload_out").innerHTML = '<div class="empty">loading&hellip;</div>';
    const j = await fetchJSON(`/security/api/assessments/${current.id}/workload`);
    if (!j.workload.length) { $("workload_out").innerHTML = '<div class="empty">no open findings</div>'; return; }
    $("workload_out").innerHTML = `<table><tr><th>assignee</th><th>open findings</th></tr>
      ${j.workload.map(w => `<tr><td>${w.assignee || '<em>Unassigned</em>'}</td><td>${w.open_count}</td></tr>`).join("")}
      </table>`;
  };
}

let _mermaidLoadPromise = null;
function _ensureMermaidLoaded() {
  // (v21) Lazy-loaded from a CDN ONLY when the user actually opens the
  // attack path panel -- the one deliberate exception to this codebase's
  // otherwise-total "no external script dependency" posture (every other
  // dashboard script is inlined). If this fails to load (offline server,
  // CSP, blocked CDN), the diagram render is skipped and the text-based
  // stage/chain lists below -- built from the exact same graph data --
  // remain fully functional; nothing is lost by Mermaid being unavailable.
  if (_mermaidLoadPromise) return _mermaidLoadPromise;
  _mermaidLoadPromise = new Promise((resolve, reject) => {
    if (window.mermaid) { resolve(window.mermaid); return; }
    const script = document.createElement("script");
    script.src = "https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js";
    script.onload = () => { window.mermaid.initialize({ startOnLoad: false }); resolve(window.mermaid); };
    script.onerror = () => reject(new Error("could not load Mermaid from CDN"));
    document.head.appendChild(script);
  });
  return _mermaidLoadPromise;
}

function wireAttackPath() {
  const STAGE_LABELS = {
    recon: "Recon", exposure: "Exposure", vulnerability: "Vulnerability",
    credential_exposure: "Credential exposure", impact: "Impact",
  };
  $("attackpath_load_btn").onclick = async () => {
    $("attackpath_out").innerHTML = '<div class="empty">loading&hellip;</div>';
    const j = await fetchJSON(`/security/api/assessments/${current.id}/attack-path`);
    const g = j.graph;
    if (!g.nodes.length) { $("attackpath_out").innerHTML = '<div class="empty">no findings yet</div>'; return; }
    const byId = {};
    g.nodes.forEach(n => byId[n.id] = n);
    const stageOrder = ["recon", "exposure", "vulnerability", "credential_exposure", "impact"];
    const stageHtml = stageOrder.map(stage => {
      const inStage = g.nodes.filter(n => n.stage === stage);
      if (!inStage.length) return "";
      return `<div style="margin-top:8px"><b>${STAGE_LABELS[stage]}</b> (${inStage.length})<ul style="margin:4px 0 0 18px">
        ${inStage.map(n => `<li class="mono" style="font-size:12px">${n.severity} — ${n.title} <span class="sub2">(${n.affected_asset || 'no asset'})</span></li>`).join("")}
      </ul></div>`;
    }).join("");
    const edgesHtml = g.edges.length ? `<div style="margin-top:10px"><b>Chains (${g.edges.length})</b><ul style="margin:4px 0 0 18px">
      ${g.edges.map(e => `<li class="mono" style="font-size:12px">${(byId[e.from]||{}).title || e.from} &rarr; ${(byId[e.to]||{}).title || e.to}<div class="sub2">${e.reason}</div></li>`).join("")}
      </ul></div>` : '<div class="sub2" style="margin-top:10px">No adjacent-stage findings share an asset — no chains to show.</div>';
    $("attackpath_out").innerHTML = `<div class="banner">${g.note}</div>
      <div id="attackpath_diagram" style="margin:10px 0;min-height:20px"><span class="sub2">rendering diagram&hellip;</span></div>
      ${stageHtml}${edgesHtml}`;
    try {
      const mermaid = await _ensureMermaidLoaded();
      const { svg } = await mermaid.render("attackpath_svg_" + Date.now(), g.mermaid);
      $("attackpath_diagram").innerHTML = svg;
    } catch (e) {
      $("attackpath_diagram").innerHTML = `<span class="sub2">Diagram unavailable (${e.message}) — stage/chain lists below are unaffected.</span>`;
    }
  };
}

function wireMetrics() {
  $("metrics_load_btn").onclick = async () => {
    $("metrics_out").innerHTML = '<div class="empty">loading&hellip;</div>';
    const [mttr, compliance, burndown] = await Promise.all([
      fetchJSON(`/security/api/metrics/mttr?assessment_id=${current.id}`),
      fetchJSON(`/security/api/metrics/sla-compliance?assessment_id=${current.id}`),
      fetchJSON(`/security/api/metrics/burndown?assessment_id=${current.id}&months=6`),
    ]);
    const mttrRows = Object.entries(mttr.mttr_by_severity)
      .map(([sev, v]) => `<tr><td>${sev}</td><td>${v.mttr_days} days</td><td>${v.count}</td></tr>`).join("");
    const c = compliance.compliance;
    const burndownRows = burndown.burndown
      .map(r => `<tr><td>${r.month}</td><td>${r.opened}</td><td>${r.closed}</td></tr>`).join("");
    $("metrics_out").innerHTML = `
      <div class="sub2" style="font-weight:600">Findings by severity</div>
      <img src="/security/api/assessments/${current.id}/charts/severity.svg?t=${Date.now()}" alt="severity distribution chart" style="max-width:100%">
      <div class="sub2" style="font-weight:600">Mean time to remediate</div>
      <table><tr><th>severity</th><th>MTTR</th><th>n</th></tr>${mttrRows || '<tr><td colspan="3">no remediated findings yet</td></tr>'}</table>
      <div class="sub2" style="font-weight:600;margin-top:10px">SLA compliance</div>
      <div class="sub2">${c.compliance_pct === null ? "no findings with an SLA due date" :
        `${c.compliance_pct}% within SLA — resolved on time: ${c.resolved_on_time}, resolved late: ${c.resolved_late}, open within SLA: ${c.open_within_sla}, open overdue: ${c.open_overdue}`}</div>
      <div class="sub2" style="font-weight:600;margin-top:10px">Monthly burndown</div>
      <img src="/security/api/assessments/${current.id}/charts/burndown.svg?months=6&t=${Date.now()}" alt="burndown trend chart" style="max-width:100%">
      <table><tr><th>month</th><th>opened</th><th>closed</th></tr>${burndownRows}</table>
    `;
  };
}

function wireBuildGate() {
  $("gate_check_btn").onclick = async () => {
    const failOn = $("gate_fail_on").value;
    const maxOpen = $("gate_max_open").value;
    let url = `/security/api/assessments/${current.id}/build-gate?fail_on=${failOn}`;
    if (maxOpen) url += `&max_open=${maxOpen}`;
    $("gate_out").innerHTML = '<div class="empty">checking&hellip;</div>';
    const resp = await fetch(url);
    const j = await resp.json();
    const g = j.gate;
    const cls = g.pass ? "ok" : "crit";
    $("gate_out").innerHTML = `
      <div class="sub2" style="font-weight:600;color:var(--${cls})">${g.pass ? "PASS" : "FAIL"} (HTTP ${resp.status})</div>
      <div class="sub2">${g.reasons.length ? g.reasons.join("; ") : "no blocking findings"}</div>
      ${g.blocking_findings.length ? `<table><tr><th>title</th><th>severity</th><th>status</th></tr>${
        g.blocking_findings.map(f => `<tr><td>${f.title}</td><td>${f.severity}</td><td>${f.status}</td></tr>`).join("")
      }</table>` : ""}
    `;
  };
}

function wireDigest() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/digest");
    $("digest_enabled").checked = j.settings.enabled;
    $("digest_interval").value = j.settings.interval_days;
  })();
  $("digest_save").onclick = async () => {
    await fetchJSON("/security/api/settings/digest", {method: "POST", body: JSON.stringify({
      enabled: $("digest_enabled").checked, interval_days: parseInt($("digest_interval").value || "7", 10),
    })});
    $("digest_msg").textContent = "Saved.";
  };
  $("digest_send_now").onclick = async () => {
    $("digest_msg").textContent = "Sending...";
    const j = await fetchJSON("/security/api/digest/send", {method: "POST", body: JSON.stringify({assessment_id: current.id})});
    $("digest_msg").textContent = j.sent ? "Digest sent (check your configured webhook/email)." : "No webhook or email channel is configured — nothing was sent.";
  };
}

function renderDetail() {
  const pane = $("detailPane");
  const tabs = ["overview","scope","attack_surface","findings","approvals","audit","reports"];
  pane.innerHTML = `
    <div class="panel">
      <div class="sechead">${current.name} ${stateBadge(current.state)}</div>
      <div class="flowline">DRAFT &rarr; SCOPE_CONFIRMED &rarr; RECON_APPROVAL_REQUIRED &rarr; RECON_RUNNING &rarr; EVIDENCE_READY &rarr; REVIEW_REQUIRED &rarr; ACTIVE_TEST_APPROVAL_REQUIRED &rarr; VERIFICATION_IN_PROGRESS &rarr; REPORT_READY &rarr; REMEDIATION_RECORDED &rarr; RETEST_APPROVAL_REQUIRED &rarr; CLOSED</div>
      <div class="tabbar">${tabs.map(t => `<button class="tabbtn ${t===tab?'active':''}" data-tab="${t}">${t.replace('_',' ')}</button>`).join("")}</div>
      <div id="tabBody"></div>
    </div>`;
  pane.querySelectorAll(".tabbtn").forEach(b => b.onclick = () => { tab = b.dataset.tab; renderDetail(); });
  renderTab();
}

async function renderTab() {
  const body = $("tabBody");
  body.innerHTML = '<div class="empty">loading&hellip;</div>';
  if (tab === "overview") return renderOverview(body);
  if (tab === "scope") return renderScope(body);
  if (tab === "attack_surface") return renderAttackSurface(body);
  if (tab === "findings") return renderFindings(body);
  if (tab === "approvals") return renderApprovals(body);
  if (tab === "audit") return renderAudit(body);
  if (tab === "reports") return renderReports(body);
}

async function renderOverview(body) {
  const [findingsJ, approvalsJ, rateJ] = await Promise.all([
    fetchJSON(`/security/api/assessments/${current.id}/findings`),
    fetchJSON(`/security/api/assessments/${current.id}/approvals`),
    fetchJSON(`/security/api/assessments/${current.id}/ratelimit`),
  ]);
  const bySeverity = {};
  const byStatus = {};
  findingsJ.findings.forEach(f => { bySeverity[f.severity]=(bySeverity[f.severity]||0)+1; byStatus[f.status]=(byStatus[f.status]||0)+1; });
  const pending = approvalsJ.approvals.filter(a => a.status==="PENDING").length;
  body.innerHTML = `
    <div class="row">
      <div><div class="sub2">Findings</div><div style="font-size:22px">${findingsJ.findings.length}</div></div>
      <div><div class="sub2">Pending approvals</div><div style="font-size:22px">${pending}</div></div>
      <div><div class="sub2">Demo mode</div><div style="font-size:22px">${current.demo_mode ? "on" : "off"}</div></div>
      <div><div class="sub2">Rate-limit tokens</div><div style="font-size:22px">${rateJ.bucket.tokens} / ${rateJ.bucket.capacity}</div></div>
    </div>
    <div class="row">
      <div><div class="sub2">By severity</div>${Object.entries(bySeverity).map(([k,v])=>`${sevBadge(k)} ${v}`).join(" ") || '<span class="empty">none</span>'}</div>
      <div><div class="sub2">By status</div>${Object.entries(byStatus).map(([k,v])=>`${stateBadge(k)} ${v}`).join(" ") || '<span class="empty">none</span>'}</div>
    </div>
    <div class="sub2" style="margin-top:10px">Tool availability</div>
    <table><tr><th>tool</th><th>category</th><th>available</th></tr>
    ${toolDefaults.map(t=>`<tr><td>${t.id}</td><td>${t.category}</td><td>${t.available?'yes':'<span style="color:var(--crit)">no</span>'}</td></tr>`).join("")}
    </table>
    <div class="sechead" style="margin-top:12px"><span class="ai-label">AI narrative</span></div>
    <div class="mono" id="ov_ai_narrative">${current.ai_narrative || "(none yet)"}</div>
    <button class="btn2" id="ov_ai_narrative_btn">Generate AI narrative</button>
    <div id="ov_ai_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    <div class="sechead" style="margin-top:12px">Notifications</div>
    <div class="sub2" id="wh_status">loading...</div>
    <div class="row">
      <div><label>Webhook URL (Slack-compatible) <input id="wh_url" type="password" placeholder="https://hooks.slack.com/services/..." style="width:280px"></label></div>
    </div>
    <button class="btn2" id="wh_save">Save</button>
    <button class="btn2" id="wh_clear">Clear</button>
    <div id="wh_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    <label style="margin-top:8px"><input type="checkbox" id="notif_state_change" style="width:auto;display:inline-block;margin-right:6px">Notify on every assessment state change (not just CRITICAL findings)</label>
    <label><input type="checkbox" id="notif_weekly_digest" style="width:auto;display:inline-block;margin-right:6px">Send a weekly digest</label>
    <label><input type="checkbox" id="notif_retest_due" style="width:auto;display:inline-block;margin-right:6px">Notify when a REMEDIATED finding's retest is due</label>
    <div class="row" style="margin-top:6px">
      <button class="btn2" id="notif_save_prefs">Save notification preferences</button>
      <button class="btn2" id="notif_send_digest_now">Send weekly digest now (if due)</button>
    </div>
    <div id="notif_msg" class="sub2" style="margin-top:6px"></div>
    <div class="sechead" style="margin-top:12px">Webhook signing (HMAC)</div>
    <div class="banner" style="margin-bottom:8px">If set, every outbound webhook (critical finding, state change, weekly
      digest, retest reminder) is signed with HMAC-SHA256 in an <span class="mono">X-Security-Lab-Signature</span>
      header so your receiver can verify it really came from here. The secret is shown once — copy it into your
      receiver's verification config immediately.</div>
    <div class="sub2" id="sig_status">loading...</div>
    <div class="row" style="margin-top:6px">
      <button class="btn2" id="sig_generate">Generate new secret</button>
      <button class="btn2" id="sig_revoke">Revoke signing</button>
    </div>
    <div id="sig_secret" style="margin-top:6px"></div>
    <div class="sechead" style="margin-top:12px">Email notification channel</div>
    <div class="banner" style="margin-bottom:8px">An additional channel alongside the webhook — either, both, or
      neither can be active. Uses the same four triggers (CRITICAL finding, state change, weekly digest, retest
      due) as the webhook.</div>
    <label><input type="checkbox" id="email_enabled" style="width:auto;display:inline-block;margin-right:6px">Enabled</label>
    <div class="row">
      <div><label>SMTP host <input id="email_host" placeholder="smtp.example.com"></label></div>
      <div><label>Port <input id="email_port" type="number" value="587" style="width:80px"></label></div>
      <div><label><input type="checkbox" id="email_tls" checked style="width:auto;display:inline-block;margin-right:6px">Use STARTTLS</label></div>
    </div>
    <div class="row">
      <div><label>Username <input id="email_username"></label></div>
      <div><label>Password <input id="email_password" type="password" placeholder="leave blank to keep current"></label></div>
    </div>
    <div class="row">
      <div><label>From <input id="email_from" placeholder="security-lab@yourorg.com"></label></div>
      <div><label>To <input id="email_to" placeholder="you@yourorg.com"></label></div>
    </div>
    <button class="btn2" id="email_save">Save email settings</button>
    <div id="email_msg" class="sub2" style="margin-top:6px"></div>
    <div class="sechead" style="margin-top:12px">PDF report branding</div>
    <div class="row">
      <div><label>Accent color <input id="theme_accent" type="color" value="#2563eb" style="width:60px;padding:2px"></label></div>
      <div><label>Organization name <input id="theme_org" placeholder="e.g. Acme Security Team" style="width:220px"></label></div>
    </div>
    <button class="btn2" id="theme_save">Save PDF branding</button>
    <div id="theme_msg" class="sub2" style="margin-top:6px"></div>
    <div class="sechead" style="margin-top:12px">Sharing</div>
    <div class="sub2">Grant another account read-only ("viewer") or read+review ("reviewer") access to THIS assessment only.</div>
    <div class="row" style="margin-top:6px">
      <div><label>User ID <input id="share_user_id" placeholder="teammate's user id"></label></div>
      <div><label>Role <select id="share_role"><option value="viewer">viewer</option><option value="reviewer">reviewer</option></select></label></div>
    </div>
    <button class="btn2" id="share_add">Share</button>
    <div id="share_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    <div id="share_list" style="margin-top:8px"></div>
    <div class="sechead" style="margin-top:12px">Ticket tracker</div>
    <div class="sub2" id="tix_status">loading...</div>
    <div class="row">
      <div><label>Provider <select id="tix_provider">
        <option value="">(disabled)</option>
        <option value="github">GitHub Issues</option>
        <option value="jira">Jira</option>
        <option value="servicenow">ServiceNow</option>
        <option value="linear">Linear (v29)</option>
      </select></label></div>
    </div>
    <div id="tix_github_fields" style="display:none">
      <div class="row">
        <div><label>Repo (owner/repo) <input id="tix_github_repo" placeholder="octocat/hello-world"></label></div>
        <div><label>Token <input id="tix_github_token" type="password" placeholder="ghp_..."></label></div>
      </div>
    </div>
    <div id="tix_jira_fields" style="display:none">
      <div class="row">
        <div><label>Base URL <input id="tix_jira_base_url" placeholder="https://yourorg.atlassian.net"></label></div>
        <div><label>Project key <input id="tix_jira_project_key" placeholder="SEC"></label></div>
      </div>
      <div class="row">
        <div><label>Email <input id="tix_jira_email" placeholder="you@example.com"></label></div>
        <div><label>API token <input id="tix_jira_api_token" type="password"></label></div>
      </div>
    </div>
    <div id="tix_servicenow_fields" style="display:none">
      <div class="row">
        <div><label>Instance (subdomain only) <input id="tix_servicenow_instance" placeholder="acme"></label></div>
        <div><label>Username <input id="tix_servicenow_username"></label></div>
        <div><label>Password <input id="tix_servicenow_password" type="password" placeholder="leave blank to keep current"></label></div>
      </div>
    </div>
    <div id="tix_linear_fields" style="display:none">
      <div class="row">
        <div><label>API key <input id="tix_linear_api_key" type="password"></label></div>
        <div><label>Team ID <input id="tix_linear_team_id" placeholder="the Linear team's UUID"></label></div>
      </div>
    </div>
    <button class="btn2" id="tix_save">Save ticket tracker settings</button>
    <div id="tix_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    <div class="sechead" style="margin-top:12px">Inbound ticket webhooks (v18)</div>
    <div class="banner" style="margin-bottom:8px">Real-time push instead of waiting for "Refresh status" —
      point GitHub's/Jira's own webhook feature at the URL shown after saving a secret below.
      <strong>Read SECURITY_MODEL.md's honest caveat</strong> about whether this deployment's host app
      actually lets an unauthenticated webhook POST reach these routes before relying on this.</div>
    <div class="row">
      <div><label>GitHub webhook secret <input id="inhook_github_secret" type="password" placeholder="leave blank to keep current"></label></div>
      <button class="btn2" id="inhook_github_save">Save GitHub secret</button>
      <span id="inhook_github_status" class="sub2"></span>
    </div>
    <div class="row" style="margin-top:6px">
      <div><label>Jira shared token <input id="inhook_jira_secret" type="password" placeholder="leave blank to keep current"></label></div>
      <button class="btn2" id="inhook_jira_save">Save Jira token</button>
      <span id="inhook_jira_status" class="sub2"></span>
    </div>
    <div id="inhook_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    <div class="sechead" style="margin-top:12px">SIEM export (v13)</div>
    <div class="banner" style="margin-bottom:8px">Export this assessment's findings as CEF (Common Event Format)
      lines, downloadable directly or pushed as Syslog messages to a collector you configure below (Splunk,
      Elastic, QRadar, and most other SIEM products accept CEF-over-Syslog input).</div>
    <div class="row">
      <div><label>Collector host <input id="siem_host" placeholder="collector.example.com"></label></div>
      <div><label>Port <input id="siem_port" type="number" value="514" style="width:80px"></label></div>
      <div><label>Protocol <select id="siem_protocol"><option value="udp">UDP</option><option value="tcp">TCP</option></select></label></div>
    </div>
    <div class="row" style="margin-top:6px">
      <button class="btn2" id="siem_save">Save SIEM settings</button>
      <button class="btn2" id="siem_export_btn">Download CEF export</button>
      <button class="btn2" id="siem_send_btn">Send to SIEM now</button>
    </div>
    <div id="siem_msg" class="sub2" style="margin-top:6px"></div>
    <div class="sechead" style="margin-top:12px">Duplicate findings (v13)</div>
    <div class="sub2">Likely-duplicate finding pairs within this assessment — a best-effort suggestion (same CVE
      ID, or a similar title on the same asset/endpoint); confirming or rejecting is always a human decision.</div>
    <button class="btn2" id="dedup_scan_btn" style="margin-top:6px">Scan for duplicates</button>
    <div id="dedup_list" style="margin-top:8px"></div>
    <div class="sechead" style="margin-top:12px">Regression detection (v16)</div>
    <div class="sub2">Findings that reappeared after a matching (category/asset/endpoint) finding had already been
      REMEDIATED or RETESTED — a best-effort suggestion; confirming is always a human decision.</div>
    <button class="btn2" id="regression_scan_btn" style="margin-top:6px">Scan for regressions</button>
    <div id="regression_list" style="margin-top:8px"></div>
    <div class="sechead" style="margin-top:12px">Attack path / kill-chain graph (v20)</div>
    <div class="sub2">Deterministic, no-network, no-AI grouping of this assessment's findings into five stages
      (recon &rarr; exposure &rarr; vulnerability &rarr; credential exposure &rarr; impact), with an edge drawn
      between adjacent-stage findings that share the same affected asset. A prioritization aid, not a confirmed
      attack chain — a human still has to judge whether a given pair is actually chainable.</div>
    <button class="btn2" id="attackpath_load_btn" style="margin-top:6px">Load attack path graph</button>
    <div id="attackpath_out" style="margin-top:8px"></div>
    <div class="sechead" style="margin-top:12px">Workload by assignee (v18)</div>
    <div class="sub2">Open-finding counts per assignee — set an assignee from a finding's detail view.</div>
    <button class="btn2" id="workload_load_btn" style="margin-top:6px">Load workload (this assessment)</button>
    <div id="workload_out" style="margin-top:8px"></div>
    <div class="sechead" style="margin-top:12px">MTTR / SLA compliance metrics (v13)</div>
    <button class="btn2" id="metrics_load_btn">Load metrics</button>
    <div id="metrics_out" style="margin-top:8px"></div>
    <div class="sechead" style="margin-top:12px">CI/CD build gate (v15)</div>
    <div class="sub2">Read-only pass/fail check a CI/CD pipeline can call directly:
      <code>GET /security/api/assessments/${current.id}/build-gate?fail_on=CRITICAL</code> — returns HTTP 200 on
      pass, 412 on fail.</div>
    <div class="row" style="margin-top:6px">
      <div><label>Fail on severity &ge; <select id="gate_fail_on">
        <option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option><option>PROVISIONAL</option>
      </select></label></div>
      <div><label>Max open (optional) <input id="gate_max_open" type="number" style="width:90px" placeholder="none"></label></div>
      <button class="btn2" id="gate_check_btn">Check now</button>
    </div>
    <div id="gate_out" style="margin-top:8px"></div>
    <div class="sechead" style="margin-top:12px">Scheduled executive digest (v15)</div>
    <div class="sub2">A periodic summary (severity mix, MTTR, SLA compliance) sent over the already-configured
      webhook/email channels — nothing self-triggers this; point cron or a Cowork scheduled task at
      <code>POST /security/api/digest/send-if-due</code> for a recurring cadence, or use "Send now" below any time.</div>
    <div class="row" style="margin-top:6px">
      <label><input type="checkbox" id="digest_enabled"> Enabled (for the recurring send-if-due cadence)</label>
      <div><label>Interval (days) <input id="digest_interval" type="number" value="7" style="width:70px"></label></div>
    </div>
    <div class="row" style="margin-top:6px">
      <button class="btn2" id="digest_save">Save digest settings</button>
      <button class="btn2" id="digest_send_now">Send digest now</button>
    </div>
    <div id="digest_msg" class="sub2" style="margin-top:6px"></div>
    <div style="margin-top:12px">${renderStateActions()}</div>
  `;
  wireStateActions();
  wireWebhookSettings();
  wireNotificationPreferences();
  wireWebhookSigning();
  wireEmailSettings();
  wireReportTheme();
  wireSharing();
  wireTicketingSettings();
  wireInboundWebhooks();
  wireSiemExport();
  wireDedup();
  wireRegression();
  wireWorkload();
  wireAttackPath();
  wireMetrics();
  wireBuildGate();
  wireDigest();
  $("ov_ai_narrative_btn").onclick = async () => {
    $("ov_ai_err").textContent = "";
    $("ov_ai_narrative_btn").disabled = true;
    $("ov_ai_narrative_btn").textContent = "Asking AI...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/ai/narrative`, {method:"POST"});
      current = j.assessment;
      renderTab();
    } catch (e) {
      $("ov_ai_err").textContent = e.message;
      $("ov_ai_narrative_btn").disabled = false;
      $("ov_ai_narrative_btn").textContent = "Generate AI narrative";
    }
  };
}

function renderStateActions() {
  const s = current.state;
  const next = {
    DRAFT: "confirm scope in the Scope tab",
    SCOPE_CONFIRMED: `<button class="btn2" id="toReconApproval">Request recon approval &rarr;</button>`,
    RECON_APPROVAL_REQUIRED: `<button class="btn2" id="toReconRunning">Move to RECON_RUNNING (after approving recon actions) &rarr;</button>`,
    RECON_RUNNING: `<button class="btn2" id="toEvidenceReady">Mark evidence ready &rarr;</button>`,
    EVIDENCE_READY: `<button class="btn2" id="toReview">Move to review &rarr;</button>`,
    REVIEW_REQUIRED: `<button class="btn2" id="toActiveApproval">Request active-test approval &rarr;</button> <button class="btn2" id="toReport">Skip to report &rarr;</button>`,
    ACTIVE_TEST_APPROVAL_REQUIRED: `<button class="btn2" id="toVerification">Move to VERIFICATION_IN_PROGRESS &rarr;</button>`,
    VERIFICATION_IN_PROGRESS: `<button class="btn2" id="toReport">Generate report &rarr;</button>`,
    REPORT_READY: `<button class="btn2" id="toRemediation">Record remediation &rarr;</button>`,
    REMEDIATION_RECORDED: `<button class="btn2" id="toRetestApproval">Request retest approval &rarr;</button>`,
    RETEST_APPROVAL_REQUIRED: `<button class="btn2" id="toClosed">Close assessment &rarr;</button>`,
    CLOSED: "closed",
  };
  return next[s] || "";
}

function wireStateActions() {
  const map = {
    toReconApproval: "RECON_APPROVAL_REQUIRED", toReconRunning: "RECON_RUNNING",
    toEvidenceReady: "EVIDENCE_READY", toReview: "REVIEW_REQUIRED",
    toActiveApproval: "ACTIVE_TEST_APPROVAL_REQUIRED", toVerification: "VERIFICATION_IN_PROGRESS",
    toReport: "REPORT_READY", toRemediation: "REMEDIATION_RECORDED",
    toRetestApproval: "RETEST_APPROVAL_REQUIRED", toClosed: "CLOSED",
  };
  Object.entries(map).forEach(([id, to_state]) => {
    const el = $(id);
    if (!el) return;
    el.onclick = async () => {
      try {
        const j = await fetchJSON(`/security/api/assessments/${current.id}/transition`, {
          method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({to_state}),
        });
        current = j.assessment;
        renderDetail();
      } catch (e) { alert(e.message); }
    };
  });
}

function renderScope(body) {
  const confirmed = current.state !== "DRAFT";
  const s = confirmed ? current.scope_snapshot : (current.scope || {});
  if (confirmed) {
    body.innerHTML = `
      <div class="sub2">Scope is immutable once confirmed.</div>
      <table>
        <tr><th>target_host</th><td>${s.target_host||""}</td></tr>
        <tr><th>resolved_ips</th><td>${(s.resolved_ips||[]).join(", ")}</td></tr>
        <tr><th>allowed_ports</th><td>${(s.allowed_ports||[]).join(", ")}</td></tr>
        <tr><th>allowed_protocols</th><td>${(s.allowed_protocols||[]).join(", ")}</td></tr>
        <tr><th>allowed_paths</th><td>${(s.allowed_paths||[]).join(", ")}</td></tr>
        <tr><th>excluded_targets</th><td>${(s.excluded_targets||[]).join(", ")}</td></tr>
        <tr><th>max_request_rate_per_min</th><td>${s.max_request_rate_per_min}</td></tr>
        <tr><th>mode</th><td>${s.mode}</td></tr>
        <tr><th>window</th><td>${s.start_time ? new Date(s.start_time*1000).toLocaleString():""} &rarr; ${s.end_time ? new Date(s.end_time*1000).toLocaleString():""}</td></tr>
        <tr><th>scope_note</th><td>${s.scope_note||""}</td></tr>
      </table>`;
    return;
  }
  body.innerHTML = `
    <div class="sub2">All fields required before scope can be confirmed and the assessment can proceed.</div>
    <div class="row"><div><label>Target hostname/IP <input id="s_host" value="${s.target_host||''}"></label></div>
    <div><label>Mode <select id="s_mode"><option value="passive" ${s.mode==='passive'?'selected':''}>passive</option><option value="active_approved" ${s.mode==='active_approved'?'selected':''}>active_approved</option></select></label></div></div>
    <div class="row"><div><label>Allowed ports (comma-sep) <input id="s_ports" value="${(s.allowed_ports||[]).join(',')}"></label></div>
    <div><label>Allowed protocols <input id="s_protocols" value="${(s.allowed_protocols||['http','https']).join(',')}"></label></div></div>
    <div class="row"><div><label>Allowed paths (comma-sep) <input id="s_paths" value="${(s.allowed_paths||[]).join(',')}"></label></div>
    <div><label>Excluded targets (comma-sep) <input id="s_excl" value="${(s.excluded_targets||[]).join(',')}"></label></div></div>
    <div class="row"><div><label>Max requests/min <input id="s_rate" type="number" value="${s.max_request_rate_per_min||30}"></label></div>
    <div><label>Allow private IPs <select id="s_privip"><option value="false">no</option><option value="true">yes (lab/local target)</option></select></label></div></div>
    <div class="row"><div><label>Start time <input id="s_start" type="datetime-local"></label></div>
    <div><label>End time <input id="s_end" type="datetime-local"></label></div></div>
    <label>Scope note (written authorization statement) <textarea id="s_note" rows="3"></textarea></label>
    <label><input type="checkbox" id="s_owner" style="width:auto;display:inline-block;margin-right:6px">I confirm I own this target or have explicit written authorization to test it.</label>
    <label><input type="checkbox" id="s_confirm" style="width:auto;display:inline-block;margin-right:6px">I confirm this scope is correct and I authorize the assessment to begin.</label>
    <button class="btn" id="confirmScopeBtn">Confirm scope</button>
    <div id="scopeErr" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
  `;
  $("confirmScopeBtn").onclick = async () => {
    const scope = {
      target_host: $("s_host").value.trim(),
      mode: $("s_mode").value,
      allowed_ports: $("s_ports").value.split(",").map(s=>s.trim()).filter(Boolean).map(Number),
      allowed_protocols: $("s_protocols").value.split(",").map(s=>s.trim()).filter(Boolean),
      allowed_paths: $("s_paths").value.split(",").map(s=>s.trim()).filter(Boolean),
      excluded_targets: $("s_excl").value.split(",").map(s=>s.trim()).filter(Boolean),
      max_request_rate_per_min: Number($("s_rate").value)||30,
      allow_private_ips: $("s_privip").value === "true",
      start_time: $("s_start").value ? new Date($("s_start").value).getTime()/1000 : Math.floor(Date.now()/1000),
      end_time: $("s_end").value ? new Date($("s_end").value).getTime()/1000 : Math.floor(Date.now()/1000)+86400,
      scope_note: $("s_note").value.trim(),
      ownership_confirmation: $("s_owner").checked,
      user_confirmed: $("s_confirm").checked,
    };
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/confirm-scope`, {
        method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify(scope),
      });
      current = j.assessment;
      renderDetail();
    } catch (e) { $("scopeErr").textContent = e.message; }
  };
}

async function renderAttackSurface(body) {
  const j = await fetchJSON(`/security/api/assessments/${current.id}/attack-surface`);
  const surfaceHtml = j.attack_surface.length ? `
    <div class="sub2">target_host=${j.target_host||""} · resolved_ips=${(j.resolved_ips||[]).join(", ")} · allowed_ports=${(j.allowed_ports||[]).join(", ")}</div>
    <table><tr><th>asset</th><th>endpoints</th><th>categories</th><th>evidence</th></tr>
    ${j.attack_surface.map(a=>`<tr><td>${a.asset}</td><td>${a.endpoints.join(", ")}</td><td>${a.categories.join(", ")}</td><td>${a.evidence_count}</td></tr>`).join("")}
    </table>` : '<div class="empty">no evidence yet</div>';
  body.innerHTML = `
    ${surfaceHtml}
    <div class="sechead" style="margin-top:16px">Attack surface drift (v23)</div>
    <div class="banner" style="margin-bottom:8px">Save the surface above as a baseline, then check later for
      new/disappeared assets or endpoints compared to it. Drift found by "Check now" is recorded as a finding
      and becomes the new baseline. If the v20 internal scheduler is enabled, this is also checked automatically.</div>
    <button class="btn2" id="asd_save_baseline">Save current as baseline</button>
    <button class="btn2" id="asd_check_now">Check now</button>
    <div id="asd_out" class="mono" style="margin-top:8px"></div>
  `;
  $("asd_save_baseline").onclick = async () => {
    const bj = await fetchJSON(`/security/api/assessments/${current.id}/attack-surface/baseline`, {method: "POST", body: "{}"});
    $("asd_out").textContent = `Baseline saved (${Object.keys(bj.baseline).length} asset(s)).`;
  };
  $("asd_check_now").onclick = async () => {
    $("asd_out").textContent = "Checking...";
    const cj = await fetchJSON(`/security/api/assessments/${current.id}/attack-surface/drift/check`, {method: "POST", body: "{}"});
    $("asd_out").textContent = cj.drift_detected
      ? `Drift detected — finding created: ${cj.finding.title}`
      : "No drift detected (or no baseline existed yet — one was just established).";
  };
}

async function renderFindings(body) {
  const j = await fetchJSON(`/security/api/assessments/${current.id}/findings`);
  const runBox = `
    <div class="panel" style="padding:10px;margin-bottom:10px">
      <div class="sechead" style="font-size:13px">Run a tool (recon / verification)</div>
      <div class="row">
        <div><label>Tool <select id="rt_tool">${toolDefaults.filter(t=>t.category!=='evidence_import').map(t=>`<option value="${t.id}">${t.id}</option>`).join("")}</select></label></div>
        <div><label>Target <input id="rt_target" value="${(current.scope_snapshot||{}).target_host||''}"></label></div>
        <div><label>Port <input id="rt_port" value="443"></label></div>
        <div><label>Expires in (minutes, blank = never) <input id="rt_expires_min" placeholder="e.g. 60" style="width:100px"></label></div>
      </div>
      <button class="btn2" id="rt_declare">Declare action &rarr; request approval</button>
      <div id="rt_result" class="mono" style="margin-top:8px"></div>
    </div>
    <div class="panel" style="padding:10px;margin-bottom:10px">
      <div class="sechead" style="font-size:13px">Import evidence (ZAP / Burp / Nuclei report)</div>
      <div class="row">
        <div><label>Importer <select id="im_tool"><option value="zap_importer">zap_importer</option><option value="burp_importer">burp_importer</option><option value="nuclei_importer">nuclei_importer</option><option value="nessus_importer">nessus_importer</option><option value="qualys_importer">qualys_importer</option><option value="sbom_importer">sbom_importer</option><option value="secrets_scan">secrets_scan</option><option value="k8s_importer">k8s_importer</option><option value="license_scan">license_scan</option><option value="iac_scan">iac_scan (v20)</option><option value="container_scan">container_scan (v20)</option><option value="mobile_scan">mobile_scan (v21)</option><option value="pcap_import">pcap_import (v22)</option><option value="mobile_secrets">mobile_secrets (v40)</option></select></label></div>
        <div><label>Format <select id="im_format"><option value="xml">xml</option><option value="json">json</option><option value="csv">csv</option><option value="cyclonedx">cyclonedx</option><option value="terraform-plan-json">terraform-plan-json</option><option value="cloudformation">cloudformation</option><option value="trivy">trivy</option><option value="grype">grype</option><option value="mobsf">mobsf</option></select></label></div>
        <div><label>File <input type="file" id="im_file"></label></div>
      </div>
      <button class="btn2" id="im_run">Import</button>
      <div id="im_result" class="mono" style="margin-top:8px"></div>
    </div>
  `;
  if (!j.findings.length) { body.innerHTML = runBox + '<div class="empty">no findings yet</div>'; wireRunBox(); return; }

  const allFindings = j.findings;
  const distinct = (key) => [...new Set(allFindings.map(f => f[key]))].sort();
  const opt = (v) => `<option value="${v}">${v}</option>`;
  const filterBar = `
    <div class="row" style="margin-bottom:8px">
      <div><label>Search <input id="f_search" placeholder="title / asset / endpoint"></label></div>
      <div><label>Severity <select id="f_severity"><option value="">all</option>${distinct("severity").map(opt).join("")}</select></label></div>
      <div><label>Status <select id="f_status"><option value="">all</option>${distinct("status").map(opt).join("")}</select></label></div>
      <div><label>Category <select id="f_category"><option value="">all</option>${distinct("category").map(opt).join("")}</select></label></div>
    </div>
    <div class="sub2" id="f_count" style="margin-bottom:6px"></div>
  `;
  const bulkBar = `
    <div class="panel" style="padding:10px;margin:8px 0">
      <div class="sechead" style="font-size:13px">Bulk actions (v11) — applies to checked findings</div>
      <div class="row">
        <div><label>Set status to <select id="bulk_status"><option value="">(choose)</option>
          <option>OBSERVED</option><option>SUSPECTED</option><option>VERIFIED</option>
          <option>FALSE_POSITIVE</option><option>REMEDIATED</option><option>RETESTED</option></select></label>
          <button class="btn2" id="bulk_apply_status">Apply status</button></div>
        <div><label>Add tags <input id="bulk_tags" placeholder="comma-separated"></label>
          <button class="btn2" id="bulk_apply_tags">Apply tags</button></div>
        <div><button class="btn2" id="bulk_create_tickets">Create tickets for checked</button></div>
      </div>
      <div id="bulk_out" class="mono" style="margin-top:6px"></div>
    </div>
  `;
  body.innerHTML = runBox + filterBar + bulkBar + `
    <table><tr><th><input type="checkbox" id="f_check_all"></th><th>title</th><th>severity</th><th>status</th><th>asset</th><th>category</th><th>evidence</th><th></th></tr>
    <tbody id="findingsBody"></tbody>
    </table>`;
  wireRunBox();

  const getChecked = () => [...body.querySelectorAll('input[data-check]:checked')].map(el => el.dataset.check);

  const renderRows = () => {
    const search = ($("f_search").value || "").trim().toLowerCase();
    const sevFilter = $("f_severity").value;
    const statusFilter = $("f_status").value;
    const catFilter = $("f_category").value;
    const filtered = allFindings.filter(f => {
      if (sevFilter && f.severity !== sevFilter) return false;
      if (statusFilter && f.status !== statusFilter) return false;
      if (catFilter && f.category !== catFilter) return false;
      if (search) {
        const hay = `${f.title} ${f.affected_asset} ${f.endpoint}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });
    $("f_count").textContent = `${filtered.length} of ${allFindings.length} findings`;
    $("findingsBody").innerHTML = filtered.map(f=>`<tr>
      <td><input type="checkbox" data-check="${f.id}"></td>
      <td>${f.title}</td><td>${sevBadge(f.severity)}${f.severity_is_provisional?' <span class="ai-label">provisional</span>':''}</td>
      <td>${stateBadge(f.status)}</td><td>${f.affected_asset}</td><td>${f.category}</td><td>${f.evidence_ids.length}</td>
      <td><button class="btn2" data-fid="${f.id}">Review</button></td>
    </tr>`).join("") || `<tr><td colspan="8"><span class="empty">no findings match this filter</span></td></tr>`;
    body.querySelectorAll("button[data-fid]").forEach(b => b.onclick = () => renderFindingDetail(b.dataset.fid));
  };
  ["f_search","f_severity","f_status","f_category"].forEach(id => {
    $(id).addEventListener(id === "f_search" ? "input" : "change", renderRows);
  });
  $("f_check_all").onchange = (e) => {
    body.querySelectorAll('input[data-check]').forEach(el => el.checked = e.target.checked);
  };
  $("bulk_apply_status").onclick = async () => {
    const finding_ids = getChecked();
    const status = $("bulk_status").value;
    if (!finding_ids.length || !status) { $("bulk_out").textContent = "check at least one finding and pick a status."; return; }
    const j2 = await fetchJSON("/security/api/findings/bulk/status", {
      method: "POST", headers: {"Content-Type":"application/json"},
      body: JSON.stringify({ finding_ids, status, actor: "human" }),
    });
    $("bulk_out").textContent = JSON.stringify(j2.results);
    renderFindings(body);
  };
  $("bulk_apply_tags").onclick = async () => {
    const finding_ids = getChecked();
    const tags = $("bulk_tags").value.split(",").map(t=>t.trim()).filter(Boolean);
    if (!finding_ids.length || !tags.length) { $("bulk_out").textContent = "check at least one finding and enter tags."; return; }
    const j2 = await fetchJSON("/security/api/findings/bulk/tags", {
      method: "POST", headers: {"Content-Type":"application/json"},
      body: JSON.stringify({ finding_ids, tags }),
    });
    $("bulk_out").textContent = JSON.stringify(j2.results);
  };
  $("bulk_create_tickets").onclick = async () => {
    const finding_ids = getChecked();
    if (!finding_ids.length) { $("bulk_out").textContent = "check at least one finding."; return; }
    const j2 = await fetchJSON("/security/api/findings/bulk/tickets", {
      method: "POST", headers: {"Content-Type":"application/json"},
      body: JSON.stringify({ finding_ids }),
    });
    $("bulk_out").textContent = JSON.stringify(j2.results);
  };
  renderRows();
}

function wireRunBox() {
  $("rt_declare").onclick = async () => {
    const tool_name = $("rt_tool").value;
    const target = $("rt_target").value.trim();
    const params = {port: Number($("rt_port").value)||443, protocol: "https", timeout_s: 10};
    try {
      const act = await fetchJSON(`/security/api/assessments/${current.id}/actions`, {
        method:"POST", headers:{"Content-Type":"application/json"},
        body: JSON.stringify({tool_name, target, params}),
      });
      const expiresMin = Number($("rt_expires_min").value);
      const apr = await fetchJSON(`/security/api/assessments/${current.id}/approvals`, {
        method:"POST", headers:{"Content-Type":"application/json"},
        body: JSON.stringify({action_id: act.action.id, risk_level:"low",
          purpose:`Run ${tool_name} against ${target}`,
          expected_traffic:"A small number of read-only requests.",
          data_to_store:"Response headers / cert metadata / open-port list as evidence.",
          expires_in_s: expiresMin > 0 ? expiresMin * 60 : undefined}),
      });
      $("rt_result").textContent = `Approval ${apr.approval.id} created (PENDING). Approve it in the Approvals tab, then come back here to run action ${act.action.id}.`;
      window._lastAction = act.action.id;
    } catch (e) { $("rt_result").textContent = "Error: " + e.message; }
  };
  $("im_tool").onchange = () => {
    // Sensible per-importer default -- Qualys is most commonly exported
    // as CSV, SBOM is always CycloneDX JSON, everything else here as
    // XML; the user can still override.
    const tool = $("im_tool").value;
    $("im_format").value = tool === "qualys_importer" ? "csv" : (tool === "sbom_importer" || tool === "license_scan") ? "cyclonedx" : tool === "k8s_importer" ? "kube-bench" : tool === "iac_scan" ? "terraform-plan-json" : tool === "container_scan" ? "trivy" : tool === "mobile_scan" ? "mobsf" : tool === "pcap_import" ? "pcap" : tool === "mobile_secrets" ? "auto" : "xml";
  };
  $("im_run").onclick = async () => {
    const file = $("im_file").files[0];
    if (!file) { $("im_result").textContent = "choose a file first"; return; }
    const fd = new FormData();
    fd.append("file", file);
    fd.append("tool_name", $("im_tool").value);
    fd.append("format", $("im_format").value);
    try {
      const r = await fetch(`/security/api/assessments/${current.id}/evidence/import`, {
        method:"POST", body: fd, headers: {"X-CSRF-Token": csrfToken},
      });
      const j = await r.json();
      if (!j.ok) throw new Error(j.error);
      $("im_result").textContent = `Imported. ${j.findings.length} finding(s) created.`;
      renderTab();
    } catch (e) { $("im_result").textContent = "Error: " + e.message; }
  };
}

function cvssSelect(field, label, options) {
  return `<div><label>${label} <select id="cvss_${field}"><option value="">--</option>${options.map(o=>`<option value="${o}">${o}</option>`).join("")}</select></label></div>`;
}

async function renderFindingDetail(fid) {
  const j = await fetchJSON(`/security/api/findings/${fid}`);
  const f = j.finding;
  const body = $("tabBody");
  const legalNext = {
    OBSERVED: ["SUSPECTED","VERIFIED","FALSE_POSITIVE"], SUSPECTED: ["VERIFIED","FALSE_POSITIVE","OBSERVED"],
    VERIFIED: ["REMEDIATED","FALSE_POSITIVE"], FALSE_POSITIVE: ["SUSPECTED"],
    REMEDIATED: ["RETESTED"], RETESTED: ["VERIFIED","REMEDIATED"],
  }[f.status] || [];
  body.innerHTML = `
    <button class="btn2" id="backToFindings">&larr; back</button>
    <h3>${f.title} ${sevBadge(f.severity)} ${stateBadge(f.status)}</h3>
    <div class="sub2">asset=${f.affected_asset} · endpoint=${f.endpoint} · tool=${f.generated_by_tool}</div>
    <div class="sechead" style="margin-top:10px">Tags</div>
    <div class="sub2">${(f.tags&&f.tags.length) ? f.tags.map(t=>`<span class="badge">${t}</span>`).join(" ") : '<span class="empty">none</span>'}</div>
    <div class="row" style="margin-top:6px">
      <input id="fd_tags_input" placeholder="comma-separated tags" value="${(f.tags||[]).join(', ')}" style="width:260px">
      <button class="btn2" id="fd_tags_save">Save tags</button>
    </div>
    <div id="fd_tags_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    <div class="sechead" style="margin-top:10px">Deterministic reasoning</div>
    <div class="mono">${f.deterministic_reasoning || "(none)"}</div>
    <div class="sechead" style="margin-top:10px"><span class="ai-label">AI explanation</span></div>
    <div class="mono">${f.ai_explanation || "(none yet)"}</div>
    <div class="sechead" style="margin-top:10px"><span class="ai-label">AI recommendation</span></div>
    <div class="mono">${f.ai_recommendation || "(none yet)"}</div>
    <button class="btn2" id="fd_ai_explain">Ask AI to explain this finding</button>
    <div id="fd_ai_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    <div class="sechead" style="margin-top:10px">CVSS v3.1 scoring</div>
    <div class="sub2">${f.severity_is_provisional
      ? `PROVISIONAL${(f.severity_missing_fields&&f.severity_missing_fields.length)?' · missing: '+f.severity_missing_fields.join(", "):''}`
      : `computed score: ${f.cvss_score}`}</div>
    <div class="row" id="cvss_form">
      ${cvssSelect("attack_vector","AV",["NETWORK","ADJACENT","LOCAL","PHYSICAL"])}
      ${cvssSelect("attack_complexity","AC",["LOW","HIGH"])}
      ${cvssSelect("privileges_required","PR",["NONE","LOW","HIGH"])}
      ${cvssSelect("user_interaction","UI",["NONE","REQUIRED"])}
      ${cvssSelect("scope","S",["UNCHANGED","CHANGED"])}
      ${cvssSelect("confidentiality_impact","C",["NONE","LOW","HIGH"])}
      ${cvssSelect("integrity_impact","I",["NONE","LOW","HIGH"])}
      ${cvssSelect("availability_impact","A",["NONE","LOW","HIGH"])}
    </div>
    <button class="btn2" id="fd_cvss_submit">Compute &amp; save severity</button>
    <div id="fd_cvss_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    <div class="sechead" style="margin-top:10px">CVE (v13)</div>
    <div class="row">
      <input id="fd_cve_id" placeholder="CVE-2024-12345" value="${f.cve_id || ''}" style="width:180px">
      <button class="btn2" id="fd_cve_save">Save CVE ID</button>
      <button class="btn2" id="fd_cve_enrich" ${f.cve_id ? '' : 'disabled'}>Enrich from NVD/EPSS</button>
    </div>
    <div id="fd_cve_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    ${f.cve_id && f.cve_enriched_at ? `<div class="sub2" style="margin-top:6px">
        CVSS ${f.cve_cvss_score ?? '?'} (${f.cve_cvss_severity || '?'}, v${f.cve_cvss_version || '?'}) &middot;
        EPSS ${f.epss_score ?? '?'} (percentile ${f.epss_percentile ?? '?'})
        ${f.cve_kev ? `<span class="sev sev-CRITICAL" title="Listed in CISA's Known Exploited Vulnerabilities catalog (added ${f.cve_kev_date_added || '?'})">⚠ CISA KEV — actively exploited</span>` : ''}<br>
        ${f.cve_description || ''}
      </div>` : ''}
    <div class="sechead" style="margin-top:10px">GHSA (v17)</div>
    <div class="row">
      <input id="fd_ghsa_id" placeholder="GHSA-xxxx-xxxx-xxxx" value="${f.ghsa_id || ''}" style="width:220px">
      <button class="btn2" id="fd_ghsa_save">Save GHSA ID</button>
      <button class="btn2" id="fd_ghsa_enrich" ${f.ghsa_id ? '' : 'disabled'}>Enrich from GitHub Advisory</button>
    </div>
    <div id="fd_ghsa_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    ${f.ghsa_id && f.ghsa_enriched_at ? `<div class="sub2" style="margin-top:6px">
        severity ${f.ghsa_severity || '?'}${f.ghsa_cve_id ? ` &middot; linked CVE ${f.ghsa_cve_id}` : ''}<br>
        ${f.ghsa_summary || ''}
      </div>` : ''}
    <div class="sechead" style="margin-top:10px">OSV.dev (v18)</div>
    <div class="row">
      <input id="fd_osv_id" placeholder="e.g. PYSEC-2023-123" value="${f.osv_id || ''}" style="width:220px">
      <button class="btn2" id="fd_osv_save">Save OSV ID</button>
      <button class="btn2" id="fd_osv_enrich" ${f.osv_id ? '' : 'disabled'}>Enrich from OSV.dev</button>
    </div>
    <div id="fd_osv_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    ${f.osv_id && f.osv_enriched_at ? `<div class="sub2" style="margin-top:6px">
        ${f.osv_severity ? `severity: ${f.osv_severity}<br>` : ''}
        ${(f.osv_aliases||[]).length ? `aliases: ${(f.osv_aliases||[]).join(', ')}<br>` : ''}
        ${f.osv_summary || ''}
      </div>` : ''}
    <div class="sechead" style="margin-top:10px">Assignee (v18)</div>
    <div class="row">
      <input id="fd_assignee" placeholder="name / handle / email" value="${f.assignee || ''}" style="width:220px">
      <button class="btn2" id="fd_assignee_save">Save assignee</button>
    </div>
    <div id="fd_assignee_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    <div class="sechead" style="margin-top:10px">Duplicate (v13)</div>
    ${f.duplicate_of
      ? `<div class="sub2">marked as a duplicate of <span class="mono">${f.duplicate_of}</span></div>
         <button class="btn2" id="fd_dup_clear">Clear duplicate flag</button>`
      : `<div class="sub2">not marked as a duplicate. Use the assessment overview's "Scan for duplicates" to find candidates.</div>`}
    <div id="fd_dup_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    <div class="sechead" style="margin-top:10px">Regression (v16)</div>
    ${f.is_regression
      ? `<div class="sub2">marked as a regression of <span class="mono">${f.regression_of_finding_id}</span>
           (confirmed by ${f.regression_confirmed_by} on ${new Date(f.regression_confirmed_at*1000).toLocaleString()})</div>
         <button class="btn2" id="fd_regr_clear">Clear regression flag</button>`
      : `<div class="sub2">not marked as a regression. Use the assessment overview's "Scan for regressions" to find candidates.</div>`}
    <div id="fd_regr_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    <div class="sechead" style="margin-top:10px">Risk acceptance (v14)</div>
    ${f.risk_accepted
      ? `<div class="sub2">accepted by ${f.risk_accepted_by} on ${new Date(f.risk_accepted_at*1000).toLocaleString()}
           ${f.risk_acceptance_expires_at ? " &middot; expires " + new Date(f.risk_acceptance_expires_at*1000).toLocaleString() : " &middot; no expiry set"}</div>
         <div class="mono">${f.risk_acceptance_justification}</div>
         <button class="btn2" id="fd_risk_revoke">Revoke acceptance</button>`
      : `<div class="row">
           <input id="fd_risk_justification" placeholder="justification (required)" style="width:280px">
           <input id="fd_risk_expires" type="date" title="optional expiry date">
         </div>
         <button class="btn2" id="fd_risk_accept" style="margin-top:6px">Accept this risk</button>`}
    <div id="fd_risk_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    <div class="sechead" style="margin-top:10px">Ticket</div>
    ${f.ticket_url ? `<div class="sub2">${f.ticket_provider} ticket: <a href="${f.ticket_url}" target="_blank" style="color:var(--accent)">${f.ticket_id}</a></div>
         <div class="sub2" id="fd_ticket_status">status: ${f.ticket_status || "(unknown — not yet checked)"}${f.ticket_resolved ? " (resolved)" : ""}${f.ticket_last_checked_at ? " — last checked " + new Date(f.ticket_last_checked_at*1000).toLocaleString() : ""}</div>
         <button class="btn2" id="fd_refresh_ticket">Refresh status</button>
         <div id="fd_ticket_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>`
      : `<button class="btn2" id="fd_create_ticket">Create ticket</button>
         <div id="fd_ticket_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>`}
    <div class="sechead" style="margin-top:10px">Remediation recommendation</div>
    <div class="mono">${f.remediation_recommendation || "(none)"}</div>
    <button class="btn2" id="fd_remediation_pr" style="margin-top:6px">Open remediation PR (GitHub)</button>
    <div id="fd_remediation_pr_msg" class="sub2" style="margin-top:4px"></div>
    <div class="sechead" style="margin-top:10px">Evidence (${f.evidence_ids.length})</div>
    <div class="mono">${f.evidence_ids.join(", ") || "(none)"}</div>
    <div class="sechead" style="margin-top:10px">Status history</div>
    <table><tr><th>from</th><th>to</th><th>at</th><th>by</th><th>reason</th></tr>
    ${(f.status_history||[]).map(h=>`<tr><td>${h.from||""}</td><td>${h.to}</td><td>${new Date(h.at*1000).toLocaleString()}</td><td>${h.by}</td><td>${h.reason||""}</td></tr>`).join("")}
    </table>
    <div class="sechead" style="margin-top:10px">Review</div>
    <div class="row">
      <div><label>Move to <select id="fd_status">${legalNext.map(s=>`<option value="${s}">${s}</option>`).join("")}</select></label></div>
      <div><label>Actor <select id="fd_actor"><option value="human">human</option></select></label></div>
    </div>
    <label>Reviewer notes <textarea id="fd_notes" rows="2"></textarea></label>
    <button class="btn" id="fd_submit">Submit review</button>
    <div id="fd_err" style="color:var(--crit);font-size:12px;margin-top:6px"></div>
    ${f.status==='REMEDIATED' ? `
    <div class="sechead" style="margin-top:10px">Retest</div>
    <button class="btn2" id="fd_retest_fixed">Retest: fixed</button>
    <button class="btn2" id="fd_retest_present">Retest: still present</button>` : ""}
  `;
  $("backToFindings").onclick = () => renderTab();
  $("fd_tags_save").onclick = async () => {
    $("fd_tags_err").textContent = "";
    try {
      const tags = $("fd_tags_input").value.split(",").map(t=>t.trim()).filter(Boolean);
      await fetchJSON(`/security/api/findings/${fid}/tags`, {
        method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({ tags }),
      });
      renderFindingDetail(fid);
    } catch (e) { $("fd_tags_err").textContent = e.message; }
  };
  $("fd_submit").onclick = async () => {
    try {
      await fetchJSON(`/security/api/findings/${fid}/review`, {
        method:"POST", headers:{"Content-Type":"application/json"},
        body: JSON.stringify({status: $("fd_status").value, actor: $("fd_actor").value, reviewer_notes: $("fd_notes").value}),
      });
      renderFindingDetail(fid);
    } catch (e) { $("fd_err").textContent = e.message; }
  };
  const retestBtn = (outcome, id) => { const el = $(id); if (el) el.onclick = async () => {
    await fetchJSON(`/security/api/findings/${fid}/retest`, {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({outcome})});
    renderFindingDetail(fid);
  };};
  retestBtn("fixed","fd_retest_fixed"); retestBtn("still_present","fd_retest_present");
  $("fd_remediation_pr").onclick = async () => {
    $("fd_remediation_pr_msg").textContent = "Opening PR...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/findings/${fid}/remediation-pr`, {
        method: "POST", body: "{}",
      });
      $("fd_remediation_pr_msg").innerHTML = `Opened <a href="${j.pr.pr_url}" target="_blank">PR #${j.pr.pr_number}</a> on branch ${j.pr.branch}.`;
    } catch (e) {
      $("fd_remediation_pr_msg").textContent = `Failed: ${e.message}`;
    }
  };
  if ($("fd_create_ticket")) {
    $("fd_create_ticket").onclick = async () => {
      $("fd_ticket_err").textContent = "";
      $("fd_create_ticket").disabled = true;
      $("fd_create_ticket").textContent = "Creating...";
      try {
        await fetchJSON(`/security/api/findings/${fid}/ticket`, { method: "POST", headers: {"Content-Type":"application/json"}, body: "{}" });
        renderFindingDetail(fid);
      } catch (e) {
        $("fd_ticket_err").textContent = e.message;
        $("fd_create_ticket").disabled = false;
        $("fd_create_ticket").textContent = "Create ticket";
      }
    };
  }
  if ($("fd_refresh_ticket")) {
    $("fd_refresh_ticket").onclick = async () => {
      $("fd_ticket_err").textContent = "";
      $("fd_refresh_ticket").disabled = true;
      $("fd_refresh_ticket").textContent = "Checking...";
      try {
        await fetchJSON(`/security/api/findings/${fid}/ticket/refresh-status`, { method: "POST", headers: {"Content-Type":"application/json"}, body: "{}" });
        renderFindingDetail(fid);
      } catch (e) {
        $("fd_ticket_err").textContent = e.message;
        $("fd_refresh_ticket").disabled = false;
        $("fd_refresh_ticket").textContent = "Refresh status";
      }
    };
  }
  $("fd_cvss_submit").onclick = async () => {
    $("fd_cvss_err").textContent = "";
    const fields = ["attack_vector","attack_complexity","privileges_required","user_interaction",
                     "scope","confidentiality_impact","integrity_impact","availability_impact"];
    const body = {};
    fields.forEach(k => { body[k] = $("cvss_"+k).value; });
    try {
      await fetchJSON(`/security/api/findings/${fid}/cvss`, {
        method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify(body),
      });
      renderFindingDetail(fid);
    } catch (e) { $("fd_cvss_err").textContent = e.message; }
  };
  $("fd_ai_explain").onclick = async () => {
    $("fd_ai_err").textContent = "";
    $("fd_ai_explain").disabled = true;
    $("fd_ai_explain").textContent = "Asking AI...";
    try {
      await fetchJSON(`/security/api/findings/${fid}/ai/explain`, {method:"POST"});
      renderFindingDetail(fid);
    } catch (e) {
      $("fd_ai_err").textContent = e.message;
      $("fd_ai_explain").disabled = false;
      $("fd_ai_explain").textContent = "Ask AI to explain this finding";
    }
  };
  $("fd_cve_save").onclick = async () => {
    $("fd_cve_err").textContent = "";
    try {
      await fetchJSON(`/security/api/findings/${fid}/cve`, {
        method: "POST", headers: {"Content-Type":"application/json"},
        body: JSON.stringify({ cve_id: $("fd_cve_id").value.trim() }),
      });
      renderFindingDetail(fid);
    } catch (e) { $("fd_cve_err").textContent = e.message; }
  };
  if ($("fd_cve_enrich")) {
    $("fd_cve_enrich").onclick = async () => {
      $("fd_cve_err").textContent = "";
      $("fd_cve_enrich").disabled = true;
      $("fd_cve_enrich").textContent = "Enriching...";
      try {
        await fetchJSON(`/security/api/findings/${fid}/cve/enrich`, {
          method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({ force: true }),
        });
        renderFindingDetail(fid);
      } catch (e) {
        $("fd_cve_err").textContent = e.message;
        $("fd_cve_enrich").disabled = false;
        $("fd_cve_enrich").textContent = "Enrich from NVD/EPSS";
      }
    };
  }
  $("fd_ghsa_save").onclick = async () => {
    $("fd_ghsa_err").textContent = "";
    try {
      await fetchJSON(`/security/api/findings/${fid}/ghsa`, {
        method: "POST", headers: {"Content-Type":"application/json"},
        body: JSON.stringify({ ghsa_id: $("fd_ghsa_id").value.trim() }),
      });
      renderFindingDetail(fid);
    } catch (e) { $("fd_ghsa_err").textContent = e.message; }
  };
  if ($("fd_ghsa_enrich")) {
    $("fd_ghsa_enrich").onclick = async () => {
      $("fd_ghsa_err").textContent = "";
      $("fd_ghsa_enrich").disabled = true;
      $("fd_ghsa_enrich").textContent = "Enriching...";
      try {
        await fetchJSON(`/security/api/findings/${fid}/ghsa/enrich`, {
          method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({ force: true }),
        });
        renderFindingDetail(fid);
      } catch (e) {
        $("fd_ghsa_err").textContent = e.message;
        $("fd_ghsa_enrich").disabled = false;
        $("fd_ghsa_enrich").textContent = "Enrich from GitHub Advisory";
      }
    };
  }
  $("fd_osv_save").onclick = async () => {
    $("fd_osv_err").textContent = "";
    try {
      await fetchJSON(`/security/api/findings/${fid}/osv`, {
        method: "POST", headers: {"Content-Type":"application/json"},
        body: JSON.stringify({ osv_id: $("fd_osv_id").value.trim() }),
      });
      renderFindingDetail(fid);
    } catch (e) { $("fd_osv_err").textContent = e.message; }
  };
  if ($("fd_osv_enrich")) {
    $("fd_osv_enrich").onclick = async () => {
      $("fd_osv_err").textContent = "";
      $("fd_osv_enrich").disabled = true;
      $("fd_osv_enrich").textContent = "Enriching...";
      try {
        await fetchJSON(`/security/api/findings/${fid}/osv/enrich`, {
          method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({ force: true }),
        });
        renderFindingDetail(fid);
      } catch (e) {
        $("fd_osv_err").textContent = e.message;
        $("fd_osv_enrich").disabled = false;
        $("fd_osv_enrich").textContent = "Enrich from OSV.dev";
      }
    };
  }
  $("fd_assignee_save").onclick = async () => {
    $("fd_assignee_err").textContent = "";
    try {
      await fetchJSON(`/security/api/findings/${fid}/assignee`, {
        method: "POST", headers: {"Content-Type":"application/json"},
        body: JSON.stringify({ assignee: $("fd_assignee").value.trim() }),
      });
      renderFindingDetail(fid);
    } catch (e) { $("fd_assignee_err").textContent = e.message; }
  };
  if ($("fd_dup_clear")) {
    $("fd_dup_clear").onclick = async () => {
      $("fd_dup_err").textContent = "";
      try {
        await fetchJSON(`/security/api/findings/${fid}/duplicate`, { method: "DELETE" });
        renderFindingDetail(fid);
      } catch (e) { $("fd_dup_err").textContent = e.message; }
    };
  }
  if ($("fd_regr_clear")) {
    $("fd_regr_clear").onclick = async () => {
      $("fd_regr_err").textContent = "";
      try {
        await fetchJSON(`/security/api/findings/${fid}/regression`, { method: "DELETE" });
        renderFindingDetail(fid);
      } catch (e) { $("fd_regr_err").textContent = e.message; }
    };
  }
  if ($("fd_risk_accept")) {
    $("fd_risk_accept").onclick = async () => {
      $("fd_risk_err").textContent = "";
      try {
        const dateVal = $("fd_risk_expires").value;
        const expires_at = dateVal ? Math.floor(new Date(dateVal + "T00:00:00Z").getTime() / 1000) : undefined;
        await fetchJSON(`/security/api/findings/${fid}/risk-acceptance`, {
          method: "POST", headers: {"Content-Type":"application/json"},
          body: JSON.stringify({ justification: $("fd_risk_justification").value, expires_at }),
        });
        renderFindingDetail(fid);
      } catch (e) { $("fd_risk_err").textContent = e.message; }
    };
  }
  if ($("fd_risk_revoke")) {
    $("fd_risk_revoke").onclick = async () => {
      $("fd_risk_err").textContent = "";
      try {
        await fetchJSON(`/security/api/findings/${fid}/risk-acceptance`, { method: "DELETE" });
        renderFindingDetail(fid);
      } catch (e) { $("fd_risk_err").textContent = e.message; }
    };
  }
}

async function renderApprovals(body) {
  const j = await fetchJSON(`/security/api/assessments/${current.id}/approvals`);
  if (!j.approvals.length) { body.innerHTML = '<div class="empty">no approval requests yet</div>'; return; }
  const decidable = (s) => s === "PENDING" || s === "AWAITING_SECOND_APPROVAL";
  body.innerHTML = `
    <table><tr><th>tool</th><th>target</th><th>purpose</th><th>risk</th><th>rate limit</th><th>status</th><th>progress</th><th>expires</th><th></th></tr>
    ${j.approvals.map(a=>{
      const req = a.required_approvals || 1;
      const got = (a.decisions||[]).filter(d=>d.approve).length;
      const progress = req > 1 ? `${got}/${req} approvals${a.approved_by ? ' · ' + a.approved_by : ''}` : '';
      const expiresLabel = a.expires_at ? new Date(a.expires_at*1000).toLocaleString() : 'never';
      const actions = decidable(a.status)
        ? `${req > 1 ? `<input id="apr_name_${a.id}" placeholder="your name" style="width:110px">` : ''}
           <button class="btn ok" data-aid="${a.id}" data-approve="1">Approve</button>
           <button class="btn danger" data-aid="${a.id}" data-approve="0">Reject</button>`
        : (a.status==='APPROVED' ? `<button class="btn2" data-run="${a.action_id}|${a.id}">Run now</button>` : '');
      return `<tr>
        <td>${a.tool_name}</td><td>${a.target}</td><td>${a.purpose}</td><td>${a.risk_level}</td>
        <td>${a.rate_limit_per_min}/min</td><td>${stateBadge(a.status)}</td><td class="sub2">${progress}</td>
        <td class="sub2">${expiresLabel}</td>
        <td>${actions}</td>
      </tr>`;
    }).join("")}
    </table>
    <div id="apr_result" class="mono" style="margin-top:8px"></div>
  `;
  body.querySelectorAll("button[data-aid]").forEach(b => b.onclick = async () => {
    const nameEl = $("apr_name_"+b.dataset.aid);
    const approver_name = nameEl ? nameEl.value.trim() : "";
    try {
      await fetchJSON(`/security/api/approvals/${b.dataset.aid}/decide`, {
        method:"POST", headers:{"Content-Type":"application/json"},
        body: JSON.stringify({approve: b.dataset.approve==="1", approver_name}),
      });
      renderTab();
    } catch (e) { $("apr_result").textContent = e.message; }
  });
  body.querySelectorAll("button[data-run]").forEach(b => b.onclick = async () => {
    const [action_id, approval_id] = b.dataset.run.split("|");
    try {
      const r = await fetchJSON(`/security/api/assessments/${current.id}/actions/${action_id}/run`, {
        method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({approval_id}),
      });
      $("apr_result").textContent = `Ran. exit_status=${r.execution.exit_status}, ${r.findings.length} finding(s) created.`;
    } catch (e) { $("apr_result").textContent = "Error: " + e.message; }
  });
}

function _auditBadge(ok, brokenAt) {
  const color = ok ? "var(--ok)" : "var(--crit)";
  const label = ok ? "&#10003; Verified" : `&#10007; Broken at event index ${brokenAt}`;
  return `<span style="color:${color};font-weight:600">${label}</span>`;
}

async function renderAudit(body) {
  const j = await fetchJSON(`/security/api/assessments/${current.id}/audit`);
  body.innerHTML = `
    <div class="panel" style="padding:10px;margin-bottom:10px">
      <div class="sechead" style="font-size:13px">Audit log integrity</div>
      <div id="audit_badge" style="margin:6px 0">${_auditBadge(j.chain_verified, j.chain_broken_at)}</div>
      <div class="sub2" id="audit_meta"></div>
      <button class="btn2" id="audit_reverify">Re-verify now</button>
    </div>
    <table><tr><th>time</th><th>action</th><th>target</th><th>outcome</th><th>approval</th></tr>
    ${j.events.slice().reverse().map(e=>`<tr><td>${new Date(e.timestamp*1000).toLocaleString()}</td><td>${e.action}</td><td>${e.target}</td><td>${e.outcome}</td><td>${e.approval_id||''}</td></tr>`).join("")}
    </table>`;
  $("audit_reverify").onclick = async () => {
    $("audit_reverify").disabled = true;
    $("audit_reverify").textContent = "Verifying...";
    try {
      const v = await fetchJSON("/security/api/audit/verify");
      $("audit_badge").innerHTML = _auditBadge(v.chain_verified, v.chain_broken_at);
      $("audit_meta").textContent = `${v.total_events} total event(s) across all assessments · checked ${new Date(v.checked_at*1000).toLocaleString()}`;
    } catch (e) {
      $("audit_meta").textContent = "verification failed: " + e.message;
    } finally {
      $("audit_reverify").disabled = false;
      $("audit_reverify").textContent = "Re-verify now";
    }
  };
}

function renderReports(body) {
  body.innerHTML = `
    <div class="row rep-actions">
      <button class="btn2" id="rep_tech">Technical report (JSON)</button>
      <button class="btn2" id="rep_exec">Executive summary (JSON)</button>
      <button class="btn2" id="rep_findings">Findings JSON</button>
      <button class="btn2" id="rep_evidence">Evidence manifest</button>
      <button class="btn2" id="rep_compliance">OWASP/CIS mapping</button>
      <a class="btn2" style="text-decoration:none;display:inline-block" href="/security/api/assessments/${current.id}/report?type=csv">CSV export</a>
      <a class="btn2" style="text-decoration:none;display:inline-block" href="/security/api/assessments/${current.id}/report?type=pdf">Download PDF</a>
      <a class="btn2" style="text-decoration:none;display:inline-block" href="/security/api/assessments/${current.id}/report?type=sarif">SARIF (CI/CD)</a>
      <a class="btn2" style="text-decoration:none;display:inline-block" href="/security/api/assessments/${current.id}/report?type=audit_bundle">Audit bundle (.zip)</a>
      <a class="btn2" style="text-decoration:none;display:inline-block" href="/security/api/assessments/${current.id}/report?type=vex">OpenVEX (.json)</a>
      <a class="btn2" style="text-decoration:none;display:inline-block" href="/security/api/assessments/${current.id}/report?type=pdf_signed">Signed PDF (.zip, v26)</a>
    </div>
    <div id="rep_out" class="mono" style="margin-top:10px"></div>
    <div class="rgroups-bar">
      <div class="sechead">Integrations &amp; live scans</div>
      <input id="rg_filter" placeholder="Filter integrations…" autocomplete="off">
      <button class="btn2" id="rg_expand">Expand all</button>
      <button class="btn2" id="rg_collapse">Collapse all</button>
    </div>
    <details class="rgroup" data-group="reports">
      <summary>Reports & sharing <span class="rdesc">— signing and public links</span><span class="rcount">2</span></summary>
      <div class="rgroup-body">
      <div class="rsection" data-title="pdf signing key (v26)">
        <div class="sechead" style="margin-top:16px">PDF signing key (v26)</div>
    <div class="banner" style="margin-bottom:8px">A REAL RSA-2048 signature over the exact PDF bytes, not an
      embedded Adobe-native PDF signature — see the "Signed PDF" download above and its bundled README.txt for how
      to verify with openssl. No certificate authority / trust chain; no trusted timestamp — see SECURITY_MODEL.md.</div>
    <div id="pdfsig_status" class="sub2"></div>
    <button class="btn2" id="pdfsig_rotate" style="margin-top:6px">Rotate signing keypair</button>
      </div>
      <div class="rsection" data-title="public share links">
        <div class="sechead" style="margin-top:16px">Public share links</div>
    <div class="banner" style="margin-bottom:8px">A no-account link for one report — see DEPLOYMENT.md for the
      honest caveat about whether this deployment's own login gate currently allows a truly no-login view.</div>
    <div class="row">
      <div><label>Report <select id="plnk_type"><option value="executive">executive summary</option><option value="technical">technical</option><option value="status">status page (counts only, v19)</option></select></label></div>
      <div><label>Expires in (days) <input id="plnk_days" type="number" min="1" value="7" style="width:80px"></label></div>
    </div>
    <button class="btn2" id="plnk_create">Create link</button>
    <div id="plnk_new" style="margin-top:8px"></div>
    <div id="plnk_list" style="margin-top:8px"></div>
      </div>
      </div>
    </details>
    <details class="rgroup" data-group="cloud">
      <summary>Cloud — AWS / GCP / Azure <span class="rdesc">— account scans, drift, cost, backups, remediation</span><span class="rcount">15</span></summary>
      <div class="rgroup-body">
      <div class="rsection" data-title="live aws account scan (v22)">
        <div class="sechead" style="margin-top:16px">Live AWS account scan (v22)</div>
    <div class="banner" style="margin-bottom:8px">Read-only: lists your S3 buckets and checks each bucket's ACL
      for a public/authenticated-users grant, and lists EC2 security groups for rules open to 0.0.0.0/0 on a
      sensitive port (SSH, RDP, databases, ...). Uses a hand-rolled AWS Signature V4 implementation — no SDK
      installed. Findings land on THIS assessment, but are about your AWS account, not this assessment's scope
      target. Recommend an IAM key scoped to only s3:ListAllMyBuckets, s3:GetBucketAcl,
      ec2:DescribeSecurityGroups.</div>
    <div class="row">
      <div><label>Access key ID <input id="aws_akid" placeholder="AKIA..."></label></div>
      <div><label>Secret access key <input id="aws_secret" type="password" placeholder="leave blank to keep current"></label></div>
      <div><label>Region <input id="aws_region" value="us-east-1" style="width:120px"></label></div>
      <button class="btn2" id="aws_save">Save settings</button>
      <span id="aws_status" class="sub2"></span>
    </div>
    <button class="btn2" id="aws_run" style="margin-top:6px">Run scan now</button>
    <div id="aws_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live gcp account scan (v23)">
        <div class="sechead" style="margin-top:16px">Live GCP account scan (v23)</div>
    <div class="banner" style="margin-bottom:8px">Read-only: lists your Cloud Storage buckets and checks each
      bucket's IAM policy for an allUsers/allAuthenticatedUsers binding, and lists Compute Engine firewall rules
      open to 0.0.0.0/0 on a sensitive port. Requires the optional <code>cryptography</code> package on this
      server for RS256 JWT signing (see DEPLOYMENT.md) — no SDK installed. Paste your service account key's full
      JSON below; the private key is never echoed back.</div>
    <div class="row">
      <div><label>Project ID <input id="gcp_project" placeholder="my-gcp-project"></label></div>
    </div>
    <div class="row" style="margin-top:6px">
      <div style="flex:1"><label>Service account key JSON <textarea id="gcp_sa_json" rows="3" placeholder="leave blank to keep current"></textarea></label></div>
    </div>
    <button class="btn2" id="gcp_save">Save settings</button>
    <span id="gcp_status" class="sub2"></span>
    <button class="btn2" id="gcp_run" style="margin-top:6px;display:block">Run scan now</button>
    <div id="gcp_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live azure account scan (v24)">
        <div class="sechead" style="margin-top:16px">Live Azure account scan (v24)</div>
    <div class="banner" style="margin-bottom:8px">Read-only: checks each storage account's
      allowBlobPublicAccess/minimum TLS version, and lists Network Security Group rules open to the internet on
      a sensitive port. Uses a service principal's client ID + secret (OAuth2 client-credentials flow) — no
      Azure SDK installed. The secret is never echoed back.</div>
    <div class="row">
      <div><label>Tenant ID <input id="azure_tenant" placeholder="tenant-guid"></label></div>
      <div><label>Client ID <input id="azure_client" placeholder="app-registration-guid"></label></div>
      <div><label>Subscription ID <input id="azure_sub" placeholder="subscription-guid"></label></div>
    </div>
    <div class="row" style="margin-top:6px">
      <div><label>Client secret <input id="azure_secret" type="password" placeholder="leave blank to keep current"></label></div>
    </div>
    <button class="btn2" id="azure_save">Save settings</button>
    <span id="azure_status" class="sub2"></span>
    <button class="btn2" id="azure_run" style="margin-top:6px;display:block">Run scan now</button>
    <div id="azure_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live cloud-native findings aggregation (v31)">
        <div class="sechead" style="margin-top:16px">Live cloud-native findings aggregation (v31)</div>
    <div class="banner" style="margin-bottom:8px">Read-only pull of findings AWS GuardDuty/Security Hub, Azure
      Defender for Cloud, and GCP Security Command Center have ALREADY computed — reuses the SAME AWS/Azure/GCP
      credentials configured above. GCP additionally needs an SCC parent resource below.</div>
    <div class="row">
      <div><label>GCP SCC parent <input id="cnf_scc_parent" placeholder="organizations/123 or projects/123"></label></div>
      <button class="btn2" id="cnf_save">Save settings</button>
      <span id="cnf_status" class="sub2"></span>
    </div>
    <div style="margin-top:6px">
      <button class="btn2" id="cnf_guardduty_run">Pull GuardDuty findings</button>
      <button class="btn2" id="cnf_securityhub_run" style="margin-left:6px">Pull Security Hub findings</button>
      <button class="btn2" id="cnf_defender_run" style="margin-left:6px">Pull Defender for Cloud assessments</button>
      <button class="btn2" id="cnf_scc_run" style="margin-left:6px">Pull SCC findings</button>
    </div>
    <div id="cnf_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live public database exposure scan (v31)">
        <div class="sechead" style="margin-top:16px">Live public database exposure scan (v31)</div>
    <div class="banner" style="margin-bottom:8px">AWS RDS/GCP Cloud SQL: reuses the SAME AWS/GCP credentials
      configured above, checking each instance's own public-access setting. Redis/MongoDB reachability against
      THIS assessment's scope target is a separate live network action — run "db_exposure_probe" from the
      Actions panel (requires an approval, same as any other network tool).</div>
    <div style="margin-top:6px">
      <button class="btn2" id="dbexp_rds_run">Scan AWS RDS</button>
      <button class="btn2" id="dbexp_cloudsql_run" style="margin-left:6px">Scan GCP Cloud SQL</button>
    </div>
    <div id="dbexp_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live terraform / iac drift detection (v33)">
        <div class="sechead" style="margin-top:16px">Live Terraform / IaC drift detection (v33)</div>
    <div class="banner" style="margin-bottom:8px">Compares a Terraform state file (<span class="mono" style="padding:1px 4px">terraform state pull</span>)
      against the live account, using the SAME AWS/GCP/Azure credentials configured above. The state file is
      NOT stored (it often contains secrets) — only the findings and a count summary are kept.</div>
    <div class="row">
      <div><label>Provider <select id="drift_provider"><option value="aws">AWS</option><option value="gcp">GCP</option><option value="azure">Azure</option></select></label></div>
      <div><label>Terraform state file <input id="drift_file" type="file" accept=".tfstate,.json"></label></div>
    </div>
    <label><input type="checkbox" id="drift_unmanaged" style="width:auto;display:inline-block;margin-right:6px">Also report live assets not in this state (noisy if other state files manage the account)</label>
    <button class="btn2" id="drift_run">Run drift check</button>
    <div id="drift_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="automatic scheduled cloud rescans (v25)">
        <div class="sechead" style="margin-top:16px">Automatic scheduled cloud rescans (v25)</div>
    <div class="banner" style="margin-bottom:8px">Opt-in — if enabled and the internal scheduler is running (see
      DEPLOYMENT.md), re-runs every cloud scanner you have credentials configured for (AWS/GCP/Azure/Kubernetes)
      against your most recently created open assessment, on the interval below. Applies workspace-wide, not
      per-assessment.</div>
    <div class="row">
      <div><label><input id="crsc_enabled" type="checkbox"> Enabled</label></div>
      <div><label>Interval (seconds) <input id="crsc_interval" type="number" min="300" value="86400" style="width:110px"></label></div>
    </div>
    <button class="btn2" id="crsc_save">Save settings</button>
    <span id="crsc_status" class="sub2"></span>
    <button class="btn2" id="crsc_run" style="margin-top:6px;display:block">Run now</button>
    <div id="crsc_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="cross-cloud risk score (v25)">
        <div class="sechead" style="margin-top:16px">Cross-cloud risk score (v25)</div>
    <div class="banner" style="margin-bottom:8px">Same composite scoring as the workspace risk score (Overview
      tab), restricted to findings from live AWS/GCP/Azure/Kubernetes scanners only — a dedicated view of your
      cloud/cluster posture across every assessment.</div>
    <button class="btn2" id="ccrs_load">Load cross-cloud risk score</button>
    <div id="ccrs_out" style="margin-top:8px"></div>
      </div>
      <div class="rsection" data-title="live aws cost explorer monitoring (v26)">
        <div class="sechead" style="margin-top:16px">Live AWS Cost Explorer monitoring (v26)</div>
    <div class="banner" style="margin-bottom:8px">Read-only. Reuses the SAME AWS credentials as the live AWS scan
      above. Flags an unexpected spend spike as an INFORMATIONAL finding — unexpected cost is a signal worth
      investigating (leaked key, public bucket serving as a free CDN), not itself a vulnerability.</div>
    <div class="row">
      <div><label>Lookback (days) <input id="ccm_lookback" type="number" min="3" value="14" style="width:80px"></label></div>
      <div><label>Anomaly multiplier <input id="ccm_mult" type="number" min="1.1" step="0.1" value="2.0" style="width:80px"></label></div>
      <div><label>Min $ increase <input id="ccm_floor" type="number" min="0" step="0.5" value="5.0" style="width:90px"></label></div>
    </div>
    <button class="btn2" id="ccm_save">Save settings</button>
    <span id="ccm_status" class="sub2"></span>
    <div style="margin-top:6px">
      <button class="btn2" id="ccm_load_daily">Load daily spend</button>
      <button class="btn2" id="ccm_check" style="margin-left:6px">Check for anomaly (this assessment)</button>
    </div>
    <div id="ccm_out" style="margin-top:8px"></div>
      </div>
      <div class="rsection" data-title="real automated cloud remediation (v24)">
        <div class="sechead" style="margin-top:16px">Real automated cloud remediation (v24)</div>
    <div class="banner" style="margin-bottom:8px">The ONLY mutating cloud action in this tool. Proposes a
      narrow, curated fix (make an S3 bucket private, remove a public GCS IAM binding, disable an Azure storage
      account's public blob access) which requires TWO DIFFERENT people to approve (Approvals tab) before it can
      run. Optionally link a finding ID so it auto-transitions to REMEDIATED on success.</div>
    <div class="row">
      <div><label>Action <select id="crem_action">
        <option value="aws_s3_make_bucket_private">aws_s3_make_bucket_private</option>
        <option value="gcp_gcs_remove_public_iam_binding">gcp_gcs_remove_public_iam_binding</option>
        <option value="azure_storage_disable_public_access">azure_storage_disable_public_access</option>
      </select></label></div>
      <div><label>Target <input id="crem_target" placeholder="bucket name, or rg/storageacct for Azure"></label></div>
      <div><label>Finding ID (optional) <input id="crem_finding"></label></div>
    </div>
    <button class="btn2" id="crem_propose">Propose remediation</button>
    <div id="crem_msg" class="sub2" style="margin-top:6px"></div>
    <div class="row" style="margin-top:6px">
      <div><label>Approval ID <input id="crem_approval"></label></div>
      <button class="btn2" id="crem_execute">Execute (after two-person approval)</button>
    </div>
    <div id="crem_exec_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live cloud audit-logging coverage (v37)">
        <div class="sechead" style="margin-top:16px">Live cloud audit-logging coverage (v37)</div>
        <div class="banner" style="margin-bottom:8px">Will there be logs to investigate an incident — and will they still exist? AWS: CloudTrail logging / multi-region / validation, retention of its S3 bucket and log group, VPC flow logs. Azure: Activity Log export, categories, workspace retention. GCP: Data Access audit logs, _Default bucket retention, subnet flow logs. Reuses the cloud credentials above; read-only.</div>
        <div class="row">
          <div><label>Required log retention (days) <input id="cloudlog_min_retention_days" type="number" style="width:110px" placeholder="365"></label></div>
        </div>
        <button class="btn2" id="cloudlog_save">Save settings</button> <span id="cloudlog_status" class="sub2"></span>
        <div style="margin-top:6px">
          <button class="btn2" id="cloudlog_run_aws" style="margin-right:6px">Check AWS</button>
          <button class="btn2" id="cloudlog_run_azure" style="margin-right:6px">Check Azure</button>
          <button class="btn2" id="cloudlog_run_gcp" style="margin-right:6px">Check GCP</button>
        </div>
        <div id="cloudlog_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live cloud resource tagging / ownership audit (v38)">
        <div class="sechead" style="margin-top:16px">Live cloud resource tagging / ownership audit (v38)</div>
        <div class="banner" style="margin-bottom:8px">Which resources have no owner (or miss the other tags you require), aggregated per resource type with compliance %. AWS: EC2, S3 and everything the Tagging API returns; Azure: every resource in the subscription; GCP: Cloud Asset Inventory (needs the Cloud Asset API). Reuses the cloud credentials above; read-only.</div>
        <div class="row">
          <div><label>Required tags <input id="resource_required_tags"  placeholder="owner, environment"></label></div>
        </div>
        <button class="btn2" id="resource_save">Save settings</button> <span id="resource_status" class="sub2"></span>
        <div style="margin-top:6px">
          <button class="btn2" id="resource_run_aws" style="margin-right:6px">Check AWS</button>
          <button class="btn2" id="resource_run_azure" style="margin-right:6px">Check Azure</button>
          <button class="btn2" id="resource_run_gcp" style="margin-right:6px">Check GCP</button>
        </div>
        <div id="resource_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live serverless over-permission audit — lambda / cloud functions (v38)">
        <div class="sechead" style="margin-top:16px">Live serverless over-permission audit — Lambda / Cloud Functions (v38)</div>
        <div class="banner" style="margin-bottom:8px">Which functions run with admin, privilege-escalation or wildcard permissions, use the default service account, or can be invoked by anyone. AWS: Lambda execution roles' attached and inline policies, function URLs and resource policies; GCP: Cloud Functions service accounts and invoker bindings. Reuses the cloud credentials above; read-only.</div>
        <div style="margin-top:6px">
          <button class="btn2" id="serverle_run_aws" style="margin-right:6px">Audit AWS Lambda</button>
          <button class="btn2" id="serverle_run_gcp" style="margin-right:6px">Audit GCP Cloud Functions</button>
        </div>
        <div id="serverle_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live snapshot / machine-image public-exposure scan (v39)">
        <div class="sechead" style="margin-top:16px">Live snapshot / machine-image public-exposure scan (v39)</div>
        <div class="banner" style="margin-bottom:8px">Disk snapshots, database snapshots and machine images that anyone (or an account you do not trust) can restore and read. AWS: EBS snapshots, AMIs, manual RDS snapshots, block-public-access settings; Azure: snapshot network access, Community galleries; GCP: images and snapshots shared with allUsers. Reuses the cloud credentials above; read-only.</div>
        <div class="row">
          <div><label>Trusted AWS accounts <input id="snapshot_trusted_account_ids"  placeholder="123456789012"></label></div>
        </div>
        <button class="btn2" id="snapshot_save">Save settings</button> <span id="snapshot_status" class="sub2"></span>
        <div style="margin-top:6px">
          <button class="btn2" id="snapshot_run_aws" style="margin-right:6px">Check AWS</button>
          <button class="btn2" id="snapshot_run_azure" style="margin-right:6px">Check Azure</button>
          <button class="btn2" id="snapshot_run_gcp" style="margin-right:6px">Check GCP</button>
        </div>
        <div id="snapshot_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live backup and disaster-recovery readiness audit (v40)">
        <div class="sechead" style="margin-top:16px">Live backup &amp; disaster-recovery readiness audit (v40)</div>
        <div class="banner" style="margin-bottom:8px">If a database is deleted or encrypted tomorrow, is there a recent backup - and can someone delete the backups too? AWS: RDS without automated backups / short retention / Multi-AZ / deletion protection, AWS Backup plans, rules that expire recovery points early, resources whose last backup is older than the objective; Azure: Recovery Services vaults without soft delete or geo-redundancy; GCP: Cloud SQL without backups / point-in-time recovery / HA / deletion protection. Reuses the cloud credentials above; read-only - nothing is restored (run a restore drill separately).</div>
        <div class="row">
          <div><label>Minimum retention (days) <input id="backupdr_min_retention_days" type="number" style="width:110px" placeholder="7"></label></div>
          <div><label>Maximum backup age (hours) <input id="backupdr_max_backup_age_hours" type="number" style="width:110px" placeholder="48"></label></div>
        </div>
        <button class="btn2" id="backupdr_save">Save settings</button> <span id="backupdr_status" class="sub2"></span>
        <div style="margin-top:6px">
          <button class="btn2" id="backupdr_run_aws" style="margin-right:6px">Audit AWS</button>
          <button class="btn2" id="backupdr_run_azure" style="margin-right:6px">Audit Azure</button>
          <button class="btn2" id="backupdr_run_gcp" style="margin-right:6px">Audit GCP</button>
        </div>
        <div id="backupdr_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      </div>
    </details>
    <details class="rgroup" data-group="identity">
      <summary>Identity, access & secrets <span class="rdesc">— IAM, SSO directories, leaked credentials, secrets</span><span class="rcount">8</span></summary>
      <div class="rgroup-body">
      <div class="rsection" data-title="live iam over-permission analysis (v27)">
        <div class="sechead" style="margin-top:16px">Live IAM over-permission analysis (v27)</div>
    <div class="banner" style="margin-bottom:8px">Reuses the SAME AWS/GCP/Azure credentials already configured
      above — checks IAM policies/bindings/role assignments for wildcard grants, public bindings, and broad
      built-in roles. A DIFFERENT risk axis than the resource-misconfiguration checks above.</div>
    <button class="btn2" id="iamov_aws_run">Scan AWS IAM</button>
    <button class="btn2" id="iamov_gcp_run" style="margin-left:6px">Scan GCP IAM</button>
    <button class="btn2" id="iamov_azure_run" style="margin-left:6px">Scan Azure IAM</button>
    <div id="iamov_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live google workspace / microsoft 365 identity scan (v30)">
        <div class="sechead" style="margin-top:16px">Live Google Workspace / Microsoft 365 identity scan (v30)</div>
    <div class="banner" style="margin-bottom:8px">Two entirely new credentials, one per provider — see
      DEPLOYMENT.md for exact setup. Read-only. See SECURITY_MODEL.md for the honest scope of what each
      MFA check does and does not confirm.</div>
    <div class="row">
      <div><label>Google service account key (JSON) <textarea id="idp_google_sa" rows="3" style="width:100%"></textarea></label></div>
      <div><label>Google admin email to impersonate <input id="idp_google_admin" placeholder="admin@example.com"></label></div>
    </div>
    <div class="row" style="margin-top:6px">
      <div><label>M365 tenant ID <input id="idp_m365_tenant"></label></div>
      <div><label>M365 client (app) ID <input id="idp_m365_client"></label></div>
      <div><label>M365 client secret <input id="idp_m365_secret" type="password"></label></div>
    </div>
    <button class="btn2" id="idp_save">Save settings</button>
    <span id="idp_status" class="sub2"></span>
    <div style="margin-top:6px">
      <button class="btn2" id="idp_google_mfa_run">Scan Google admin 2SV</button>
      <button class="btn2" id="idp_google_oauth_run" style="margin-left:6px">Scan Google OAuth grants</button>
      <button class="btn2" id="idp_m365_mfa_run" style="margin-left:6px">Scan M365 MFA registration</button>
      <button class="btn2" id="idp_m365_ca_run" style="margin-left:6px">Scan M365 Conditional Access</button>
    </div>
    <div id="idp_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live employee credential-leak check (haveibeenpwned, v27)">
        <div class="sechead" style="margin-top:16px">Live employee credential-leak check (HaveIBeenPwned, v27)</div>
    <div class="banner" style="margin-bottom:8px">Checks a list you configure below against known data breaches.
      Deliberately slow/sequential (respects HIBP's own rate limit) — see SECURITY_MODEL.md for exactly what a
      match does and does not confirm.</div>
    <div class="row">
      <div><label>HaveIBeenPwned API key <input id="hibp_key" type="password"></label></div>
      <div><label>Employee emails (one per line) <textarea id="hibp_emails" rows="3" style="width:260px"></textarea></label></div>
    </div>
    <button class="btn2" id="hibp_save">Save settings</button>
    <span id="hibp_status" class="sub2"></span>
    <button class="btn2" id="hibp_run" style="margin-top:6px;display:block">Run credential-leak check</button>
    <div id="hibp_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live secrets manager scan (aws/gcp/vault, v28)">
        <div class="sechead" style="margin-top:16px">Live secrets manager scan (AWS/GCP/Vault, v28)</div>
    <div class="banner" style="margin-bottom:8px">NEVER reads a secret's value — only rotation/versioning
      metadata. AWS/GCP reuse credentials already configured above; Vault needs its own address + token below.</div>
    <div class="row">
      <div><label>Staleness threshold (days) <input id="smsc_stale" type="number" min="1" value="365" style="width:90px"></label></div>
      <div><label>Vault address <input id="smsc_vaddr" placeholder="https://vault.example.com:8200"></label></div>
      <div><label>Vault token <input id="smsc_vtoken" type="password"></label></div>
    </div>
    <button class="btn2" id="smsc_save">Save settings</button>
    <span id="smsc_status" class="sub2"></span>
    <div style="margin-top:6px">
      <button class="btn2" id="smsc_aws_run">Scan AWS Secrets Manager</button>
      <button class="btn2" id="smsc_gcp_run" style="margin-left:6px">Scan GCP Secret Manager</button>
      <button class="btn2" id="smsc_vault_run" style="margin-left:6px">Scan Vault</button>
    </div>
    <div id="smsc_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live slack workspace security scan (v29)">
        <div class="sechead" style="margin-top:16px">Live Slack workspace security scan (v29)</div>
    <div class="banner" style="margin-bottom:8px">New credential — a Slack Bot User OAuth Token (xoxb-...).
      The "broad OAuth scope apps" check requires Enterprise Grid admin scope most bot tokens won't have — it is
      silently SKIPPED (not flagged) when unavailable, not an error. See SECURITY_MODEL.md.</div>
    <div class="row">
      <div><label>Bot User OAuth Token <input id="slackws_token" type="password" placeholder="xoxb-..."></label></div>
    </div>
    <button class="btn2" id="slackws_save">Save settings</button>
    <span id="slackws_status" class="sub2"></span>
    <div style="margin-top:6px">
      <button class="btn2" id="slackws_ext_run">Scan externally-shared channels</button>
      <button class="btn2" id="slackws_apps_run" style="margin-left:6px">Scan apps for broad OAuth scopes</button>
    </div>
    <div id="slackws_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live third-party oauth app audit — google workspace / microsoft 365 (v37)">
        <div class="sechead" style="margin-top:16px">Live third-party OAuth app audit — Google Workspace / Microsoft 365 (v37)</div>
        <div class="banner" style="margin-bottom:8px">Which external apps can read your organisation's mail, files or directory, granted by whom, and how widely (per app, across ALL users; M365 tenant-wide consents and application permissions). Reuses the Google Workspace / M365 settings above. Google additionally needs the admin.directory.user.security scope in the service account's domain-wide delegation. Read-only.</div>
        <div class="row">
          <div><label>Trusted apps (client ids / app ids / names) <input id="thirdpar_trusted_apps"  placeholder="Slack, 1234567890.apps.googleusercontent.com"></label></div>
        </div>
        <button class="btn2" id="thirdpar_save">Save settings</button> <span id="thirdpar_status" class="sub2"></span>
        <div style="margin-top:6px">
          <button class="btn2" id="thirdpar_run_google" style="margin-right:6px">Audit Google Workspace apps</button>
          <button class="btn2" id="thirdpar_run_m365" style="margin-right:6px">Audit Microsoft 365 apps</button>
        </div>
        <div id="thirdpar_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live api key / credential rotation-age audit (v38)">
        <div class="sechead" style="margin-top:16px">Live API key / credential rotation-age audit (v38)</div>
        <div class="banner" style="margin-bottom:8px">Which long-lived keys are older than your rotation limit, never expire, or expired without being removed: AWS IAM access keys, Microsoft 365 app secrets and certificates, GCP user-managed service account keys, the GitHub token's expiry, and — by one-way fingerprint and first-seen date — every other credential stored in Security Lab. Read-only; nothing is rotated.</div>
        <div class="row">
          <div><label>Rotation limit (days) <input id="credenti_max_age_days" type="number" style="width:110px" placeholder="90"></label></div>
        </div>
        <button class="btn2" id="credenti_save">Save settings</button> <span id="credenti_status" class="sub2"></span>
        <div style="margin-top:6px">
          <button class="btn2" id="credenti_run_aws" style="margin-right:6px">AWS IAM keys</button>
          <button class="btn2" id="credenti_run_m365" style="margin-right:6px">M365 app secrets</button>
          <button class="btn2" id="credenti_run_gcp" style="margin-right:6px">GCP SA keys</button>
          <button class="btn2" id="credenti_run_github" style="margin-right:6px">GitHub token</button>
          <button class="btn2" id="credenti_run_stored" style="margin-right:6px">Stored credentials</button>
        </div>
        <div id="credenti_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live mailbox forwarding-rule abuse detection — google workspace / microsoft 365 (v39)">
        <div class="sechead" style="margin-top:16px">Live mailbox forwarding-rule abuse detection — Google Workspace / Microsoft 365 (v39)</div>
        <div class="banner" style="margin-bottom:8px">Which mailboxes silently forward mail outside your organisation (Gmail automatic forwarding, Gmail filters, Outlook inbox rules) and which rules hide payment, password or security-alert mail — the persistence step of business e-mail compromise. Reuses the Google Workspace / M365 settings above; Google additionally needs the gmail.settings.basic scope in domain-wide delegation, M365 the MailboxSettings.Read permission. Read-only.</div>
        <div class="row">
          <div><label>Allowed forwarding domains <input id="mailforw_allowed_forward_domains"  placeholder="partner.com"></label></div>
        </div>
        <button class="btn2" id="mailforw_save">Save settings</button> <span id="mailforw_status" class="sub2"></span>
        <div style="margin-top:6px">
          <button class="btn2" id="mailforw_run_google" style="margin-right:6px">Check Google Workspace</button>
          <button class="btn2" id="mailforw_run_m365" style="margin-right:6px">Check Microsoft 365</button>
        </div>
        <div id="mailforw_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      </div>
    </details>
    <details class="rgroup" data-group="containers">
      <summary>Containers & Kubernetes <span class="rdesc">— clusters, RBAC, registries, images</span><span class="rcount">6</span></summary>
      <div class="rgroup-body">
      <div class="rsection" data-title="live kubernetes cluster scan (v24)">
        <div class="sechead" style="margin-top:16px">Live Kubernetes cluster scan (v24)</div>
    <div class="banner" style="margin-bottom:8px">Read-only: connects directly to a cluster's API server with a
      bearer token and checks for pods with elevated host access (privileged/hostNetwork/hostPID/hostIPC),
      ClusterRoleBindings granting cluster-admin to an unexpected subject, and namespaces with zero
      NetworkPolicies. Different from the kube-bench file-upload importer above (Findings tab &rarr; Evidence
      import) — this connects live instead of parsing an uploaded report.</div>
    <div class="row">
      <div><label>API server <input id="k8s_api" placeholder="https://10.0.0.5:6443"></label></div>
      <div><label>Bearer token <input id="k8s_token" type="password" placeholder="leave blank to keep current"></label></div>
      <div><label><input id="k8s_insecure" type="checkbox"> insecure_skip_tls_verify</label></div>
    </div>
    <button class="btn2" id="k8s_save">Save settings</button>
    <span id="k8s_status" class="sub2"></span>
    <button class="btn2" id="k8s_run" style="margin-top:6px;display:block">Run scan now</button>
    <div id="k8s_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live kubernetes rbac over-permission audit (v33)">
        <div class="sechead" style="margin-top:16px">Live Kubernetes RBAC over-permission audit (v33)</div>
    <div class="banner" style="margin-bottom:8px">Reuses the Kubernetes connection configured above. Checks
      RoleBindings and ClusterRoleBindings for broad groups (system:anonymous/unauthenticated/authenticated),
      wildcard and escalate/bind/impersonate rules, cluster-wide secret read, and the default ServiceAccount.
      The token needs list on roles/rolebindings/clusterroles/clusterrolebindings (see DEPLOYMENT.md).</div>
    <button class="btn2" id="rbac_run">Run RBAC audit</button>
    <div id="rbac_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live container registry scan (v25)">
        <div class="sechead" style="margin-top:16px">Live container registry scan (v25)</div>
    <div class="banner" style="margin-bottom:8px">Read-only: pulls EACH registry's OWN native vulnerability scan
      results (ECR's built-in image scanning; GCP Artifact Registry's Container Analysis). Reuses the SAME AWS/GCP
      credentials already configured above — no separate setup. Docker Hub is not covered (no free native
      vulnerability API to pull from).</div>
    <button class="btn2" id="creg_ecr_run">Pull ECR scan results</button>
    <button class="btn2" id="creg_gcr_run" style="margin-left:6px">Pull GCP registry scan results</button>
    <div id="creg_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live stale/eol container image scan (v29)">
        <div class="sechead" style="margin-top:16px">Live stale/EOL container image scan (v29)</div>
    <div class="banner" style="margin-bottom:8px">Reuses existing K8s/AWS credentials above. Checks against a
      small curated EOL-tag list and (ECR only) real image age — see SECURITY_MODEL.md for the honest limit on
      what "not matched" means.</div>
    <div class="row">
      <div><label>ECR staleness threshold (days) <input id="staleimg_days" type="number" min="1" value="180" style="width:90px"></label></div>
    </div>
    <button class="btn2" id="staleimg_save">Save settings</button>
    <span id="staleimg_status" class="sub2"></span>
    <div style="margin-top:6px">
      <button class="btn2" id="staleimg_k8s_run">Scan K8s cluster</button>
      <button class="btn2" id="staleimg_ecr_run" style="margin-left:6px">Scan ECR</button>
    </div>
    <div id="staleimg_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live docker hub public image exposure (v33)">
        <div class="sechead" style="margin-top:16px">Live Docker Hub public image exposure (v33)</div>
    <div class="banner" style="margin-bottom:8px">Lists what an ANONYMOUS caller can pull from your Docker Hub
      namespace — no Docker Hub credential is needed or stored. Repos matching "must be private" are HIGH;
      patterns like <span class="mono" style="padding:1px 4px">internal-*</span> are allowed.</div>
    <div class="row">
      <div><label>Namespace (org or user) <input id="dh_ns" placeholder="myorg"></label></div>
      <div><label>Must be private <input id="dh_private" placeholder="api, internal-*"></label></div>
      <div><label>Allowed public <input id="dh_public" placeholder="cli, sdk-*"></label></div>
    </div>
    <button class="btn2" id="dh_save">Save settings</button>
    <button class="btn2" id="dh_run" style="margin-left:6px">Scan Docker Hub</button>
    <div id="dh_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live kubernetes networkpolicy audit (v35)">
        <div class="sechead" style="margin-top:16px">Live Kubernetes NetworkPolicy audit (v35)</div>
        <div class="banner" style="margin-bottom:8px">Reuses the Kubernetes connection above. In namespaces
          that HAVE NetworkPolicies: pods no policy selects, missing default-deny, allow-all / 0.0.0.0/0 /
          all-namespaces rules, allow-all egress. (Namespaces with no policy at all are reported by the cluster
          scan.) Note: policies only work if your CNI enforces them.</div>
        <button class="btn2" id="netpol_run">Run NetworkPolicy audit</button>
        <div id="netpol_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      </div>
    </details>
    <details class="rgroup" data-group="network">
      <summary>Network & external exposure <span class="rdesc">— internet attack surface, edge, WAF, VPN, look-alike domains</span><span class="rcount">8</span></summary>
      <div class="rgroup-body">
      <div class="rsection" data-title="live internet attack-surface scan (shodan / censys, v27)">
        <div class="sechead" style="margin-top:16px">Live internet attack-surface scan (Shodan / Censys, v27)</div>
    <div class="banner" style="margin-bottom:8px">Bypasses the normal approval flow used by other OSINT-about-the-
      target tools (credential-handling reasons) — see SECURITY_MODEL.md's dedicated limitation entry. Still
      scope-checks the target before every run.</div>
    <div class="row">
      <div><label>Shodan API key <input id="asscn_shodan_key" type="password"></label></div>
      <div><label>Censys API ID <input id="asscn_censys_id"></label></div>
      <div><label>Censys API secret <input id="asscn_censys_secret" type="password"></label></div>
    </div>
    <button class="btn2" id="asscn_save">Save settings</button>
    <span id="asscn_status" class="sub2"></span>
    <div style="margin-top:6px">
      <button class="btn2" id="asscn_shodan_run">Run Shodan lookup</button>
      <button class="btn2" id="asscn_censys_run" style="margin-left:6px">Run Censys lookup</button>
    </div>
    <div id="asscn_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live cloudflare security config scan (v27)">
        <div class="sechead" style="margin-top:16px">Live Cloudflare security config scan (v27)</div>
    <div class="banner" style="margin-bottom:8px">Checks SSL/TLS mode, security level, and DNSSEC status for
      every zone in the configured Cloudflare account (or one named zone) — see SECURITY_MODEL.md for exactly
      what "weak SSL mode" means per Cloudflare's four modes.</div>
    <div class="row">
      <div><label>Cloudflare API token <input id="cfscn_token" type="password"></label></div>
      <div><label>Zone name (optional, blank = all zones) <input id="cfscn_zone" placeholder="example.com"></label></div>
    </div>
    <button class="btn2" id="cfscn_save">Save token</button>
    <span id="cfscn_status" class="sub2"></span>
    <button class="btn2" id="cfscn_run" style="margin-top:6px;display:block">Run Cloudflare scan</button>
    <div id="cfscn_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live look-alike / phishing domain monitoring (v33)">
        <div class="sechead" style="margin-top:16px">Live look-alike / phishing domain monitoring (v33)</div>
    <div class="banner" style="margin-bottom:8px">Generates look-alikes of your brand domains, checks which
      are live in DNS and when RDAP says they were registered. Passive: nothing is sent to the look-alike
      domains themselves. Every result is a lead, not proof of phishing.</div>
    <div class="row">
      <div><label>Brand domains <input id="look_brands" placeholder="example.com, example.io"></label></div>
      <div><label>Domains you own (never reported) <input id="look_owned" placeholder="example-login.com"></label></div>
      <div><label>"Newly registered" window (days) <input id="look_window" type="number" min="1" max="365" value="30" style="width:80px"></label></div>
    </div>
    <button class="btn2" id="look_save">Save settings</button>
    <button class="btn2" id="look_run" style="margin-left:6px">Check look-alike domains</button>
    <div id="look_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live dmarc / spf policy strength audit (v35)">
        <div class="sechead" style="margin-top:16px">Live DMARC / SPF policy strength audit (v35)</div>
        <div class="banner" style="margin-bottom:8px">Is mail spoofing actually blocked? Checks DMARC
          enforcement (p, pct, sp, rua, duplicate/invalid records) and SPF (all-qualifier, duplicate records,
          the 10-DNS-lookup limit counted through includes). Passive DNS only.</div>
        <div class="row"><div><label>Domains you send mail from <input id="emailpol_domains" placeholder="example.com, example.io"></label></div></div>
        <button class="btn2" id="emailpol_save">Save settings</button>
        <button class="btn2" id="emailpol_run" style="margin-left:6px">Check DMARC / SPF</button>
        <div id="emailpol_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live certificate transparency monitoring (v35)">
        <div class="sechead" style="margin-top:16px">Live Certificate Transparency monitoring (v35)</div>
        <div class="banner" style="margin-bottom:8px">Watches public CT logs (crt.sh) for NEW certificates on
          your domains — each run reports only what appeared since the last one. Flags undeclared subdomains
          (shadow IT) and, if you list your CAs, certificates from any other CA.</div>
        <div class="row">
          <div><label>Domains <input id="ctmon_domains" placeholder="example.com"></label></div>
          <div><label>Expected subdomains <input id="ctmon_subs" placeholder="www, api, mail*, *.staging"></label></div>
        </div>
        <div class="row">
          <div><label>Expected CAs (empty = don't check) <input id="ctmon_issuers" placeholder="Let's Encrypt, DigiCert"></label></div>
          <div><label>Look back (days) <input id="ctmon_days" type="number" min="1" max="365" value="30" style="width:90px"></label></div>
        </div>
        <button class="btn2" id="ctmon_save">Save settings</button>
        <button class="btn2" id="ctmon_run" style="margin-left:6px">Check CT logs</button>
        <div id="ctmon_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="dmarc aggregate-report analyzer — who sends as you, and are you ready for p=reject? (v36)">
        <div class="sechead" style="margin-top:16px">DMARC aggregate-report analyzer — who sends as you, and are you ready for p=reject? (v36)</div>
        <div class="banner" style="margin-bottom:8px">Collects the daily XML reports sent to your rua= address
          from Gmail over IMAP (read-only: nothing is marked read, moved or deleted) using a Gmail <b>App
          Password</b> — or upload report files by hand. Shows, per sending server, how much mail passes
          SPF/DKIM <i>alignment</i>, which senders are unknown, and whether tightening the policy would block
          real mail.</div>
        <div class="row">
          <div><label>Gmail address <input id="dmarcr_gmail" placeholder="you@gmail.com"></label></div>
          <div><label>Gmail App Password <input id="dmarcr_pw" type="password" placeholder="leave blank to keep current"></label></div>
          <div><label>Report address (your rua=) <input id="dmarcr_to" placeholder="dmarc-reports@mycs.app"></label></div>
        </div>
        <div class="row">
          <div><label>Known senders (IP/CIDR, *.host patterns, DKIM domains) <input id="dmarcr_known" placeholder="*.google.com, sendgrid.net, 203.0.113.0/24"></label></div>
          <div><label>Window (days) <input id="dmarcr_window" type="number" min="1" max="180" value="30" style="width:90px"></label></div>
        </div>
        <label><input type="checkbox" id="dmarcr_enabled" style="width:auto;display:inline-block;margin-right:6px">Collect new reports automatically once a day</label>
        <button class="btn2" id="dmarcr_save">Save settings</button> <span id="dmarcr_status" class="sub2"></span>
        <div class="row" style="margin-top:8px">
          <div><label>Or upload a report (.xml / .gz / .zip) <input id="dmarcr_file" type="file" accept=".xml,.gz,.zip"></label></div>
        </div>
        <button class="btn2" id="dmarcr_upload">Upload report</button>
        <button class="btn2" id="dmarcr_run" style="margin-left:6px">Collect &amp; analyze now</button>
        <div id="dmarcr_msg" class="sub2" style="margin-top:6px"></div>
        <div id="dmarcr_table" style="margin-top:8px"></div>
      </div>
      <div class="rsection" data-title="live WAF coverage and configuration audit (v40)">
        <div class="sechead" style="margin-top:16px">Live WAF coverage &amp; configuration audit (v40)</div>
        <div class="banner" style="margin-bottom:8px">Is every internet-facing entry point behind a web application firewall, and can that firewall actually block? AWS: public ALBs and CloudFront distributions without a web ACL, empty / count-only / unlogged ACLs; Azure: Application Gateways without WAF, disabled or Detection-mode policies (incl. Front Door); GCP: external backends without Cloud Armor, policies with no blocking rule. Reuses the cloud credentials above; read-only configuration review - nothing is sent to your applications and no rule is tested for evasion.</div>
        <div style="margin-top:6px">
          <button class="btn2" id="waf_run_aws" style="margin-right:6px">Audit AWS</button>
          <button class="btn2" id="waf_run_azure" style="margin-right:6px">Audit Azure</button>
          <button class="btn2" id="waf_run_gcp" style="margin-right:6px">Audit GCP</button>
        </div>
        <div id="waf_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="VPN configuration audit (v40)">
        <div class="sechead" style="margin-top:16px">VPN configuration audit (v40)</div>
        <div class="banner" style="margin-bottom:8px">Paste an OpenVPN profile / server config, a WireGuard config or a strongSwan ipsec.conf (+ ipsec.secrets) to find weak ciphers and digests, missing server / client verification, compression, DNS and IPv6 leaks, short pre-shared keys and credentials or private keys sitting in the file. Analysed in memory only - the text is not stored and findings never contain a key or password value. Where you can, delete private-key blocks before pasting.</div>
        <div class="row">
          <div><label>Format <select id="vpn_format"><option value="auto">auto-detect</option><option value="openvpn">OpenVPN</option><option value="wireguard">WireGuard</option><option value="ipsec">IPsec (strongSwan)</option></select></label></div>
          <div><label>Label (optional) <input id="vpn_label" placeholder="e.g. office gateway"></label></div>
          <div><label>Load from file <input id="vpn_file" type="file" accept=".ovpn,.conf,.txt,.secrets"></label></div>
        </div>
        <textarea id="vpn_text" rows="9" style="width:100%;font-family:monospace;font-size:12px;margin-top:6px" placeholder="paste the configuration text here"></textarea>
        <div style="margin-top:6px">
          <button class="btn2" id="vpn_run">Audit configuration</button>
        </div>
        <div id="vpn_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      </div>
    </details>
    <details class="rgroup" data-group="code">
      <summary>Code & supply chain <span class="rdesc">— GitHub, CI workflows, dependency risk</span><span class="rcount">6</span></summary>
      <div class="rgroup-body">
      <div class="rsection" data-title="push to github code scanning (v21)">
        <div class="sechead" style="margin-top:16px">Push to GitHub Code Scanning (v21)</div>
    <div class="banner" style="margin-bottom:8px">Uploads this assessment's SARIF report (same document as the
      "SARIF (CI/CD)" download above) directly into a GitHub repository's Security &rarr; Code scanning tab via
      GitHub's official upload API. Requires GitHub Advanced Security enabled on that repo and a token with
      <code>security_events: write</code>. Always an explicit push — never automatic.</div>
    <div class="row">
      <div><label>Repo (owner/name) <input id="ghcs_repo" placeholder="acme/webapp"></label></div>
      <div><label>Token <input id="ghcs_token" type="password" placeholder="leave blank to keep current"></label></div>
      <button class="btn2" id="ghcs_save">Save settings</button>
      <span id="ghcs_status" class="sub2"></span>
    </div>
    <div class="row" style="margin-top:6px">
      <div><label>Commit SHA <input id="ghcs_commit" placeholder="full 40-char SHA"></label></div>
      <div><label>Ref <input id="ghcs_ref" value="refs/heads/main"></label></div>
      <button class="btn2" id="ghcs_push">Push now</button>
    </div>
    <div id="ghcs_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live github org security posture scan (v28)">
        <div class="sechead" style="margin-top:16px">Live GitHub org security posture scan (v28)</div>
    <div class="banner" style="margin-bottom:8px">Reuses the SAME repo + token already configured for GitHub
      Code Scanning above (Overview tab). Checks org 2FA enforcement, default-branch protection, and secret
      scanning / push protection.</div>
    <button class="btn2" id="ghorg_run">Run GitHub org security scan</button>
    <div id="ghorg_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live github actions workflow security scan (v30)">
        <div class="sechead" style="margin-top:16px">Live GitHub Actions workflow security scan (v30)</div>
    <div class="banner" style="margin-bottom:8px">Reuses the SAME repo + token as above. Checks unpinned
      third-party actions, missing/overly-broad workflow permissions, and pull_request_target combined with
      untrusted PR-head checkout — a text-heuristic scan, not a full YAML parser; see SECURITY_MODEL.md.</div>
    <button class="btn2" id="ghact_run">Run GitHub Actions scan</button>
    <div id="ghact_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="software supply chain risk score (v29)">
        <div class="sechead" style="margin-top:16px">Software supply chain risk score (v29)</div>
    <div class="banner" style="margin-bottom:8px">No new credential — re-reads the SBOM already imported for this
      assessment (Overview tab evidence import) and checks dependency names against a small curated popular-package
      list for typosquat leads. Import an SBOM first if you haven't.</div>
    <div class="row">
      <div><label><input id="scrisk_live" type="checkbox"> Live-check npm/PyPI registry for each lead (v30) —
        confirmed-published leads are upgraded to HIGH severity</label></div>
    </div>
    <button class="btn2" id="scrisk_load">Load risk score</button>
    <button class="btn2" id="scrisk_scan" style="margin-left:6px">Scan &amp; create findings</button>
    <div id="scrisk_out" style="margin-top:8px"></div>
      </div>
      <div class="rsection" data-title="live ci/cd secrets & config audit — gitlab / circleci / jenkins (v35)">
        <div class="sechead" style="margin-top:16px">Live CI/CD secrets &amp; config audit — GitLab / CircleCI / Jenkins (v35)</div>
        <div class="banner" style="margin-bottom:8px">Read-only. Scans pipeline definitions for hardcoded
          secrets (shown redacted, never stored) and remote scripts piped into a shell, plus risky settings:
          unmasked/unprotected GitLab variables, CircleCI secrets passed to fork PRs, anonymous Jenkins access.
          GitLab variable values are discarded as soon as they are read.</div>
        <div class="row">
          <div><label>GitLab URL <input id="cicd_gl_url" placeholder="https://gitlab.com"></label></div>
          <div><label>GitLab projects <input id="cicd_gl_projects" placeholder="group/app, group/api"></label></div>
          <div><label>GitLab token (read_api) <input id="cicd_gl_token" type="password" placeholder="leave blank to keep current"></label></div>
        </div>
        <div class="row">
          <div><label>CircleCI projects <input id="cicd_cc_projects" placeholder="gh/org/repo"></label></div>
          <div><label>CircleCI token <input id="cicd_cc_token" type="password" placeholder="leave blank to keep current"></label></div>
        </div>
        <div class="row">
          <div><label>Jenkins URL <input id="cicd_jk_url" placeholder="https://jenkins.example.com"></label></div>
          <div><label>Jenkins user <input id="cicd_jk_user" placeholder="audit-bot"></label></div>
          <div><label>Jenkins API token <input id="cicd_jk_token" type="password" placeholder="leave blank to keep current"></label></div>
        </div>
        <button class="btn2" id="cicd_save">Save settings</button> <span id="cicd_status" class="sub2"></span>
        <div style="margin-top:6px">
          <button class="btn2" id="cicd_gl_run">Audit GitLab</button>
          <button class="btn2" id="cicd_cc_run" style="margin-left:6px">Audit CircleCI</button>
          <button class="btn2" id="cicd_jk_run" style="margin-left:6px">Audit Jenkins</button>
        </div>
        <div id="cicd_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="secrets-in-git-history scan (v39)">
        <div class="sechead" style="margin-top:16px">Secrets-in-git-history scan (v39)</div>
        <div class="banner" style="margin-bottom:8px">Secrets that were ever committed to the connected GitHub repository — including ones already deleted from the code but still in every clone. Walks the last N commits' added lines with the same patterns as the secrets scanner; only redacted values are stored. Reuses the GitHub repository and token configured for code scanning; read-only.</div>
        <div class="row">
          <div><label>Commits to scan <input id="githisto_max_commits" type="number" style="width:110px" placeholder="300"></label></div>
          <div><label>Repository (optional, owner/name) <input id="githisto_repo"  placeholder="default: code-scanning repo"></label></div>
          <div><label>Branch (optional) <input id="githisto_branch"  placeholder="default branch"></label></div>
        </div>
        <button class="btn2" id="githisto_save">Save settings</button> <span id="githisto_status" class="sub2"></span>
        <div style="margin-top:6px">
          <button class="btn2" id="githisto_run">Scan git history</button>
        </div>
        <div id="githisto_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      </div>
    </details>
    <details class="rgroup" data-group="vulnfeeds">
      <summary>Vulnerability feeds <span class="rdesc">— Dependabot, Snyk, Tenable / Qualys</span><span class="rcount">3</span></summary>
      <div class="rgroup-body">
      <div class="rsection" data-title="import github dependabot alerts (v23)">
        <div class="sechead" style="margin-top:16px">Import GitHub Dependabot alerts (v23)</div>
    <div class="banner" style="margin-bottom:8px">Read-only: pulls this repo's EXISTING Dependabot alerts in as
      findings (the mirror image of the push above). Reuses the same repo/token configured above.</div>
    <button class="btn2" id="ddb_run">Import open Dependabot alerts</button>
    <div id="ddb_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live snyk / dependabot vulnerability feed (v31)">
        <div class="sechead" style="margin-top:16px">Live Snyk / Dependabot vulnerability feed (v31)</div>
    <div class="banner" style="margin-bottom:8px">Snyk pulls EXISTING aggregated issues for one configured
      org+project via a Snyk API token. Dependabot here is a convenience button for the SAME import as the
      Overview tab's Dependabot button above.</div>
    <div class="row">
      <div><label>Snyk org ID <input id="snyk_org" placeholder="org id"></label></div>
      <div><label>Snyk project ID <input id="snyk_project" placeholder="project id"></label></div>
    </div>
    <div class="row" style="margin-top:6px">
      <div><label>Snyk API token <input id="snyk_token" type="password" placeholder="leave blank to keep current"></label></div>
    </div>
    <button class="btn2" id="snyk_save">Save settings</button>
    <span id="snyk_status" class="sub2"></span>
    <div style="margin-top:6px">
      <button class="btn2" id="snyk_run">Pull Snyk issues</button>
      <button class="btn2" id="feed_ddb_run" style="margin-left:6px">Import Dependabot alerts</button>
    </div>
    <div id="snyk_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      <div class="rsection" data-title="live tenable.io / qualys api connection (v24)">
        <div class="sechead" style="margin-top:16px">Live Tenable.io / Qualys API connection (v24)</div>
    <div class="banner" style="margin-bottom:8px">Read-only: pulls EXISTING scan results already in your vendor
      account via its own API, rather than a manual export/upload. Tenable.io uses an access key + secret key
      pair; Qualys uses username + password (Basic Auth). Neither secret is echoed back.</div>
    <div class="row">
      <div><label>Tenable access key <input id="tenable_akey" placeholder="access key"></label></div>
      <div><label>Tenable secret key <input id="tenable_skey" type="password" placeholder="leave blank to keep current"></label></div>
      <button class="btn2" id="tenable_save">Save Tenable settings</button>
      <span id="tenable_status" class="sub2"></span>
    </div>
    <button class="btn2" id="tenable_run" style="margin-top:6px">Pull Tenable.io results</button>
    <div id="tenable_msg" class="sub2" style="margin-top:6px"></div>
    <div class="row" style="margin-top:10px">
      <div><label>Qualys username <input id="qualys_user" placeholder="username"></label></div>
      <div><label>Qualys password <input id="qualys_pass" type="password" placeholder="leave blank to keep current"></label></div>
      <button class="btn2" id="qualys_save">Save Qualys settings</button>
      <span id="qualys_status" class="sub2"></span>
    </div>
    <button class="btn2" id="qualys_run" style="margin-top:6px">Pull Qualys results</button>
    <div id="qualys_msg" class="sub2" style="margin-top:6px"></div>
      </div>
      </div>
    </details>
    <details class="rgroup" data-group="alerts">
      <summary>Alerts & automation <span class="rdesc">— chat alerts, paging, automatic tickets</span><span class="rcount">3</span></summary>
      <div class="rgroup-body">
      <div class="rsection" data-title="live slack / teams alerts for critical findings (v25)">
        <div class="sechead" style="margin-top:16px">Live Slack / Teams alerts for CRITICAL findings (v25)</div>
    <div class="banner" style="margin-bottom:8px">ADDITIVE alongside the existing generic webhook (Overview tab) —
      sends a richer, platform-native formatted message (Slack Block Kit / Teams MessageCard) specifically for
      new CRITICAL findings. Configure either, both, or neither independently of the generic webhook.</div>
    <div class="row">
      <div><label>Slack incoming webhook URL <input id="slkt_slack" placeholder="https://hooks.slack.com/services/..."></label></div>
      <div><label>Teams incoming webhook URL <input id="slkt_teams" placeholder="https://outlook.office.com/webhook/..."></label></div>
    </div>
    <button class="btn2" id="slkt_save">Save settings</button>
    <span id="slkt_status" class="sub2"></span>
      </div>
      <div class="rsection" data-title="live pagerduty / opsgenie incident alerting (v28)">
        <div class="sechead" style="margin-top:16px">Live PagerDuty / Opsgenie incident alerting (v28)</div>
    <div class="banner" style="margin-bottom:8px">A THIRD, ADDITIVE CRITICAL-finding alert channel alongside the
      two above — for real on-call escalation. Configure either, both, or neither independently.</div>
    <div class="row">
      <div><label>PagerDuty routing key <input id="incal_pd" type="password"></label></div>
      <div><label>Opsgenie API key <input id="incal_og" type="password"></label></div>
      <div><label>Opsgenie region <select id="incal_og_region"><option value="us">US</option><option value="eu">EU</option></select></label></div>
    </div>
    <button class="btn2" id="incal_save">Save settings</button>
    <span id="incal_status" class="sub2"></span>
      </div>
      <div class="rsection" data-title="automatic ticket creation for new findings (v29)">
        <div class="sechead" style="margin-top:16px">Automatic ticket creation for new findings (v29)</div>
    <div class="banner" style="margin-bottom:8px">Opt-in. Uses the SAME ticket tracker configured below
      (Ticket tracker panel — GitHub/Jira/ServiceNow/Linear) — this only adds an automatic trigger on top of it.
      Fires once, at finding creation time only (not on a later severity re-score), and never overwrites a
      ticket a human already created manually.</div>
    <div class="row">
      <div><label><input id="atck_enabled" type="checkbox"> Enabled</label></div>
    </div>
    <div class="row" style="margin-top:4px">
      <div><label><input id="atck_sev_critical" type="checkbox"> CRITICAL</label></div>
      <div><label><input id="atck_sev_high" type="checkbox"> HIGH</label></div>
      <div><label><input id="atck_sev_medium" type="checkbox"> MEDIUM</label></div>
      <div><label><input id="atck_sev_low" type="checkbox"> LOW</label></div>
    </div>
    <button class="btn2" id="atck_save">Save settings</button>
    <span id="atck_status" class="sub2"></span>
      </div>
      </div>
    </details>
    `;
  wirePublicLinks();
  wirePdfSigning();
  wireGithubCodeScanning();
  wireAwsScan();
  wireGcpScan();
  wireAzureScan();
  wireK8sScan();
  wireVulnPlatformImport();
  wireCloudRemediation();
  wireContainerRegistryScan();
  wireSlackTeamsAlerts();
  wireIncidentAlerting();
  wireAutoTicketing();
  wireCloudRescan();
  wireCloudCostMonitor();
  wireAttackSurfaceScan();
  wireIamOverexposureScan();
  wireCloudflareScan();
  wireCredentialLeakCheck();
  wireSecretsManagerScan();
  wireGithubOrgSecurityScan();
  wireGithubActionsScan();
  wireIdentityProviderScan();
  wireStaleImageScan();
  wireSlackWorkspaceScan();
  wireSupplyChainRisk();
  wireCrossCloudRiskScore();
  wireCloudNativeFindings();
  wirePublicDbExposureScan();
  wireVulnFeedImport();
  wireIacDrift();
  wireK8sRbacAudit();
  wireLookalikeDomains();
  wireDockerHubExposure();
  wireCicdAudit();
  wireEmailPolicy();
  wireCtMonitor();
  wireK8sNetpol();
  wireDmarcReports();
  wireCloudLoggingAudit();
  wireThirdpartyApps();
  wireResourceTagging();
  wireServerlessAudit();
  wireCredentialAge();
  wireMailForwarding();
  wireSnapshotExposure();
  wireGitHistorySecrets();
  wireWafAudit();
  wireBackupDr();
  wireVpnAudit();
  wireReportGroups();
  const show = async (type) => { const j = await fetchJSON(`/security/api/assessments/${current.id}/report?type=${type}`); $("rep_out").textContent = JSON.stringify(j.report, null, 2); };
  $("rep_tech").onclick = () => show("technical");
  $("rep_exec").onclick = () => show("executive");
  $("rep_findings").onclick = () => show("findings_json");
  $("rep_evidence").onclick = () => show("evidence_manifest");
  $("rep_compliance").onclick = async () => {
    const j = await fetchJSON(`/security/api/assessments/${current.id}/report?type=compliance`);
    const r = j.report;
    const pct = r.coverage.mapped_fraction === null ? "—" : Math.round(r.coverage.mapped_fraction * 100) + "%";
    $("rep_out").innerHTML = `
      <div class="sub2">${r.note}</div>
      <div class="sub2" style="margin-top:6px">Mapped: ${r.coverage.mapped_count}/${r.total_findings} (${pct}) —
        exact: ${r.coverage.exact_match_count}, keyword: ${r.coverage.keyword_match_count},
        coarse fallback: ${r.coverage.coarse_fallback_count}, unmapped: ${r.coverage.unmapped_count}</div>
      <div class="sechead" style="margin-top:12px">By OWASP Top 10 (2021)</div>
      ${r.by_owasp.length ? `<table><tr><th>id</th><th>category</th><th>count</th></tr>
        ${r.by_owasp.map(b=>`<tr><td>${b.id}</td><td>${b.name}</td><td>${b.count}</td></tr>`).join("")}
        </table>` : '<span class="empty">none mapped</span>'}
      <div class="sechead" style="margin-top:12px">By CIS Control v8</div>
      ${r.by_cis.length ? `<table><tr><th>id</th><th>control</th><th>count</th></tr>
        ${r.by_cis.map(b=>`<tr><td>${b.id}</td><td>${b.name}</td><td>${b.count}</td></tr>`).join("")}
        </table>` : '<span class="empty">none mapped</span>'}
      <div class="sechead" style="margin-top:12px">By NIST SP 800-53 Rev. 5 (v19)</div>
      ${r.by_nist && r.by_nist.length ? `<table><tr><th>id</th><th>control</th><th>count</th></tr>
        ${r.by_nist.map(b=>`<tr><td>${b.id}</td><td>${b.name}</td><td>${b.count}</td></tr>`).join("")}
        </table>` : '<span class="empty">none mapped</span>'}
      <div class="sechead" style="margin-top:12px">By ISO/IEC 27001:2022 Annex A (v19)</div>
      ${r.by_iso && r.by_iso.length ? `<table><tr><th>id</th><th>control</th><th>count</th></tr>
        ${r.by_iso.map(b=>`<tr><td>${b.id}</td><td>${b.name}</td><td>${b.count}</td></tr>`).join("")}
        </table>` : '<span class="empty">none mapped</span>'}
      ${r.unmapped_findings.length ? `<div class="sechead" style="margin-top:12px">Unmapped findings</div>
        <table><tr><th>title</th><th>category</th></tr>
        ${r.unmapped_findings.map(f=>`<tr><td>${f.title}</td><td>${f.category}</td></tr>`).join("")}
        </table>` : ''}
    `;
  };
}

function wirePdfSigning() {
  const refresh = async () => {
    const j = await fetchJSON("/security/api/settings/pdf-signing");
    const s = j.settings;
    $("pdfsig_status").textContent = s.configured
      ? `Keypair active — fingerprint ${s.public_key_fingerprint.slice(0,16)}... (generated ${new Date(s.generated_at*1000).toLocaleString()})`
      : "No keypair yet — one is generated automatically the first time you download a Signed PDF.";
  };
  refresh();
  $("pdfsig_rotate").onclick = async () => {
    try {
      await fetchJSON("/security/api/settings/pdf-signing/rotate-keypair", {method: "POST", body: "{}"});
      await refresh();
    } catch (e) {
      $("pdfsig_status").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireGithubCodeScanning() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/github-code-scanning");
    $("ghcs_repo").value = j.settings.repo || "";
    $("ghcs_status").textContent = j.settings.token_configured ? "token configured" : "no token configured";
  })();
  $("ghcs_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/github-code-scanning", {
      method: "POST", body: JSON.stringify({ repo: $("ghcs_repo").value, token: $("ghcs_token").value || null }),
    });
    $("ghcs_token").value = "";
    $("ghcs_status").textContent = j.settings.token_configured ? "token configured" : "no token configured";
  };
  $("ghcs_push").onclick = async () => {
    $("ghcs_msg").textContent = "Pushing...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/github-code-scanning/push`, {
        method: "POST", body: JSON.stringify({ commit_sha: $("ghcs_commit").value, ref: $("ghcs_ref").value }),
      });
      $("ghcs_msg").textContent = `Pushed. GitHub response: ${JSON.stringify(j.result)}`;
    } catch (e) {
      $("ghcs_msg").textContent = `Failed: ${e.message}`;
    }
  };
  $("ddb_run").onclick = async () => {
    $("ddb_msg").textContent = "Importing...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/dependabot-import/run`, {
        method: "POST", body: JSON.stringify({ state: "open" }),
      });
      $("ddb_msg").textContent = `Imported ${j.findings.length} alert(s) as findings.`;
    } catch (e) {
      $("ddb_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireAwsScan() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/aws-scan");
    $("aws_akid").value = j.settings.access_key_id || "";
    $("aws_region").value = j.settings.region || "us-east-1";
    $("aws_status").textContent = j.settings.secret_configured ? "secret key configured" : "no secret key configured";
  })();
  $("aws_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/aws-scan", {
      method: "POST", body: JSON.stringify({
        access_key_id: $("aws_akid").value, secret_access_key: $("aws_secret").value || null,
        region: $("aws_region").value,
      }),
    });
    $("aws_secret").value = "";
    $("aws_status").textContent = j.settings.secret_configured ? "secret key configured" : "no secret key configured";
  };
  $("aws_run").onclick = async () => {
    $("aws_msg").textContent = "Scanning...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/aws-scan/run`, {method: "POST", body: "{}"});
      $("aws_msg").textContent = `Scan complete — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("aws_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireGcpScan() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/gcp-scan");
    $("gcp_project").value = j.settings.project_id || "";
    $("gcp_status").textContent = j.settings.configured ? `configured (${j.settings.client_email})` : "no service account key configured";
  })();
  $("gcp_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/gcp-scan", {
      method: "POST", body: JSON.stringify({
        project_id: $("gcp_project").value, service_account_json: $("gcp_sa_json").value || null,
      }),
    });
    $("gcp_sa_json").value = "";
    $("gcp_status").textContent = j.settings.configured ? `configured (${j.settings.client_email})` : "no service account key configured";
  };
  $("gcp_run").onclick = async () => {
    $("gcp_msg").textContent = "Scanning...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/gcp-scan/run`, {method: "POST", body: "{}"});
      $("gcp_msg").textContent = `Scan complete — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("gcp_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireAzureScan() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/azure-scan");
    $("azure_tenant").value = j.settings.tenant_id || "";
    $("azure_client").value = j.settings.client_id || "";
    $("azure_sub").value = j.settings.subscription_id || "";
    $("azure_status").textContent = j.settings.secret_configured ? "secret configured" : "no secret configured";
  })();
  $("azure_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/azure-scan", {
      method: "POST", body: JSON.stringify({
        tenant_id: $("azure_tenant").value, client_id: $("azure_client").value,
        subscription_id: $("azure_sub").value, client_secret: $("azure_secret").value || null,
      }),
    });
    $("azure_secret").value = "";
    $("azure_status").textContent = j.settings.secret_configured ? "secret configured" : "no secret configured";
  };
  $("azure_run").onclick = async () => {
    $("azure_msg").textContent = "Scanning...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/azure-scan/run`, {method: "POST", body: "{}"});
      $("azure_msg").textContent = `Scan complete — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("azure_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireK8sScan() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/k8s-scan");
    $("k8s_api").value = j.settings.api_server || "";
    $("k8s_insecure").checked = !!j.settings.insecure_skip_tls_verify;
    $("k8s_status").textContent = j.settings.token_configured ? "token configured" : "no token configured";
  })();
  $("k8s_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/k8s-scan", {
      method: "POST", body: JSON.stringify({
        api_server: $("k8s_api").value, bearer_token: $("k8s_token").value || null,
        insecure_skip_tls_verify: $("k8s_insecure").checked,
      }),
    });
    $("k8s_token").value = "";
    $("k8s_status").textContent = j.settings.token_configured ? "token configured" : "no token configured";
  };
  $("k8s_run").onclick = async () => {
    $("k8s_msg").textContent = "Scanning...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/k8s-scan/run`, {method: "POST", body: "{}"});
      $("k8s_msg").textContent = `Scan complete — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("k8s_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireVulnPlatformImport() {
  (async () => {
    const jt = await fetchJSON("/security/api/settings/tenable-scan");
    $("tenable_akey").value = jt.settings.access_key || "";
    $("tenable_status").textContent = jt.settings.secret_configured ? "secret key configured" : "no secret key configured";
    const jq = await fetchJSON("/security/api/settings/qualys-live-scan");
    $("qualys_user").value = jq.settings.username || "";
    $("qualys_status").textContent = jq.settings.password_configured ? "password configured" : "no password configured";
  })();
  $("tenable_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/tenable-scan", {
      method: "POST", body: JSON.stringify({ access_key: $("tenable_akey").value, secret_key: $("tenable_skey").value || null }),
    });
    $("tenable_skey").value = "";
    $("tenable_status").textContent = j.settings.secret_configured ? "secret key configured" : "no secret key configured";
  };
  $("tenable_run").onclick = async () => {
    $("tenable_msg").textContent = "Pulling...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/vuln-platform/tenable/run`, {method: "POST", body: "{}"});
      $("tenable_msg").textContent = `Pull complete — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("tenable_msg").textContent = `Failed: ${e.message}`;
    }
  };
  $("qualys_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/qualys-live-scan", {
      method: "POST", body: JSON.stringify({ username: $("qualys_user").value, password: $("qualys_pass").value || null }),
    });
    $("qualys_pass").value = "";
    $("qualys_status").textContent = j.settings.password_configured ? "password configured" : "no password configured";
  };
  $("qualys_run").onclick = async () => {
    $("qualys_msg").textContent = "Pulling...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/vuln-platform/qualys/run`, {method: "POST", body: "{}"});
      $("qualys_msg").textContent = `Pull complete — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("qualys_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireCloudRemediation() {
  $("crem_propose").onclick = async () => {
    $("crem_msg").textContent = "Proposing...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/cloud-remediation/propose`, {
        method: "POST", body: JSON.stringify({
          action_type: $("crem_action").value, target: $("crem_target").value,
          finding_id: $("crem_finding").value || null,
        }),
      });
      $("crem_approval").value = j.approval.id;
      $("crem_msg").textContent = `Proposed — approval ${j.approval.id} needs TWO different approvers (Approvals tab) before it can run.`;
    } catch (e) {
      $("crem_msg").textContent = `Failed: ${e.message}`;
    }
  };
  $("crem_execute").onclick = async () => {
    $("crem_exec_msg").textContent = "Executing...";
    try {
      const j = await fetchJSON(`/security/api/cloud-remediation/${$("crem_approval").value}/execute`, {
        method: "POST", body: JSON.stringify({ assessment_id: current.id }),
      });
      $("crem_exec_msg").textContent = `Executed. Before: ${JSON.stringify(j.record.before)} — After: ${JSON.stringify(j.record.after)}`;
    } catch (e) {
      $("crem_exec_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireContainerRegistryScan() {
  const run = async (provider) => {
    $("creg_msg").textContent = "Pulling...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/container-registry/${provider}/run`, {method: "POST", body: "{}"});
      $("creg_msg").textContent = `Pull complete (${provider}) — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("creg_msg").textContent = `Failed: ${e.message}`;
    }
  };
  $("creg_ecr_run").onclick = () => run("ecr");
  $("creg_gcr_run").onclick = () => run("gcr");
}

function wireSlackTeamsAlerts() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/slack-teams-alerts");
    $("slkt_slack").value = j.settings.slack_webhook_url || "";
    $("slkt_teams").value = j.settings.teams_webhook_url || "";
    $("slkt_status").textContent = (j.settings.slack_webhook_url ? "Slack configured. " : "") +
      (j.settings.teams_webhook_url ? "Teams configured." : "");
  })();
  $("slkt_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/slack-teams-alerts", {
      method: "POST", body: JSON.stringify({
        slack_webhook_url: $("slkt_slack").value, teams_webhook_url: $("slkt_teams").value,
      }),
    });
    $("slkt_status").textContent = (j.settings.slack_webhook_url ? "Slack configured. " : "") +
      (j.settings.teams_webhook_url ? "Teams configured." : "");
  };
}

function wireIncidentAlerting() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/incident-alerting");
    $("incal_og_region").value = j.settings.opsgenie_region || "us";
    $("incal_status").textContent =
      (j.settings.pagerduty_routing_key_configured ? "PagerDuty configured. " : "") +
      (j.settings.opsgenie_api_key_configured ? "Opsgenie configured." : "");
  })();
  $("incal_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/incident-alerting", {
      method: "POST", body: JSON.stringify({
        pagerduty_routing_key: $("incal_pd").value || undefined,
        opsgenie_api_key: $("incal_og").value || undefined,
        opsgenie_region: $("incal_og_region").value,
      }),
    });
    $("incal_status").textContent =
      (j.settings.pagerduty_routing_key_configured ? "PagerDuty configured. " : "") +
      (j.settings.opsgenie_api_key_configured ? "Opsgenie configured." : "");
  };
}

function wireAutoTicketing() {
  const sevBoxes = {
    CRITICAL: "atck_sev_critical", HIGH: "atck_sev_high", MEDIUM: "atck_sev_medium", LOW: "atck_sev_low",
  };
  (async () => {
    const j = await fetchJSON("/security/api/settings/auto-ticketing");
    $("atck_enabled").checked = !!j.settings.enabled;
    const active = new Set(j.settings.trigger_severities || []);
    for (const sev in sevBoxes) $(sevBoxes[sev]).checked = active.has(sev);
    $("atck_status").textContent = j.settings.enabled
      ? `Enabled for: ${(j.settings.trigger_severities || []).join(", ") || "(none selected)"}`
      : "Disabled.";
  })();
  $("atck_save").onclick = async () => {
    const trigger_severities = Object.keys(sevBoxes).filter(sev => $(sevBoxes[sev]).checked);
    const j = await fetchJSON("/security/api/settings/auto-ticketing", {
      method: "POST", body: JSON.stringify({enabled: $("atck_enabled").checked, trigger_severities}),
    });
    $("atck_status").textContent = j.settings.enabled
      ? `Enabled for: ${(j.settings.trigger_severities || []).join(", ") || "(none selected)"}`
      : "Disabled.";
  };
}

function wireCloudRescan() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/cloud-rescan");
    $("crsc_enabled").checked = !!j.settings.enabled;
    $("crsc_interval").value = j.settings.interval_s;
    $("crsc_status").textContent = j.settings.last_run_at ? `last ran ${new Date(j.settings.last_run_at*1000).toLocaleString()}` : "never run yet";
  })();
  $("crsc_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/cloud-rescan", {
      method: "POST", body: JSON.stringify({
        enabled: $("crsc_enabled").checked, interval_s: parseInt($("crsc_interval").value, 10) || 86400,
      }),
    });
    $("crsc_status").textContent = j.settings.last_run_at ? `last ran ${new Date(j.settings.last_run_at*1000).toLocaleString()}` : "never run yet";
  };
  $("crsc_run").onclick = async () => {
    $("crsc_msg").textContent = "Running...";
    try {
      const j = await fetchJSON("/security/api/cloud-rescan/run-now", {method: "POST", body: "{}"});
      const parts = Object.entries(j.results).map(([k,v]) => `${k}: ${v}`).join(", ");
      $("crsc_msg").textContent = parts ? `Ran — ${parts} finding(s) created.` : "Ran — nothing to do (not enabled, no open assessment, or no provider configured).";
    } catch (e) {
      $("crsc_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireCloudCostMonitor() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/cloud-cost-monitor");
    $("ccm_lookback").value = j.settings.lookback_days;
    $("ccm_mult").value = j.settings.anomaly_multiplier;
    $("ccm_floor").value = j.settings.min_absolute_increase_usd;
  })();
  $("ccm_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/cloud-cost-monitor", {
      method: "POST", body: JSON.stringify({
        lookback_days: parseInt($("ccm_lookback").value, 10) || 14,
        anomaly_multiplier: parseFloat($("ccm_mult").value) || 2.0,
        min_absolute_increase_usd: parseFloat($("ccm_floor").value) || 5.0,
      }),
    });
    $("ccm_status").textContent = "Saved.";
  };
  $("ccm_load_daily").onclick = async () => {
    $("ccm_out").textContent = "Loading...";
    try {
      const j = await fetchJSON("/security/api/cloud-cost-monitor/daily");
      $("ccm_out").innerHTML = j.daily.map(d => `${d.date}: $${d.amount_usd.toFixed(2)}`).join("<br>") || "(no data)";
    } catch (e) {
      $("ccm_out").textContent = `Failed: ${e.message}`;
    }
  };
  $("ccm_check").onclick = async () => {
    $("ccm_out").textContent = "Checking...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/cloud-cost-monitor/check`, {method: "POST", body: "{}"});
      const r = j.result;
      $("ccm_out").innerHTML = r.anomaly
        ? `<b>Anomaly detected</b> on ${r.latest_date}: $${r.latest_amount_usd.toFixed(2)} vs prior avg $${r.mean_prior_days_usd.toFixed(2)} — finding created.`
        : `No anomaly — ${r.reason || "spend within normal range"}.`;
    } catch (e) {
      $("ccm_out").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireAttackSurfaceScan() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/attack-surface-scan");
    $("asscn_censys_id").value = j.settings.censys_api_id || "";
    $("asscn_status").textContent =
      (j.settings.shodan_key_configured ? "Shodan configured. " : "") +
      (j.settings.censys_secret_configured ? "Censys configured." : "");
  })();
  $("asscn_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/attack-surface-scan", {
      method: "POST", body: JSON.stringify({
        shodan_api_key: $("asscn_shodan_key").value || undefined,
        censys_api_id: $("asscn_censys_id").value || undefined,
        censys_api_secret: $("asscn_censys_secret").value || undefined,
      }),
    });
    $("asscn_status").textContent =
      (j.settings.shodan_key_configured ? "Shodan configured. " : "") +
      (j.settings.censys_secret_configured ? "Censys configured." : "");
  };
  const run = async (provider) => {
    $("asscn_msg").textContent = "Looking up...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/attack-surface-scan/${provider}/run`, {method: "POST", body: "{}"});
      $("asscn_msg").textContent = `Lookup complete (${provider}) — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("asscn_msg").textContent = `Failed: ${e.message}`;
    }
  };
  $("asscn_shodan_run").onclick = () => run("shodan");
  $("asscn_censys_run").onclick = () => run("censys");
}

function wireIamOverexposureScan() {
  const run = async (provider) => {
    $("iamov_msg").textContent = "Scanning...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/iam-overexposure-scan/${provider}/run`, {method: "POST", body: "{}"});
      $("iamov_msg").textContent = `Scan complete (${provider}) — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("iamov_msg").textContent = `Failed: ${e.message}`;
    }
  };
  $("iamov_aws_run").onclick = () => run("aws");
  $("iamov_gcp_run").onclick = () => run("gcp");
  $("iamov_azure_run").onclick = () => run("azure");
}

function wireCloudflareScan() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/cloudflare-scan");
    $("cfscn_status").textContent = j.settings.api_token_configured ? "Token configured." : "Not configured.";
  })();
  $("cfscn_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/cloudflare-scan", {
      method: "POST", body: JSON.stringify({api_token: $("cfscn_token").value || undefined}),
    });
    $("cfscn_status").textContent = j.settings.api_token_configured ? "Token configured." : "Not configured.";
  };
  $("cfscn_run").onclick = async () => {
    $("cfscn_msg").textContent = "Scanning...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/cloudflare-scan/run`, {
        method: "POST", body: JSON.stringify({zone_name: $("cfscn_zone").value || undefined}),
      });
      $("cfscn_msg").textContent = `Scan complete — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("cfscn_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireCredentialLeakCheck() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/credential-leak-check");
    $("hibp_emails").value = (j.settings.employee_emails || []).join("\n");
    $("hibp_status").textContent = j.settings.api_key_configured
      ? `Configured — ${j.settings.employee_emails.length} email(s).` : "Not configured.";
  })();
  $("hibp_save").onclick = async () => {
    const emails = $("hibp_emails").value.split("\n").map(s => s.trim()).filter(Boolean);
    const j = await fetchJSON("/security/api/settings/credential-leak-check", {
      method: "POST", body: JSON.stringify({api_key: $("hibp_key").value || undefined, employee_emails: emails}),
    });
    $("hibp_status").textContent = j.settings.api_key_configured
      ? `Configured — ${j.settings.employee_emails.length} email(s).` : "Not configured.";
  };
  $("hibp_run").onclick = async () => {
    $("hibp_msg").textContent = "Checking (this can take a few seconds per email)...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/credential-leak-check/run`, {method: "POST", body: "{}"});
      $("hibp_msg").textContent = `Check complete — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("hibp_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireSecretsManagerScan() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/secrets-manager-scan");
    $("smsc_stale").value = j.settings.staleness_days;
    $("smsc_vaddr").value = j.settings.vault_addr || "";
    $("smsc_status").textContent = j.settings.vault_token_configured ? "Vault token configured." : "";
  })();
  $("smsc_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/secrets-manager-scan", {
      method: "POST", body: JSON.stringify({
        staleness_days: parseInt($("smsc_stale").value, 10) || 365,
        vault_addr: $("smsc_vaddr").value || undefined,
        vault_token: $("smsc_vtoken").value || undefined,
      }),
    });
    $("smsc_status").textContent = j.settings.vault_token_configured ? "Vault token configured." : "";
  };
  const run = async (provider) => {
    $("smsc_msg").textContent = "Scanning...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/secrets-manager-scan/${provider}/run`, {method: "POST", body: "{}"});
      $("smsc_msg").textContent = `Scan complete (${provider}) — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("smsc_msg").textContent = `Failed: ${e.message}`;
    }
  };
  $("smsc_aws_run").onclick = () => run("aws");
  $("smsc_gcp_run").onclick = () => run("gcp");
  $("smsc_vault_run").onclick = () => run("vault");
}

function wireGithubOrgSecurityScan() {
  $("ghorg_run").onclick = async () => {
    $("ghorg_msg").textContent = "Scanning...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/github-org-security-scan/run`, {method: "POST", body: "{}"});
      $("ghorg_msg").textContent = `Scan complete — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("ghorg_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireGithubActionsScan() {
  $("ghact_run").onclick = async () => {
    $("ghact_msg").textContent = "Scanning...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/github-actions-scan/run`, {method: "POST", body: "{}"});
      $("ghact_msg").textContent = `Scan complete — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("ghact_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireIdentityProviderScan() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/identity-provider-scan");
    $("idp_google_admin").value = j.settings.google_admin_email || "";
    $("idp_m365_tenant").value = j.settings.m365_tenant_id || "";
    $("idp_m365_client").value = j.settings.m365_client_id || "";
    $("idp_status").textContent = (j.settings.google_configured ? "Google configured. " : "") +
      (j.settings.m365_configured ? "M365 configured." : "");
  })();
  $("idp_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/identity-provider-scan", {
      method: "POST", body: JSON.stringify({
        google_service_account_json_text: $("idp_google_sa").value || undefined,
        google_admin_email: $("idp_google_admin").value,
        m365_tenant_id: $("idp_m365_tenant").value, m365_client_id: $("idp_m365_client").value,
        m365_client_secret: $("idp_m365_secret").value || undefined,
      }),
    });
    $("idp_status").textContent = (j.settings.google_configured ? "Google configured. " : "") +
      (j.settings.m365_configured ? "M365 configured." : "");
    $("idp_google_sa").value = ""; $("idp_m365_secret").value = "";
  };
  const run = async (provider, check) => {
    $("idp_msg").textContent = "Scanning...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/identity-provider-scan/${provider}/${check}/run`, {method: "POST", body: "{}"});
      $("idp_msg").textContent = `Scan complete (${provider}/${check}) — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("idp_msg").textContent = `Failed: ${e.message}`;
    }
  };
  $("idp_google_mfa_run").onclick = () => run("google", "mfa");
  $("idp_google_oauth_run").onclick = () => run("google", "oauth_grants");
  $("idp_m365_mfa_run").onclick = () => run("m365", "mfa");
  $("idp_m365_ca_run").onclick = () => run("m365", "conditional_access");
}

function wireStaleImageScan() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/stale-image-scan");
    $("staleimg_days").value = j.settings.staleness_days;
  })();
  $("staleimg_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/stale-image-scan", {
      method: "POST", body: JSON.stringify({staleness_days: parseInt($("staleimg_days").value, 10) || 180}),
    });
    $("staleimg_status").textContent = "Saved.";
  };
  const run = async (provider) => {
    $("staleimg_msg").textContent = "Scanning...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/stale-image-scan/${provider}/run`, {method: "POST", body: "{}"});
      $("staleimg_msg").textContent = `Scan complete (${provider}) — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("staleimg_msg").textContent = `Failed: ${e.message}`;
    }
  };
  $("staleimg_k8s_run").onclick = () => run("k8s");
  $("staleimg_ecr_run").onclick = () => run("ecr");
}

function wireSlackWorkspaceScan() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/slack-workspace-scan");
    $("slackws_status").textContent = j.settings.bot_token_configured ? "Bot token configured." : "not configured";
  })();
  $("slackws_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/slack-workspace-scan", {
      method: "POST", body: JSON.stringify({bot_token: $("slackws_token").value || undefined}),
    });
    $("slackws_status").textContent = j.settings.bot_token_configured ? "Bot token configured." : "not configured";
    $("slackws_token").value = "";
  };
  const run = async (check) => {
    $("slackws_msg").textContent = "Scanning...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/slack-workspace-scan/${check}/run`, {method: "POST", body: "{}"});
      $("slackws_msg").textContent = `Scan complete (${check}) — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("slackws_msg").textContent = `Failed: ${e.message}`;
    }
  };
  $("slackws_ext_run").onclick = () => run("external_sharing");
  $("slackws_apps_run").onclick = () => run("broad_scope_apps");
}

function wireSupplyChainRisk() {
  $("scrisk_load").onclick = async () => {
    $("scrisk_out").textContent = "Loading...";
    try {
      const live = $("scrisk_live").checked ? "true" : "false";
      const j = await fetchJSON(`/security/api/assessments/${current.id}/supply-chain-risk/score?live_registry_check=${live}`);
      const s = j.supply_chain_risk_score;
      $("scrisk_out").innerHTML = `<b>Score: ${s.score}/100</b> — ${s.flagged_component_count} flagged component(s)` +
        (s.flagged_components.length ? `<br>${s.flagged_components.map(c => `<div>${c}</div>`).join("")}` : "");
    } catch (e) {
      $("scrisk_out").textContent = `Failed: ${e.message}`;
    }
  };
  $("scrisk_scan").onclick = async () => {
    $("scrisk_out").textContent = "Scanning...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/supply-chain-risk/scan`, {
        method: "POST", body: JSON.stringify({live_registry_check: $("scrisk_live").checked}),
      });
      $("scrisk_out").textContent = `Scan complete — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("scrisk_out").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireCrossCloudRiskScore() {
  $("ccrs_load").onclick = async () => {
    $("ccrs_out").textContent = "Loading...";
    try {
      const j = await fetchJSON("/security/api/cross-cloud-risk-score");
      const r = j.cross_cloud_risk_score;
      const hist = r.history.slice(-10).map(h => `${h.date}: ${h.score}`).join("  |  ");
      $("ccrs_out").innerHTML = `
        <div class="sub2">Score: <b>${r.score}</b>/100 — ${r.total_findings} finding(s) across: ${r.providers_with_findings.join(", ") || "(none scanned yet)"}</div>
        <div class="sub2" style="margin-top:4px">By severity: ${Object.entries(r.by_severity).map(([k,v])=>`${k}: ${v}`).join(", ") || "none"}</div>
        <div class="sub2" style="margin-top:4px">Recent history: ${hist || "(no history yet)"}</div>`;
    } catch (e) {
      $("ccrs_out").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireCloudNativeFindings() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/cloud-native-findings");
    $("cnf_scc_parent").value = j.settings.gcp_scc_parent || "";
  })();
  $("cnf_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/cloud-native-findings", {
      method: "POST", body: JSON.stringify({ gcp_scc_parent: $("cnf_scc_parent").value }),
    });
    $("cnf_status").textContent = j.settings.gcp_scc_parent ? `SCC parent: ${j.settings.gcp_scc_parent}` : "no SCC parent set";
  };
  const run = async (provider) => {
    $("cnf_msg").textContent = "Pulling...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/cloud-native-findings/${provider}/run`, {method: "POST", body: "{}"});
      $("cnf_msg").textContent = `Pull complete (${provider}) — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("cnf_msg").textContent = `Failed: ${e.message}`;
    }
  };
  $("cnf_guardduty_run").onclick = () => run("aws_guardduty");
  $("cnf_securityhub_run").onclick = () => run("aws_securityhub");
  $("cnf_defender_run").onclick = () => run("azure_defender");
  $("cnf_scc_run").onclick = () => run("gcp_scc");
}

function wirePublicDbExposureScan() {
  const run = async (provider) => {
    $("dbexp_msg").textContent = "Scanning...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/public-db-exposure/${provider}/run`, {method: "POST", body: "{}"});
      $("dbexp_msg").textContent = `Scan complete (${provider}) — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("dbexp_msg").textContent = `Failed: ${e.message}`;
    }
  };
  $("dbexp_rds_run").onclick = () => run("aws_rds");
  $("dbexp_cloudsql_run").onclick = () => run("gcp_cloudsql");
}

function wireVulnFeedImport() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/snyk-import");
    $("snyk_org").value = j.settings.org_id || "";
    $("snyk_project").value = j.settings.project_id || "";
    $("snyk_status").textContent = j.settings.token_configured ? "token configured" : "no token configured";
  })();
  $("snyk_save").onclick = async () => {
    const j = await fetchJSON("/security/api/settings/snyk-import", {
      method: "POST", body: JSON.stringify({
        org_id: $("snyk_org").value, project_id: $("snyk_project").value,
        api_token: $("snyk_token").value || null,
      }),
    });
    $("snyk_token").value = "";
    $("snyk_status").textContent = j.settings.token_configured ? "token configured" : "no token configured";
  };
  const run = async (provider) => {
    $("snyk_msg").textContent = "Importing...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/vuln-feed/${provider}/run`, {
        method: "POST", body: JSON.stringify({ state: "open" }),
      });
      $("snyk_msg").textContent = `Import complete (${provider}) — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("snyk_msg").textContent = `Failed: ${e.message}`;
    }
  };
  $("snyk_run").onclick = () => run("snyk");
  $("feed_ddb_run").onclick = () => run("dependabot");
}

function wireCicdAudit() {
  const show = st => {
    $("cicd_status").textContent = ["gitlab", "circleci", "jenkins"]
      .map(p => `${p}: ${st[p + "_token_configured"] ? "token set" : "no token"}`).join(" · ");
  };
  (async () => {
    const j = await fetchJSON("/security/api/settings/cicd-audit"); const st = j.settings;
    $("cicd_gl_url").value = st.gitlab_url || ""; $("cicd_gl_projects").value = st.gitlab_projects.join(", ");
    $("cicd_cc_projects").value = st.circleci_projects.join(", ");
    $("cicd_jk_url").value = st.jenkins_url || ""; $("cicd_jk_user").value = st.jenkins_user || "";
    show(st);
  })();
  $("cicd_save").onclick = async () => {
    try {
      const j = await fetchJSON("/security/api/settings/cicd-audit", { method: "POST", body: JSON.stringify({
        gitlab_url: $("cicd_gl_url").value, gitlab_projects: $("cicd_gl_projects").value,
        gitlab_token: $("cicd_gl_token").value || null, circleci_projects: $("cicd_cc_projects").value,
        circleci_token: $("cicd_cc_token").value || null, jenkins_url: $("cicd_jk_url").value,
        jenkins_user: $("cicd_jk_user").value, jenkins_token: $("cicd_jk_token").value || null }) });
      ["cicd_gl_token", "cicd_cc_token", "cicd_jk_token"].forEach(id => { $(id).value = ""; });
      show(j.settings); $("cicd_msg").textContent = "Saved.";
    } catch (e) { $("cicd_msg").textContent = `Failed: ${e.message}`; }
  };
  const run = async provider => {
    $("cicd_msg").textContent = `Auditing ${provider}...`;
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/cicd-audit/${provider}/run`, {method: "POST", body: "{}"});
      const notes = (j.summary.notes || []).join("; ");
      $("cicd_msg").textContent = `${provider} audit complete — ${j.findings.length} finding(s) created.${notes ? " Notes: " + notes : ""}`;
    } catch (e) { $("cicd_msg").textContent = `Failed: ${e.message}`; }
  };
  $("cicd_gl_run").onclick = () => run("gitlab");
  $("cicd_cc_run").onclick = () => run("circleci");
  $("cicd_jk_run").onclick = () => run("jenkins");
}

function wireEmailPolicy() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/email-policy");
    $("emailpol_domains").value = j.settings.domains.join(", ");
  })();
  $("emailpol_save").onclick = async () => {
    try {
      const j = await fetchJSON("/security/api/settings/email-policy", { method: "POST",
        body: JSON.stringify({ domains: $("emailpol_domains").value }) });
      $("emailpol_msg").textContent = `Saved — ${j.settings.domains.length} domain(s).`;
    } catch (e) { $("emailpol_msg").textContent = `Failed: ${e.message}`; }
  };
  $("emailpol_run").onclick = async () => {
    $("emailpol_msg").textContent = "Checking DMARC / SPF...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/email-policy/run`, {method: "POST", body: "{}"});
      const v = j.summary.domains.map(d => `${d.domain}: ${d.dmarc_enforced ? "enforced" : "NOT enforced"}`).join(" · ");
      $("emailpol_msg").textContent = `${v} — ${j.findings.length} finding(s) created.`;
    } catch (e) { $("emailpol_msg").textContent = `Failed: ${e.message}`; }
  };
}

function wireCtMonitor() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/ct-monitor"); const st = j.settings;
    $("ctmon_domains").value = st.domains.join(", "); $("ctmon_subs").value = st.expected_subdomains.join(", ");
    $("ctmon_issuers").value = st.expected_issuers.join(", "); $("ctmon_days").value = st.lookback_days;
  })();
  $("ctmon_save").onclick = async () => {
    try {
      const j = await fetchJSON("/security/api/settings/ct-monitor", { method: "POST", body: JSON.stringify({
        domains: $("ctmon_domains").value, expected_subdomains: $("ctmon_subs").value,
        expected_issuers: $("ctmon_issuers").value, lookback_days: parseInt($("ctmon_days").value, 10) || 30 }) });
      $("ctmon_msg").textContent = `Saved — watching ${j.settings.domains.length} domain(s).`;
    } catch (e) { $("ctmon_msg").textContent = `Failed: ${e.message}`; }
  };
  $("ctmon_run").onclick = async () => {
    $("ctmon_msg").textContent = "Reading CT logs (crt.sh can be slow)...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/ct-monitor/run`, {method: "POST", body: "{}"});
      const v = j.summary.domains.map(d => `${d.domain}: ${d.new_in_window} new in window${d.first_run ? " (first run — baseline recorded)" : ""}`).join(" · ");
      const errs = (j.summary.errors || []).join("; ");
      $("ctmon_msg").textContent = `${v} — ${j.findings.length} finding(s) created.${errs ? " Errors: " + errs : ""}`;
    } catch (e) { $("ctmon_msg").textContent = `Failed: ${e.message}`; }
  };
}

function wireK8sNetpol() {
  $("netpol_run").onclick = async () => {
    $("netpol_msg").textContent = "Auditing NetworkPolicies...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/k8s-netpol-audit/run`, {method: "POST", body: "{}"});
      const s = j.summary;
      $("netpol_msg").textContent = `Audit complete — ${s.namespaces_checked} namespace(s), ${s.policies} policy(ies); ` +
        `${j.findings.length} finding(s) created. ${s.namespaces_without_policy.length} namespace(s) have no policy at all (see the cluster scan).`;
    } catch (e) { $("netpol_msg").textContent = `Failed: ${e.message}`; }
  };
}

function wireDmarcReports() {
  const show = st => {
    $("dmarcr_status").textContent = (st.app_password_configured ? "App Password set" : "no App Password") +
      (st.enabled ? " · daily collection on" : "") +
      (st.last_collected_at ? ` · last collected ${new Date(st.last_collected_at * 1000).toLocaleString()}` : "");
  };
  (async () => {
    const j = await fetchJSON("/security/api/settings/dmarc-reports"); const st = j.settings;
    $("dmarcr_gmail").value = st.gmail_address; $("dmarcr_to").value = st.report_address;
    $("dmarcr_known").value = st.known_senders.join(", "); $("dmarcr_window").value = st.window_days;
    $("dmarcr_enabled").checked = st.enabled; show(st);
  })();
  $("dmarcr_save").onclick = async () => {
    try {
      const j = await fetchJSON("/security/api/settings/dmarc-reports", { method: "POST", body: JSON.stringify({
        gmail_address: $("dmarcr_gmail").value, app_password: $("dmarcr_pw").value || null,
        report_address: $("dmarcr_to").value, known_senders: $("dmarcr_known").value,
        window_days: parseInt($("dmarcr_window").value, 10) || 30, enabled: $("dmarcr_enabled").checked }) });
      $("dmarcr_pw").value = ""; show(j.settings); $("dmarcr_msg").textContent = "Saved.";
    } catch (e) { $("dmarcr_msg").textContent = `Failed: ${e.message}`; }
  };
  $("dmarcr_upload").onclick = async () => {
    const f = $("dmarcr_file").files[0];
    if (!f) { $("dmarcr_msg").textContent = "Choose a report file first."; return; }
    const fd = new FormData(); fd.append("file", f, f.name);
    try {
      const r = await fetch("/security/api/dmarc-reports/upload", { method: "POST", body: fd, headers: {"X-CSRF-Token": csrfToken} });
      const j = await r.json(); if (!j.ok) throw new Error(j.error || ("HTTP " + r.status));
      $("dmarcr_msg").textContent = `Uploaded — ${j.new_reports} new report(s), ${j.duplicates} already stored.`;
    } catch (e) { $("dmarcr_msg").textContent = `Failed: ${e.message}`; }
  };
  const VERDICT = { READY: "✅ Ready to tighten the policy", READY_AFTER_REVIEW: "🟡 Ready once the unknown senders below are confirmed not yours",
                    NOT_READY: "❌ Not ready — real mail would be blocked", INSUFFICIENT_DATA: "⏳ Not enough report data yet" };
  $("dmarcr_run").onclick = async () => {
    $("dmarcr_msg").textContent = "Collecting and analyzing..."; $("dmarcr_table").innerHTML = "";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/dmarc-reports/run`, {method: "POST", body: "{}"});
      const s = j.summary, c = s.collected;
      $("dmarcr_msg").textContent = `${VERDICT[s.verdict] || s.verdict} · ${s.messages} message(s), ${s.dmarc_pass_pct}% pass DMARC, ` +
        `${s.days_covered} day(s), ${s.reports} report(s)` + (s.verdict.startsWith("READY") ? ` · next step: ${s.next_step}` : "") +
        (c ? ` · collected ${c.reports_new} new report(s) from ${c.messages_checked} mail(s)` : "") + ` · ${j.findings.length} finding(s) created.`;
      const esc2 = v => String(v).replace(/[&<>"]/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[ch]));
      $("dmarcr_table").innerHTML = s.senders.length ? `<table><tr><th>sender</th><th>IP</th><th>messages</th><th>DMARC pass</th>
        <th>DKIM aligned</th><th>SPF aligned</th><th>status</th></tr>${s.senders.map(r => `<tr><td>${esc2(r.name)}${r.known ? " ✓" : ""}</td>
        <td class="mono" style="padding:2px 4px">${esc2(r.ip)}</td><td>${r.messages} (${r.share_pct}%)</td><td>${r.dmarc_pass_pct}%</td>
        <td>${r.dkim_aligned_pct}%</td><td>${r.spf_aligned_pct}%</td><td>${esc2(r.status)}</td></tr>`).join("")}</table>` : "";
    } catch (e) { $("dmarcr_msg").textContent = `Failed: ${e.message}`; }
  };
}

function wireCloudLoggingAudit() {
  const showSt = st => {
    $("cloudlog_min_retention_days").value = Array.isArray(st.min_retention_days) ? st.min_retention_days.join(", ") : (st.min_retention_days ?? "");
    $("cloudlog_status").textContent = Object.entries(st).filter(([k]) => k.endsWith("_configured")).map(([k, v]) => `${k.replace("_configured", "").replace(/_/g, " ")}: ${v ? "set" : "not set"}`).join(" · ");
  };
  (async () => { const j = await fetchJSON("/security/api/settings/cloud-logging-audit"); showSt(j.settings); })();
  $("cloudlog_save").onclick = async () => {
    try {
      const j = await fetchJSON("/security/api/settings/cloud-logging-audit", { method: "POST", body: JSON.stringify({ min_retention_days: parseInt($("cloudlog_min_retention_days").value, 10) || null }) });
      showSt(j.settings); $("cloudlog_msg").textContent = "Saved.";
    } catch (e) { $("cloudlog_msg").textContent = `Failed: ${e.message}`; }
  };
  const run = async provider => {
    $("cloudlog_msg").textContent = "Running...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/cloud-logging-audit/${provider}/run`, {method: "POST", body: "{}"});
      const notes = ((j.summary || {}).notes || []).join("; ");
      $("cloudlog_msg").textContent = `${provider ? provider + " — " : ""}${j.findings.length} finding(s) created.${notes ? " Notes: " + notes : ""}`;
    } catch (e) { $("cloudlog_msg").textContent = `Failed: ${e.message}`; }
  };
  $("cloudlog_run_aws").onclick = () => run("aws");
  $("cloudlog_run_azure").onclick = () => run("azure");
  $("cloudlog_run_gcp").onclick = () => run("gcp");
}

function wireThirdpartyApps() {
  const showSt = st => {
    $("thirdpar_trusted_apps").value = Array.isArray(st.trusted_apps) ? st.trusted_apps.join(", ") : (st.trusted_apps ?? "");
    $("thirdpar_status").textContent = Object.entries(st).filter(([k]) => k.endsWith("_configured")).map(([k, v]) => `${k.replace("_configured", "").replace(/_/g, " ")}: ${v ? "set" : "not set"}`).join(" · ");
  };
  (async () => { const j = await fetchJSON("/security/api/settings/thirdparty-apps"); showSt(j.settings); })();
  $("thirdpar_save").onclick = async () => {
    try {
      const j = await fetchJSON("/security/api/settings/thirdparty-apps", { method: "POST", body: JSON.stringify({ trusted_apps: $("thirdpar_trusted_apps").value }) });
      showSt(j.settings); $("thirdpar_msg").textContent = "Saved.";
    } catch (e) { $("thirdpar_msg").textContent = `Failed: ${e.message}`; }
  };
  const run = async provider => {
    $("thirdpar_msg").textContent = "Running...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/thirdparty-apps/${provider}/run`, {method: "POST", body: "{}"});
      const notes = ((j.summary || {}).notes || []).join("; ");
      $("thirdpar_msg").textContent = `${provider ? provider + " — " : ""}${j.findings.length} finding(s) created.${notes ? " Notes: " + notes : ""}`;
    } catch (e) { $("thirdpar_msg").textContent = `Failed: ${e.message}`; }
  };
  $("thirdpar_run_google").onclick = () => run("google");
  $("thirdpar_run_m365").onclick = () => run("m365");
}

function wireResourceTagging() {
  const showSt = st => {
    $("resource_required_tags").value = Array.isArray(st.required_tags) ? st.required_tags.join(", ") : (st.required_tags ?? "");
    $("resource_status").textContent = Object.entries(st).filter(([k]) => k.endsWith("_configured")).map(([k, v]) => `${k.replace("_configured", "").replace(/_/g, " ")}: ${v ? "set" : "not set"}`).join(" · ");
  };
  (async () => { const j = await fetchJSON("/security/api/settings/resource-tagging"); showSt(j.settings); })();
  $("resource_save").onclick = async () => {
    try {
      const j = await fetchJSON("/security/api/settings/resource-tagging", { method: "POST", body: JSON.stringify({ required_tags: $("resource_required_tags").value }) });
      showSt(j.settings); $("resource_msg").textContent = "Saved.";
    } catch (e) { $("resource_msg").textContent = `Failed: ${e.message}`; }
  };
  const run = async provider => {
    $("resource_msg").textContent = "Running...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/resource-tagging/${provider}/run`, {method: "POST", body: "{}"});
      const notes = ((j.summary || {}).notes || []).join("; ");
      $("resource_msg").textContent = `${provider ? provider + " — " : ""}${j.findings.length} finding(s) created.${notes ? " Notes: " + notes : ""}`;
    } catch (e) { $("resource_msg").textContent = `Failed: ${e.message}`; }
  };
  $("resource_run_aws").onclick = () => run("aws");
  $("resource_run_azure").onclick = () => run("azure");
  $("resource_run_gcp").onclick = () => run("gcp");
}

function wireServerlessAudit() {
  const run = async provider => {
    $("serverle_msg").textContent = "Running...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/serverless-permissions/${provider}/run`, {method: "POST", body: "{}"});
      const notes = ((j.summary || {}).notes || []).join("; ");
      $("serverle_msg").textContent = `${provider ? provider + " — " : ""}${j.findings.length} finding(s) created.${notes ? " Notes: " + notes : ""}`;
    } catch (e) { $("serverle_msg").textContent = `Failed: ${e.message}`; }
  };
  $("serverle_run_aws").onclick = () => run("aws");
  $("serverle_run_gcp").onclick = () => run("gcp");
}

function wireCredentialAge() {
  const showSt = st => {
    $("credenti_max_age_days").value = Array.isArray(st.max_age_days) ? st.max_age_days.join(", ") : (st.max_age_days ?? "");
    $("credenti_status").textContent = Object.entries(st).filter(([k]) => k.endsWith("_configured")).map(([k, v]) => `${k.replace("_configured", "").replace(/_/g, " ")}: ${v ? "set" : "not set"}`).join(" · ");
  };
  (async () => { const j = await fetchJSON("/security/api/settings/credential-age"); showSt(j.settings); })();
  $("credenti_save").onclick = async () => {
    try {
      const j = await fetchJSON("/security/api/settings/credential-age", { method: "POST", body: JSON.stringify({ max_age_days: parseInt($("credenti_max_age_days").value, 10) || null }) });
      showSt(j.settings); $("credenti_msg").textContent = "Saved.";
    } catch (e) { $("credenti_msg").textContent = `Failed: ${e.message}`; }
  };
  const run = async provider => {
    $("credenti_msg").textContent = "Running...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/credential-age/${provider}/run`, {method: "POST", body: "{}"});
      const notes = ((j.summary || {}).notes || []).join("; ");
      $("credenti_msg").textContent = `${provider ? provider + " — " : ""}${j.findings.length} finding(s) created.${notes ? " Notes: " + notes : ""}`;
    } catch (e) { $("credenti_msg").textContent = `Failed: ${e.message}`; }
  };
  $("credenti_run_aws").onclick = () => run("aws");
  $("credenti_run_m365").onclick = () => run("m365");
  $("credenti_run_gcp").onclick = () => run("gcp");
  $("credenti_run_github").onclick = () => run("github");
  $("credenti_run_stored").onclick = () => run("stored");
}

function wireMailForwarding() {
  const showSt = st => {
    $("mailforw_allowed_forward_domains").value = Array.isArray(st.allowed_forward_domains) ? st.allowed_forward_domains.join(", ") : (st.allowed_forward_domains ?? "");
    $("mailforw_status").textContent = Object.entries(st).filter(([k]) => k.endsWith("_configured")).map(([k, v]) => `${k.replace("_configured", "").replace(/_/g, " ")}: ${v ? "set" : "not set"}`).join(" · ");
  };
  (async () => { const j = await fetchJSON("/security/api/settings/mail-forwarding"); showSt(j.settings); })();
  $("mailforw_save").onclick = async () => {
    try {
      const j = await fetchJSON("/security/api/settings/mail-forwarding", { method: "POST", body: JSON.stringify({ allowed_forward_domains: $("mailforw_allowed_forward_domains").value }) });
      showSt(j.settings); $("mailforw_msg").textContent = "Saved.";
    } catch (e) { $("mailforw_msg").textContent = `Failed: ${e.message}`; }
  };
  const run = async provider => {
    $("mailforw_msg").textContent = "Running...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/mail-forwarding/${provider}/run`, {method: "POST", body: "{}"});
      const notes = ((j.summary || {}).notes || []).join("; ");
      $("mailforw_msg").textContent = `${provider ? provider + " — " : ""}${j.findings.length} finding(s) created.${notes ? " Notes: " + notes : ""}`;
    } catch (e) { $("mailforw_msg").textContent = `Failed: ${e.message}`; }
  };
  $("mailforw_run_google").onclick = () => run("google");
  $("mailforw_run_m365").onclick = () => run("m365");
}

function wireSnapshotExposure() {
  const showSt = st => {
    $("snapshot_trusted_account_ids").value = Array.isArray(st.trusted_account_ids) ? st.trusted_account_ids.join(", ") : (st.trusted_account_ids ?? "");
    $("snapshot_status").textContent = Object.entries(st).filter(([k]) => k.endsWith("_configured")).map(([k, v]) => `${k.replace("_configured", "").replace(/_/g, " ")}: ${v ? "set" : "not set"}`).join(" · ");
  };
  (async () => { const j = await fetchJSON("/security/api/settings/snapshot-exposure"); showSt(j.settings); })();
  $("snapshot_save").onclick = async () => {
    try {
      const j = await fetchJSON("/security/api/settings/snapshot-exposure", { method: "POST", body: JSON.stringify({ trusted_account_ids: $("snapshot_trusted_account_ids").value }) });
      showSt(j.settings); $("snapshot_msg").textContent = "Saved.";
    } catch (e) { $("snapshot_msg").textContent = `Failed: ${e.message}`; }
  };
  const run = async provider => {
    $("snapshot_msg").textContent = "Running...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/snapshot-exposure/${provider}/run`, {method: "POST", body: "{}"});
      const notes = ((j.summary || {}).notes || []).join("; ");
      $("snapshot_msg").textContent = `${provider ? provider + " — " : ""}${j.findings.length} finding(s) created.${notes ? " Notes: " + notes : ""}`;
    } catch (e) { $("snapshot_msg").textContent = `Failed: ${e.message}`; }
  };
  $("snapshot_run_aws").onclick = () => run("aws");
  $("snapshot_run_azure").onclick = () => run("azure");
  $("snapshot_run_gcp").onclick = () => run("gcp");
}

function wireWafAudit() {
  const run = async provider => {
    $("waf_msg").textContent = "Running...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/waf-audit/${provider}/run`, {method: "POST", body: "{}"});
      const notes = ((j.summary || {}).notes || []).join("; ");
      $("waf_msg").textContent = `${provider} - ${j.findings.length} finding(s) created.${notes ? " Notes: " + notes : ""}`;
    } catch (e) { $("waf_msg").textContent = `Failed: ${e.message}`; }
  };
  $("waf_run_aws").onclick = () => run("aws");
  $("waf_run_azure").onclick = () => run("azure");
  $("waf_run_gcp").onclick = () => run("gcp");
}

function wireBackupDr() {
  const showSt = st => {
    $("backupdr_min_retention_days").value = st.min_retention_days ?? "";
    $("backupdr_max_backup_age_hours").value = st.max_backup_age_hours ?? "";
  };
  (async () => { const j = await fetchJSON("/security/api/settings/backup-dr"); showSt(j.settings); })();
  $("backupdr_save").onclick = async () => {
    try {
      const j = await fetchJSON("/security/api/settings/backup-dr", { method: "POST", body: JSON.stringify({
        min_retention_days: parseInt($("backupdr_min_retention_days").value, 10) || null,
        max_backup_age_hours: parseInt($("backupdr_max_backup_age_hours").value, 10) || null }) });
      showSt(j.settings); $("backupdr_msg").textContent = "Saved.";
    } catch (e) { $("backupdr_msg").textContent = `Failed: ${e.message}`; }
  };
  const run = async provider => {
    $("backupdr_msg").textContent = "Running...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/backup-dr/${provider}/run`, {method: "POST", body: "{}"});
      const notes = ((j.summary || {}).notes || []).join("; ");
      $("backupdr_msg").textContent = `${provider} - ${j.findings.length} finding(s) created.${notes ? " Notes: " + notes : ""}`;
    } catch (e) { $("backupdr_msg").textContent = `Failed: ${e.message}`; }
  };
  $("backupdr_run_aws").onclick = () => run("aws");
  $("backupdr_run_azure").onclick = () => run("azure");
  $("backupdr_run_gcp").onclick = () => run("gcp");
}

function wireVpnAudit() {
  $("vpn_file").onchange = () => {
    const f = $("vpn_file").files[0];
    if (!f) return;
    const r = new FileReader();
    r.onload = () => { $("vpn_text").value = String(r.result || ""); if (!$("vpn_label").value) $("vpn_label").value = f.name; };
    r.readAsText(f);
  };
  $("vpn_run").onclick = async () => {
    $("vpn_msg").textContent = "Analysing...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/vpn-audit/run`, {method: "POST", body: JSON.stringify({
        config_text: $("vpn_text").value, format: $("vpn_format").value, label: $("vpn_label").value })});
      $("vpn_text").value = "";   // do not leave a pasted key/password sitting in the page
      $("vpn_msg").textContent = `${j.summary.format} - ${j.findings.length} finding(s) created.`;
    } catch (e) { $("vpn_msg").textContent = `Failed: ${e.message}`; }
  };
}

function wireGitHistorySecrets() {
  const showSt = st => {
    $("githisto_max_commits").value = Array.isArray(st.max_commits) ? st.max_commits.join(", ") : (st.max_commits ?? "");
    $("githisto_repo").value = Array.isArray(st.repo) ? st.repo.join(", ") : (st.repo ?? "");
    $("githisto_branch").value = Array.isArray(st.branch) ? st.branch.join(", ") : (st.branch ?? "");
    $("githisto_status").textContent = Object.entries(st).filter(([k]) => k.endsWith("_configured")).map(([k, v]) => `${k.replace("_configured", "").replace(/_/g, " ")}: ${v ? "set" : "not set"}`).join(" · ");
  };
  (async () => { const j = await fetchJSON("/security/api/settings/git-history-secrets"); showSt(j.settings); })();
  $("githisto_save").onclick = async () => {
    try {
      const j = await fetchJSON("/security/api/settings/git-history-secrets", { method: "POST", body: JSON.stringify({ max_commits: parseInt($("githisto_max_commits").value, 10) || null, repo: $("githisto_repo").value, branch: $("githisto_branch").value }) });
      showSt(j.settings); $("githisto_msg").textContent = "Saved.";
    } catch (e) { $("githisto_msg").textContent = `Failed: ${e.message}`; }
  };
  const run = async provider => {
    $("githisto_msg").textContent = "Running...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/git-history-secrets/run`, {method: "POST", body: "{}"});
      const notes = ((j.summary || {}).notes || []).join("; ");
      $("githisto_msg").textContent = `${provider ? provider + " — " : ""}${j.findings.length} finding(s) created.${notes ? " Notes: " + notes : ""}`;
    } catch (e) { $("githisto_msg").textContent = `Failed: ${e.message}`; }
  };
  $("githisto_run").onclick = () => run(null);
}

// (v34) Reports view: collapsible integration groups + filter. Which groups
// are open is remembered per browser (a convenience only -- never required).
function wireReportGroups() {
  const KEY = "seclab.reportGroupsOpen";
  const groups = [...document.querySelectorAll("details.rgroup")];
  let saved = [];
  try { saved = JSON.parse(localStorage.getItem(KEY) || "[]"); } catch (e) {}
  const persist = () => {
    try { localStorage.setItem(KEY, JSON.stringify(groups.filter(g => g.open).map(g => g.dataset.group))); } catch (e) {}
  };
  groups.forEach(g => { g.open = saved.includes(g.dataset.group); g.addEventListener("toggle", persist); });
  $("rg_expand").onclick = () => { groups.forEach(g => { g.open = true; }); persist(); };
  $("rg_collapse").onclick = () => { groups.forEach(g => { g.open = false; }); persist(); };
  $("rg_filter").oninput = () => {
    const q = $("rg_filter").value.trim().toLowerCase();
    groups.forEach(g => {
      let shown = 0;
      g.querySelectorAll(".rsection").forEach(sec => {
        const hit = !q || sec.dataset.title.includes(q) || sec.textContent.toLowerCase().includes(q);
        sec.classList.toggle("rhidden", !hit);
        if (hit) shown++;
      });
      g.classList.toggle("rhidden", shown === 0);
      if (q) g.open = shown > 0;
    });
    if (!q) groups.forEach(g => { g.open = saved.includes(g.dataset.group); });
  };
}

function wireIacDrift() {
  $("drift_run").onclick = async () => {
    const file = $("drift_file").files[0];
    if (!file) { $("drift_msg").textContent = "Choose a Terraform state file first."; return; }
    const provider = $("drift_provider").value;
    $("drift_msg").textContent = "Comparing...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/iac-drift/${provider}/run`, {
        method: "POST", body: JSON.stringify({ state: await file.text(), report_unmanaged: $("drift_unmanaged").checked }),
      });
      const s = j.summary;
      $("drift_msg").textContent = `Drift check complete (${provider}) — compared ${s.compared} resource(s), ` +
        `skipped ${s.skipped_other_types} of other types and ${s.skipped_other_location} in another region/project/subscription; ` +
        `${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("drift_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireK8sRbacAudit() {
  $("rbac_run").onclick = async () => {
    $("rbac_msg").textContent = "Auditing...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/k8s-rbac-audit/run`, {method: "POST", body: "{}"});
      $("rbac_msg").textContent = `RBAC audit complete — ${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("rbac_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireLookalikeDomains() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/lookalike-domains");
    $("look_brands").value = j.settings.brand_domains.join(", ");
    $("look_owned").value = j.settings.owned_domains.join(", ");
    $("look_window").value = j.settings.newly_registered_window_days;
  })();
  $("look_save").onclick = async () => {
    try {
      const j = await fetchJSON("/security/api/settings/lookalike-domains", {
        method: "POST", body: JSON.stringify({
          brand_domains: $("look_brands").value, owned_domains: $("look_owned").value,
          newly_registered_window_days: parseInt($("look_window").value, 10) || 30,
        }),
      });
      $("look_msg").textContent = `Saved — monitoring ${j.settings.brand_domains.length} brand domain(s).`;
    } catch (e) {
      $("look_msg").textContent = `Failed: ${e.message}`;
    }
  };
  $("look_run").onclick = async () => {
    $("look_msg").textContent = "Checking look-alikes (DNS + RDAP)...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/lookalike-domains/run`, {method: "POST", body: "{}"});
      const s = j.summary;
      $("look_msg").textContent = `Check complete — ${s.candidates_checked} candidate(s), ${s.live_candidates} live; ` +
        `${j.findings.length} finding(s) created.`;
    } catch (e) {
      $("look_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wireDockerHubExposure() {
  (async () => {
    const j = await fetchJSON("/security/api/settings/dockerhub-exposure");
    $("dh_ns").value = j.settings.namespace;
    $("dh_private").value = j.settings.expected_private_repos.join(", ");
    $("dh_public").value = j.settings.allowed_public_repos.join(", ");
  })();
  $("dh_save").onclick = async () => {
    try {
      const j = await fetchJSON("/security/api/settings/dockerhub-exposure", {
        method: "POST", body: JSON.stringify({
          namespace: $("dh_ns").value, expected_private_repos: $("dh_private").value,
          allowed_public_repos: $("dh_public").value,
        }),
      });
      $("dh_msg").textContent = `Saved — namespace ${j.settings.namespace || "(none)"}.`;
    } catch (e) {
      $("dh_msg").textContent = `Failed: ${e.message}`;
    }
  };
  $("dh_run").onclick = async () => {
    $("dh_msg").textContent = "Listing public repositories...";
    try {
      const j = await fetchJSON(`/security/api/assessments/${current.id}/dockerhub-exposure/run`, {method: "POST", body: "{}"});
      $("dh_msg").textContent = `Scan complete — ${j.summary.public_repositories} public repo(s) checked in ` +
        `${j.summary.namespace}; ${j.findings.length} finding(s) created.${j.summary.note ? " " + j.summary.note : ""}`;
    } catch (e) {
      $("dh_msg").textContent = `Failed: ${e.message}`;
    }
  };
}

function wirePublicLinks() {
  const refresh = async () => {
    const j = await fetchJSON(`/security/api/assessments/${current.id}/public-links`);
    $("plnk_list").innerHTML = j.links.length ? `<table><tr><th>type</th><th>expires</th><th>revoked</th><th></th></tr>
      ${j.links.map(l=>`<tr><td>${l.report_type}</td><td>${new Date(l.expires_at*1000).toLocaleString()}</td>
        <td>${l.revoked?'yes':'no'}</td>
        <td>${l.revoked?'':`<button class="btn2" data-revoke-link="${l.id}">revoke</button>`}</td></tr>`).join("")}
      </table>` : '<div class="empty">no links yet</div>';
    $("plnk_list").querySelectorAll("button[data-revoke-link]").forEach(btn => {
      btn.onclick = async () => {
        await fetchJSON(`/security/api/assessments/${current.id}/public-links/${btn.dataset.revokeLink}/revoke`,
          { method: "POST", headers: {"Content-Type":"application/json"}, body: "{}" });
        await refresh();
      };
    });
  };
  refresh();
  $("plnk_create").onclick = async () => {
    const j = await fetchJSON(`/security/api/assessments/${current.id}/public-links`, {
      method: "POST", headers: {"Content-Type":"application/json"},
      body: JSON.stringify({ report_type: $("plnk_type").value, expires_in_days: parseInt($("plnk_days").value,10) || 7 }),
    });
    const url = `${location.origin}/security/public/${j.link.url_token}`;
    $("plnk_new").innerHTML = `<div class="banner" style="border-color:var(--ok);color:var(--ok)">
      Link created — copy it now, the token will not be shown again:<br>
      <span class="mono" style="user-select:all">${url}</span></div>`;
    await refresh();
  };
}

init();
</script>
</body>
</html>
"""

# (v34) Shared AI Orchestra design tokens. ui_tokens.py / ui_tokens.css ship
# with the main app (same /app directory), so the chat and this dashboard
# read their colours, fonts and radii from ONE file. A standalone Security
# Lab install without them keeps the original v1-v33 palette below.
_LEGACY_UI_TOKENS = """:root{
  --bg:#0b0e14;--panel:#12161f;--panel2:#0e1219;--line:#232837;--o-line2:#232837;--bg-glow:#0b0e14;
  --text:#e6e9f0;--muted:#8b93a7;--accent:#4f8cff;--accent-soft:rgba(79,140,255,.12);
  --accent-line:#4f8cff;--grad-primary:#4f8cff;--grad-soft:#1c2230;--grad-soft-hover:#232a3b;
  --ok:#3ecf8e;--warn:#f5b942;--crit:#ff5c5c;--high:#ff8c42;--info:#8b93a7;--prov:#c48bff;
  --ok-soft:#0f2a1f;--warn-soft:#3a3010;--crit-soft:#3a1010;--high-soft:#3a2010;--info-soft:#131a2a;--prov-soft:#241a3a;
  --font-sans:-apple-system,Segoe UI,Roboto,sans-serif;--font-mono:ui-monospace,Menlo,Consolas,monospace;
  --radius-sm:4px;--radius-md:6px;--radius-lg:10px;--radius-pill:10px;
}"""
try:
    import ui_tokens as _ui_tokens
    _PAGE_HTML = _ui_tokens.inject(_PAGE_HTML)
    UI_TOKENS_SOURCE = "shared"
except ImportError:
    _PAGE_HTML = _PAGE_HTML.replace("/*@@UI_TOKENS@@*/", _LEGACY_UI_TOKENS)
    UI_TOKENS_SOURCE = "legacy"
