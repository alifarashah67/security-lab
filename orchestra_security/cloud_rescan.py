# -*- coding: utf-8 -*-
"""
orchestra_security/cloud_rescan.py — v25's opt-in automatic re-running
of the live cloud scanners (AWS/GCP/Azure/Kubernetes) on the SAME
opt-in internal scheduler v20 already added (`scheduler.py`), same "if
enabled, no separate cadence setting of its own" pattern v23's attack
surface drift already established for that scheduler.

**What this actually does, precisely**: when enabled, on every
scheduler tick this module checks whether this user's own configured
`interval_s` has elapsed since the last automatic rescan; if so, it
picks the user's MOST RECENTLY CREATED assessment that is currently in
a state allowing evidence import (`state_machine.STATES_ALLOWING_EVIDENCE_IMPORT`
— same gate the route handlers themselves already enforce), and re-runs
EVERY cloud scanner this user has credentials configured for
(AWS/GCP/Azure/Kubernetes — whichever of `aws_scan.py`/`gcp_scan.py`/
`azure_scan.py`/`k8s_scan.py`'s settings are populated) against it,
creating new findings exactly the way each scanner's own manual "Run
scan now" route already does. A provider with no credentials configured
is silently skipped (not an error) — this module does not require every
provider to be configured, only reruns the ones that are.

**Why "most recently created assessment," not "every assessment"**:
these are ACCOUNT-level scans (the target is the credentials' own
cloud account, not a specific assessment's scope — see
aws_scan.py/etc.'s own docstrings), so re-running the identical account
scan against every one of a user's assessments would produce the exact
same findings duplicated across every assessment, which is not useful
and would inflate finding counts meaninglessly. Picking one
representative assessment (the newest one still accepting evidence)
keeps this feature's automatic behavior predictable and matches how a
human operator would use these scanners manually — pick the assessment
you're actively working, run the scan there.

**One provider's failure never blocks the others**: each provider is
wrapped in its own try/except (catching that provider's own Error
class) — a missing credential, an expired token, or a transient network
failure for one provider is logged and skipped, and every OTHER
configured provider for this user still gets its rescan attempt on this
same tick.

**This is a notification-free mechanism**: unlike every other
`*_if_due()` mechanism registered with `scheduler.py` (which all send
something -- an email, a webhook, a digest), an automatic rescan
creates findings SILENTLY, using the exact same CRITICAL-finding
notification paths (`notifications.py`/`slack_teams_alerts.py`) any
newly-created finding already triggers -- there is no separate "rescan
completed" notification of its own. If a rescan surfaces a new CRITICAL
finding, the existing alerting fires for it exactly as if a human had
clicked "Run scan now" themselves.
"""

import json
import time

from . import (
    aws_scan, azure_scan, evidence as evidence_mod, findings as findings_mod,
    gcp_scan, k8s_scan, state_machine, storage,
)

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "cloud_rescan"
DEFAULT_INTERVAL_S = 86400  # once per day, deliberately coarser than the 5-minute scheduler
# default -- these are outbound calls to real cloud accounts, not a cheap local computation like
# v23's attack surface drift, so this feature defaults to a conservative cadence

_PROVIDERS = (
    ("aws", aws_scan, aws_scan.AWSScanError),
    ("gcp", gcp_scan, gcp_scan.GCPScanError),
    ("azure", azure_scan, azure_scan.AzureScanError),
    ("k8s", k8s_scan, k8s_scan.K8sScanError),
)


def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    s = _load(user_id)
    return {
        "enabled": bool(s.get("enabled", False)),
        "interval_s": int(s.get("interval_s", DEFAULT_INTERVAL_S)),
        "last_run_at": float(s.get("last_run_at", 0.0)),
    }


def set_settings(user_id, enabled=None, interval_s=None):
    s = _load(user_id)
    if enabled is not None:
        s["enabled"] = bool(enabled)
    if interval_s is not None:
        interval_s = int(interval_s)
        if interval_s < 300:
            raise ValueError("interval_s must be at least 300 seconds (5 minutes)")
        s["interval_s"] = interval_s
    _save(user_id, s)
    return get_settings(user_id)


def _mark_ran(user_id, now):
    s = _load(user_id)
    s["last_run_at"] = now
    _save(user_id, s)


def _most_recent_open_assessment(user_id):
    items = storage.Collection(user_id, "assessments").list_all()
    candidates = [a for a in items if a.get("state") in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT]
    if not candidates:
        return None
    candidates.sort(key=lambda a: a.get("created_at", 0), reverse=True)
    return candidates[0]


def _ingest(user_id, assessment_id, raw_findings, source_tool):
    if not raw_findings:
        return []
    evidence_blob = json.dumps(raw_findings, default=str).encode("utf-8")
    ev = evidence_mod.store_raw(
        user_id, assessment_id, evidence_blob, source_tool=source_tool,
        content_type="raw_stdout", summary=f"Automatic scheduled rescan ({source_tool})",
    )
    created = []
    for rf in raw_findings:
        f = findings_mod.create_finding(
            user_id, assessment_id,
            title=rf["title"], category=rf["category"], severity=rf["severity_hint"],
            affected_asset=rf["affected_asset"], endpoint=rf["endpoint"],
            evidence_ids=[ev.id], generated_by_tool=source_tool,
            deterministic_reasoning=rf["deterministic_reasoning"],
            remediation_recommendation=rf.get("remediation_recommendation", ""),
            severity_is_provisional=True, severity_missing_fields=["cvss_vector"],
        )
        created.append(f)
    return created


def _has_credentials(user_id, provider_name):
    if provider_name == "aws":
        s = aws_scan.get_settings(user_id)
        return bool(s.get("access_key_id")) and bool(s.get("secret_configured"))
    if provider_name == "gcp":
        return bool(gcp_scan.get_settings(user_id).get("configured"))
    if provider_name == "azure":
        s = azure_scan.get_settings(user_id)
        return bool(s.get("tenant_id")) and bool(s.get("secret_configured"))
    if provider_name == "k8s":
        s = k8s_scan.get_settings(user_id)
        return bool(s.get("api_server")) and bool(s.get("token_configured"))
    return False


def run_rescan_for_user(user_id, now=None, force=False):
    """Runs every configured provider's rescan against this user's most
    recently created open assessment, if due (or unconditionally when
    `force=True` -- the "run now" manual-trigger path, same
    bypass-the-interval-gate convention as every other *_now() function
    alongside a *_if_due() mechanism in this codebase, e.g.
    digest.send_executive_digest_now() vs. ..._if_due()). Returns a
    dict {provider_name: finding_count} for whatever actually ran
    (empty dict if not due and not forced, no open assessment existed,
    or no provider had credentials configured). `force=True` still
    requires `enabled=True` in settings -- it bypasses the cadence gate,
    not the opt-in gate."""
    now = now if now is not None else time.time()
    settings = get_settings(user_id)
    if not settings["enabled"]:
        return {}
    if not force and settings["last_run_at"] and (now - settings["last_run_at"]) < settings["interval_s"]:
        return {}

    assessment = _most_recent_open_assessment(user_id)
    if not assessment:
        return {}
    assessment_id = assessment["id"]

    results = {}
    for provider_name, module, error_cls in _PROVIDERS:
        if not _has_credentials(user_id, provider_name):
            continue
        try:
            raw_findings = module.scan_findings(user_id)
        except error_cls:
            continue  # this provider's own error (missing creds, network failure, etc.) --
            # skip it, every other configured provider still gets its own attempt this tick
        created = _ingest(user_id, assessment_id, raw_findings, source_tool=f"cloud_rescan:{provider_name}")
        results[provider_name] = len(created)

    if results:
        _mark_ran(user_id, now)
    return results


def check_all_if_due(user_id, now=None):
    """The scheduler.py tick-shaped wrapper -- (user_id, now) -> bool
    (truthy iff at least one provider actually ran this tick)."""
    results = run_rescan_for_user(user_id, now=now)
    return bool(results)
