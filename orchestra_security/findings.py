# -*- coding: utf-8 -*-
"""
orchestra_security/findings.py — finding lifecycle and the confidence
model's hard rules.

The core invariant this module enforces: a finding can never become
VERIFIED except through review_finding() with actor="human" AND at
least one evidence reference. An LLM-authored explanation can recommend
VERIFIED, but recommending is not deciding — see analysis.py, which
never calls this module's mutating functions itself.
"""

import time

from . import auto_ticketing, incident_alerting, notifications, playbooks, retest, risk, slack_teams_alerts, sla, storage
from .models import Finding, FindingStatus as FS, new_id

# Legal status transitions. Note OBSERVED/SUSPECTED can go to VERIFIED or
# FALSE_POSITIVE only via human review; REMEDIATED/RETESTED are downstream
# of VERIFIED only (you can't "retest" something never verified).
ALLOWED_STATUS_TRANSITIONS = {
    FS.OBSERVED: {FS.SUSPECTED, FS.VERIFIED, FS.FALSE_POSITIVE},
    FS.SUSPECTED: {FS.VERIFIED, FS.FALSE_POSITIVE, FS.OBSERVED},
    FS.VERIFIED: {FS.REMEDIATED, FS.FALSE_POSITIVE},
    FS.FALSE_POSITIVE: {FS.SUSPECTED},           # allow re-opening on new evidence
    # REMEDIATED -> RETESTED is the normal path (owner reports a fix,
    # independent retest confirms it). REMEDIATED -> VERIFIED is the
    # "still present" retest outcome going straight back to VERIFIED
    # without an intermediate RETESTED hop, since the fix demonstrably
    # didn't work — see findings.record_retest().
    FS.REMEDIATED: {FS.RETESTED, FS.VERIFIED},
    FS.RETESTED: {FS.VERIFIED, FS.REMEDIATED},   # a later regression can reopen either way
}


class IllegalFindingTransition(Exception):
    pass


class VerificationRequiresEvidence(Exception):
    pass


class VerificationRequiresHuman(Exception):
    pass


def create_finding(user_id, assessment_id, *, title, category, severity,
                    affected_asset, endpoint, evidence_ids, generated_by_tool,
                    deterministic_reasoning, ai_explanation="", ai_recommendation="",
                    remediation_recommendation="", severity_is_provisional=True,
                    severity_missing_fields=None, initial_status=FS.OBSERVED):
    """New findings are created by deterministic parsing of evidence
    (see analysis.py's classify step) and start at OBSERVED or SUSPECTED
    — never VERIFIED at creation time, regardless of who/what calls this."""
    if initial_status not in (FS.OBSERVED, FS.SUSPECTED):
        raise IllegalFindingTransition("new findings must start OBSERVED or SUSPECTED")
    # v16: if the caller (an adapter, or a human) didn't already supply
    # remediation guidance, fall back to the static playbook library --
    # see playbooks.py's module docstring for why this is still the
    # SAME initial write, not a second owner of this field.
    if not remediation_recommendation:
        remediation_recommendation = playbooks.get_playbook(category) or ""
    f = Finding(
        id=new_id("fnd"), assessment_id=assessment_id, title=title, category=category,
        severity=severity, confidence=initial_status, status=initial_status,
        affected_asset=affected_asset, endpoint=endpoint,
        evidence_ids=list(evidence_ids or []), generated_by_tool=generated_by_tool,
        deterministic_reasoning=deterministic_reasoning, ai_explanation=ai_explanation,
        ai_recommendation=ai_recommendation, remediation_recommendation=remediation_recommendation,
        severity_is_provisional=severity_is_provisional,
        severity_missing_fields=severity_missing_fields or [],
    )
    f.status_history.append({"from": None, "to": initial_status, "at": f.created_at,
                              "by": "system", "reason": "created from evidence"})
    # v12: SLA due date computed once at creation time from this user's
    # own policy (default if never customized) -- see sla.py.
    f.sla_due_at = sla.compute_due_at(f.created_at, severity, policy=sla.get_sla_policy(user_id))
    record = f.to_dict()
    storage.Collection(user_id, "findings").save(f.id, record)
    _maybe_notify_critical(user_id, record)
    # v29: opt-in AUTOMATIC ticket creation -- deliberately a SEPARATE
    # hook from _maybe_notify_critical() above, not folded into it,
    # because its own trigger condition is broader (CRITICAL+HIGH by
    # default, operator-configurable) than the CRITICAL-only alert
    # channels above -- see auto_ticketing.py's module docstring. Only
    # fires at creation time (never on a later severity re-score --
    # see set_cvss_score() below, which intentionally does NOT call
    # this), and is itself a no-op unless the operator has opted in
    # (auto_ticketing.get_settings()["enabled"]).
    _maybe_auto_create_ticket(user_id, record)
    return record


def _maybe_notify_critical(user_id, finding):
    """v5: fires the opt-in webhook (notifications.py) when a finding's
    CURRENT severity is CRITICAL. A no-op, cheap even on the hot path,
    when no webhook URL is configured (see notifications.get_webhook_url).
    Never raises -- notify_critical_finding() swallows its own errors,
    but the assessment lookup here is also guarded so a missing/corrupt
    assessment record can't turn a finding save into a 500."""
    if finding.get("severity") != "CRITICAL":
        return
    try:
        assessment = storage.Collection(user_id, "assessments").load(finding["assessment_id"])
    except Exception:
        assessment = None
    if not assessment:
        assessment = {"id": finding.get("assessment_id"), "name": "(unknown assessment)"}
    notifications.notify_critical_finding(user_id, assessment, finding)
    # v25: a second, ADDITIVE alert channel with richer Slack/Teams-native
    # formatting -- see slack_teams_alerts.py's module docstring for why
    # this is separate from (not a replacement for) the webhook above.
    slack_teams_alerts.notify_critical_finding_slack_teams(user_id, assessment, finding)
    # v28: a THIRD, ADDITIVE alert channel -- real PagerDuty/Opsgenie
    # incidents, for on-call escalation -- see incident_alerting.py's
    # module docstring for why this is separate from the two above.
    incident_alerting.notify_critical_finding_incident(user_id, assessment, finding)


def _maybe_auto_create_ticket(user_id, finding):
    """v29: see auto_ticketing.py's module docstring. Guarded the same
    way _maybe_notify_critical() is -- a missing/corrupt assessment
    record can't turn a finding save into a 500."""
    try:
        assessment = storage.Collection(user_id, "assessments").load(finding["assessment_id"])
    except Exception:
        assessment = None
    if not assessment:
        assessment = {"id": finding.get("assessment_id"), "name": "(unknown assessment)"}
    auto_ticketing.maybe_create_ticket(user_id, assessment, finding)


def get_finding(user_id, finding_id):
    return storage.Collection(user_id, "findings").load(finding_id)


def list_findings(user_id, assessment_id=None, tag=None):
    """(v10) `tag` filters to findings whose `tags` list contains that
    exact string (case-sensitive, matching set_tags()'s own
    normalization) -- purely additive to the existing assessment_id
    filter, so every pre-v10 caller (which never passes `tag`) behaves
    identically."""
    items = storage.Collection(user_id, "findings").list_all()
    if assessment_id:
        items = [i for i in items if i.get("assessment_id") == assessment_id]
    if tag:
        items = [i for i in items if tag in (i.get("tags") or [])]
    return items


def review_finding(user_id, finding_id, *, new_status, actor, actor_user_id,
                    reviewer_notes="", evidence_ids_to_add=None, reason=""):
    """The ONLY function allowed to change finding.status. actor must be
    "human" or "system"; "ai" is accepted as a value here for logging
    purposes but is REJECTED below if new_status == VERIFIED — this is
    the concrete enforcement of "the LLM must never mark a finding
    verified"."""
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")

    current = finding["status"]
    if new_status not in ALLOWED_STATUS_TRANSITIONS.get(current, set()):
        raise IllegalFindingTransition(f"cannot move finding from {current} to {new_status}")

    if evidence_ids_to_add:
        finding["evidence_ids"] = list(set(finding.get("evidence_ids", []) + list(evidence_ids_to_add)))

    if new_status == FS.VERIFIED:
        if actor != "human":
            raise VerificationRequiresHuman("only a human reviewer may mark a finding VERIFIED")
        if not finding.get("evidence_ids"):
            raise VerificationRequiresEvidence("cannot verify a finding with zero evidence references")

    now = time.time()
    finding.setdefault("status_history", []).append({
        "from": current, "to": new_status, "at": now, "by": actor_user_id or actor, "reason": reason,
    })
    finding["status"] = new_status
    finding["confidence"] = new_status
    finding["updated_at"] = now
    if reviewer_notes:
        finding["reviewer_notes"] = (finding.get("reviewer_notes", "") + "\n" + reviewer_notes).strip()

    coll.save(finding_id, finding)
    if new_status == FS.REMEDIATED:
        # (v9) Automatically schedules a retest-queue entry the instant
        # a finding is marked REMEDIATED -- see retest.py's module
        # docstring for the honest scope of what "automatic" means
        # here (scheduling, not the retest judgment itself).
        retest.schedule_retest(user_id, finding_id, finding["assessment_id"])
    return finding


def record_retest(user_id, finding_id, *, actor_user_id, outcome, notes=""):
    """outcome: 'fixed' -> RETESTED then caller may move to next state;
    'still_present' -> stays VERIFIED with a note. Requires the finding
    to currently be REMEDIATED (owner-reported fix) before an independent
    retest is meaningful."""
    finding = get_finding(user_id, finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    if finding["status"] != "REMEDIATED":
        raise IllegalFindingTransition("retest requires the finding to be in REMEDIATED status first")
    new_status = FS.RETESTED if outcome == "fixed" else FS.VERIFIED
    finding["retest_result"] = outcome
    updated = review_finding(user_id, finding_id, new_status=new_status, actor="human",
                              actor_user_id=actor_user_id, reviewer_notes=notes,
                              reason=f"retest outcome: {outcome}")
    # (v9) The retest was just actually performed -- clear its queue
    # entry regardless of outcome ('still present' still counts as the
    # retest having happened; a fresh REMEDIATED claim later will
    # schedule a brand-new entry via review_finding()'s hook above).
    retest.complete_retest(user_id, finding_id)
    return updated


def set_cvss_score(user_id, finding_id, *, cvss_fields, actor_user_id):
    """Human-submitted CVSS v3.1 base-metric scoring (v5). Recomputes
    severity via risk.compute_severity() and stores the raw 8-field
    vector for auditability/re-scoring. Deliberately separate from
    review_finding(): severity and status/confidence are different
    axes, and this function never touches finding['status'] or
    finding['confidence'] — those remain exclusively under
    review_finding()'s control, same as before this existed. The only
    caller is a dashboard route a human explicitly submits (see
    security_lab.py); no AI code path reaches this function, matching
    analysis.py's structural boundary of never calling any of this
    module's mutating functions itself."""
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")

    severity_before = finding.get("severity")
    severity, score, is_provisional, missing = risk.compute_severity(cvss_fields)
    now = time.time()
    finding["severity"] = severity
    finding["severity_is_provisional"] = is_provisional
    finding["severity_missing_fields"] = missing
    finding["cvss_vector"] = dict(cvss_fields)
    finding["cvss_score"] = score
    finding["updated_at"] = now
    if severity != severity_before:
        # v12: a re-score that changes severity recomputes the SLA due
        # date from the finding's ORIGINAL created_at (not from now),
        # using this user's current policy -- a re-score into a more
        # urgent severity tightens the deadline, a re-score into a less
        # urgent one relaxes it, but the SLA clock itself still starts
        # at when the finding was actually found, not when it was last
        # re-scored. See sla.py.
        finding["sla_due_at"] = sla.compute_due_at(
            finding.get("created_at", now), severity, policy=sla.get_sla_policy(user_id))
    finding.setdefault("severity_history", []).append({
        "at": now, "by": actor_user_id, "severity": severity, "score": score,
        "is_provisional": is_provisional,
    })
    coll.save(finding_id, finding)
    if severity == "CRITICAL" and severity_before != "CRITICAL":
        # Only notify on the TRANSITION into CRITICAL, not on every
        # re-submission of the same CVSS form while already CRITICAL --
        # avoids re-alerting on an unrelated re-score or a duplicate
        # form submission.
        _maybe_notify_critical(user_id, finding)
    return finding


def set_tags(user_id, finding_id, tags):
    """(v10) The ONLY function permitted to write a finding's `tags`
    field -- same "one owner per field group" discipline as
    review_finding() (status), set_cvss_score() (severity), and
    attach_ticket() (ticket_*). Tags are free-form organizational
    labels (e.g. "quarterly-review", "customer-facing") -- normalized
    to a deduplicated, sorted list of non-empty stripped strings so
    `"a" in tags` and list-equality checks are stable regardless of
    submission order or accidental duplicates/whitespace. Never
    touches status, severity, or ticket fields."""
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    normalized = sorted({str(t).strip() for t in (tags or []) if str(t).strip()})
    finding["tags"] = normalized
    finding["updated_at"] = time.time()
    coll.save(finding_id, finding)
    return finding


def attach_ticket(user_id, finding_id, *, provider, ticket_id, ticket_url):
    """(v8) The ONLY function permitted to write a finding's
    ticket_provider/ticket_id/ticket_url fields -- same "one owner per
    field group" discipline as review_finding() owning status and
    set_cvss_score() owning severity. Called exactly once, right after
    ticketing.create_ticket_for_finding() succeeds (see the
    POST .../findings/<id>/ticket route in security_lab.py); never
    touches status, confidence, or severity."""
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    finding["ticket_provider"] = provider
    finding["ticket_id"] = ticket_id
    finding["ticket_url"] = ticket_url
    finding["updated_at"] = time.time()
    coll.save(finding_id, finding)
    return finding


def record_ticket_status(user_id, finding_id, *, status, resolved):
    """(v11) The ONLY function permitted to write a finding's
    `ticket_status`/`ticket_resolved`/`ticket_last_checked_at` fields --
    same "one owner per field group" discipline as attach_ticket()
    (which owns ticket_provider/ticket_id/ticket_url) and every other
    exclusively-owned field group in this module. Called only after
    ticketing.get_ticket_status() successfully polls the actual
    provider -- never sets these fields speculatively. Deliberately
    does NOT touch `status`/`confidence` -- a ticket being closed on
    the tracker side is a signal for a human to consider retesting,
    not an automatic finding-status transition (see
    security_lab.py's route, which surfaces this as information, not
    an automatic write path into review_finding())."""
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    finding["ticket_status"] = status
    finding["ticket_resolved"] = bool(resolved)
    finding["ticket_last_checked_at"] = time.time()
    coll.save(finding_id, finding)
    return finding


def record_sla_escalation(user_id, finding_id, at=None):
    """(v12) The ONLY function permitted to write a finding's
    `sla_last_escalated_at` field -- same one-owner-per-field-group
    discipline as record_ticket_status(). Called only by
    sla.send_escalation_if_due() right after a notification covering
    this finding was actually sent (never speculatively, never before
    the send)."""
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    finding["sla_last_escalated_at"] = at if at is not None else time.time()
    coll.save(finding_id, finding)
    return finding


def set_cve_id(user_id, finding_id, cve_id, *, actor_user_id):
    """(v13) The ONLY function permitted to write a finding's `cve_id`
    field -- same one-owner-per-field-group discipline as set_tags()
    and attach_ticket(). Setting a NEW cve_id (different from the one
    already stored, including clearing it to "") wipes any previous
    enrichment fields, since a changed CVE ID makes the old
    CVSS/description/EPSS data stale and actively misleading if left
    in place -- a fresh enrich_finding() call is required to populate
    them again. actor_user_id is accepted for symmetry with every
    other human-driven finding mutation in this module, even though
    this field currently has no history log of its own (unlike
    status_history/severity_history)."""
    from . import cve_enrichment
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    cve_id = (cve_id or "").strip().upper()
    if cve_id and not cve_enrichment.is_valid_cve_id(cve_id):
        raise ValueError(f"not a valid CVE ID: {cve_id!r}")
    if cve_id != finding.get("cve_id", ""):
        finding["cve_description"] = ""
        finding["cve_cvss_score"] = None
        finding["cve_cvss_version"] = ""
        finding["cve_cvss_severity"] = ""
        finding["epss_score"] = None
        finding["epss_percentile"] = None
        finding["cve_enriched_at"] = 0.0
        finding["cve_kev"] = False  # v16
        finding["cve_kev_date_added"] = ""  # v16
    finding["cve_id"] = cve_id
    finding["updated_at"] = time.time()
    coll.save(finding_id, finding)
    return finding


def record_cve_enrichment(user_id, finding_id, enrichment):
    """(v13) The ONLY function permitted to write a finding's
    cve_description/cve_cvss_*/epss_*/cve_enriched_at fields, extended
    in v16 to also own cve_kev/cve_kev_date_added as part of the SAME
    write (a KEV check only ever happens inside the same enrich call,
    never independently) -- called only by
    cve_enrichment.enrich_finding() right after a successful live
    NVD/EPSS/KEV fetch, never speculatively."""
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    finding["cve_description"] = enrichment.get("cve_description", "")
    finding["cve_cvss_score"] = enrichment.get("cve_cvss_score")
    finding["cve_cvss_version"] = enrichment.get("cve_cvss_version", "")
    finding["cve_cvss_severity"] = enrichment.get("cve_cvss_severity", "")
    finding["epss_score"] = enrichment.get("epss_score")
    finding["epss_percentile"] = enrichment.get("epss_percentile")
    finding["cve_enriched_at"] = enrichment.get("enriched_at", time.time())
    finding["cve_kev"] = bool(enrichment.get("cve_kev", False))
    finding["cve_kev_date_added"] = enrichment.get("cve_kev_date_added", "")
    finding["updated_at"] = time.time()
    coll.save(finding_id, finding)
    return finding


def set_ghsa_id(user_id, finding_id, ghsa_id, *, actor_user_id):
    """(v17) The ONLY function permitted to write a finding's `ghsa_id`
    field -- same one-owner-per-field-group discipline as set_cve_id(),
    which this mirrors exactly. Setting a NEW ghsa_id (different from
    the one already stored, including clearing it to "") wipes any
    previous GHSA enrichment fields, since a changed advisory ID makes
    the old summary/severity/linked-CVE data stale -- a fresh
    enrich_finding() call is required to populate them again.
    Deliberately independent of cve_id/set_cve_id(): a finding can carry
    both a GHSA ID and a CVE ID at once, or either alone."""
    from . import ghsa_enrichment
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    ghsa_id = (ghsa_id or "").strip().upper()
    if ghsa_id and not ghsa_enrichment.is_valid_ghsa_id(ghsa_id):
        raise ValueError(f"not a valid GHSA ID: {ghsa_id!r}")
    if ghsa_id != finding.get("ghsa_id", ""):
        finding["ghsa_summary"] = ""
        finding["ghsa_severity"] = ""
        finding["ghsa_cve_id"] = ""
        finding["ghsa_enriched_at"] = 0.0
    finding["ghsa_id"] = ghsa_id
    finding["updated_at"] = time.time()
    coll.save(finding_id, finding)
    return finding


def record_ghsa_enrichment(user_id, finding_id, enrichment):
    """(v17) The ONLY function permitted to write a finding's
    ghsa_summary/ghsa_severity/ghsa_cve_id/ghsa_enriched_at fields --
    called only by ghsa_enrichment.enrich_finding() right after a
    successful live GitHub Advisory API fetch, never speculatively."""
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    finding["ghsa_summary"] = enrichment.get("ghsa_summary", "")
    finding["ghsa_severity"] = enrichment.get("ghsa_severity", "")
    finding["ghsa_cve_id"] = enrichment.get("ghsa_cve_id", "")
    finding["ghsa_enriched_at"] = enrichment.get("enriched_at", time.time())
    finding["updated_at"] = time.time()
    coll.save(finding_id, finding)
    return finding


def set_osv_id(user_id, finding_id, osv_id, *, actor_user_id):
    """(v18) The ONLY function permitted to write a finding's `osv_id`
    field -- same one-owner-per-field-group discipline as set_cve_id()
    and set_ghsa_id(), which this mirrors exactly. Setting a NEW osv_id
    (different from the one already stored, including clearing it to
    "") wipes any previous OSV enrichment fields. Deliberately
    independent of cve_id/ghsa_id: a finding can carry any combination
    of the three, or none."""
    from . import osv_enrichment
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    osv_id = (osv_id or "").strip()
    if osv_id and not osv_enrichment.is_valid_osv_id(osv_id):
        raise ValueError(f"not a valid OSV ID: {osv_id!r}")
    if osv_id != finding.get("osv_id", ""):
        finding["osv_summary"] = ""
        finding["osv_severity"] = ""
        finding["osv_aliases"] = []
        finding["osv_enriched_at"] = 0.0
    finding["osv_id"] = osv_id
    finding["updated_at"] = time.time()
    coll.save(finding_id, finding)
    return finding


def record_osv_enrichment(user_id, finding_id, enrichment):
    """(v18) The ONLY function permitted to write a finding's
    osv_summary/osv_severity/osv_aliases/osv_enriched_at fields --
    called only by osv_enrichment.enrich_finding() right after a
    successful live OSV.dev fetch, never speculatively."""
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    finding["osv_summary"] = enrichment.get("osv_summary", "")
    finding["osv_severity"] = enrichment.get("osv_severity", "")
    finding["osv_aliases"] = enrichment.get("osv_aliases", [])
    finding["osv_enriched_at"] = enrichment.get("enriched_at", time.time())
    finding["updated_at"] = time.time()
    coll.save(finding_id, finding)
    return finding


def set_assignee(user_id, finding_id, assignee, *, actor_user_id):
    """(v18) The ONLY function permitted to write a finding's
    `assignee` field -- same one-owner-per-field-group discipline as
    set_tags(). Purely organizational/free-form (a name, an email, a
    handle -- whatever the operator's own team uses); this codebase has
    no second human account to validate an assignee against (see
    permissions.py's own honest caveat about this being a per-account,
    not multi-tenant, data model), so no validation beyond stripping
    and a length cap is performed. Never gates any state transition,
    approval, or permission check -- it is purely a workload-tracking
    label."""
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    assignee = (assignee or "").strip()[:200]
    finding["assignee"] = assignee
    finding["updated_at"] = time.time()
    coll.save(finding_id, finding)
    return finding


def workload_by_assignee(user_id, assessment_id=None):
    """(v18) Aggregates OPEN findings (excluding FALSE_POSITIVE/
    REMEDIATED/RETESTED -- see sla.RESOLVED_STATUSES) by their
    `assignee` label, across one assessment or the whole workspace.
    Findings with no assignee set are grouped under the empty string
    key "" (rendered as "Unassigned" by the dashboard) -- this function
    itself does not editorialize, it just counts. Purely a read --
    never mutates anything, matches the read-only posture of
    metrics.py/dedup.py's own scan functions."""
    items = list_findings(user_id, assessment_id)
    counts = {}
    for f in items:
        if f.get("status") in sla.RESOLVED_STATUSES:
            continue
        assignee = f.get("assignee") or ""
        counts[assignee] = counts.get(assignee, 0) + 1
    return [{"assignee": k, "open_count": v} for k, v in sorted(counts.items(), key=lambda kv: -kv[1])]


def set_risk_acceptance(user_id, finding_id, *, accepted, justification="", accepted_by="", expires_at=0.0):
    """(v14) The ONLY function permitted to write a finding's
    `risk_accepted`/`risk_acceptance_justification`/`risk_accepted_by`/
    `risk_accepted_at`/`risk_acceptance_expires_at` fields -- called
    only by risk_acceptance.accept_risk()/revoke_acceptance() after
    validation. Never touches status/severity/confidence -- see
    risk_acceptance.py's module docstring for why this is an
    independent axis, not a new finding status."""
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    finding["risk_accepted"] = bool(accepted)
    finding["risk_acceptance_justification"] = justification if accepted else ""
    finding["risk_accepted_by"] = accepted_by if accepted else ""
    finding["risk_accepted_at"] = time.time() if accepted else 0.0
    finding["risk_acceptance_expires_at"] = expires_at if accepted else 0.0
    finding["updated_at"] = time.time()
    coll.save(finding_id, finding)
    return finding


def set_regression_of(user_id, finding_id, regression_of_finding_id, *, actor_user_id):
    """(v16) The ONLY function permitted to write a finding's
    `is_regression`/`regression_of_finding_id`/`regression_confirmed_at`/
    `regression_confirmed_by` fields -- same one-owner-per-field-group
    discipline as set_duplicate_of()/set_risk_acceptance(). Called only
    by regression.confirm_regression()/reject_regression() after a
    human confirms or rejects a detected candidate (see regression.py's
    module docstring) -- never set automatically as a side effect of
    finding creation. Passing an empty regression_of_finding_id clears
    the label (the reject path). Never touches status/severity/
    confidence/duplicate_of -- a regression label is informational,
    layered on top of whatever else is already true about this
    finding."""
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    regression_of_finding_id = (regression_of_finding_id or "").strip()
    finding["is_regression"] = bool(regression_of_finding_id)
    finding["regression_of_finding_id"] = regression_of_finding_id
    finding["regression_confirmed_at"] = time.time() if regression_of_finding_id else 0.0
    finding["regression_confirmed_by"] = actor_user_id if regression_of_finding_id else ""
    finding["updated_at"] = time.time()
    coll.save(finding_id, finding)
    return finding


def set_duplicate_of(user_id, finding_id, duplicate_of_finding_id, *, actor_user_id):
    """(v13) The ONLY function permitted to write a finding's
    `duplicate_of`/`duplicate_confirmed_at`/`duplicate_confirmed_by`
    fields -- called only by dedup.confirm_duplicate()/
    dedup.reject_duplicate() after a human decision, never
    automatically as a side effect of dedup.find_duplicate_candidates()
    (which only ever reads, never writes). Passing an empty string
    clears the link (a rejection or un-flagging)."""
    coll = storage.Collection(user_id, "findings")
    finding = coll.load(finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    finding["duplicate_of"] = duplicate_of_finding_id or ""
    finding["duplicate_confirmed_at"] = time.time() if duplicate_of_finding_id else 0.0
    finding["duplicate_confirmed_by"] = actor_user_id if duplicate_of_finding_id else ""
    finding["updated_at"] = time.time()
    coll.save(finding_id, finding)
    return finding
