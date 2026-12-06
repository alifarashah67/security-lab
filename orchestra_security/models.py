# -*- coding: utf-8 -*-
"""
orchestra_security/models.py — data model for AI Orchestra Security Lab.

Plain dataclasses, JSON-serializable, no ORM. Every record type here maps
1:1 onto a storage.Collection. Enums are plain string constants (not
enum.Enum) so they round-trip through JSON without extra encoding logic —
consistent with the rest of the codebase's plain-dict/JSON convention.
"""

import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any


def new_id(prefix):
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


# ── Assessment state machine states ──────────────────────────────────────
class AssessmentState:
    DRAFT = "DRAFT"
    SCOPE_CONFIRMED = "SCOPE_CONFIRMED"
    RECON_APPROVAL_REQUIRED = "RECON_APPROVAL_REQUIRED"
    RECON_RUNNING = "RECON_RUNNING"
    EVIDENCE_READY = "EVIDENCE_READY"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"
    ACTIVE_TEST_APPROVAL_REQUIRED = "ACTIVE_TEST_APPROVAL_REQUIRED"
    VERIFICATION_IN_PROGRESS = "VERIFICATION_IN_PROGRESS"
    REPORT_READY = "REPORT_READY"
    REMEDIATION_RECORDED = "REMEDIATION_RECORDED"
    RETEST_APPROVAL_REQUIRED = "RETEST_APPROVAL_REQUIRED"
    CLOSED = "CLOSED"

    ALL = [DRAFT, SCOPE_CONFIRMED, RECON_APPROVAL_REQUIRED, RECON_RUNNING,
           EVIDENCE_READY, REVIEW_REQUIRED, ACTIVE_TEST_APPROVAL_REQUIRED,
           VERIFICATION_IN_PROGRESS, REPORT_READY, REMEDIATION_RECORDED,
           RETEST_APPROVAL_REQUIRED, CLOSED]


class FindingStatus:
    OBSERVED = "OBSERVED"
    SUSPECTED = "SUSPECTED"
    VERIFIED = "VERIFIED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    REMEDIATED = "REMEDIATED"
    RETESTED = "RETESTED"

    ALL = [OBSERVED, SUSPECTED, VERIFIED, FALSE_POSITIVE, REMEDIATED, RETESTED]


class Severity:
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    PROVISIONAL = "PROVISIONAL"  # not enough data for a real CVSS-backed rating


class ApprovalStatus:
    PENDING = "PENDING"
    AWAITING_SECOND_APPROVAL = "AWAITING_SECOND_APPROVAL"  # v5: one of two required
    # approvals given for a risk_level="high" action (four-eyes principle) --
    # not yet usable by consume_approval(), needs a second, DIFFERENT
    # person's approval before it becomes APPROVED. See approvals.py.
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    CONSUMED = "CONSUMED"     # used to authorize exactly one action run
    INVALIDATED = "INVALIDATED"  # parameters changed after approval
    EXPIRED = "EXPIRED"       # v17: expires_at passed before it was consumed


def _d(obj):
    return asdict(obj)


@dataclass
class Scope:
    target_host: str
    allowed_ports: list = field(default_factory=list)
    allowed_protocols: list = field(default_factory=lambda: ["http", "https"])
    allowed_paths: list = field(default_factory=list)          # path/subdomain prefixes
    excluded_targets: list = field(default_factory=list)
    max_request_rate_per_min: int = 30
    start_time: float = 0.0
    end_time: float = 0.0
    mode: str = "passive"          # "passive" | "active_approved"
    ownership_confirmation: bool = False
    scope_note: str = ""
    user_confirmed: bool = False
    resolved_ips: list = field(default_factory=list)  # filled at confirm-scope time
    allow_private_ips: bool = False

    def to_dict(self):
        return _d(self)


@dataclass
class Assessment:
    id: str
    owner_user_id: str
    name: str
    state: str = AssessmentState.DRAFT
    demo_mode: bool = True
    scope: dict = field(default_factory=dict)          # working (mutable pre-confirm) scope
    scope_snapshot: dict = field(default_factory=dict)  # immutable copy taken at confirm-scope
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    state_history: list = field(default_factory=list)  # [{from,to,at,by,reason}]
    notes: str = ""

    def to_dict(self):
        return _d(self)


@dataclass
class ToolExecutionRecord:
    id: str
    assessment_id: str
    tool_name: str
    tool_version: str
    target: str
    params: dict
    started_at: float
    finished_at: float
    exit_status: str            # "ok" | "error" | "timeout" | "unavailable" | "blocked"
    stdout_evidence_id: str = ""
    stderr_evidence_id: str = ""
    error_message: str = ""

    def to_dict(self):
        return _d(self)


@dataclass
class Evidence:
    id: str
    assessment_id: str
    source_tool: str
    content_hash: str           # sha256 of raw content
    content_type: str           # "raw_stdout" | "raw_stderr" | "imported_report" | "http_response" | ...
    stored_path: str
    created_at: float
    redacted: bool = False
    summary: str = ""

    def to_dict(self):
        return _d(self)


@dataclass
class Finding:
    id: str
    assessment_id: str
    title: str
    category: str
    severity: str
    confidence: str             # OBSERVED | SUSPECTED | VERIFIED | FALSE_POSITIVE | REMEDIATED | RETESTED
    status: str                 # same vocabulary as confidence; status IS the current confidence state
    affected_asset: str
    endpoint: str
    evidence_ids: list = field(default_factory=list)
    generated_by_tool: str = ""
    deterministic_reasoning: str = ""
    ai_explanation: str = ""    # must be prefixed/labeled in UI as "AI explanation"
    ai_recommendation: str = ""
    remediation_recommendation: str = ""
    reviewer_notes: str = ""
    retest_result: str = ""
    severity_is_provisional: bool = True
    severity_missing_fields: list = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    status_history: list = field(default_factory=list)  # [{from,to,at,by,reason}]
    # v8: external ticket-tracker link, exclusively owned by
    # findings.attach_ticket() -- see that function's docstring.
    ticket_provider: str = ""   # "" | "github" | "jira"
    ticket_id: str = ""
    ticket_url: str = ""
    # v10: free-form organizational tags, exclusively owned by
    # findings.set_tags() -- see that function's docstring.
    tags: list = field(default_factory=list)
    # v11: ticket status sync-back, exclusively owned by
    # findings.record_ticket_status() -- see that function's docstring.
    # ticket_status is the provider's own status label ("open"/"closed"
    # for GitHub, a Jira status name like "Done"); ticket_resolved is
    # this codebase's own normalized true/false reading of that.
    ticket_status: str = ""
    ticket_resolved: bool = False
    ticket_last_checked_at: float = 0.0
    # v12: SLA due date, exclusively owned by findings.py's create_finding()
    # (initial) and set_cvss_score() (recomputed on a severity change) --
    # see sla.py. sla_last_escalated_at is exclusively owned by
    # findings.record_sla_escalation() -- see that function's docstring.
    sla_due_at: float = 0.0
    sla_last_escalated_at: float = 0.0
    # v12: append-only discussion thread, exclusively owned by
    # comments.add_comment() -- see that module's docstring. Stored
    # denormalized on the finding itself (like status_history) rather
    # than a separate collection, for the same "one read gets the whole
    # finding" convenience status_history already relies on.
    comments: list = field(default_factory=list)
    # v13: CVE identity + NVD/EPSS enrichment, exclusively owned by
    # findings.set_cve_id() (cve_id itself) and
    # findings.record_cve_enrichment() (everything else) -- see
    # cve_enrichment.py's module docstring.
    cve_id: str = ""
    cve_description: str = ""
    cve_cvss_score: Any = None
    cve_cvss_version: str = ""
    cve_cvss_severity: str = ""
    epss_score: Any = None
    epss_percentile: Any = None
    cve_enriched_at: float = 0.0
    # v16: CISA KEV (Known Exploited Vulnerabilities) flag, exclusively
    # owned by findings.record_cve_enrichment() as part of the same
    # enrichment write as the CVSS/EPSS fields above (see
    # cve_enrichment.py's module docstring) -- NOT a separate function,
    # since a KEV check only ever happens as part of the same enrich
    # call, never independently.
    cve_kev: bool = False
    cve_kev_date_added: str = ""
    # v13: duplicate-finding labeling, exclusively owned by
    # findings.set_duplicate_of() -- see dedup.py's module docstring.
    # A LABEL, not a merge or delete: the duplicate finding keeps its
    # own full history/evidence/comments untouched.
    duplicate_of: str = ""
    duplicate_confirmed_at: float = 0.0
    duplicate_confirmed_by: str = ""
    # v14: formal risk acceptance, exclusively owned by
    # findings.set_risk_acceptance() -- see risk_acceptance.py's module
    # docstring. Independent of status/severity: a finding can be both
    # VERIFIED (still an open, confirmed risk) and risk-accepted (a
    # human decided not to act on it right now).
    risk_accepted: bool = False
    risk_acceptance_justification: str = ""
    risk_accepted_by: str = ""
    risk_accepted_at: float = 0.0
    risk_acceptance_expires_at: float = 0.0
    # v16: regression labeling, exclusively owned by
    # findings.set_regression_of() -- see regression.py's module
    # docstring. A LABEL like duplicate_of above, never auto-applied:
    # a human must confirm a detected regression candidate.
    is_regression: bool = False
    regression_of_finding_id: str = ""
    regression_confirmed_at: float = 0.0
    regression_confirmed_by: str = ""
    # v17: GitHub Security Advisory (GHSA) enrichment, exclusively owned
    # by findings.set_ghsa_id() (ghsa_id itself) and
    # findings.record_ghsa_enrichment() (everything else) -- see
    # ghsa_enrichment.py's module docstring. Deliberately separate from
    # the v13 cve_id/cve_* fields above: a finding can carry a GHSA ID
    # with no CVE assigned yet (GitHub often publishes an advisory
    # before/without a CVE), or both independently.
    ghsa_id: str = ""
    ghsa_summary: str = ""
    ghsa_severity: str = ""
    ghsa_cve_id: str = ""
    ghsa_enriched_at: float = 0.0
    # v18: OSV.dev enrichment, exclusively owned by findings.set_osv_id()
    # (osv_id itself) and findings.record_osv_enrichment() (everything
    # else) -- see osv_enrichment.py's module docstring. Deliberately
    # independent of cve_id and ghsa_id -- a finding can carry any
    # combination of the three identifier types, or none.
    osv_id: str = ""
    osv_summary: str = ""
    osv_severity: str = ""
    osv_aliases: list = field(default_factory=list)
    osv_enriched_at: float = 0.0
    # v18: free-form assignee label, exclusively owned by
    # findings.set_assignee() -- see that function's docstring. Purely
    # organizational (like tags), never gates any state transition or
    # permission check.
    assignee: str = ""

    def to_dict(self):
        return _d(self)


@dataclass
class Approval:
    id: str
    assessment_id: str
    action_id: str
    tool_name: str
    target: str
    purpose: str
    expected_traffic: str
    risk_level: str
    timeout_s: int
    rate_limit_per_min: int
    data_to_store: str
    param_hash: str             # sha256 over canonical JSON of the exact bound params
    status: str = ApprovalStatus.PENDING
    requested_by: str = ""
    approved_by: str = ""
    created_at: float = field(default_factory=time.time)
    decided_at: float = 0.0
    required_approvals: int = 1   # v5: 2 for risk_level="high" (four-eyes principle)
    decisions: list = field(default_factory=list)  # v5: [{"decided_by","approve","at"}, ...]
    # v17: optional expiry, exclusively set at creation time by
    # create_approval_request() (0.0 means "never expires", matching
    # every pre-v17 approval's implicit behavior). Enforced by
    # decide_approval() (an already-expired request can no longer be
    # approved) and consume_approval() (an APPROVED-but-now-expired
    # approval can no longer be consumed) -- see approvals.py.
    expires_at: float = 0.0

    def to_dict(self):
        return _d(self)


@dataclass
class AuditEvent:
    id: str
    timestamp: float
    user_id: str
    assessment_id: str
    action: str
    target: str
    parameters: dict            # already redacted before this object is constructed
    approval_id: str
    outcome: str
    evidence_hash: str
    prev_hash: str
    current_hash: str

    def to_dict(self):
        return _d(self)


class ScheduleCadence:
    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"

    ALL = [DAILY, WEEKLY, MONTHLY]


@dataclass
class RecurringSchedule:
    """v6: a recurring-assessment schedule. This app has no background
    worker process, so a schedule does NOT self-trigger -- next_run_at
    is only ever checked (and, if due, acted on) when something calls
    schedules.run_due(), which happens when an external caller (cron,
    or a Cowork scheduled task) hits POST /security/api/schedules/run-due.
    See SECURITY_MODEL.md."""
    id: str
    owner_user_id: str
    name: str
    source_scope: dict           # scope dict to clone into each new assessment
    cadence: str                 # "daily" | "weekly" | "monthly"
    next_run_at: float
    active: bool = True
    created_at: float = field(default_factory=time.time)
    last_run_at: float = 0.0
    last_created_assessment_id: str = ""
    run_count: int = 0

    def to_dict(self):
        return _d(self)
