# -*- coding: utf-8 -*-
"""
orchestra_security/runner.py — the only place that actually invokes an
adapter. Every safety control the spec asks for converges here: state
check, scope re-validation, approval binding/consumption, rate
limiting, category allowlist, evidence capture, finding creation, and
audit logging — in that order, and none of it optional/skippable by a
caller. security_lab.py's route handlers are thin wrappers around this
module; they must not call an adapter directly.
"""

from . import approvals as approvals_mod
from . import audit
from . import evidence as evidence_mod
from . import findings as findings_mod
from . import policy
from . import ratelimit
from . import risk
from . import scope as scope_mod
from . import storage
from . import state_machine
from .adapters import ADAPTERS
from .models import AssessmentState as AS, ToolExecutionRecord, new_id

# Adapters that touch the network and therefore always require a
# parameter-bound approval before running, regardless of assessment
# state (import adapters below do not touch the network at all).
NETWORK_ADAPTERS = {"http_inspector", "tls_inspector", "port_scanner", "nmap_scanner",
                     "nuclei_scanner", "zap_scanner", "ct_recon", "dns_security_check",
                     "subdomain_takeover_scan", "domain_expiry_check", "email_security_scan",
                     "db_exposure_probe"}
IMPORT_ADAPTERS = {"zap_importer", "burp_importer", "nuclei_importer",
                    "nessus_importer", "qualys_importer", "sbom_importer", "secrets_scan",
                    "k8s_importer", "license_scan", "iac_scan", "container_scan", "mobile_scan",
                    "pcap_import", "mobile_secrets"}


class RunnerError(Exception):
    pass


class ActionNotAllowed(RunnerError):
    pass


class RateLimited(RunnerError):
    pass




def execute_action(user_id, assessment, *, actor_user_id, tool_name, target, params,
                    approval_id=None):
    """params must already include everything the adapter needs (port,
    protocol, path, ports list, or raw_bytes for importers). Returns
    (execution_record_dict, created_findings_list)."""
    if tool_name not in ADAPTERS:
        raise ActionNotAllowed(f"unknown tool {tool_name!r}")
    adapter_cls = ADAPTERS[tool_name]
    if adapter_cls.category not in policy.ALLOWED_TOOL_CATEGORIES:
        raise ActionNotAllowed(f"tool category {adapter_cls.category!r} is not permitted")
    if not adapter_cls.is_available():
        raise ActionNotAllowed(f"tool {tool_name!r} is not available on this server")

    scope_snapshot = assessment.get("scope_snapshot") or {}
    demo_mode = assessment.get("demo_mode", True)
    if demo_mode:
        host = scope_mod.normalize_host(target)
        if host not in ("localhost", "127.0.0.1", "::1") and not host.endswith(".local"):
            raise ActionNotAllowed("demo mode only permits localhost/.local targets")

    action_id = new_id("act")
    is_network = tool_name in NETWORK_ADAPTERS
    current_state = assessment.get("state")

    if is_network:
        allowed_states = state_machine.STATES_ALLOWING_PASSIVE_RECON | state_machine.STATES_ALLOWING_ACTIVE_VERIFICATION
        if current_state not in allowed_states:
            raise ActionNotAllowed(
                f"network actions are not allowed while assessment is in state {current_state!r} "
                f"(must be RECON_RUNNING or VERIFICATION_IN_PROGRESS)"
            )
        if approval_id is None:
            raise ActionNotAllowed("this action touches the network and requires an approval_id")
        approvals_mod.consume_approval(
            user_id, approval_id, tool_name=tool_name, target=target, action_params=params,
        )
        max_rate = scope_snapshot.get("max_request_rate_per_min", policy.DEFAULT_MAX_REQUEST_RATE_PER_MIN)
        try:
            ratelimit.try_consume(user_id, assessment["id"], max_per_min=max_rate)
        except ratelimit.RateLimitExceeded as e:
            raise RateLimited(
                f"exceeded {max_rate} requests/min for this assessment — retry in {e.retry_after_s:.1f}s"
            )
        # Defense in depth: re-validate scope here too, not just inside
        # the adapter, so a future adapter that forgets this check still
        # can't run against an out-of-scope target.
        scope_mod.validate_target(
            scope_snapshot, target, port=params.get("port"), protocol=params.get("protocol"),
            recheck_dns=True, expected_ips=scope_snapshot.get("resolved_ips"),
        )
    elif tool_name in IMPORT_ADAPTERS:
        if current_state not in state_machine.STATES_ALLOWING_EVIDENCE_IMPORT:
            raise ActionNotAllowed(
                f"evidence import is not allowed while assessment is in state {current_state!r}"
            )
        max_bytes = policy.MAX_EVIDENCE_IMPORT_BYTES
        if len(params.get("raw_bytes", b"")) > max_bytes:
            raise ActionNotAllowed(f"import exceeds {max_bytes} byte cap")
    else:
        raise ActionNotAllowed(f"tool {tool_name!r} is neither a recognized network nor import adapter")

    timeout_s = min(int(params.get("timeout_s", policy.DEFAULT_TOOL_TIMEOUT_S)),
                     policy.HARD_MAX_TOOL_TIMEOUT_S)

    adapter = adapter_cls()
    result = adapter.run(target=target, params=params, scope_snapshot=scope_snapshot, timeout_s=timeout_s)

    stdout_ev = evidence_mod.store_raw(
        user_id, assessment["id"], result.raw_stdout, source_tool=tool_name,
        content_type="raw_stdout", summary=f"{tool_name} run against {target}",
    )
    stderr_ev = None
    if result.raw_stderr:
        stderr_ev = evidence_mod.store_raw(
            user_id, assessment["id"], result.raw_stderr, source_tool=tool_name,
            content_type="raw_stderr",
        )

    exec_record = ToolExecutionRecord(
        id=action_id, assessment_id=assessment["id"], tool_name=tool_name,
        tool_version=result.tool_version, target=target, params={k: v for k, v in params.items() if k != "raw_bytes"},
        started_at=result.started_at, finished_at=result.finished_at,
        exit_status=result.exit_status, stdout_evidence_id=stdout_ev.id,
        stderr_evidence_id=stderr_ev.id if stderr_ev else "",
        error_message=result.error_message,
    )
    storage.Collection(user_id, "tool_executions").save(action_id, exec_record.to_dict())

    created = []
    for raw_finding in result.normalized_findings:
        severity_hint = raw_finding.pop("severity_hint", None)
        if severity_hint:
            severity, provisional, missing = severity_hint, True, ["cvss_vector (imported severity, not CVSS-scored)"]
        else:
            severity = risk.baseline_severity_for_category(raw_finding.get("category", ""))
            provisional, missing = True, ["cvss_vector"]
        f = findings_mod.create_finding(
            user_id, assessment["id"],
            title=raw_finding.get("title", "Untitled finding"),
            category=raw_finding.get("category", "uncategorized"),
            severity=severity,
            affected_asset=raw_finding.get("affected_asset", target),
            endpoint=raw_finding.get("endpoint", target),
            evidence_ids=[stdout_ev.id],
            generated_by_tool=tool_name,
            deterministic_reasoning=raw_finding.get("deterministic_reasoning", ""),
            remediation_recommendation=raw_finding.get("remediation_recommendation", ""),
            severity_is_provisional=provisional,
            severity_missing_fields=missing,
        )
        # (v20) If an import adapter already knows the finding's CVE ID
        # (container_scan.py's Trivy/Grype parsing does, since both
        # tools already resolve package vulnerabilities to CVE IDs
        # themselves), auto-populate it through the SAME exclusive-owner
        # function (findings.set_cve_id()) every other CVE-ID write path
        # already uses -- this does not bypass that ownership discipline,
        # it just calls it automatically instead of requiring a human to
        # retype an ID the import already knows. Never auto-*enriches*
        # (fetches CVSS/EPSS/KEV) -- that remains an explicit, separate
        # "Enrich from NVD/EPSS" action, same as every other CVE-tagged
        # finding in this codebase.
        cve_id = raw_finding.get("cve_id")
        if cve_id:
            try:
                f = findings_mod.set_cve_id(user_id, f["id"], cve_id, actor_user_id=actor_user_id)
            except ValueError:
                pass  # not a recognizable CVE ID shape -- leave unset rather than fail the import
        created.append(f)

    audit.append_event(
        user_id, assessment["id"], action=f"run:{tool_name}", target=target,
        parameters={k: v for k, v in params.items() if k != "raw_bytes"},
        approval_id=approval_id or "", outcome=result.exit_status,
        evidence_hash=stdout_ev.content_hash,
    )
    return exec_record.to_dict(), created
