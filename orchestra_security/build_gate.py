# -*- coding: utf-8 -*-
"""
orchestra_security/build_gate.py — CI/CD build-gate evaluation (v15).

WHAT THIS DOES: answers a single yes/no question a CI/CD pipeline
actually needs -- "does this assessment currently have any finding bad
enough that the build/deploy should be blocked?" -- as a pure,
read-only computation over data this codebase already has. Nothing is
mutated; calling this as often as a pipeline likes (once per commit,
once per PR, etc.) is always safe, same "cheap to call repeatedly"
posture as metrics.py and sla.list_overdue().

A finding counts toward the gate only if it is genuinely still open AND
still relevant:
  - Findings in one of sla.RESOLVED_STATUSES (FALSE_POSITIVE,
    REMEDIATED, RETESTED) never block a build -- they are resolved.
  - A finding flagged as a duplicate of another (v13's dedup.py) never
    blocks a build on its own -- the finding it duplicates already
    counts, and double-counting the same underlying issue would make
    the gate's numbers dishonestly inflated.
  - A finding with an active (v14) risk acceptance never blocks a
    build -- that is the entire point of a formal risk-acceptance
    workflow: a human with the authority to do so has explicitly
    decided this specific risk is acceptable to ship with, for now.
    An EXPIRED acceptance (see risk_acceptance.is_accepted()) stops
    protecting the finding from the gate the moment it expires -- an
    honest consequence of v14's "no auto-revoke" design: an expired
    acceptance is still surfaced separately via
    GET /security/api/risk-acceptance/expired for a human to act on,
    but this gate does not extend it any special grace period.

`fail_on` sets the MINIMUM severity that blocks the build (default
"CRITICAL" -- only CRITICAL findings block by default, matching the
most common real-world CI gate policy of "don't ship known-critical
issues, but don't block on everything"). `max_open`, if given, is an
independent, severity-agnostic cap: fail if the TOTAL count of
still-open, still-relevant findings (any severity) exceeds it, useful
for a policy like "no more than 20 total open findings regardless of
how minor," complementary to (not a replacement for) the severity
threshold.
"""

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "PROVISIONAL")
DEFAULT_FAIL_ON = "CRITICAL"
_MAX_BLOCKING_LISTED = 50


class BuildGateError(ValueError):
    pass


def _severity_rank(severity):
    try:
        return SEVERITY_ORDER.index(severity)
    except ValueError:
        return len(SEVERITY_ORDER) - 1  # unrecognized severity treated as least severe, not most


def _is_open_and_relevant(finding, now=None):
    from . import risk_acceptance, sla
    if finding.get("status") in sla.RESOLVED_STATUSES:
        return False
    if finding.get("duplicate_of"):
        return False
    if risk_acceptance.is_accepted(finding, now=now):
        return False
    return True


def _summarize(finding):
    return {
        "id": finding.get("id"), "title": finding.get("title"),
        "severity": finding.get("severity"), "status": finding.get("status"),
        "affected_asset": finding.get("affected_asset"),
    }


def evaluate_gate(user_id, assessment_id, fail_on=DEFAULT_FAIL_ON, max_open=None, now=None):
    """Returns a dict: {pass, fail_on, max_open, blocking_count,
    open_count, blocking_findings (capped list), reasons}. Raises
    BuildGateError for an unrecognized `fail_on` value or a negative
    `max_open` -- a CI pipeline misconfiguring this should get a loud,
    immediate 400, not a gate that silently never fails (or always
    fails)."""
    from . import findings as findings_mod

    if fail_on not in SEVERITY_ORDER:
        raise BuildGateError(f"fail_on must be one of {SEVERITY_ORDER}, got {fail_on!r}")
    if max_open is not None:
        try:
            max_open = int(max_open)
        except (TypeError, ValueError):
            raise BuildGateError("max_open must be an integer")
        if max_open < 0:
            raise BuildGateError("max_open must be >= 0")

    threshold_rank = _severity_rank(fail_on)
    all_findings = findings_mod.list_findings(user_id, assessment_id)
    open_findings = [f for f in all_findings if _is_open_and_relevant(f, now=now)]
    blocking = [f for f in open_findings if _severity_rank(f.get("severity", "PROVISIONAL")) <= threshold_rank]

    reasons = []
    if blocking:
        reasons.append(f"{len(blocking)} open finding(s) at or above severity {fail_on}")
    if max_open is not None and len(open_findings) > max_open:
        reasons.append(f"{len(open_findings)} open finding(s) exceed max_open={max_open}")

    return {
        "pass": len(reasons) == 0,
        "fail_on": fail_on,
        "max_open": max_open,
        "blocking_count": len(blocking),
        "open_count": len(open_findings),
        "blocking_findings": [_summarize(f) for f in blocking[:_MAX_BLOCKING_LISTED]],
        "reasons": reasons,
    }
