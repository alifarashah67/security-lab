# -*- coding: utf-8 -*-
"""
orchestra_security/vex_export.py — OpenVEX document export (v17).

Produces a Vulnerability Exploitability eXchange (VEX) document in the
OpenVEX JSON shape (https://github.com/openvex/spec) for one assessment,
so a consumer downstream (an SBOM tool, a customer's own vulnerability
management pipeline) can machine-read this codebase's own verdict on
each CVE-tagged finding, independent of the full technical/PDF report.

Only findings that carry a `cve_id` (set via findings.set_cve_id(), see
that function's docstring) produce a VEX statement -- VEX is inherently
about a specific vulnerability identifier, so a finding with no CVE has
nothing to say in this format (it still appears in every other export:
technical report, SARIF, CSV, etc).

Findings are grouped by cve_id: if the SAME CVE appears on more than one
finding in the assessment (e.g. found on two different endpoints), this
produces ONE statement per CVE listing every matching product/endpoint,
rather than one statement per finding -- this matches how OpenVEX
consumers actually expect a VEX document to be structured (one
vulnerability, one verdict, possibly many affected products), and avoids
emitting an internally-contradictory pair of statements for the same
CVE if two findings sharing it happen to have different statuses (this
module resolves that by picking the MOST SEVERE applicable VEX status
across the group -- see _dominant_status()'s docstring).

Status mapping from this codebase's finding status to OpenVEX status:
  VERIFIED, OBSERVED            -> "affected"            (still open)
  FALSE_POSITIVE                -> "not_affected"
  REMEDIATED, RETESTED          -> "fixed"
  SUSPECTED (or anything else)  -> "under_investigation"

HONEST LIMITATIONS:
- OpenVEX's spec requires a `justification` (or `impact_statement`) for
  any statement with status="not_affected". This codebase has no
  dedicated justification-capture field on a FALSE_POSITIVE finding
  today, so this module emits a generic
  justification="vulnerable_code_not_present" for every not_affected
  statement -- this is a REASONABLE DEFAULT, not a verified fact about
  that specific finding; a consumer that needs the real justification
  should still read the finding's own reviewer_notes via the technical
  report.
- This document's `@id` is a locally-generated identifier
  (`assessment_id` + a generation timestamp), not a resolvable URL --
  this codebase does not host VEX documents at a stable public URI.
"""

import time

from . import findings as findings_mod

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
OPENVEX_SPEC_VERSION = "0.2.0"

_STATUS_RANK = {
    "affected": 3,
    "under_investigation": 2,
    "fixed": 1,
    "not_affected": 0,
}

_DEFAULT_NOT_AFFECTED_JUSTIFICATION = "vulnerable_code_not_present"


def _finding_vex_status(finding):
    status = finding.get("status", "")
    if status in ("VERIFIED", "OBSERVED"):
        return "affected"
    if status == "FALSE_POSITIVE":
        return "not_affected"
    if status in ("REMEDIATED", "RETESTED"):
        return "fixed"
    return "under_investigation"  # SUSPECTED, or anything unrecognized


def _dominant_status(statuses):
    """When multiple findings share a cve_id and disagree on VEX status
    (e.g. one endpoint still affected, another already fixed), this
    module reports the MOST SEVERE/urgent status across the group
    (affected > under_investigation > fixed > not_affected) rather than
    an arbitrary "first" or "last" one -- an OpenVEX consumer acting on
    this document should never be told "not_affected" for a CVE that is
    still genuinely affected on even one asset in the same assessment."""
    return max(statuses, key=lambda s: _STATUS_RANK.get(s, -1))


def build_vex_document(user_id, assessment):
    """Returns an OpenVEX-shaped dict (not yet serialized to JSON --
    security_lab.py's report route does that, same separation as every
    other function in reporting.py)."""
    assessment_id = assessment["id"]
    all_findings = findings_mod.list_findings(user_id, assessment_id)
    by_cve = {}
    for f in all_findings:
        cve_id = (f.get("cve_id") or "").strip()
        if not cve_id:
            continue
        by_cve.setdefault(cve_id, []).append(f)

    now = time.time()
    statements = []
    for cve_id in sorted(by_cve.keys()):
        group = by_cve[cve_id]
        statuses = [_finding_vex_status(f) for f in group]
        status = _dominant_status(statuses)
        products = sorted({
            f"{f.get('affected_asset', '')} ({f.get('endpoint', '')})"
            for f in group
        })
        statement = {
            "vulnerability": {"name": cve_id},
            "timestamp": _iso(now),
            "products": [{"@id": p} for p in products],
            "status": status,
        }
        if status == "not_affected":
            statement["justification"] = _DEFAULT_NOT_AFFECTED_JUSTIFICATION
        elif status == "affected":
            recs = sorted({
                f.get("remediation_recommendation", "") for f in group
                if f.get("remediation_recommendation")
            })
            if recs:
                statement["action_statement"] = " / ".join(recs)[:2000]
        statements.append(statement)

    return {
        "@context": OPENVEX_CONTEXT,
        "@id": f"urn:ai-orchestra-security-lab:{assessment_id}:{int(now)}",
        "author": "AI Orchestra Security Lab",
        "timestamp": _iso(now),
        "version": 1,
        "statements": statements,
    }


def _iso(epoch_s):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch_s))
