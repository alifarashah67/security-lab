# -*- coding: utf-8 -*-
"""
orchestra_security/reporting.py — exportable report generation.

Produces plain-data structures (dicts/lists/CSV strings) rather than
binary files — security_lab.py's report route decides content-type and
serializes. Keeping this module free of Flask/response concerns makes it
independently testable (see tests/test_reporting.py).
"""

import csv
import io
import json
import time
import zipfile

from . import audit, compliance, evidence as evidence_mod, findings as findings_mod
from . import pdf_signing, pdf_writer, sla, storage, xlsx_writer

# (v14) Severity -> bar-chart fill color (0..1 RGB triples) for the PDF
# executive-summary bar chart -- matches the dashboard's own severity
# badge colors (see charts.py's SEVERITY_COLORS, kept in sync manually
# since one is a PDF-content-stream RGB triple and the other is a CSS
# hex string).
_SEVERITY_BAR_RGB = {
    "CRITICAL": (0.80, 0.15, 0.15),
    "HIGH": (0.90, 0.45, 0.10),
    "MEDIUM": (0.85, 0.70, 0.10),
    "LOW": (0.20, 0.50, 0.80),
    "INFO": (0.55, 0.55, 0.55),
    "PROVISIONAL": (0.45, 0.35, 0.65),
}


def technical_report(user_id, assessment):
    assessment_id = assessment["id"]
    findings = findings_mod.list_findings(user_id, assessment_id)
    ev = evidence_mod.list_for_assessment(user_id, assessment_id)
    return {
        "report_type": "technical",
        "generated_at": time.time(),
        "assessment": {
            "id": assessment_id, "name": assessment.get("name"),
            "state": assessment.get("state"),
            "scope_snapshot": assessment.get("scope_snapshot"),
        },
        "findings": findings,
        "evidence_manifest": [
            {"id": e["id"], "source_tool": e["source_tool"], "content_type": e["content_type"],
             "content_hash": e["content_hash"], "created_at": e["created_at"]}
            for e in ev
        ],
    }


def executive_summary(user_id, assessment):
    findings = findings_mod.list_findings(user_id, assessment["id"])
    by_severity = {}
    by_status = {}
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1
    verified_high_risk = [
        f for f in findings
        if f["status"] == "VERIFIED" and f["severity"] in ("CRITICAL", "HIGH")
    ]
    return {
        "report_type": "executive_summary",
        "generated_at": time.time(),
        "assessment_name": assessment.get("name"),
        "target": (assessment.get("scope_snapshot") or {}).get("target_host"),
        "total_findings": len(findings),
        "by_severity": by_severity,
        "by_status": by_status,
        "verified_high_risk_count": len(verified_high_risk),
        "verified_high_risk_titles": [f["title"] for f in verified_high_risk],
        "note": "Severities marked PROVISIONAL lack sufficient data for a full CVSS score; "
                "see the technical report for what's missing.",
    }


def status_page_summary(user_id, assessment):
    """(v19) The least-detailed report this codebase produces --
    severity-mix COUNTS only, no finding titles, categories, endpoints,
    or evidence of any kind. Deliberately more conservative than
    executive_summary() (which DOES include verified-high-risk finding
    TITLES) -- this is meant for a public_links.py "status" link handed
    to someone who should be able to see "there are 2 open critical
    issues" without seeing WHAT those issues are, e.g. a client-facing
    status page shown before remediation is complete. `open_count` is
    every finding not in sla.RESOLVED_STATUSES (same "open" definition
    findings.workload_by_assignee() uses); `last_updated_at` is the
    most recent `updated_at` across all findings, or 0 if there are
    none, so a viewer can tell how fresh this summary is without seeing
    any individual finding's own history."""
    findings = findings_mod.list_findings(user_id, assessment["id"])
    by_severity = {}
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
    open_count = sum(1 for f in findings if f.get("status") not in sla.RESOLVED_STATUSES)
    last_updated_at = max((f.get("updated_at", 0) for f in findings), default=0)
    return {
        "report_type": "status_summary",
        "generated_at": time.time(),
        "assessment_name": assessment.get("name"),
        "total_findings": len(findings),
        "open_count": open_count,
        "resolved_count": len(findings) - open_count,
        "by_severity": by_severity,
        "last_updated_at": last_updated_at,
        "note": "Summary counts only -- no finding titles, categories, or details are included "
                "in this view.",
    }


def findings_json(user_id, assessment):
    return findings_mod.list_findings(user_id, assessment["id"])


def evidence_manifest(user_id, assessment):
    return evidence_mod.list_for_assessment(user_id, assessment["id"])


def findings_csv(user_id, assessment):
    findings = findings_mod.list_findings(user_id, assessment["id"])
    buf = io.StringIO()
    fieldnames = ["id", "title", "category", "severity", "severity_is_provisional",
                  "status", "affected_asset", "endpoint", "evidence_ids",
                  "remediation_recommendation", "created_at", "updated_at"]
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for f in findings:
        row = dict(f)
        row["evidence_ids"] = ";".join(f.get("evidence_ids", []))
        writer.writerow(row)
    return buf.getvalue()


_REPORT_THEME_SETTINGS_KEY = "report_theme"


class InvalidReportTheme(ValueError):
    pass


def _is_valid_hex_color(s):
    if not (isinstance(s, str) and s.startswith("#") and len(s) == 7):
        return False
    try:
        int(s[1:], 16)
        return True
    except ValueError:
        return False


def _hex_to_rgb01(hex_color):
    if not hex_color:
        return None
    h = hex_color.lstrip("#")
    if len(h) != 6:
        return None
    try:
        return (int(h[0:2], 16) / 255.0, int(h[2:4], 16) / 255.0, int(h[4:6], 16) / 255.0)
    except ValueError:
        return None


def get_report_theme(user_id):
    """(v9) A user's own PDF branding, defaulting to "no branding" (an
    empty accent_color and org_name renders byte-for-byte the same
    unbranded report as before v9 — see pdf_writer.py)."""
    settings = storage.Collection(user_id, "settings").load(_REPORT_THEME_SETTINGS_KEY, default={}) or {}
    return {"accent_color": settings.get("accent_color", ""), "org_name": settings.get("org_name", "")}


def set_report_theme(user_id, accent_color=None, org_name=None):
    theme = get_report_theme(user_id)
    if accent_color is not None:
        accent_color = accent_color.strip()
        if accent_color and not _is_valid_hex_color(accent_color):
            raise InvalidReportTheme("accent_color must be a #RRGGBB hex color, e.g. #2563eb")
        theme["accent_color"] = accent_color
    if org_name is not None:
        theme["org_name"] = org_name.strip()[:120]
    storage.Collection(user_id, "settings").save(_REPORT_THEME_SETTINGS_KEY, theme)
    return theme


def technical_report_pdf(user_id, assessment, theme=None):
    """Renders the same content as technical_report()/executive_summary()
    combined into a human-readable PDF via pdf_writer.py's dependency-
    free generator. Returns raw PDF bytes. See pdf_writer.py's docstring
    for the Latin-1-only text limitation (Unicode assessment names /
    findings are replaced character-by-character with '?' — the JSON/CSV
    report types remain the source of truth for anything Unicode-
    sensitive).

    (v9) `theme` is this user's saved report-theme dict (see
    get_report_theme()) if not passed explicitly — an optional accent
    color bar/heading color plus an "Prepared for: <org_name>" line.
    Passing theme={} (or a user with no saved theme) reproduces the
    exact pre-v9 unbranded PDF."""
    if theme is None:
        theme = get_report_theme(user_id)
    accent_rgb = _hex_to_rgb01(theme.get("accent_color"))
    org_name = (theme.get("org_name") or "").strip()

    tech = technical_report(user_id, assessment)
    execsum = executive_summary(user_id, assessment)

    pdf = pdf_writer.SimplePDF(theme={"accent_rgb": accent_rgb} if accent_rgb else None)
    pdf.title("AI Orchestra Security Lab - Assessment Report")
    pdf.body(f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(tech['generated_at']))}")
    if org_name:
        pdf.body(f"Prepared for: {org_name}")
    pdf.blank()

    pdf.heading("Assessment")
    a = tech["assessment"]
    pdf.body(f"Name: {a.get('name')}")
    pdf.body(f"State: {a.get('state')}")
    scope = a.get("scope_snapshot") or {}
    pdf.body(f"Target: {scope.get('target_host')}")
    pdf.body(f"Mode: {scope.get('mode')}")
    pdf.blank()

    pdf.heading("Executive summary")
    pdf.body(f"Total findings: {execsum['total_findings']}")
    by_sev_str = ", ".join(f"{k}={v}" for k, v in execsum["by_severity"].items()) or "(none)"
    by_status_str = ", ".join(f"{k}={v}" for k, v in execsum["by_status"].items()) or "(none)"
    pdf.body(f"By severity: {by_sev_str}")
    pdf.body(f"By status: {by_status_str}")
    if execsum["by_severity"]:
        # (v14) A real vector bar chart -- see pdf.bar()'s docstring --
        # rather than just the text summary above, one row per severity
        # present, widths relative to whichever severity has the most
        # findings so the chart is always readably scaled to this
        # assessment's own data.
        pdf.blank()
        max_count = max(execsum["by_severity"].values())
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "PROVISIONAL"):
            if sev in execsum["by_severity"]:
                pdf.bar(sev, execsum["by_severity"][sev], max_count, rgb=_SEVERITY_BAR_RGB.get(sev, (0.4, 0.4, 0.4)))
    pdf.body(f"Verified high/critical risk findings: {execsum['verified_high_risk_count']}")
    if execsum["verified_high_risk_titles"]:
        for t in execsum["verified_high_risk_titles"]:
            pdf.body(f"  - {t}")
    pdf.body(execsum["note"])
    pdf.blank()

    pdf.heading(f"Findings ({len(tech['findings'])})")
    if not tech["findings"]:
        pdf.body("(none)")
    for f in tech["findings"]:
        pdf.blank()
        pdf.body(f"[{f.get('severity')}{' (PROVISIONAL)' if f.get('severity_is_provisional') else ''}] "
                  f"{f.get('title')}  -  status: {f.get('status')}")
        pdf.body(f"Category: {f.get('category')}  |  Asset: {f.get('affected_asset')}  |  "
                  f"Endpoint: {f.get('endpoint')}")
        if f.get("deterministic_reasoning"):
            pdf.body(f"Reasoning: {f['deterministic_reasoning']}")
        if f.get("remediation_recommendation"):
            pdf.body(f"Remediation: {f['remediation_recommendation']}")
        if f.get("ai_explanation"):
            pdf.body(f"[AI] Explanation: {f['ai_explanation']}")
        if f.get("ai_recommendation"):
            pdf.body(f"[AI] Recommendation: {f['ai_recommendation']}")

    pdf.blank()
    pdf.heading(f"Evidence manifest ({len(tech['evidence_manifest'])})")
    if not tech["evidence_manifest"]:
        pdf.body("(none)")
    for e in tech["evidence_manifest"]:
        pdf.body(f"{e['id']}  tool={e['source_tool']}  type={e['content_type']}  sha256={e['content_hash']}")

    return pdf.build()


_SARIF_LEVEL_BY_SEVERITY = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
    "PROVISIONAL": "warning",
}


def technical_report_sarif(user_id, assessment):
    """v6: SARIF 2.1.0 export for CI/CD integration -- GitHub code
    scanning, GitLab, and most SARIF-consuming pipelines expect exactly
    this shape: schema/version at the top, one `runs[]` entry, a
    `tool.driver` with a name and a `rules[]` array, and `results[]`
    each pointing at a `ruleId` that's actually declared in `rules[]`.
    Findings are grouped by `generated_by_tool` into one SARIF "tool" --
    since a single assessment can mix nmap/nuclei/zap/http_inspector
    findings, and SARIF's own convention is one driver per run, this
    picks the tool that produced the MOST findings as the nominal
    driver.name and records every distinct source tool as an
    `extensionEnabled`... actually, to stay strictly spec-valid without
    inventing extension metadata, all findings are reported under a
    single synthetic driver ("ai-orchestra-security-lab") and each
    result's `properties.generatedByTool` records which underlying
    adapter actually produced it -- this keeps the document valid for
    any SARIF consumer while still preserving that provenance detail.
    `results[].locations[].physicalArtifactLocation.uri` uses the
    finding's endpoint/asset as a URI-like string (not a real repo file
    path -- this is an infrastructure/network assessment, not SAST --
    documented in SECURITY_MODEL.md and unlikely to satisfy SARIF
    consumers built strictly around source-code diffs)."""
    findings = findings_mod.list_findings(user_id, assessment["id"])

    # ruleId per (category) -- stable across findings so repeated
    # categories share one rule definition, matching SARIF's own
    # rule/result separation (a rule is a class of check; a result is
    # one occurrence of it).
    rules_by_category = {}
    results = []
    for f in findings:
        category = f.get("category") or "uncategorized"
        rule_id = f"security-lab/{category}"
        if rule_id not in rules_by_category:
            rules_by_category[rule_id] = {
                "id": rule_id,
                "name": category,
                "shortDescription": {"text": category.replace("_", " ")},
                "fullDescription": {"text": f"AI Orchestra Security Lab finding category: {category}"},
                "defaultConfiguration": {"level": _SARIF_LEVEL_BY_SEVERITY.get(f.get("severity"), "warning")},
            }
        uri = f.get("endpoint") or f.get("affected_asset") or "unknown"
        results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL_BY_SEVERITY.get(f.get("severity"), "warning"),
            "message": {"text": f.get("title") or "(untitled finding)"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(uri)},
                }
            }],
            "properties": {
                "severity": f.get("severity"),
                "severityIsProvisional": bool(f.get("severity_is_provisional")),
                "status": f.get("status"),
                "affectedAsset": f.get("affected_asset"),
                "generatedByTool": f.get("generated_by_tool"),
            },
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ai-orchestra-security-lab",
                    "informationUri": "https://ai.mycs.app/security",
                    "version": "6.0.0",
                    "rules": list(rules_by_category.values()),
                }
            },
            "results": results,
            "properties": {
                "assessmentId": assessment["id"],
                "assessmentName": assessment.get("name"),
            },
        }],
    }


def compliance_mapping(user_id, assessment):
    """v7: OWASP Top 10 / CIS Controls mapping for a single assessment's
    findings, extended in v19 to also include NIST 800-53 / ISO 27001
    mappings from the same underlying classification (see
    compliance.py's module docstring). Thin wrapper around
    compliance.compliance_report() so the Flask route stays as thin as
    every other report type here."""
    findings = findings_mod.list_findings(user_id, assessment["id"])
    report = compliance.compliance_report(findings)
    report["report_type"] = "compliance_mapping"
    report["generated_at"] = time.time()
    report["assessment_name"] = assessment.get("name")
    return report


_COMBINED_FIELDNAMES = [
    "assessment_id", "assessment_name", "finding_id", "title", "category", "severity",
    "severity_is_provisional", "status", "affected_asset", "endpoint",
    "remediation_recommendation", "created_at", "updated_at",
]


def _combined_rows(user_id):
    """(v8) One row per finding across EVERY assessment this user owns
    -- shared by both combined_findings_csv() and
    combined_findings_xlsx() so the two export formats never drift
    out of sync with each other on which columns they include."""
    assessments = storage.Collection(user_id, "assessments").list_all()
    rows = []
    for a in assessments:
        for f in findings_mod.list_findings(user_id, a["id"]):
            rows.append({
                "assessment_id": a["id"], "assessment_name": a.get("name", ""),
                "finding_id": f.get("id"), "title": f.get("title"), "category": f.get("category"),
                "severity": f.get("severity"), "severity_is_provisional": f.get("severity_is_provisional"),
                "status": f.get("status"), "affected_asset": f.get("affected_asset"),
                "endpoint": f.get("endpoint"), "remediation_recommendation": f.get("remediation_recommendation", ""),
                "created_at": f.get("created_at"), "updated_at": f.get("updated_at"),
            })
    return rows


def combined_findings_csv(user_id):
    """(v8) A single CSV across every assessment this user owns --
    Excel, Google Sheets, and every other spreadsheet tool open CSV
    natively, so this doubles as the "Excel export" for anyone who
    doesn't specifically need the native .xlsx binary format (see
    combined_findings_xlsx() for that)."""
    rows = _combined_rows(user_id)
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_COMBINED_FIELDNAMES, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return buf.getvalue()


def combined_findings_xlsx(user_id):
    """(v8) The same combined rows as combined_findings_csv(), as a
    real .xlsx binary via the dependency-free xlsx_writer.py. Returns
    raw bytes."""
    rows = _combined_rows(user_id)
    wb = xlsx_writer.SimpleXLSX("All Findings")
    wb.write_row(_COMBINED_FIELDNAMES)
    for row in rows:
        wb.write_row([row.get(field, "") for field in _COMBINED_FIELDNAMES])
    return wb.build()


def all_findings_for_user(user_id):
    """(v8) Flattens every finding across every one of this user's
    assessments into one list -- shared by risk_score.py's composite
    score (via the route) and reusable anywhere else a whole-workspace
    view is needed, same "gather across assessments" pattern
    trend_data()/compare_assessments() already use."""
    assessments = storage.Collection(user_id, "assessments").list_all()
    out = []
    for a in assessments:
        out.extend(findings_mod.list_findings(user_id, a["id"]))
    return out


def asset_inventory(user_id):
    """(v11) One row per distinct `affected_asset` across EVERY
    assessment this user owns -- a lightweight asset/CMDB-style view
    built entirely from data this codebase already has (no new asset
    registry, no external CMDB integration). Each row's `risk_score`
    reuses risk_score.compute_score()'s exact severity x status
    weighting, scoped to just that asset's own findings, so an asset
    seen across three assessments gets one aggregated score rather
    than three separate ones. Sorted worst (lowest score) first so the
    riskiest assets surface at the top."""
    from . import risk_score  # local import: avoids a module-level
    # circular dependency risk (risk_score.py doesn't import
    # reporting.py today, but keeping this import scoped here makes
    # that direction explicit rather than assumed).

    assessments = storage.Collection(user_id, "assessments").list_all()
    by_asset = {}
    for a in assessments:
        for f in findings_mod.list_findings(user_id, a["id"]):
            asset = f.get("affected_asset") or "unknown"
            entry = by_asset.setdefault(asset, {
                "asset": asset, "assessment_ids": set(), "endpoints": set(),
                "categories": set(), "findings": [],
            })
            entry["assessment_ids"].add(a["id"])
            if f.get("endpoint"):
                entry["endpoints"].add(f["endpoint"])
            if f.get("category"):
                entry["categories"].add(f["category"])
            entry["findings"].append(f)

    from . import asset_criticality as ac_mod  # v21 -- local import, same
    # lazy-loading style as risk_score.compute_score()'s own use of this module.
    tags = ac_mod.list_criticality(user_id)

    inventory = []
    for asset, entry in by_asset.items():
        score_result = risk_score.compute_score(entry["findings"])
        inventory.append({
            "asset": asset,
            "assessment_count": len(entry["assessment_ids"]),
            "endpoints": sorted(entry["endpoints"]),
            "categories": sorted(entry["categories"]),
            "finding_count": len(entry["findings"]),
            "risk_score": score_result["score"],
            "by_severity": score_result["by_severity"],
            "criticality": tags.get(asset, "unknown"),  # v21
        })
    inventory.sort(key=lambda x: x["risk_score"])
    return inventory


def trend_data(user_id):
    """v6: one row per assessment (oldest first), with finding counts by
    severity, for the cross-assessment trend dashboard. Deliberately a
    flat list, not pre-aggregated into a time series — the dashboard's
    own JS groups/plots it, so this stays simple, testable data."""
    assessments = storage.Collection(user_id, "assessments").list_all()
    assessments.sort(key=lambda a: a.get("created_at", 0))
    rows = []
    for a in assessments:
        findings = findings_mod.list_findings(user_id, a["id"])
        by_severity = {}
        for f in findings:
            by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        verified_high_risk = len([
            f for f in findings
            if f.get("status") == "VERIFIED" and f.get("severity") in ("CRITICAL", "HIGH")
        ])
        rows.append({
            "assessment_id": a["id"], "name": a.get("name"), "state": a.get("state"),
            "created_at": a.get("created_at"),
            "target_host": (a.get("scope_snapshot") or {}).get("target_host"),
            "total_findings": len(findings), "by_severity": by_severity,
            "verified_high_risk_count": verified_high_risk,
        })
    return rows


def compare_assessments(user_id, assessment_id_a, assessment_id_b):
    """v6: a naive but honest diff between two assessments' findings,
    matched by (category, affected_asset, endpoint) -- NOT a claim of
    tracking "the same finding" across runs with certainty (a finding
    could be reworded, or a genuinely different issue could coincide on
    that key), just the best signal available without a persistent
    finding-identity concept across assessments, which this feature
    doesn't have. See SECURITY_MODEL.md."""
    coll = storage.Collection(user_id, "assessments")
    a = coll.load(assessment_id_a)
    b = coll.load(assessment_id_b)
    if not a or not b:
        raise KeyError("one or both assessments not found")

    fa = findings_mod.list_findings(user_id, assessment_id_a)
    fb = findings_mod.list_findings(user_id, assessment_id_b)

    def _key(f):
        return (f.get("category"), f.get("affected_asset"), f.get("endpoint"))

    keys_a = {_key(f) for f in fa}
    keys_b = {_key(f) for f in fb}
    only_in_a = [f for f in fa if _key(f) not in keys_b]
    only_in_b = [f for f in fb if _key(f) not in keys_a]

    def _sev_counts(findings):
        counts = {}
        for f in findings:
            counts[f.get("severity")] = counts.get(f.get("severity"), 0) + 1
        return counts

    return {
        "assessment_a": {"id": a["id"], "name": a.get("name"), "created_at": a.get("created_at"),
                          "total_findings": len(fa), "by_severity": _sev_counts(fa)},
        "assessment_b": {"id": b["id"], "name": b.get("name"), "created_at": b.get("created_at"),
                          "total_findings": len(fb), "by_severity": _sev_counts(fb)},
        "only_in_a": [{"title": f["title"], "severity": f["severity"], "category": f["category"]} for f in only_in_a],
        "only_in_b": [{"title": f["title"], "severity": f["severity"], "category": f["category"]} for f in only_in_b],
        "common_count": len(keys_a & keys_b),
    }


def audit_bundle_zip(user_id, assessment):
    """(v10) One downloadable .zip bundling everything an auditor or
    client would plausibly want for one assessment: the technical PDF
    report (with this user's saved branding theme, see
    technical_report_pdf()), the OWASP/CIS compliance mapping, the
    SARIF document, and a JSONL export of this assessment's audit
    events.

    HONEST NOTE on the audit log entry: `manifest.json` explicitly
    labels `audit_log.jsonl` as "a FILTERED VIEW of this user's single
    hash-chained audit log, not a standalone chain of its own" —
    audit.verify_chain() validates the whole per-user log file
    end-to-end; a subset filtered to one assessment_id cannot be
    independently chain-verified in isolation (each event's
    `prev_hash` may point to an event belonging to a DIFFERENT
    assessment that isn't included in this filtered file). Use the
    live "Re-verify audit log" button in the dashboard (or
    audit.verify_chain() directly) against the full log for actual
    tamper-evidence verification; this bundle's copy is for reading
    and record-keeping, not for independent cryptographic
    verification.
    """
    assessment_id = assessment["id"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("report.pdf", technical_report_pdf(user_id, assessment))
        zf.writestr("compliance.json", json.dumps(compliance_mapping(user_id, assessment), indent=2, default=str))
        zf.writestr("report.sarif", json.dumps(technical_report_sarif(user_id, assessment), indent=2, default=str))

        events = audit.read_events(user_id, assessment_id=assessment_id, limit=100000)
        audit_lines = "\n".join(json.dumps(e, default=str) for e in events)
        zf.writestr("audit_log.jsonl", audit_lines)

        manifest = {
            "generated_at": time.time(),
            "assessment_id": assessment_id,
            "assessment_name": assessment.get("name"),
            "assessment_state": assessment.get("state"),
            "contents": {
                "report.pdf": "Technical + executive summary report (branded per this user's saved theme).",
                "compliance.json": "OWASP Top 10 (2021) / CIS Controls v8 / NIST 800-53 / ISO 27001 best-effort mapping.",
                "report.sarif": "SARIF 2.1.0 document for CI/CD ingestion.",
                "audit_log.jsonl": (
                    "A FILTERED VIEW of this user's single hash-chained audit log, restricted to "
                    "this assessment_id. NOT independently chain-verifiable in isolation -- see "
                    "SECURITY_MODEL.md's v10 section. Use the dashboard's audit tab / "
                    "audit.verify_chain() against the full per-user log for tamper-evidence checks."
                ),
            },
        }
        zf.writestr("manifest.json", json.dumps(manifest, indent=2, default=str))

    return buf.getvalue()


def signed_pdf_bundle_zip(user_id, assessment, theme=None):
    """(v26) A .zip containing the technical PDF report, a REAL
    cryptographic signature manifest over its exact bytes
    (pdf_signing.sign_pdf_bytes() -- RSA-2048/PKCS1v15/SHA-256, this
    deployment's own key), and a short README explaining how to verify
    it independently. See pdf_signing.py's module docstring for the
    honest "detached signature, not an embedded Adobe-native PDF
    signature" scope note -- this bundle does NOT produce a PDF that
    shows a signature panel in Acrobat."""
    pdf_bytes = technical_report_pdf(user_id, assessment, theme=theme)
    manifest = pdf_signing.sign_pdf_bytes(user_id, pdf_bytes)

    readme = (
        "This bundle contains a technical PDF report and a DETACHED cryptographic\n"
        "signature over its exact bytes -- see signature.json.\n\n"
        "This is NOT an embedded Adobe-native PDF signature (no signature panel will\n"
        "appear inside a PDF viewer). To verify report.pdf has not been altered since\n"
        "this deployment signed it, with openssl:\n\n"
        "  1. Save signature.json's \"public_key_pem\" field to pubkey.pem\n"
        "  2. Base64-decode signature.json's \"signature_b64\" field to signature.bin\n"
        "  3. openssl dgst -sha256 -verify pubkey.pem -signature signature.bin report.pdf\n\n"
        "A successful verification proves report.pdf's exact bytes were signed by the\n"
        "private key matching public_key_pem -- it does NOT prove that key belongs to\n"
        "any particular real-world identity (there is no certificate authority\n"
        "involved) and does NOT include a trusted timestamp (signed_at is this\n"
        "deployment's own self-reported clock). See SECURITY_MODEL.md for the full\n"
        "honest scope of this feature.\n"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("report.pdf", pdf_bytes)
        zf.writestr("signature.json", json.dumps(manifest, indent=2, default=str))
        zf.writestr("README.txt", readme)
    return buf.getvalue()
