# -*- coding: utf-8 -*-
"""
orchestra_security/risk.py — severity scoring.

Only computes a real CVSS-derived rating when enough of the required
vector components are actually known; otherwise returns a PROVISIONAL
severity plus an explicit list of what's missing, rather than a
confident-looking number backed by guesses. Deliberately simple (a
lookup-table CVSS v3.1 base-score approximation), not a full CVSS
calculator — this is enough to be honest about confidence without
pretending to be a scoring engine.
"""

from .models import Severity

# Minimal CVSS v3.1 base metrics needed for a real (non-provisional) score.
REQUIRED_CVSS_FIELDS = ["attack_vector", "attack_complexity", "privileges_required",
                         "user_interaction", "scope", "confidentiality_impact",
                         "integrity_impact", "availability_impact"]

_IMPACT_WEIGHT = {"NONE": 0.0, "LOW": 0.22, "HIGH": 0.56}
_AV_WEIGHT = {"NETWORK": 0.85, "ADJACENT": 0.62, "LOCAL": 0.55, "PHYSICAL": 0.2}
_AC_WEIGHT = {"LOW": 0.77, "HIGH": 0.44}
_PR_WEIGHT_UNCHANGED = {"NONE": 0.85, "LOW": 0.62, "HIGH": 0.27}
_PR_WEIGHT_CHANGED = {"NONE": 0.85, "LOW": 0.68, "HIGH": 0.5}
_UI_WEIGHT = {"NONE": 0.85, "REQUIRED": 0.62}


def score_to_severity(score):
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


def compute_severity(cvss_fields):
    """cvss_fields: dict with (a subset of) REQUIRED_CVSS_FIELDS, each an
    upper-case CVSS enum string. Returns (severity, score_or_None,
    is_provisional, missing_fields)."""
    missing = [f for f in REQUIRED_CVSS_FIELDS if not cvss_fields.get(f)]
    if missing:
        return Severity.PROVISIONAL, None, True, missing

    try:
        iss = 1 - ((1 - _IMPACT_WEIGHT[cvss_fields["confidentiality_impact"]])
                   * (1 - _IMPACT_WEIGHT[cvss_fields["integrity_impact"]])
                   * (1 - _IMPACT_WEIGHT[cvss_fields["availability_impact"]]))
        changed = cvss_fields.get("scope", "UNCHANGED").upper() == "CHANGED"
        impact = (7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)) if changed else (6.42 * iss)
        pr_table = _PR_WEIGHT_CHANGED if changed else _PR_WEIGHT_UNCHANGED
        exploitability = (8.22 * _AV_WEIGHT[cvss_fields["attack_vector"]]
                          * _AC_WEIGHT[cvss_fields["attack_complexity"]]
                          * pr_table[cvss_fields["privileges_required"]]
                          * _UI_WEIGHT[cvss_fields["user_interaction"]])
        if impact <= 0:
            score = 0.0
        elif changed:
            score = min(1.08 * (impact + exploitability), 10.0)
        else:
            score = min(impact + exploitability, 10.0)
        score = round(_roundup(score), 1)
    except KeyError as e:
        return Severity.PROVISIONAL, None, True, [f"invalid enum value for {e}"]

    return score_to_severity(score), score, False, []


def _roundup(x):
    import math
    return math.ceil(x * 10) / 10.0


def baseline_severity_for_category(category):
    """Fallback used at finding-creation time before any human CVSS
    scoring happens — deliberately conservative (MEDIUM default), always
    marked provisional so it's visually distinct from a real score."""
    table = {
        "missing_security_headers": Severity.LOW,
        "weak_tls_config": Severity.MEDIUM,
        "expired_certificate": Severity.MEDIUM,
        "information_disclosure": Severity.LOW,
        "open_port_unexpected": Severity.MEDIUM,
        "known_cve_dependency": Severity.HIGH,
        "outdated_software_version": Severity.MEDIUM,
    }
    return table.get(category, Severity.MEDIUM)
