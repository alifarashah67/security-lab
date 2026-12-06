# -*- coding: utf-8 -*-
"""
orchestra_security/compliance.py — OWASP Top 10 (2021) / CIS Controls v8
mapping for findings (v7), extended in v19 to also map to NIST SP
800-53 Rev. 5 control IDs and ISO/IEC 27001:2022 Annex A control IDs,
using the SAME classification tiers (exact/keyword/prefix_fallback/
unmapped) computed ONCE per finding category -- a category that maps
confidently to OWASP A05/CIS-4 maps with the SAME confidence to
NIST CM-6/ISO A.8.9, since all four framework IDs come from the same
single rule-table entry, not four independently-derived guesses.

HONESTY NOTE: finding `category` in this codebase is a free-form string,
not a closed enum — most adapters use a fixed handful of categories
(`missing_security_headers`, `weak_tls_config`, `open_port_unexpected`,
...) but the import-only adapters (zap_importer/nuclei_importer/
burp_importer) and the live zap_scanner/nuclei_scanner adapters
generate a DYNAMIC category per finding (`zap_<pluginId>`,
`nuclei_<template-id>`, `burp_<type>`), because the underlying tool's
own finding-type identifier is preserved rather than discarded. There
is no template/plugin metadata dictionary in this codebase to look up
what an arbitrary nuclei template ID or ZAP plugin ID actually IS, so
this module cannot classify those precisely — it maps them to a single
coarse "vulnerability scan finding, unclassified" bucket instead of
guessing a specific OWASP/NIST/ISO category, which would be actively
misleading in a compliance report. See `compliance_report()`'s
`coverage` field and SECURITY_MODEL.md for the full honesty caveat:
this is a best-effort mapping over the categories this codebase's own
adapters produce, not a certified compliance-scanning product for ANY
of the four frameworks it covers.

(v19) NIST/ISO subset covered: this module only includes the small
handful of control IDs actually relevant to the finding TYPES this
codebase's adapters can produce (network/web misconfiguration, TLS,
injection classes, secrets, vulnerable components, access control,
logging) — NOT the full NIST 800-53 catalog (hundreds of controls
across 20 families) or the full ISO 27001:2022 Annex A (93 controls).
Treat the `by_nist`/`by_iso` sections the same way as `by_cis` already
is: a cross-reference for the findings this tool happens to produce,
not a statement about full-framework compliance coverage.
"""

# ── OWASP Top 10:2021 categories ────────────────────────────────────
OWASP_TOP10_2021 = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery (SSRF)",
}

# ── CIS Controls v8 (subset relevant to this tool's finding types) ──
CIS_CONTROLS_V8 = {
    "CIS-3": "Data Protection",
    "CIS-4": "Secure Configuration of Enterprise Assets and Software",
    "CIS-7": "Continuous Vulnerability Management",
    "CIS-8": "Audit Log Management",
    "CIS-12": "Network Infrastructure Management",
    "CIS-16": "Application Software Security",
}

# ── (v19) NIST SP 800-53 Rev. 5 (subset relevant to this tool's
# finding types -- see module docstring's honest scope note) ────────
NIST_800_53 = {
    "AC-3": "Access Enforcement",
    "IA-2": "Identification and Authentication (Organizational Users)",
    "SC-7": "Boundary Protection",
    "SC-8": "Transmission Confidentiality and Integrity",
    "SC-28": "Protection of Information at Rest",
    "CM-6": "Configuration Settings",
    "RA-5": "Vulnerability Monitoring and Scanning",
    "AU-6": "Audit Record Review, Analysis, and Reporting",
    "SI-10": "Information Input Validation",
}

# ── (v19) ISO/IEC 27001:2022 Annex A (subset relevant to this tool's
# finding types -- see module docstring's honest scope note) ────────
ISO_27001_2022 = {
    "A.5.15": "Access control",
    "A.5.17": "Authentication information",
    "A.8.8": "Management of technical vulnerabilities",
    "A.8.9": "Configuration management",
    "A.8.12": "Data leakage prevention",
    "A.8.16": "Monitoring activities",
    "A.8.20": "Networks security",
    "A.8.24": "Use of cryptography",
    "A.8.28": "Secure coding",
}

# ── exact-match rules for this codebase's own fixed adapter categories.
# Each value is (owasp, cis, nist, iso) -- all four framework IDs for
# ONE finding category, derived together so the classification
# confidence (see basis in map_finding_category()) is shared across
# every framework, not computed independently per framework.
_EXACT_RULES = {
    "missing_security_headers": ("A05", "CIS-4", "CM-6", "A.8.9"),
    "information_disclosure": ("A05", "CIS-8", "AU-6", "A.8.12"),
    "weak_tls_config": ("A02", "CIS-3", "SC-8", "A.8.24"),
    "expired_certificate": ("A02", "CIS-3", "SC-8", "A.8.24"),
    "open_port_unexpected": ("A05", "CIS-12", "SC-7", "A.8.20"),
    "container_vuln": ("A06", "CIS-7", "RA-5", "A.8.8"),  # v20 -- same "vulnerable/outdated
    # component" bucket as every other package-vulnerability-derived finding (SBOM, secrets, etc.)
}

# ── keyword rules, checked as substrings against the category string,
# ordered most-specific-first (first match wins)
_KEYWORD_RULES = [
    ("injection", ("A03", "CIS-16", "SI-10", "A.8.28")),
    ("sqli", ("A03", "CIS-16", "SI-10", "A.8.28")),
    ("xss", ("A03", "CIS-16", "SI-10", "A.8.28")),
    ("rce", ("A03", "CIS-16", "SI-10", "A.8.28")),
    ("csrf", ("A01", "CIS-16", "AC-3", "A.5.15")),
    ("access_control", ("A01", "CIS-16", "AC-3", "A.5.15")),
    ("auth", ("A07", "CIS-16", "IA-2", "A.5.17")),
    ("ssrf", ("A10", "CIS-16", "SC-7", "A.8.20")),
    ("tls", ("A02", "CIS-3", "SC-8", "A.8.24")),
    ("cert", ("A02", "CIS-3", "SC-8", "A.8.24")),
    ("header", ("A05", "CIS-4", "CM-6", "A.8.9")),
    ("misconfig", ("A05", "CIS-4", "CM-6", "A.8.9")),
    ("disclosure", ("A05", "CIS-8", "AU-6", "A.8.12")),
    ("port", ("A05", "CIS-12", "SC-7", "A.8.20")),
]

# ── coarse fallback for dynamic import/scanner categories this module
# can't introspect further (see module docstring)
_PREFIX_FALLBACK = {
    "zap_": ("A06", "CIS-7", "RA-5", "A.8.8"),
    "nuclei_": ("A06", "CIS-7", "RA-5", "A.8.8"),
    "burp_": ("A06", "CIS-7", "RA-5", "A.8.8"),
    "nessus_": ("A06", "CIS-7", "RA-5", "A.8.8"),   # v12
    "qualys_": ("A06", "CIS-7", "RA-5", "A.8.8"),   # v12
    "sbom_": ("A06", "CIS-7", "RA-5", "A.8.8"),     # v14
    "secret_": ("A02", "CIS-3", "SC-28", "A.8.12"), # v15
    "k8s_cis_": ("A05", "CIS-4", "CM-6", "A.8.9"),  # v16
    "dns_": ("A05", "CIS-4", "CM-6", "A.8.9"),      # v18
    "ct_recon_": ("A05", "CIS-4", "CM-6", "A.8.9"), # v17
    "license_": ("A06", "CIS-7", "RA-5", "A.8.8"),  # v19 -- licensing risk in a dependency, same
    # "vulnerable/outdated/risky third-party component" bucket as every other SBOM-derived finding
    "iac_": ("A05", "CIS-4", "CM-6", "A.8.9"),  # v20 -- infrastructure-as-code misconfiguration,
    # same bucket as every other misconfiguration category (missing_security_headers, k8s_cis_, dns_)
    "mobile_": ("A05", "CIS-4", "CM-6", "A.8.9"),  # v21 -- mobile app misconfiguration/code-pattern
    # findings, same misconfiguration bucket -- mobile_code findings (which can carry a CWE) are a
    # coarser bucket here than a real CWE-to-OWASP crosswalk would give; see SECURITY_MODEL.md.
    "aws_": ("A05", "CIS-4", "CM-6", "A.8.9"),  # v22 -- live cloud infrastructure misconfiguration
    # (public S3 ACL, security group open to the internet), same bucket as every other
    # misconfiguration category -- these are configuration facts about the account's own resources,
    # not a code/network vulnerability finding, so they get the config-management mapping, not RA-5.
}

# ── pcap_ findings need TWO different mappings depending on the exact
# category (cleartext credentials -> crypto failure, not misconfig;
# insecure protocol in use -> misconfig), so unlike the other v20-22
# prefixes they get their own _EXACT_RULES entries instead of one
# shared prefix bucket
_EXACT_RULES["pcap_cleartext_credentials"] = ("A02", "CIS-3", "SC-8", "A.8.24")
_EXACT_RULES["pcap_insecure_protocol"] = ("A05", "CIS-4", "CM-6", "A.8.9")

# ── v23 -- same "live cloud infrastructure misconfiguration" bucket as
# v22's aws_ findings; a separate prefix since these are gcp_-prefixed
# categories, not aws_-prefixed ones
_PREFIX_FALLBACK["aws_"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v30 fix -- this prefix was
# referenced by the comment above since v23 but never actually added; v22's aws_s3_public_acl/
# aws_sg_open_to_internet findings (and v30's new aws_sg_open_egress_to_internet) were falling
# through to "unmapped" in every compliance report until this fix -- found while adding v30's
# egress-scan categories and checking whether they'd need their own exact rule.
_PREFIX_FALLBACK["gcp_"] = ("A05", "CIS-4", "CM-6", "A.8.9")
_PREFIX_FALLBACK["azure_"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v24 -- same live cloud
# infrastructure misconfiguration bucket as aws_/gcp_ findings
_EXACT_RULES["subdomain_takeover_risk"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v23 -- dangling
# DNS record pointing at a de-provisioned third-party service is a misconfiguration, same bucket
_EXACT_RULES["dependabot_alert"] = ("A06", "CIS-7", "RA-5", "A.8.8")  # v23 -- vulnerable/outdated
# dependency, same bucket as every other package-vulnerability-derived finding (SBOM, secrets, etc.)
_EXACT_RULES["attack_surface_drift"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v23 -- an unexpected
# asset/endpoint change is a configuration-management/change-control gap, same bucket

_PREFIX_FALLBACK["k8s_live_"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v24 -- live Kubernetes cluster
# misconfiguration (privileged pods, unexpected cluster-admin bindings, missing NetworkPolicies),
# same config-management bucket as k8s_cis_ (the static kube-bench import) -- a DIFFERENT prefix
# so a reviewer can still tell live-scan findings from kube-bench-import findings by category alone

_PREFIX_FALLBACK["container_ecr_"] = ("A06", "CIS-7", "RA-5", "A.8.8")  # v25 -- same
# "vulnerable/outdated/risky third-party component" bucket as container_vuln (the Trivy/Grype
# upload path) -- a DIFFERENT prefix so a reviewer can tell a live ECR pull from an uploaded report
_PREFIX_FALLBACK["container_gcr_"] = ("A06", "CIS-7", "RA-5", "A.8.8")  # v25 -- same bucket,
# live GCP Artifact Registry/Container Analysis pull

_EXACT_RULES["aws_iam_overpermissive_policy"] = ("A01", "CIS-6", "AC-6", "A.8.2")  # v27 -- broken
# access control / least-privilege violation, a DIFFERENT bucket than resource-misconfiguration
_EXACT_RULES["gcp_iam_public_binding"] = ("A01", "CIS-6", "AC-6", "A.8.2")  # v27 -- same bucket,
# public IAM binding is the most severe form of an access-control violation
_EXACT_RULES["gcp_iam_broad_owner_role"] = ("A01", "CIS-6", "AC-6", "A.8.2")  # v27 -- same bucket
_EXACT_RULES["azure_iam_broad_role_assignment"] = ("A01", "CIS-6", "AC-6", "A.8.2")  # v27 -- same
_EXACT_RULES["azure_iam_wildcard_custom_role"] = ("A01", "CIS-6", "AC-6", "A.8.2")  # v27 -- same

_EXACT_RULES["k8s_eol_base_image"] = ("A06", "CIS-7", "RA-5", "A.8.8")  # v29 -- vulnerable/
# outdated-component bucket, same as container_vuln/container_ecr_vuln
_EXACT_RULES["ecr_eol_base_image"] = ("A06", "CIS-7", "RA-5", "A.8.8")  # v29 -- same bucket
_EXACT_RULES["k8s_unpinned_latest_tag"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v29 -- config gap
_EXACT_RULES["ecr_unpinned_latest_tag"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v29 -- config gap
_EXACT_RULES["ecr_stale_image"] = ("A06", "CIS-7", "RA-5", "A.8.8")  # v29 -- same bucket

_EXACT_RULES["slack_channel_externally_shared"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v29 --
# same config-management/exposure bucket as cloudflare_security_level_off/github_branch_protection_disabled
_EXACT_RULES["slack_app_broad_oauth_scope"] = ("A01", "CIS-6", "AC-6", "A.8.2")  # v29 -- same
# over-broad-permission bucket as aws_iam_overpermissive_policy/gcp_iam_broad_owner_role

_EXACT_RULES["supply_chain_typosquat_dependency"] = ("A06", "CIS-7", "RA-5", "A.8.8")  # v29 --
# same vulnerable/outdated-component bucket as container_vuln, since an unvetted look-alike
# dependency is a component-supply-chain risk in the same family

# NOTE: aws_sg_open_egress_to_internet / gcp_firewall_open_egress_to_internet /
# azure_nsg_open_egress_to_internet deliberately have NO _EXACT_RULES entry
# here -- they're covered by the aws_/gcp_/azure_ _PREFIX_FALLBACK entries
# fixed above (basis="prefix_fallback"), same as every other aws_/gcp_/azure_
# live-scan category. An earlier v30 draft added exact-match entries for
# these three that shadowed that same prefix fix (same OWASP/CIS/NIST/ISO
# values either way, but basis="exact" instead of the intended
# "prefix_fallback") -- removed; see test_compliance_mapping.py's
# test_aws_prefix_fallback_maps_new_v30_egress_category /
# test_gcp_and_azure_egress_categories_map_via_existing_prefix.

_EXACT_RULES["github_actions_unpinned_action"] = ("A08", "CIS-16", "SI-10", "A.8.28")  # v30 --
# a mutable third-party CI action reference is a software-supply-chain/integrity risk to the
# BUILD PROCESS itself -- OWASP's Software and Data Integrity Failures bucket, distinct from the
# vulnerable-DEPENDENCY bucket (A06) used for typosquat/SBOM/container findings
_EXACT_RULES["github_actions_broad_permissions"] = ("A01", "CIS-6", "AC-6", "A.8.2")  # v30 -- same
# over-broad-permission bucket as aws_iam_overpermissive_policy/gcp_iam_broad_owner_role
_EXACT_RULES["github_actions_no_explicit_permissions"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v30 --
# a missing least-privilege declaration is a configuration-management gap, not itself an
# over-broad grant like write-all above -- same bucket as every other config-gap finding
_EXACT_RULES["github_actions_pull_request_target_untrusted_checkout"] = ("A08", "CIS-16", "SI-10", "A.8.28")  # v30 --
# same CI/CD build-process integrity bucket as github_actions_unpinned_action -- a compromised
# build pipeline is a software/data integrity failure, not a vulnerable-component finding
_EXACT_RULES["github_actions_pull_request_target_review"] = ("A08", "CIS-16", "SI-10", "A.8.28")  # v30 -- same

_EXACT_RULES["google_workspace_admin_2sv_not_enrolled"] = ("A07", "CIS-6", "IA-2", "A.5.17")  # v30 --
# identification/authentication-failures bucket, same as github_org_2fa_not_enforced/hibp_breached_credential
_EXACT_RULES["m365_admin_mfa_not_registered"] = ("A07", "CIS-6", "IA-2", "A.5.17")  # v30 -- same bucket
_EXACT_RULES["m365_user_mfa_not_registered"] = ("A07", "CIS-6", "IA-2", "A.5.17")  # v30 -- same bucket
_EXACT_RULES["m365_no_baseline_mfa_conditional_access_policy"] = ("A07", "CIS-6", "IA-2", "A.5.17")  # v30 -- same
_EXACT_RULES["google_workspace_broad_oauth_grant"] = ("A01", "CIS-6", "AC-6", "A.8.2")  # v30 -- same
# over-broad-permission bucket as aws_iam_overpermissive_policy/slack_app_broad_oauth_scope

_EXACT_RULES["email_no_mx_records"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v28 -- same
# email-config-gap bucket as dns_missing_spf/dns_missing_dmarc
_EXACT_RULES["email_missing_dkim"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v28 -- same bucket
_EXACT_RULES["email_typosquat_domain_registered"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v28 --
# a lead, same bucket as subdomain_takeover_risk/ct_recon_subdomain (unverified-asset discovery)

_EXACT_RULES["github_org_2fa_not_enforced"] = ("A07", "CIS-6", "IA-2", "A.5.17")  # v28 --
# identification/authentication-failures bucket, same as hibp_breached_credential
_EXACT_RULES["github_branch_protection_disabled"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v28 -- config gap
_EXACT_RULES["github_branch_protection_weak"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v28 -- config gap
_EXACT_RULES["github_secret_scanning_disabled"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v28 -- config gap
_EXACT_RULES["github_secret_scanning_push_protection_disabled"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v28

_EXACT_RULES["aws_secret_rotation_disabled"] = ("A02", "CIS-3", "SC-12", "A.8.24")  # v28 --
# cryptographic-key/secret-management-failures bucket
_EXACT_RULES["aws_secret_stale"] = ("A02", "CIS-3", "SC-12", "A.8.24")  # v28 -- same bucket
_EXACT_RULES["gcp_secret_rotation_disabled"] = ("A02", "CIS-3", "SC-12", "A.8.24")  # v28 -- same
_EXACT_RULES["vault_kv_v1_mount"] = ("A02", "CIS-3", "SC-12", "A.8.24")  # v28 -- same bucket

_EXACT_RULES["hibp_breached_credential"] = ("A07", "CIS-6", "IA-5", "A.5.17")  # v27 --
# identification/authentication-failures bucket, a leaked/reused credential risk
_EXACT_RULES["cloudflare_weak_ssl_mode"] = ("A02", "CIS-3", "SC-8", "A.8.24")  # v27 -- weak
# transport-encryption configuration, cryptographic-failures bucket
_EXACT_RULES["cloudflare_security_level_off"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v27 -- config gap
_EXACT_RULES["cloudflare_dnssec_disabled"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v27 -- config gap

_PREFIX_FALLBACK["shodan_"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v27 -- unexpected internet-facing
# exposure discovered via a third-party internet-scan data source, same config-management bucket
_PREFIX_FALLBACK["censys_"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v27 -- same bucket, Censys source

# (v31) cloud_native_findings.py's aws_guardduty_finding/aws_securityhub_finding,
# azure_defender_finding, and gcp_scc_finding, plus public_db_exposure_scan.py's
# aws_rds_publicly_accessible/gcp_cloudsql_public_network, all need NO new
# entries here at all -- they already fall through to the EXISTING aws_/azure_/
# gcp_ _PREFIX_FALLBACK entries fixed above (v30), same config-management
# bucket as every other live-cloud-scan category. adapters/db_exposure_probe.py's
# redis_unauthenticated_access and mongodb_open_port_candidate likewise need no
# new entry -- "auth" and "port" are already-registered _KEYWORD_RULES
# substrings, correctly routing them to the auth-failures (A07) and network-
# exposure (A05/CIS-12) buckets respectively without this module knowing
# either category name in advance. Only Snyk's `snyk_vulnerability` category
# (vuln_feed_import.py) needs an actual new rule, since "snyk" matches no
# existing keyword or prefix (a _PREFIX_FALLBACK entry rather than an
# _EXACT_RULES entry, in case a future version needs a second, more specific
# snyk_-prefixed category):
_PREFIX_FALLBACK["snyk_"] = ("A06", "CIS-7", "RA-5", "A.8.8")  # v31 -- same vulnerable/outdated-
# component bucket as dependabot_alert/container_vuln/sbom_-derived findings

# (v33) iac_drift_scan.py's iac_drift_* categories need NO new entry -- they
# fall through to the EXISTING v20 "iac_" prefix (infrastructure-as-code
# configuration gap, same bucket). Their names were chosen to avoid every
# _KEYWORD_RULES substring (e.g. "resource" contains "rce" and would have
# been mis-bucketed as Injection), so the prefix is what actually decides.
_PREFIX_FALLBACK["k8s_rbac_"] = ("A01", "CIS-4", "AC-3", "A.5.15")  # v33 -- k8s_rbac_audit.py:
# over-broad RBAC grants are broken ACCESS CONTROL (A01/AC-3/A.5.15), not generic misconfiguration
# like k8s_live_/k8s_cis_ -- CIS-4 because RBAC is part of the cluster's secure configuration
_PREFIX_FALLBACK["lookalike_domain_"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v33 --
# lookalike_domain_monitor.py: same bucket as v28's email_typosquat_domain_registered
_PREFIX_FALLBACK["dockerhub_"] = ("A05", "CIS-3", "AC-3", "A.8.12")  # v33 -- dockerhub_exposure_scan.py:
# an image public by mistake is a DATA-PROTECTION / leakage gap (CIS-3, A.8.12), enforced by
# repository access settings (AC-3)

# (v35) cicd_audit.py / email_policy_audit.py / ct_monitor.py / k8s_netpol_audit.py.
# Category names avoid every _KEYWORD_RULES substring ("dmarc_no_rua", not "..._reporting",
# which contains "port"; "ct_monitor_*" never says "certificate", which contains "cert"),
# so the entries below are what decides -- tests pin each one.
_PREFIX_FALLBACK["cicd_"] = ("A05", "CIS-4", "CM-6", "A.8.9")   # CI/CD configuration gaps
_EXACT_RULES["cicd_hardcoded_secret"] = ("A02", "CIS-3", "SC-28", "A.8.12")   # same bucket as secret_*
_EXACT_RULES["cicd_unmasked_secret_variable"] = ("A02", "CIS-3", "SC-28", "A.8.12")
_EXACT_RULES["cicd_fork_pr_secrets"] = ("A02", "CIS-3", "SC-28", "A.8.12")
_EXACT_RULES["cicd_anonymous_read_access"] = ("A01", "CIS-4", "AC-3", "A.5.15")   # broken access control
_EXACT_RULES["cicd_jenkins_security_disabled"] = ("A01", "CIS-4", "AC-3", "A.5.15")
_PREFIX_FALLBACK["email_policy_"] = ("A05", "CIS-4", "CM-6", "A.8.9")   # same bucket as dns_*_spf/dmarc
_PREFIX_FALLBACK["ct_monitor_"] = ("A05", "CIS-4", "CM-6", "A.8.9")     # same bucket as ct_recon_
_PREFIX_FALLBACK["k8s_netpol_"] = ("A05", "CIS-12", "SC-7", "A.8.20")  # network segmentation
_PREFIX_FALLBACK["dmarc_agg_"] = ("A05", "CIS-4", "CM-6", "A.8.9")   # v36 -- DMARC aggregate-report evidence; names avoid "source"/"enforcement" (both contain "rce")
_PREFIX_FALLBACK["logging_"] = ("A09", "CIS-8", "AU-6", "A.8.16")   # v37 -- audit-logging coverage gaps:
# OWASP A09 Security Logging & Monitoring Failures / CIS-8 Audit Log Management
_PREFIX_FALLBACK["thirdparty_app_"] = ("A01", "CIS-4", "AC-3", "A.5.15")   # v37 -- external OAuth apps' access
_PREFIX_FALLBACK["tagging_"] = ("A05", "CIS-4", "CM-6", "A.8.9")        # v38 -- resources without owner / required tags
_PREFIX_FALLBACK["serverless_"] = ("A01", "CIS-4", "AC-3", "A.5.15")   # v38 -- over-permissioned functions
_PREFIX_FALLBACK["keyage_"] = ("A07", "CIS-16", "IA-2", "A.5.17")      # v38 -- credential rotation age
_PREFIX_FALLBACK["mailfwd_"] = ("A01", "CIS-3", "AC-4", "A.5.14")     # v39 -- mail leaving the organisation via rules
_PREFIX_FALLBACK["snapshot_"] = ("A01", "CIS-3", "AC-3", "A.8.3")     # v39 -- disk/DB/image copies readable by others
# (v40) waf_audit.py / backup_dr.py / vpn_audit.py / mobile_secrets.py. Category names avoid every
# _KEYWORD_RULES substring ("unprotected" has no "port"; "not_blocking", not "...enforcing", which contains
# "rce"; "vpn_shared_secret_in_use", not "..._authentication", which contains "auth"), so these entries decide.
_PREFIX_FALLBACK["waf_"] = ("A05", "CIS-13", "SC-7", "A.8.20")      # v40 -- web application firewall coverage / mode
_PREFIX_FALLBACK["backup_"] = ("A05", "CIS-11", "CP-9", "A.8.13")   # v40 -- backup / DR readiness (CIS-11 data recovery)
_PREFIX_FALLBACK["vpn_"] = ("A02", "CIS-3", "SC-8", "A.8.24")       # v40 -- VPN crypto / transport protection
_EXACT_RULES["vpn_key_in_config"] = ("A02", "CIS-3", "SC-28", "A.8.12")           # key material at rest in a file
_EXACT_RULES["vpn_credentials_in_config"] = ("A02", "CIS-3", "SC-28", "A.8.12")   # same bucket as secret_*
_EXACT_RULES["vpn_weak_psk"] = ("A02", "CIS-3", "SC-28", "A.8.12")
_EXACT_RULES["vpn_client_not_verified"] = ("A01", "CIS-4", "AC-3", "A.5.15")      # peer not required to prove identity
_EXACT_RULES["mobile_hardcoded_secret"] = ("A02", "CIS-3", "SC-28", "A.8.12")     # same bucket as secret_*
_EXACT_RULES["mobile_firebase_open_db"] = ("A01", "CIS-3", "AC-3", "A.8.3")       # data readable without sign-in
# ("oauth_..." would have matched the "auth" keyword; these are access-control, not authentication, gaps)

_EXACT_RULES["domain_expired"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v26 -- a lapsed domain is
# a configuration/asset-management gap enabling takeover, same bucket as subdomain_takeover_risk
_EXACT_RULES["domain_expiry_warning"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v26 -- same bucket,
# earlier warning stage of the same underlying risk

_EXACT_RULES["aws_cost_anomaly"] = ("A05", "CIS-4", "CM-6", "A.8.9")  # v26 -- an unexpected
# spend spike is a SIGNAL worth investigating (compromised credential, resource misuse), same
# "unexpected condition -- config/change-management gap" bucket as attack_surface_drift, not a
# vulnerability-in-a-component bucket like the RA-5 entries below

_PREFIX_FALLBACK["tenable_"] = ("A06", "CIS-7", "RA-5", "A.8.8")  # v24 -- same
# "vulnerable/outdated/risky third-party component" bucket as nessus_ (Tenable.io and Nessus are
# the same underlying scanning engine/plugin numbering); qualys_ already covers Qualys findings
# from EITHER the static upload (v12) or this version's live pull -- see vuln_platform_import.py's
# module docstring for why Tenable gets a new prefix but Qualys reuses its existing one


def map_finding_category(category):
    """Returns (owasp_id_or_None, cis_id_or_None, nist_id_or_None,
    iso_id_or_None, basis) where basis is one of
    "exact" | "keyword" | "prefix_fallback" | "unmapped" so callers/
    reports can be honest about how confident a given mapping is,
    rather than presenting every row with equal certainty. All four
    framework IDs share the same basis -- see module docstring."""
    if not category:
        return None, None, None, None, "unmapped"
    c = category.lower()

    if c in _EXACT_RULES:
        owasp, cis, nist, iso = _EXACT_RULES[c]
        return owasp, cis, nist, iso, "exact"

    for keyword, (owasp, cis, nist, iso) in _KEYWORD_RULES:
        if keyword in c:
            return owasp, cis, nist, iso, "keyword"

    for prefix, (owasp, cis, nist, iso) in _PREFIX_FALLBACK.items():
        if c.startswith(prefix):
            return owasp, cis, nist, iso, "prefix_fallback"

    return None, None, None, None, "unmapped"


def _bucket_into(by_dict, id_, names, f):
    if not id_:
        return
    bucket = by_dict.setdefault(id_, {"id": id_, "name": names[id_], "count": 0, "findings": []})
    bucket["count"] += 1
    bucket["findings"].append({"id": f.get("id"), "title": f.get("title"), "severity": f.get("severity")})


def compliance_report(findings):
    """Groups an assessment's findings by OWASP Top 10 category, CIS
    Control, (v19) NIST 800-53 control, and (v19) ISO 27001 Annex A
    control, plus an honest `coverage` summary (how many findings got
    an "exact"/"keyword" match vs. a coarse "prefix_fallback" vs.
    genuinely "unmapped"). Takes a plain list of finding dicts (already
    fetched by the caller) rather than reaching into storage itself, to
    stay independently testable like the rest of reporting.py."""
    by_owasp = {}
    by_cis = {}
    by_nist = {}
    by_iso = {}
    basis_counts = {"exact": 0, "keyword": 0, "prefix_fallback": 0, "unmapped": 0}
    unmapped_findings = []

    for f in findings:
        owasp_id, cis_id, nist_id, iso_id, basis = map_finding_category(f.get("category"))
        basis_counts[basis] += 1

        _bucket_into(by_owasp, owasp_id, OWASP_TOP10_2021, f)
        _bucket_into(by_cis, cis_id, CIS_CONTROLS_V8, f)
        _bucket_into(by_nist, nist_id, NIST_800_53, f)
        _bucket_into(by_iso, iso_id, ISO_27001_2022, f)

        if basis == "unmapped":
            unmapped_findings.append({"id": f.get("id"), "title": f.get("title"), "category": f.get("category")})

    total = len(findings)
    mapped = total - basis_counts["unmapped"]
    return {
        "total_findings": total,
        "by_owasp": sorted(by_owasp.values(), key=lambda b: b["id"]),
        "by_cis": sorted(by_cis.values(), key=lambda b: b["id"]),
        "by_nist": sorted(by_nist.values(), key=lambda b: b["id"]),
        "by_iso": sorted(by_iso.values(), key=lambda b: b["id"]),
        "coverage": {
            "mapped_count": mapped,
            "unmapped_count": basis_counts["unmapped"],
            "exact_match_count": basis_counts["exact"],
            "keyword_match_count": basis_counts["keyword"],
            "coarse_fallback_count": basis_counts["prefix_fallback"],
            "mapped_fraction": (mapped / total) if total else None,
        },
        "unmapped_findings": unmapped_findings,
        "note": "Best-effort mapping over this tool's own finding categories, not a "
                "certified compliance scan for OWASP, CIS, NIST 800-53, or ISO 27001. "
                "See SECURITY_MODEL.md for what 'coarse fallback' and 'unmapped' mean, "
                "why some findings can't be classified more precisely without external "
                "template/plugin metadata this codebase doesn't have, and why the NIST/ISO "
                "sections cover only a small relevant subset of each full framework.",
    }
