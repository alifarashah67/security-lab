# -*- coding: utf-8 -*-
"""
orchestra_security/policy.py — central, hard-coded policy constants.

Nothing in this file is user-configurable at runtime. It exists so every
other module (scope.py, runner.py, adapters/*) enforces the SAME limits
instead of each re-deriving its own idea of "safe". If a limit needs to
change, it changes here, once, and every enforcement point picks it up.
"""

import ipaddress

# Explicitly excluded action categories. This feature will NEVER implement
# any tool or adapter whose purpose falls into these — this list exists so
# runner.py can reject a request by category name even before it reaches
# tool-specific logic, and so it's documented in one place, not scattered.
FORBIDDEN_CATEGORIES = {
    "exploitation", "autonomous_exploitation", "reverse_shell",
    "brute_force", "credential_attack", "password_spray", "phishing",
    "persistence", "privilege_escalation", "malware_generation", "evasion",
    "denial_of_service", "wifi_attack", "cloud_account_attack",
    "self_modifying_skill", "unsupervised_command_generation",
}

# Only these tool categories exist in v1. Anything else is rejected by
# runner.py regardless of what an LLM or client requests.
ALLOWED_TOOL_CATEGORIES = {
    "http_inspection", "tls_inspection", "port_discovery",
    "evidence_import",  # zap / burp / nuclei report import
    "vulnerability_scan_passive",  # nuclei_scanner (v4) -- see the
    # NUCLEI_* tag allowlist/denylist below; this category exists ONLY
    # for tag-restricted, non-intrusive template checks, never a
    # general "run nuclei with whatever templates" capability.
    "passive_recon",  # ct_recon (v17) -- OSINT lookups against fixed,
    # third-party, publicly-operated data sources (e.g. certificate
    # transparency logs) ABOUT the in-scope target, never a connection
    # TO the target itself. See adapters/ct_recon.py's module docstring.
}

# nuclei_scanner.py (v4) restricts every live run to templates tagged
# with one of these (via nuclei's own `-tags` flag) AND explicitly
# excludes anything tagged with one of NUCLEI_EXCLUDED_TAGS (via
# `-etags`, which nuclei applies after `-tags`, so exclusion wins on
# overlap). Both are enforced together, not either alone, so a
# yet-unknown tag that happens to overlap an allowed category can still
# be caught by the denylist. This is a conservative allowlist of
# passive/informational template categories -- NOT a general nuclei
# integration; anything resembling exploitation, brute forcing,
# injection testing, or out-of-band interaction is excluded by design,
# matching policy.FORBIDDEN_CATEGORIES above.
NUCLEI_ALLOWED_TAGS = ("tech", "misconfig", "exposure", "panel", "ssl", "headers", "cors", "config")
NUCLEI_EXCLUDED_TAGS = (
    "dos", "fuzz", "fuzzing", "intrusive", "rce", "sqli", "sqlinjection",
    "exploit", "bruteforce", "brute-force", "injection", "lfi", "rfi",
    "ssrf", "xxe", "deserialization", "auth-bypass", "default-login",
    "takeover", "xss",
)
NUCLEI_DEFAULT_RATE_LIMIT_PER_SEC = 10
NUCLEI_MAX_RATE_LIMIT_PER_SEC = 30

# zap_scanner.py (v5) -- ZAP runs as a local daemon with a REST API,
# not a CLI binary, so "availability" means "the API answers", not
# "a binary is on PATH". This adapter NEVER calls a /JSON/ascan/*
# (active scan) endpoint anywhere in its source -- enforced by a
# structural test, the same defense-in-depth pattern as the
# no-shell-execution check for CLI adapters. Only passive-scan results
# (traffic ZAP observes while proxying an accessUrl request) are ever
# read back.
ZAP_API_PROBE_TIMEOUT_S = 2
ZAP_PASSIVE_SCAN_MAX_WAIT_S = 30

DEFAULT_MAX_REQUEST_RATE_PER_MIN = 30
HARD_MAX_REQUEST_RATE_PER_MIN = 120       # no scope may request faster than this
DEFAULT_TOOL_TIMEOUT_S = 10
HARD_MAX_TOOL_TIMEOUT_S = 60
DEFAULT_PORT_SCAN_MAX_PORTS = 32          # conservative: a short, explicit port list, not a full 65535 sweep
MAX_REDIRECT_HOPS = 5
MAX_EVIDENCE_IMPORT_BYTES = 25 * 1024 * 1024  # 25 MB cap on imported report files

# AI Orchestra router calls (v3) never touch the target network, so they
# don't share a budget with NETWORK_ADAPTERS -- but they aren't free
# either (real LLM API cost, and a place a runaway UI loop could hammer),
# so they get their own, separately-tracked, much lower-throughput token
# bucket. Deliberately per-minute, not per-second: an analyst reading and
# re-triggering AI explanations is a much slower workflow than a script
# hammering a network scan.
DEFAULT_AI_RATE_LIMIT_PER_MIN = 6

# (v8) API-token-authenticated requests get their OWN, stricter,
# separately-tracked rate limit (ratelimit.API_TOKEN_BUCKET_COLLECTION),
# enforced per-token (not per-user) so different tokens for the same
# account are independent. Deliberately lower than a typical scope's
# max_request_rate_per_min (default 30) -- automation hitting this API
# unattended should be bounded more conservatively by default than an
# analyst clicking around the dashboard, precisely because nothing is
# watching it in real time to notice a problem.
API_TOKEN_DEFAULT_RATE_LIMIT_PER_MIN = 20

# Cloud metadata endpoints — always blocked regardless of scope, even in
# active-approved mode, even if the user typed them into the allowlist by
# mistake. SSRF into these is one of the most common real-world pentest
# tooling mistakes.
BLOCKED_METADATA_IPS = {
    "169.254.169.254",       # AWS / Azure / GCP / DigitalOcean metadata
    "fd00:ec2::254",         # AWS IPv6 metadata
    "100.100.100.200",       # Alibaba Cloud metadata
}
BLOCKED_METADATA_HOSTNAMES = {
    "metadata.google.internal",
    "metadata.azure.com",
}


def is_private_or_reserved(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # unparsable -> treat as unsafe by default
    return (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_multicast or ip.is_reserved or ip.is_unspecified
    )


def is_blocked_metadata(ip_str, hostname=None):
    if ip_str in BLOCKED_METADATA_IPS:
        return True
    if hostname and hostname.lower() in BLOCKED_METADATA_HOSTNAMES:
        return True
    return False
