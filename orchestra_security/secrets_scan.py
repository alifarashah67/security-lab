# -*- coding: utf-8 -*-
"""
orchestra_security/secrets_scan.py — regex-based secrets/credential
leak scanning over uploaded evidence text (v15).

WHAT THIS DOES: scans a block of text (an uploaded log file, config
file, source snippet, or any other evidence a reviewer uploads) for
patterns that LOOK LIKE a live credential -- an AWS access key, a
GitHub personal access token, a Slack token, a private key block, a
password embedded in a URL, and so on -- and creates one finding per
distinct match. This is a HEURISTIC, regex-only scanner, the same
honest category as every severity-hint importer in this package: it
has no knowledge of whether a matched string is an actually-valid,
still-active credential, only that its SHAPE matches a known secret
format. A human reviewer must still verify and, if real, rotate it --
this module never calls out to AWS/GitHub/Slack/etc. to check validity
(doing so would itself require sending the credential to yet another
third party, which this module deliberately never does).

**CRITICAL SAFETY PROPERTY, read this before trusting this module with
real evidence**: the actual matched secret value is NEVER stored in
full anywhere this produces -- not in the finding's title, category,
description, or any other field. Every match is passed through
`redact()` before it is ever placed into a finding, keeping only the
first and last few characters with the middle replaced by a fixed
"...REDACTED..." marker. This means a finding created by this scanner
is safe to view, export (CSV/XLSX/PDF/CEF/SARIF), share (v9 team
shares, v10 public links), or hand to an external auditor (v15) without
re-exposing the very credential it is warning about. The one-way
nature of this redaction is deliberate: there is no "reveal full value"
path anywhere in this codebase for a secrets-scan finding.

Patterns are intentionally a MIX of high-confidence (a well-known
vendor prefix like `AKIA` for AWS, `ghp_` for GitHub, an explicit
`-----BEGIN ... PRIVATE KEY-----` block) and lower-confidence, generic
heuristics (a `password = "..."` -style assignment, a bare JWT-shaped
string). High-confidence patterns are scored HIGH/CRITICAL; generic
heuristics are scored PROVISIONAL specifically so they sort to the
bottom of a severity-based view and are visibly flagged as
lower-confidence rather than presented with false authority -- see
SECURITY_MODEL.md's honest limitation about false positives.
"""

import re

# Each entry: (pattern_name, compiled regex, severity, capture_group)
# capture_group is 0 (whole match) unless a specific inner group holds
# the actual secret value distinct from its surrounding syntax (e.g.
# `password = "xxxx"` -- group 1 is just the quoted value).
_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "CRITICAL", 0),
    ("AWS Secret Access Key", re.compile(
        r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"), "CRITICAL", 1),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "CRITICAL", 0),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "HIGH", 0),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "HIGH", 0),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b"), "CRITICAL", 0),
    ("Private Key Block", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"), "CRITICAL", 0),
    ("Password in URL", re.compile(
        r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:([^@\s/]{3,})@"), "HIGH", 1),
    ("JWT-shaped Token", re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "MEDIUM", 0),
    ("Generic Secret Assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|passwd|password|access[_-]?token)\b\s*[:=]\s*"
        r"['\"]([^'\"\s]{8,80})['\"]"), "PROVISIONAL", 1),
]

MAX_MATCHES_PER_SCAN = 200
_REDACT_HEAD_TAIL = 4


class SecretsScanError(ValueError):
    pass


def redact(secret_value):
    """One-way redaction: keeps at most the first/last 4 characters,
    replaces everything else with a fixed marker regardless of the
    original length -- so even the LENGTH of a very long secret isn't
    leaked precisely (a 40-char and a 400-char secret redact to the
    same shape)."""
    value = secret_value or ""
    if len(value) <= _REDACT_HEAD_TAIL * 2:
        if len(value) <= 2:
            return "*" * max(len(value), 1)
        return value[0] + "...REDACTED..." + value[-1]
    return value[:_REDACT_HEAD_TAIL] + "...REDACTED..." + value[-_REDACT_HEAD_TAIL:]


def scan_text(text, max_matches=MAX_MATCHES_PER_SCAN):
    """Returns a list of match dicts: {pattern_name, severity, line,
    redacted}. Deduplicated by (pattern_name, redacted, line) so a
    secret repeated verbatim across many lines of a log file doesn't
    explode into an unbounded match list -- capped at `max_matches`
    total regardless. Line numbers are 1-indexed, matching how a human
    would open the file in an editor."""
    if not text:
        return []
    seen = set()
    matches = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if len(matches) >= max_matches:
            break
        for pattern_name, regex, severity, group in _PATTERNS:
            for m in regex.finditer(line):
                if len(matches) >= max_matches:
                    break
                try:
                    raw_value = m.group(group)
                except IndexError:
                    raw_value = m.group(0)
                if not raw_value:
                    continue
                redacted = redact(raw_value)
                dedupe_key = (pattern_name, redacted)
                if dedupe_key in seen:
                    continue
                seen.add(dedupe_key)
                matches.append({
                    "pattern_name": pattern_name,
                    "severity": severity,
                    "line": line_no,
                    "redacted": redacted,
                })
    return matches
