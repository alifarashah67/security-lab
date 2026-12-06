# -*- coding: utf-8 -*-
"""
orchestra_security/github_code_scanning.py — push an assessment's
findings to a GitHub repository's Code Scanning tab (v21), via
GitHub's official SARIF upload API
(`POST /repos/{owner}/{repo}/code-scanning/sarifs`).

WHAT THIS DOES: reuses `reporting.technical_report_sarif()` (v6) —
the exact same SARIF 2.1.0 document the existing "Download SARIF"
export already produces — gzip-compresses and base64-encodes it (the
encoding GitHub's upload API requires), and POSTs it with a stored
Personal Access Token. This is a NEW DELIVERY MECHANISM for data this
codebase already exports, not a new report format or a new source of
findings.

**Outbound network call, stdlib `http.client` only** (same convention
as every other outbound HTTP call in this codebase — GHSA/OSV/NVD
enrichment, crt.sh recon, outbound webhooks — never `requests`). This
call targets `api.github.com`, a fixed, well-known, operator-configured
third-party service the user explicitly configures a repo + token for
— same "operator-configured infrastructure, not an assessment target"
trust model `scope.py`'s SSRF machinery already exempts for GHSA/OSV
lookups. Unlike those read-only lookups, THIS call is a WRITE to a
repository the user controls, gated behind an explicit "push now"
action — never automatic, never triggered by import or scan
completion, always a deliberate human (or their scheduled task) click.

**Token storage**: same "stored in this feature's own per-user SQLite
database, in plaintext, never echoed back once set" convention as
every other credential in this codebase (webhook URLs, ticketing
credentials, inbound webhook secrets) — see SECURITY_MODEL.md's
existing honest disclosure on that topic, which applies identically
here. Use a fine-grained PAT scoped to exactly one repository's
`security_events: write` permission, not a broad classic token.

**Known GitHub API constraints this module does NOT work around**
(documents them, does not silently paper over them):
- The repository must have GitHub Advanced Security / code scanning
  enabled, and the token must have `security_events: write` — a 403
  from GitHub is surfaced as-is via `GithubCodeScanningError`, not
  retried or reinterpreted.
- GitHub's API caps the gzip-compressed, base64-encoded payload at
  10MB — a SARIF document beyond that is rejected by GitHub, not
  pre-truncated or chunked by this module.
- GitHub requires a `commit_sha` and `ref` the push is "for" — this
  module does not auto-detect either from the assessment (this
  codebase has no git integration of any kind); the caller (the
  dashboard form, or an API caller) must supply both explicitly.
"""

import base64
import gzip
import http.client
import json

from . import storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "github_code_scanning"
_REQUEST_TIMEOUT_S = 20
_TOOL_NAME = "AI Orchestra Security Lab"


class GithubCodeScanningError(Exception):
    pass


def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    """Never returns the token itself -- only whether one is
    configured, same "configured: true/false" convention every other
    credential settings view in this codebase already uses."""
    s = _load(user_id)
    return {
        "repo": s.get("repo", ""),
        "token_configured": bool(s.get("token")),
    }


def set_settings(user_id, repo=None, token=None):
    s = _load(user_id)
    if repo is not None:
        repo = repo.strip()
        if repo and "/" not in repo:
            raise GithubCodeScanningError("repo must be in 'owner/name' form")
        s["repo"] = repo
    if token is not None:
        s["token"] = token.strip()
    _save(user_id, s)
    return get_settings(user_id)


def _get_token(user_id):
    return (_load(user_id).get("token") or "").strip()


def _get_repo(user_id):
    return (_load(user_id).get("repo") or "").strip()


def get_repo_and_token(user_id):
    """(v22) Public accessor so remediation_pr.py can reuse this SAME
    stored repo+token instead of asking the user to configure GitHub
    credentials a second time for a second feature. Still never returns
    the token to a caller outside this process' own memory -- callers
    must not log or echo it, same discipline push_sarif() already
    follows internally."""
    return _get_repo(user_id), _get_token(user_id)


def encode_sarif(sarif_doc):
    """gzip + base64, exactly the encoding GitHub's upload API
    requires -- split out as its own pure function so it's trivially
    testable without a network call."""
    raw = json.dumps(sarif_doc, default=str).encode("utf-8")
    compressed = gzip.compress(raw)
    return base64.b64encode(compressed).decode("ascii")


def push_sarif(user_id, sarif_doc, *, commit_sha, ref):
    """POSTs the given SARIF document to this user's configured repo.
    Raises GithubCodeScanningError if no repo/token is configured, or
    if GitHub's API returns anything other than 202 Accepted -- never
    silently swallows a failure the way notifications.py's
    fire-and-forget webhook does, since this is an explicit, single
    user-initiated push, not a best-effort background notification."""
    repo = _get_repo(user_id)
    token = _get_token(user_id)
    if not repo:
        raise GithubCodeScanningError("no GitHub repository configured -- set one in settings first")
    if not token:
        raise GithubCodeScanningError("no GitHub token configured -- set one in settings first")
    if not commit_sha:
        raise GithubCodeScanningError("commit_sha is required")
    if not ref:
        raise GithubCodeScanningError("ref is required (e.g. 'refs/heads/main')")

    body = json.dumps({
        "commit_sha": commit_sha,
        "ref": ref,
        "sarif": encode_sarif(sarif_doc),
        "tool_name": _TOOL_NAME,
    }).encode("utf-8")

    conn = http.client.HTTPSConnection("api.github.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request(
            "POST", f"/repos/{repo}/code-scanning/sarifs",
            body=body,
            headers={
                "User-Agent": "ai-orchestra-security-lab",
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
            },
        )
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise GithubCodeScanningError(f"could not reach GitHub API: {e}")
    finally:
        conn.close()

    if resp.status != 202:
        raise GithubCodeScanningError(f"GitHub API returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"raw": raw.decode("utf-8", errors="replace")}
