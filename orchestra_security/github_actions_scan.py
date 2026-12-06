# -*- coding: utf-8 -*-
"""
orchestra_security/github_actions_scan.py — v30's live, read-only
GitHub Actions workflow security scan: unpinned third-party actions,
missing/overly-broad workflow permissions, and the classic
`pull_request_target` + untrusted-checkout privilege-escalation
pattern.

**Reuses the SAME repo + token already configured for v21's GitHub
Code Scanning push** (`github_code_scanning.get_repo_and_token()`),
same reasoning `github_org_security_scan.py`'s v28 module docstring
already documents: no operator should configure GitHub credentials a
second time for a second GitHub-touching feature.

**No YAML library dependency, by deliberate choice, not oversight**:
this codebase has NO third-party YAML parser anywhere (the only
optional third-party dependency in the whole project is
`cryptography`, for GCP's RS256 JWT signing, always explicitly called
out when required). Rather than adding PyYAML as this feature's own
one-off dependency, workflow files are scanned with a small set of
LINE-ORIENTED REGEX heuristics — good enough to catch the well-known
patterns below, but NOT a real YAML parser: anchors/aliases, flow-style
mappings (`{a: b}`), multi-document files, and unusual indentation
schemes are not understood. Treat a clean result as "this module's
heuristics found nothing," not "this workflow is provably safe" — see
HONEST LIMITATIONS below.

**Check 1 — unpinned third-party actions**: every `uses:` reference
that is NOT a local action (`./...`), a Docker reference
(`docker://...`), or already pinned to a full 40-character commit SHA
is flagged. Pinning to a SHA (rather than a mutable tag like `@v3` or a
branch like `@main`) is the only way to guarantee the code that
actually runs hasn't changed since it was reviewed — GitHub's own
security hardening guidance recommends this for every third-party
action, including ones published by `actions/` itself. Scored LOW
(informational best-practice, matching v29's `:latest`-tag-in-a-
container-image finding's own severity) — using a tag is extremely
common and not itself proof of compromise.

**Check 2 — missing or overly broad `permissions:`**: a workflow with
NO `permissions:` key anywhere falls back to the repository's own
default token permissions (which may be broad, e.g. `contents: write`
for the whole `GITHUB_TOKEN`) — flagged MEDIUM as "does not declare
least-privilege permissions explicitly." A workflow that explicitly
sets `permissions: write-all` is flagged HIGH — an explicit, deliberate
grant of every permission scope.

**Check 3 — `pull_request_target` + untrusted checkout (the classic
GHSA-pattern privilege-escalation setup)**: `pull_request_target`
(unlike plain `pull_request`) runs with access to the BASE repo's
secrets even for a fork's PR — safe on its own, but DANGEROUS if the
workflow also checks out and then executes the PR's own (untrusted)
head commit. This module flags CRITICAL when a workflow file both (a)
triggers on `pull_request_target` and (b) contains a reference to
`github.event.pull_request.head` (the untrusted ref) anywhere in the
same file — the single most common way this pattern is actually
written (checking out `${{ github.event.pull_request.head.sha }}`
before running build/test steps). A `pull_request_target` trigger with
NO such reference is flagged only MEDIUM, as a "review recommended"
lead — the trigger alone is not dangerous by itself.

HONEST LIMITATIONS (read before treating a clean result as
"this repo's workflows are safe"):
- Only scans workflow files at `.github/workflows/*.yml`/`*.yaml` on
  the repository's CURRENT DEFAULT BRANCH — does not scan other
  branches, reusable workflows called from a different repository, or
  composite actions defined in this repo.
- The `pull_request_target` check is a same-file text-proximity
  heuristic, not real data-flow analysis — it cannot confirm the
  untrusted ref is actually what gets checked out and executed (vs.
  merely referenced in an `if:` condition or a comment), nor can it
  catch the pattern split across a reusable/composite action in a
  different file.
- The permissions check only looks for the literal keys/values this
  module's regexes recognize — a permissions block using YAML flow
  style (`permissions: {contents: write}`) is not recognized and would
  be treated the same as no permissions block at all (a false MEDIUM,
  not a missed CRITICAL — the safer failure direction).
- Does not evaluate third-party action CODE itself for malicious
  behavior — only whether it is pinned, matching this module's stated
  scope (supply-chain integrity of the reference, not an audit of the
  referenced code).
"""

import base64
import http.client
import json
import re

from . import github_code_scanning

_REQUEST_TIMEOUT_S = 20
_API_HOST = "api.github.com"
_MAX_WORKFLOW_FILES = 50  # generous cap -- avoids unbounded work on a repo with many workflow files

_SHA_PIN_RE = re.compile(r"@([0-9a-f]{40})$", re.IGNORECASE)
_USES_LINE_RE = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^\s'\"#]+)")
_PULL_REQUEST_TARGET_RE = re.compile(r"(^|\n)\s*-?\s*pull_request_target\s*:?", re.MULTILINE)
_PR_HEAD_REF_RE = re.compile(r"github\.event\.pull_request\.head")
_PERMISSIONS_KEY_RE = re.compile(r"(^|\n)\s*permissions\s*:", re.MULTILINE)
_WRITE_ALL_RE = re.compile(r"permissions\s*:\s*write-all")


class GithubActionsScanError(Exception):
    pass


def _get(path, token):
    conn = http.client.HTTPSConnection(_API_HOST, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", path, headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "ai-orchestra-security-lab",
        })
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise GithubActionsScanError(f"could not reach {_API_HOST}: {e}")
    finally:
        conn.close()
    return resp.status, raw


def _json_or_none(raw):
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _list_workflow_files(owner, repo_name, token):
    status, raw = _get(f"/repos/{owner}/{repo_name}/contents/.github/workflows", token)
    if status == 404:
        return []  # no workflows directory at all -- nothing to scan, not an error
    if status != 200:
        raise GithubActionsScanError(
            f"could not list {owner}/{repo_name}'s .github/workflows (HTTP {status})"
        )
    items = _json_or_none(raw) or []
    return [item["name"] for item in items[:_MAX_WORKFLOW_FILES]
            if item.get("type") == "file" and item.get("name", "").endswith((".yml", ".yaml"))]


def _fetch_workflow_content(owner, repo_name, filename, token):
    status, raw = _get(f"/repos/{owner}/{repo_name}/contents/.github/workflows/{filename}", token)
    if status != 200:
        return None  # unreadable single file must not abort the whole scan
    doc = _json_or_none(raw) or {}
    encoded = doc.get("content", "")
    if not encoded:
        return None
    try:
        return base64.b64decode(encoded).decode("utf-8", errors="replace")
    except (ValueError, UnicodeDecodeError):
        return None


def _unpinned_action_findings(filename, text, repo_label):
    findings = []
    seen = set()
    for line in text.splitlines():
        m = _USES_LINE_RE.match(line)
        if not m:
            continue
        ref = m.group(1)
        if ref.startswith("./") or ref.startswith("docker://") or "@" not in ref:
            continue  # local action, Docker reference, or malformed (no version at all -- a
            # different, not-yet-covered issue) -- see HONEST LIMITATIONS
        if _SHA_PIN_RE.search(ref):
            continue  # already pinned to a full commit SHA -- not a finding
        if ref in seen:
            continue
        seen.add(ref)
        findings.append({
            "title": f"Unpinned third-party action in {filename}: {ref}",
            "category": "github_actions_unpinned_action",
            "severity_hint": "LOW",
            "affected_asset": repo_label,
            "endpoint": f"{filename}:{ref}",
            "deterministic_reasoning": f"Workflow {filename} references action {ref!r}, which is pinned to "
                                      f"a mutable tag or branch rather than a full 40-character commit SHA -- "
                                      f"the code that actually runs can change without this workflow file "
                                      f"itself changing.",
            "remediation_recommendation": f"Pin {ref.split('@')[0]} to a specific commit SHA (e.g. "
                                          f"`{ref.split('@')[0]}@<full-40-char-sha>  # v3.1.2`), and use "
                                          f"Dependabot's `github-actions` ecosystem to keep the pin updated.",
        })
    return findings


def _permissions_findings(filename, text, repo_label):
    if _WRITE_ALL_RE.search(text):
        return [{
            "title": f"Workflow {filename} grants 'permissions: write-all'",
            "category": "github_actions_broad_permissions",
            "severity_hint": "HIGH",
            "affected_asset": repo_label,
            "endpoint": filename,
            "deterministic_reasoning": f"Workflow {filename} explicitly sets `permissions: write-all`, "
                                      f"granting every available GITHUB_TOKEN permission scope.",
            "remediation_recommendation": "Replace write-all with an explicit, minimal set of only the "
                                          "permission scopes each job actually needs.",
        }]
    if not _PERMISSIONS_KEY_RE.search(text):
        return [{
            "title": f"Workflow {filename} does not declare explicit permissions",
            "category": "github_actions_no_explicit_permissions",
            "severity_hint": "MEDIUM",
            "affected_asset": repo_label,
            "endpoint": filename,
            "deterministic_reasoning": f"Workflow {filename} has no `permissions:` key at any level -- the "
                                      f"GITHUB_TOKEN used by this workflow's jobs falls back to this "
                                      f"repository's/organization's default token permissions, which may be "
                                      f"broader than this workflow actually needs.",
            "remediation_recommendation": "Add an explicit `permissions:` block (workflow-level or per-job) "
                                          "scoped to only what each job needs, e.g. `contents: read`.",
        }]
    return []


def _pull_request_target_findings(filename, text, repo_label):
    if not _PULL_REQUEST_TARGET_RE.search(text):
        return []
    if _PR_HEAD_REF_RE.search(text):
        return [{
            "title": f"Workflow {filename} combines pull_request_target with an untrusted PR head reference",
            "category": "github_actions_pull_request_target_untrusted_checkout",
            "severity_hint": "CRITICAL",
            "affected_asset": repo_label,
            "endpoint": filename,
            "deterministic_reasoning": f"Workflow {filename} triggers on `pull_request_target` (which runs "
                                      f"with access to this repository's secrets even for a fork's PR) AND "
                                      f"references `github.event.pull_request.head` -- the classic pattern "
                                      f"for checking out and then running an attacker-controlled PR's own "
                                      f"code with access to this repo's secrets.",
            "remediation_recommendation": "Avoid checking out the PR's own head commit under "
                                          "pull_request_target; if untrusted code must be built/tested, use "
                                          "plain `pull_request` (no secret access) or an explicit approval "
                                          "gate (`environment:` protection rules) before running anything "
                                          "against the untrusted ref.",
        }]
    return [{
        "title": f"Workflow {filename} triggers on pull_request_target -- review recommended",
        "category": "github_actions_pull_request_target_review",
        "severity_hint": "MEDIUM",
        "affected_asset": repo_label,
        "endpoint": filename,
        "deterministic_reasoning": f"Workflow {filename} triggers on `pull_request_target`, which runs with "
                                  f"access to this repository's secrets even for a fork's PR. This module's "
                                  f"heuristic found no reference to the PR's own head commit in this same "
                                  f"file, but could not confirm no untrusted code is checked out elsewhere "
                                  f"(a called reusable/composite action, for instance) -- see HONEST "
                                  f"LIMITATIONS in this module's docstring.",
        "remediation_recommendation": "Confirm this workflow never checks out or executes the PR's own "
                                      "untrusted head commit; if it does, see the CRITICAL finding's "
                                      "remediation guidance.",
    }]


def scan_findings(user_id):
    repo, token = github_code_scanning.get_repo_and_token(user_id)
    if not repo or not token:
        raise GithubActionsScanError(
            "no GitHub repo/token configured -- set them in the GitHub Code Scanning settings first "
            "(this feature reuses that same configuration)"
        )
    if "/" not in repo:
        raise GithubActionsScanError(f"configured repo {repo!r} is not in 'owner/name' form")
    owner, repo_name = repo.split("/", 1)
    repo_label = f"{owner}/{repo_name}"

    findings = []
    for filename in _list_workflow_files(owner, repo_name, token):
        text = _fetch_workflow_content(owner, repo_name, filename, token)
        if text is None:
            continue  # unreadable single file must not abort the whole scan -- see module docstring
        findings.extend(_unpinned_action_findings(filename, text, repo_label))
        findings.extend(_permissions_findings(filename, text, repo_label))
        findings.extend(_pull_request_target_findings(filename, text, repo_label))
    return findings
