# -*- coding: utf-8 -*-
"""
orchestra_security/remediation_pr.py — automated remediation suggestion
PR (v22): opens a real GitHub pull request containing a markdown
remediation write-up for one finding, via GitHub's REST API (Git Data
+ Contents + Pulls endpoints), using ONLY the Python standard library's
`http.client` — same convention as github_code_scanning.py (v21),
whose stored repo + token settings this module reuses rather than
asking the user to configure GitHub credentials twice.

**HONESTY — READ BEFORE ASSUMING THIS "FIXES CODE"**: this codebase has
no git integration, no checked-out source tree, and no ability to read
or parse the target repository's actual source files (see
github_code_scanning.py's own docstring, which flags the same gap for
`commit_sha`/`ref`). This module therefore CANNOT locate the exact
line of Terraform/application code that caused a finding and patch it.
What it actually does: opens a real PR, on a real new branch, adding
ONE markdown file (`security-remediation/<finding_id>.md`) that
contains the finding's title, severity, category, the deterministic
evidence-based reasoning that produced it, and the same
`remediation_recommendation` text (playbook-sourced or adapter-
supplied) every report/export in this codebase already shows for that
finding. This is a genuine, mergeable PR a human reviewer can act on
(assign it, discuss it, close it, or manually implement the fix and
reference the PR) — but it is a REMEDIATION TRACKING PR, not an
automated code fix. Any product or documentation surface describing
this feature must use language consistent with that (e.g. "opens a
tracking PR with remediation guidance", never "auto-fixes the
vulnerability").

**How the PR is actually built, GitHub Contents API, no local git
required**: (1) read the base branch's current commit SHA
(`GET /repos/{repo}/git/ref/heads/{base}`), (2) create a new branch ref
pointing at that same SHA (`POST /repos/{repo}/git/refs`), (3) create
the markdown file on that new branch via the Contents API
(`PUT /repos/{repo}/contents/{path}`, which creates its own commit
server-side — no local clone, tree, or blob object is constructed by
this module), (4) open a pull request comparing the new branch against
base (`POST /repos/{repo}/pulls`). Any of these four calls failing
(most commonly: base branch not found, insufficient token permissions,
or a branch name collision from a previous run against the same
finding) raises `RemediationPRError` immediately — steps already
completed before a failure are NOT rolled back (e.g. if step 4 fails,
the branch and file from steps 2-3 remain in the repo); this module
does not implement multi-step transactional rollback, and the error
message says explicitly what succeeded before the failure so a human
can clean it up if needed.

**Idempotency**: re-running this for the same finding reuses the SAME
branch name (`seclab-fix/<finding_id>`) — a second attempt after a
first PR already exists/was merged will fail at the "create branch"
step with GitHub's own 422 "Reference already exists", surfaced as-is
rather than silently opening a duplicate PR.
"""

import base64
import http.client
import json

from . import github_code_scanning

_REQUEST_TIMEOUT_S = 20
_FILE_DIR = "security-remediation"


class RemediationPRError(Exception):
    pass


def branch_name_for(finding_id):
    return f"seclab-fix/{finding_id}"


def file_path_for(finding_id):
    return f"{_FILE_DIR}/{finding_id}.md"


def render_markdown(finding):
    return (
        f"# Security remediation: {finding.get('title', 'Untitled finding')}\n\n"
        f"**Finding ID:** `{finding.get('id', '')}`  \n"
        f"**Severity:** {finding.get('severity', 'UNKNOWN')}"
        f"{' (provisional)' if finding.get('severity_is_provisional') else ''}  \n"
        f"**Category:** `{finding.get('category', '')}`  \n"
        f"**Affected asset:** `{finding.get('affected_asset', '')}`  \n"
        f"**Status:** {finding.get('status', '')}  \n\n"
        f"## Why this was flagged\n\n{finding.get('deterministic_reasoning', '(no reasoning recorded)')}\n\n"
        f"## Recommended remediation\n\n"
        f"{finding.get('remediation_recommendation') or '(no remediation guidance recorded for this finding category)'}\n\n"
        "---\n"
        "*Opened automatically by AI Orchestra Security Lab as a remediation-TRACKING pull "
        "request. This tool has no access to this repository's source code and has not made "
        "any code change — this PR adds only this one markdown file. A human must still "
        "review the finding and implement (or dismiss) the actual fix.*\n"
    )


def _api_call(method, token, path, body_obj=None):
    body = json.dumps(body_obj).encode("utf-8") if body_obj is not None else None
    conn = http.client.HTTPSConnection("api.github.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request(
            method, path, body=body,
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
        raise RemediationPRError(f"could not reach GitHub API ({method} {path}): {e}")
    finally:
        conn.close()
    try:
        parsed = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        parsed = {"raw": raw.decode("utf-8", errors="replace")}
    return resp.status, parsed


def open_remediation_pr(user_id, finding, base_branch="main"):
    """Orchestrates the four-call sequence described in the module
    docstring. Returns {"pr_number": int, "pr_url": str, "branch": str,
    "file_path": str}."""
    repo, token = github_code_scanning.get_repo_and_token(user_id)
    if not repo:
        raise RemediationPRError("no GitHub repository configured -- set one in settings first")
    if not token:
        raise RemediationPRError("no GitHub token configured -- set one in settings first")

    finding_id = finding.get("id")
    if not finding_id:
        raise RemediationPRError("finding has no id")

    branch = branch_name_for(finding_id)
    path = file_path_for(finding_id)

    # (1) base branch's current commit SHA
    status, body = _api_call("GET", token, f"/repos/{repo}/git/ref/heads/{base_branch}")
    if status != 200:
        raise RemediationPRError(
            f"could not read base branch '{base_branch}' (HTTP {status}): {body}"
        )
    base_sha = body.get("object", {}).get("sha")
    if not base_sha:
        raise RemediationPRError(f"unexpected response reading base branch ref: {body}")

    # (2) create the new branch at that same commit
    status, body = _api_call(
        "POST", token, f"/repos/{repo}/git/refs",
        {"ref": f"refs/heads/{branch}", "sha": base_sha},
    )
    if status not in (200, 201):
        raise RemediationPRError(
            f"could not create branch '{branch}' (HTTP {status}): {body} "
            f"-- no file or PR was created"
        )

    # (3) create the markdown file on that branch (server-side commit,
    # no local blob/tree construction needed)
    content_b64 = base64.b64encode(render_markdown(finding).encode("utf-8")).decode("ascii")
    status, body = _api_call(
        "PUT", token, f"/repos/{repo}/contents/{path}",
        {
            "message": f"Add remediation guidance for finding {finding_id}",
            "content": content_b64,
            "branch": branch,
        },
    )
    if status not in (200, 201):
        raise RemediationPRError(
            f"branch '{branch}' was created, but writing {path!r} to it failed "
            f"(HTTP {status}): {body} -- no PR was created; the branch and any partial "
            f"commit may need manual cleanup"
        )

    # (4) open the pull request
    status, body = _api_call(
        "POST", token, f"/repos/{repo}/pulls",
        {
            "title": f"Security remediation: {finding.get('title', finding_id)}",
            "head": branch, "base": base_branch,
            "body": (
                f"Automated remediation-tracking PR for finding `{finding_id}` "
                f"(severity: {finding.get('severity', 'UNKNOWN')}), opened by AI Orchestra "
                f"Security Lab. See `{path}` for the finding's evidence-based reasoning and "
                f"recommended fix. This PR does not itself change any application code."
            ),
        },
    )
    if status not in (200, 201):
        raise RemediationPRError(
            f"branch '{branch}' and file '{path}' were created, but opening the pull request "
            f"failed (HTTP {status}): {body} -- you can open the PR manually from that branch"
        )

    return {
        "pr_number": body.get("number"),
        "pr_url": body.get("html_url", ""),
        "branch": branch,
        "file_path": path,
    }
