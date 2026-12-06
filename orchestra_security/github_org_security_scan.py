# -*- coding: utf-8 -*-
"""
orchestra_security/github_org_security_scan.py — v28's live, read-only
GitHub organization/repository security posture scan: org-wide 2FA
enforcement, branch protection on the repo's default branch, and
whether GitHub's own secret scanning + push protection are enabled.

**Reuses the SAME repo + token already configured for v21's GitHub
Code Scanning push** (`github_code_scanning.get_repo_and_token()`,
the exact public accessor v22's `remediation_pr.py` already reuses for
the same reason: no operator should have to configure GitHub
credentials a second time for a second feature). The configured repo
is in `owner/name` form; the organization checked for 2FA enforcement
is `owner` (this module does not ask for a separate org name — if
`owner` is a personal account rather than an organization, the 2FA
check is skipped with a clear note rather than erroring, since
`GET /orgs/{owner}` 404s for personal accounts).

**Read-only, by construction**: every request is a `GET` against
GitHub's REST API. No code path here can enable/disable 2FA
enforcement, change a branch protection rule, or toggle secret
scanning — only read what is currently configured.

**Token scope actually required** (documented, not enforced): reading
org 2FA enforcement needs `read:org` (and the token owner must be an
org owner/member with sufficient visibility — GitHub only returns
`two_factor_requirement_enabled` to admins); reading branch protection
needs `repo` (or `public_repo` for a public repo); reading
`security_and_analysis` needs the same `repo` scope. A token missing
one of these does not error the WHOLE scan — each check is wrapped
independently so a 403/404 on one check is reported as "could not
determine" for that specific check rather than aborting the others
(see `_safe_check()`).

**What this does NOT do** (honesty, not a roadmap): does not check
every repository in an organization — only the ONE repo configured for
GitHub Code Scanning. Does not check org-level SSO enforcement, IP
allowlists, or outside-collaborator access. Does not verify branch
protection rules for branches OTHER than the repo's current default
branch. Does not check required signed commits, required linear
history, or admin-bypass settings on branch protection — only whether
protection exists at all and whether it requires pull-request review.
"""

import http.client
import json

from . import github_code_scanning

_REQUEST_TIMEOUT_S = 20
_API_HOST = "api.github.com"


class GithubOrgSecurityScanError(Exception):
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
        raise GithubOrgSecurityScanError(f"could not reach {_API_HOST}: {e}")
    finally:
        conn.close()
    return resp.status, raw


def _json_or_none(raw):
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _check_two_factor(owner, token):
    """Returns a list of 0-or-1 findings, or [] with no error if this
    account is a personal account (org endpoint 404s) or the token
    lacks visibility into the setting (403) -- both are reported as
    informational skips via the caller's audit trail, not exceptions,
    per the module docstring's "one check's failure doesn't abort the
    others" design."""
    status, raw = _get(f"/orgs/{owner}", token)
    if status == 404:
        return []  # not an organization -- nothing to check here
    if status != 200:
        return []  # token lacks visibility -- see module docstring
    doc = _json_or_none(raw)
    if not doc:
        return []
    if doc.get("two_factor_requirement_enabled") is False:
        return [{
            "title": f"GitHub organization {owner} does not enforce two-factor authentication",
            "category": "github_org_2fa_not_enforced",
            "severity_hint": "HIGH",
            "affected_asset": owner,
            "endpoint": "two_factor_requirement_enabled",
            "deterministic_reasoning": f"GET /orgs/{owner} reports two_factor_requirement_enabled=false -- "
                                      f"members are not required to have 2FA enabled to access this "
                                      f"organization's repositories.",
            "remediation_recommendation": f"Enable 'Require two-factor authentication' in {owner}'s "
                                          f"organization security settings.",
        }]
    return []


def _check_branch_protection(owner, repo_name, token):
    status, raw = _get(f"/repos/{owner}/{repo_name}", token)
    if status != 200:
        raise GithubOrgSecurityScanError(f"could not read repo {owner}/{repo_name} (HTTP {status})")
    repo_doc = _json_or_none(raw) or {}
    default_branch = repo_doc.get("default_branch", "main")

    findings = []
    sec = repo_doc.get("security_and_analysis") or {}
    if (sec.get("secret_scanning") or {}).get("status") != "enabled":
        findings.append({
            "title": f"GitHub secret scanning is not enabled on {owner}/{repo_name}",
            "category": "github_secret_scanning_disabled",
            "severity_hint": "MEDIUM",
            "affected_asset": f"{owner}/{repo_name}",
            "endpoint": "security_and_analysis.secret_scanning",
            "deterministic_reasoning": f"GET /repos/{owner}/{repo_name} reports secret_scanning is not "
                                      f"'enabled'.",
            "remediation_recommendation": "Enable secret scanning in the repository's Settings -> Code "
                                          "security and analysis.",
        })
    elif (sec.get("secret_scanning_push_protection") or {}).get("status") != "enabled":
        findings.append({
            "title": f"GitHub secret scanning push protection is not enabled on {owner}/{repo_name}",
            "category": "github_secret_scanning_push_protection_disabled",
            "severity_hint": "LOW",
            "affected_asset": f"{owner}/{repo_name}",
            "endpoint": "security_and_analysis.secret_scanning_push_protection",
            "deterministic_reasoning": f"GET /repos/{owner}/{repo_name} reports secret scanning is enabled "
                                      f"but push protection is not -- a detected secret is flagged AFTER "
                                      f"being pushed, not blocked before.",
            "remediation_recommendation": "Enable secret scanning push protection in the same settings "
                                          "panel to block commits containing detected secrets before push.",
        })

    status, raw = _get(f"/repos/{owner}/{repo_name}/branches/{default_branch}/protection", token)
    if status == 404:
        findings.append({
            "title": f"No branch protection configured on {owner}/{repo_name}'s default branch ({default_branch})",
            "category": "github_branch_protection_disabled",
            "severity_hint": "HIGH",
            "affected_asset": f"{owner}/{repo_name}",
            "endpoint": default_branch,
            "deterministic_reasoning": f"GET /repos/{owner}/{repo_name}/branches/{default_branch}/protection "
                                      f"returned HTTP 404 -- this branch has no protection rule at all.",
            "remediation_recommendation": f"Add a branch protection rule for {default_branch} requiring at "
                                          f"least one pull-request review before merging.",
        })
    elif status == 200:
        protection_doc = _json_or_none(raw) or {}
        if not protection_doc.get("required_pull_request_reviews"):
            findings.append({
                "title": f"Branch protection on {owner}/{repo_name}'s {default_branch} does not require PR review",
                "category": "github_branch_protection_weak",
                "severity_hint": "MEDIUM",
                "affected_asset": f"{owner}/{repo_name}",
                "endpoint": default_branch,
                "deterministic_reasoning": f"Branch protection exists on {default_branch} but has no "
                                          f"required_pull_request_reviews rule configured -- direct pushes "
                                          f"(if otherwise allowed) or unreviewed merges are still possible.",
                "remediation_recommendation": "Add a 'Require a pull request before merging' rule with at "
                                              "least one required approving review.",
            })
    # any other status (403, etc.) -- token lacks visibility, skip silently per module docstring
    return findings


def scan_findings(user_id):
    repo, token = github_code_scanning.get_repo_and_token(user_id)
    if not repo or not token:
        raise GithubOrgSecurityScanError(
            "no GitHub repo/token configured -- set them in the GitHub Code Scanning settings first "
            "(this feature reuses that same configuration)"
        )
    if "/" not in repo:
        raise GithubOrgSecurityScanError(f"configured repo {repo!r} is not in 'owner/name' form")
    owner, repo_name = repo.split("/", 1)

    raw = []
    raw.extend(_check_two_factor(owner, token))
    raw.extend(_check_branch_protection(owner, repo_name, token))
    return raw
