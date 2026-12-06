# -*- coding: utf-8 -*-
"""
orchestra_security/git_history_secrets_scan.py — v39's SECRETS-IN-GIT-HISTORY
scan of the GitHub repository Security Lab is connected to.

Deleting a leaked key from the code does not remove it from the repository:
every earlier commit still contains it, and anyone who can clone the repo
(or who cloned it before — or a fork) can read it. This module walks the
last `max_commits` commits of the default branch (or `branch`), runs the
same patterns as `secrets_scan.py` over the lines each commit ADDED, and
then checks whether each secret is still in the current version of the file:

- `secret_git_history_in_head` — the secret is still in the code today.
- `secret_git_history_removed` — removed from the code but still in history
  (the case people miss: "we deleted it" is not "we rotated it").

Severity comes from the matched pattern (AWS key / private key / GitHub
token CRITICAL, …; the generic "secret = '…'" pattern stays PROVISIONAL).
One finding per distinct secret, with the first commit and file it appeared
in. Only REDACTED values (`secrets_scan.redact`: first/last 4 characters)
ever leave this module — never the secret itself.

Credentials: reuses the GitHub repository + token configured for
github_code_scanning (`repo` setting optionally scans another repo the same
token can read). Read-only: GETs only.

**What this does NOT do** (honesty, not a roadmap): only one branch; only
the last `max_commits` commits (max 2000); diffs GitHub truncates (very large
files, binaries) are skipped; it does not rewrite history — the fix is to
ROTATE the secret (history rewriting is optional and does not help clones).
"""

import base64
import http.client
import json
import re
import urllib.parse

from . import github_code_scanning, secrets_scan, storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "git_history_secrets_scan"
DEFAULT_MAX_COMMITS = 300
MAX_HEAD_FILES = 100
PROVIDERS = None
_REPO_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


class GitHistorySecretsScanError(Exception):
    pass


def get_settings(user_id):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    return {"max_commits": int(s.get("max_commits") or DEFAULT_MAX_COMMITS), "repo": s.get("repo") or "",
            "branch": s.get("branch") or ""}


def set_settings(user_id, max_commits=None, repo=None, branch=None):
    s = storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}
    if max_commits is not None:
        try:
            n = int(max_commits)
        except (TypeError, ValueError):
            raise GitHistorySecretsScanError("max_commits must be an integer")
        if not 10 <= n <= 2000:
            raise GitHistorySecretsScanError("max_commits must be between 10 and 2000")
        s["max_commits"] = n
    if repo is not None:
        repo = repo.strip()
        if repo and not _REPO_RE.fullmatch(repo):
            raise GitHistorySecretsScanError("repo must look like owner/name")
        s["repo"] = repo
    if branch is not None:
        branch = branch.strip()
        if branch and not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", branch):
            raise GitHistorySecretsScanError("invalid branch name")
        s["branch"] = branch
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, s)
    return get_settings(user_id)


def _gh(path, token):
    conn = http.client.HTTPSConnection("api.github.com", timeout=30)
    try:
        conn.request("GET", path, headers={"Authorization": f"Bearer {token}", "User-Agent": "ai-orchestra-security-lab",
                                           "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
        resp = conn.getresponse()
        raw = resp.read()
    except (OSError, http.client.HTTPException) as e:
        raise GitHistorySecretsScanError(f"could not reach api.github.com: {e}")
    finally:
        conn.close()
    if resp.status == 404:
        return None
    if resp.status != 200:
        raise GitHistorySecretsScanError(f"GitHub returned HTTP {resp.status} for {path.split('?')[0]}: {raw[:200]!r}")
    return json.loads(raw or b"null")


def added_lines(patch):
    """[(new_file_line_no, text)] for every line a unified diff adds."""
    out, line = [], 0
    for raw in (patch or "").splitlines():
        m = _HUNK.match(raw)
        if m:
            line = int(m.group(1))
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            out.append((line, raw[1:]))
            line += 1
        elif raw.startswith("-"):
            continue
        else:
            line += 1
    return out


def _sev(s):
    return "PROVISIONAL" if s == "PROVISIONAL" else s


def scan_findings(user_id):
    cfg = get_settings(user_id)
    try:
        default_repo, token = github_code_scanning.get_repo_and_token(user_id)
    except github_code_scanning.GithubCodeScanningError as e:
        raise GitHistorySecretsScanError(str(e))
    repo = cfg["repo"] or default_repo
    if not repo or not token:
        raise GitHistorySecretsScanError("no GitHub repository/token configured -- set them under GitHub code scanning")
    meta = _gh(f"/repos/{repo}", token)
    if meta is None:
        raise GitHistorySecretsScanError(f"repository {repo} not found or not readable with the configured token")
    branch = cfg["branch"] or meta.get("default_branch") or "main"
    shas, page = [], 1
    while len(shas) < cfg["max_commits"]:
        batch = _gh(f"/repos/{repo}/commits?sha={urllib.parse.quote(branch, safe='')}&per_page=100&page={page}", token) or []
        shas += [c["sha"] for c in batch if c.get("sha")]
        if len(batch) < 100:
            break
        page += 1
    shas = shas[:cfg["max_commits"]]
    secrets, skipped = {}, 0  # (pattern, redacted) -> info
    for sha in reversed(shas):  # oldest first, so "first seen" is the introducing commit
        c = _gh(f"/repos/{repo}/commits/{sha}", token) or {}
        for f in c.get("files", []):
            if "patch" not in f:
                skipped += 1
                continue
            lines = added_lines(f["patch"])
            text = "\n".join(t for _, t in lines)
            for m in secrets_scan.scan_text(text):
                key = (m["pattern_name"], m["redacted"])
                info = secrets.setdefault(key, {"severity": m["severity"], "first_commit": sha, "path": f["filename"],
                                                "line": lines[m["line"] - 1][0] if m["line"] <= len(lines) else None,
                                                "date": ((c.get("commit") or {}).get("author") or {}).get("date", ""),
                                                "paths": set()})
                info["paths"].add(f["filename"])
    head_cache, head_checked = {}, 0

    def head_matches(path):
        nonlocal head_checked
        if path not in head_cache:
            if head_checked >= MAX_HEAD_FILES:
                return None
            head_checked += 1
            doc = _gh(f"/repos/{repo}/contents/{urllib.parse.quote(path)}?ref={urllib.parse.quote(branch, safe='')}", token)
            if doc is None or doc.get("encoding") != "base64":
                head_cache[path] = set() if doc is None else None
            else:
                txt = base64.b64decode(doc.get("content", "")).decode("utf-8", errors="replace")
                head_cache[path] = {(m["pattern_name"], m["redacted"]) for m in secrets_scan.scan_text(txt, max_matches=1000)}
        return head_cache[path]

    findings = []
    for (pattern, red), info in secrets.items():
        states = [head_matches(p) for p in sorted(info["paths"])]
        in_head = any(s is not None and (pattern, red) in s for s in states)
        unknown = not in_head and any(s is None for s in states)
        where = f"{info['path']}" + (f":{info['line']}" if info["line"] else "")
        url = f"https://github.com/{repo}/commit/{info['first_commit']}"
        common = (f"{pattern} {red} was added in commit {info['first_commit'][:10]} ({info['date'][:10]}) to {where}"
                  + (f" (also in {len(info['paths']) - 1} other file(s))" if len(info["paths"]) > 1 else ""))
        if in_head:
            findings.append({"title": f"{pattern} committed to {repo} and still in the code ({info['path']})",
                             "category": "secret_git_history_in_head", "severity_hint": _sev(info["severity"]),
                             "affected_asset": f"github:{repo}", "endpoint": url,
                             "deterministic_reasoning": common + ", and is still present on the " + branch + " branch.",
                             "remediation_recommendation": "Rotate the secret first (it must be treated as leaked), then "
                                                           "move it to a secret manager / CI secret and remove it from the code."})
        else:
            findings.append({"title": f"{pattern} still in {repo}'s git history (removed from {info['path']})",
                             "category": "secret_git_history_removed", "severity_hint": _sev(info["severity"]),
                             "affected_asset": f"github:{repo}", "endpoint": url,
                             "deterministic_reasoning": common + (". It is no longer in the current files, but every clone "
                                                                  "and fork still contains that commit." if not unknown else
                                                                  ". Whether it is still in the current files was not checked "
                                                                  "(file limit reached or not a text file)."),
                             "remediation_recommendation": "Rotate the secret — removing it from the code does not "
                                                           "revoke it. Rewriting history (git filter-repo) is optional and "
                                                           "does not reach existing clones or forks."})
    return findings, {"repo": repo, "branch": branch, "commits_scanned": len(shas), "distinct_secrets": len(secrets),
                      "files_without_diff_skipped": skipped, "head_files_checked": head_checked}
