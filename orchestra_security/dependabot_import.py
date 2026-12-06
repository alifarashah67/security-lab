# -*- coding: utf-8 -*-
"""
orchestra_security/dependabot_import.py — read-only import of a GitHub
repository's EXISTING Dependabot alerts (v23), via GitHub's REST API
(`GET /repos/{owner}/{repo}/dependabot/alerts`).

Reuses the SAME stored repo+token settings as v21's GitHub Code
Scanning push and v22's remediation PR
(`github_code_scanning.get_repo_and_token()`) — no third GitHub
credential configuration step for a third GitHub-touching feature.

**Read-only, the mirror image of v21's push**: v21 PUSHES this tool's
own findings out to GitHub's Code Scanning tab; this module PULLS
findings GitHub's Dependabot has already computed IN. The two features
share credentials but touch entirely different GitHub API surfaces and
never call each other. This module issues only `GET` requests — no
code path here can modify, dismiss, or resolve a Dependabot alert on
GitHub's side.

**Token permission required**: a fine-grained PAT needs read access to
"Dependabot alerts" for the target repository (classic tokens need the
`security_events` scope, same scope v21's push already documents
needing for write — a token configured for the v21 push already has
enough permission to read alerts too, in the classic-token case;
fine-grained tokens should double check the specific "Dependabot
alerts: read" permission is granted).

**What this does NOT do** (honesty, not a roadmap): does not fetch
GitHub's other alert types (Code Scanning alerts, Secret Scanning
alerts) — those are separate API surfaces with separate response
shapes, out of scope for this version. Does not paginate beyond one
page (`per_page=100`, GitHub's own max) — a repository with more than
100 open Dependabot alerts will only have the first 100 imported;
re-running the import after triaging/dismissing some on GitHub's side
will naturally surface the next batch. Does not independently verify
GitHub's own severity/CVE assignment — this module trusts Dependabot's
own advisory data entirely, same trust posture `container_scan.py`
(v20) already has toward Trivy/Grype's severity judgments.
"""

import http.client
import json

from . import github_code_scanning

_REQUEST_TIMEOUT_S = 20
_PER_PAGE = 100

_SEVERITY_MAP = {"low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}


class DependabotImportError(Exception):
    pass


def fetch_alerts(user_id, state="open"):
    """Returns the raw parsed JSON list from GitHub's API. Raises
    DependabotImportError if no repo/token is configured, the request
    fails to reach GitHub, or GitHub returns anything other than 200."""
    repo, token = github_code_scanning.get_repo_and_token(user_id)
    if not repo:
        raise DependabotImportError("no GitHub repository configured -- set one in settings first")
    if not token:
        raise DependabotImportError("no GitHub token configured -- set one in settings first")

    path = f"/repos/{repo}/dependabot/alerts?state={state}&per_page={_PER_PAGE}"
    conn = http.client.HTTPSConnection("api.github.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request(
            "GET", path,
            headers={
                "User-Agent": "ai-orchestra-security-lab",
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise DependabotImportError(f"could not reach GitHub API: {e}")
    finally:
        conn.close()

    if resp.status != 200:
        raise DependabotImportError(f"GitHub API returned HTTP {resp.status}: {raw[:500]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise DependabotImportError(f"unexpected non-JSON response from GitHub API: {e}")


def parse_alerts(alerts):
    """Pure function: GitHub's raw alert list -> raw-finding dicts (same
    shape/division-of-labor as every other importer in this codebase --
    the caller turns these into real Finding records)."""
    findings = []
    for alert in alerts:
        advisory = alert.get("security_advisory") or {}
        dependency = alert.get("dependency") or {}
        package = dependency.get("package") or {}
        vuln = alert.get("security_vulnerability") or {}

        package_name = package.get("name", "unknown-package")
        ecosystem = package.get("ecosystem", "")
        severity_raw = (vuln.get("severity") or advisory.get("severity") or "").lower()
        severity = _SEVERITY_MAP.get(severity_raw, "MEDIUM")
        cve_id = advisory.get("cve_id")
        ghsa_id = advisory.get("ghsa_id", "")
        summary = advisory.get("summary", "")
        manifest_path = dependency.get("manifest_path", "")
        patched = ((vuln.get("first_patched_version") or {}).get("identifier"))
        alert_number = alert.get("number")
        html_url = alert.get("html_url", "")

        findings.append({
            "title": f"Dependabot alert: {package_name} ({summary or 'vulnerable dependency'})",
            "category": "dependabot_alert",
            "severity_hint": severity,
            "affected_asset": f"{ecosystem}:{package_name}" if ecosystem else package_name,
            "endpoint": manifest_path or package_name,
            "cve_id": cve_id,
            "deterministic_reasoning": (
                f"GitHub Dependabot alert #{alert_number} ({ghsa_id or 'no GHSA ID'}) flags "
                f"{package_name} (found in {manifest_path or 'an unspecified manifest'}) as "
                f"vulnerable: {summary or '(no summary provided)'}."
                + (f" A patched version ({patched}) is available." if patched else
                   " No patched version is currently available according to this alert.")
                + (f" See: {html_url}" if html_url else "")
            ),
            "remediation_recommendation": (
                f"Upgrade {package_name} to {patched} or later." if patched else
                f"No patched version of {package_name} is available yet per this alert -- "
                f"track upstream for a fix, or evaluate removing/replacing the dependency."
            ),
        })
    return findings
