# -*- coding: utf-8 -*-
"""
orchestra_security/cicd_audit.py — v35's live CI/CD pipeline secrets &
configuration audit for GitLab CI, CircleCI and Jenkins.

**Relationship to github_actions_scan.py (v30)**: that module covers GitHub
Actions workflow files only. This one covers the three other common CI
systems, through each one's own API, looking for the two things that most
often turn a CI system into a breach: secrets written into pipeline
definitions, and settings that hand secrets or pipeline data to people who
should not have them.

GitLab (token with read_api; Maintainer to read CI/CD variables):
- `.gitlab-ci.yml` on the default branch -> hardcoded secrets
  (`cicd_hardcoded_secret`) and `curl … | sh` style remote scripts
  (`cicd_script_from_internet`).
- CI/CD variables whose NAME looks secret (TOKEN/SECRET/PASSWORD/KEY/…) but
  are not masked (`cicd_unmasked_secret_variable`, HIGH — the value prints in
  job logs) or not protected (`cicd_unprotected_variable`, MEDIUM — any
  branch's pipeline, e.g. a developer's, can read it). **Variable VALUES are
  returned by the API but discarded immediately — never stored, logged or
  put in a finding.** A 403 (not Maintainer) is reported in the summary, not
  as an error.
- public project + public job logs (`cicd_public_job_logs`).

CircleCI (personal API token):
- project settings: building PRs from forks AND passing secrets to those
  builds (`cicd_fork_pr_secrets`, HIGH — anyone can open a PR whose build
  prints your secrets). v2 settings endpoint, falling back to the v1.1 one.
- the latest pipeline's config source -> hardcoded secrets / remote scripts.

Jenkins (user + API token; base URL is whatever the admin configures):
- the root API read WITHOUT credentials: if it answers 200, anonymous users
  can read jobs (`cicd_anonymous_read_access`, HIGH); `useSecurity: false`
  means no authentication at all (`cicd_jenkins_security_disabled`, CRITICAL).
- each top-level job's config.xml (max MAX_JENKINS_JOBS) -> hardcoded
  secrets / remote scripts.

Secret detection reuses secrets_scan.py's patterns and its one-way
`redact()` — a finding never contains a secret, only its shape (first/last 4
characters). Pipeline variable references (`$VAR`, `${{ … }}`, `${VAR}`)
are not reported as secrets.

**Read-only, by construction**: GETs only, on all three providers.

**What this does NOT do** (honesty, not a roadmap): regex detection is a
heuristic (no validity check of a matched key); GitLab `include:`d files,
CircleCI orbs and Jenkins shared libraries / folder jobs / multibranch
sub-jobs are not followed; Jenkins credentials STORED in Jenkins' credential
store are not inspected (they are encrypted; that is the right place for
them); runner/agent configuration is out of scope; at most MAX_PROJECTS
projects per provider.
"""

import base64
import http.client
import json
import re
import ssl
import urllib.parse

from . import secrets_scan, storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "cicd_audit"
_TIMEOUT_S = 20
MAX_PROJECTS = 10
MAX_JENKINS_JOBS = 50
_SECRETISH_NAME = re.compile(r"(TOKEN|SECRET|PASSW|PASSWD|PWD|API_?KEY|PRIVATE|CREDENTIAL|ACCESS_?KEY|AUTH)", re.I)
_REMOTE_SCRIPT = re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b")
_VAR_REFERENCE = re.compile(r"^\$|^\$\{")
PROVIDERS = ("gitlab", "circleci", "jenkins")


class CicdAuditError(Exception):
    pass


# ── settings (secrets never echoed back) ─────────────────────────────────

def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _list(values):
    if isinstance(values, str):
        values = re.split(r"[\s,]+", values)
    out = []
    for v in values or []:
        v = (v or "").strip()
        if v and v not in out:
            out.append(v)
    return out


def get_settings(user_id):
    s = _load(user_id)
    return {
        "gitlab_url": s.get("gitlab_url", "https://gitlab.com"), "gitlab_projects": s.get("gitlab_projects", []),
        "gitlab_token_configured": bool(s.get("gitlab_token")),
        "circleci_projects": s.get("circleci_projects", []), "circleci_token_configured": bool(s.get("circleci_token")),
        "jenkins_url": s.get("jenkins_url", ""), "jenkins_user": s.get("jenkins_user", ""),
        "jenkins_token_configured": bool(s.get("jenkins_token")),
    }


def set_settings(user_id, **kw):
    s = _load(user_id)
    for key in ("gitlab_url", "jenkins_url"):
        if kw.get(key) is not None:
            url = kw[key].strip().rstrip("/")
            if url and urllib.parse.urlsplit(url).scheme not in ("http", "https"):
                raise CicdAuditError(f"{key} must start with http:// or https://")
            s[key] = url
    for key in ("gitlab_projects", "circleci_projects"):
        if kw.get(key) is not None:
            vals = _list(kw[key])
            if len(vals) > MAX_PROJECTS:
                raise CicdAuditError(f"at most {MAX_PROJECTS} projects per provider")
            if key == "circleci_projects":
                for v in vals:
                    if v.count("/") != 2:
                        raise CicdAuditError(f"CircleCI project {v!r} must be a slug like gh/org/repo")
            s[key] = vals
    if kw.get("jenkins_user") is not None:
        s["jenkins_user"] = kw["jenkins_user"].strip()
    for key in ("gitlab_token", "circleci_token", "jenkins_token"):
        if kw.get(key):  # blank = keep current
            s[key] = kw[key].strip()
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, s)
    return get_settings(user_id)


# ── HTTP ─────────────────────────────────────────────────────────────────

def _request(url, headers=None):
    """GET `url`. Returns (status, body_bytes)."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=_TIMEOUT_S,
                                           context=ssl.create_default_context())
    elif parts.scheme == "http":
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=_TIMEOUT_S)
    else:
        raise CicdAuditError(f"unsupported URL {url!r}")
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    try:
        conn.request("GET", path, headers={"User-Agent": "ai-orchestra-security-lab", **(headers or {})})
        resp = conn.getresponse()
        return resp.status, resp.read()
    except (OSError, http.client.HTTPException, ssl.SSLError) as e:
        raise CicdAuditError(f"could not reach {parts.hostname}: {e}")
    finally:
        conn.close()


def _json(status, raw, what):
    if status != 200:
        raise CicdAuditError(f"{what} returned HTTP {status}: {raw[:300]!r}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        raise CicdAuditError(f"{what} returned non-JSON")


# ── content scanning (shared) ─────────────────────────────────────────────

def scan_pipeline_text(text, source_label, asset):
    """Hardcoded secrets (redacted) + curl|sh in one pipeline definition."""
    out = []
    for m in secrets_scan.scan_text(text or ""):
        if _VAR_REFERENCE.match(m["redacted"]):
            continue  # $VAR / ${VAR} / ${{ secrets.X }} -- a reference, not a value
        sev = "HIGH" if m["severity"] == "PROVISIONAL" else m["severity"]
        out.append({
            "title": f"Hardcoded {m['pattern_name']} in {source_label} (line {m['line']})",
            "category": "cicd_hardcoded_secret", "severity_hint": sev,
            "affected_asset": asset, "endpoint": f"{source_label}:{m['line']}",
            "deterministic_reasoning": (
                f"Line {m['line']} of {source_label} contains a value shaped like a {m['pattern_name']} "
                f"({m['redacted']}). Anyone who can read the pipeline definition — and, in many setups, its "
                f"history — has it. Shape match only: verify before acting."),
            "remediation_recommendation": (
                "Rotate the credential now (treat it as leaked, including from history), move it into the CI "
                "system's secret store (masked + protected variable / context / Jenkins credentials) and "
                "reference it by name."),
        })
    for line_no, line in enumerate((text or "").splitlines(), 1):
        if _REMOTE_SCRIPT.search(line):
            out.append({
                "title": f"Pipeline pipes a downloaded script straight into a shell ({source_label}, line {line_no})",
                "category": "cicd_script_from_internet", "severity_hint": "MEDIUM",
                "affected_asset": asset, "endpoint": f"{source_label}:{line_no}",
                "deterministic_reasoning": (
                    f"Line {line_no} downloads a script and executes it in the same step. Whoever controls that "
                    f"URL (or its DNS/CDN) runs code inside your pipeline, next to its secrets."),
                "remediation_recommendation": "Pin the script by checksum, vendor it into the repository, or "
                                              "use a versioned package instead.",
            })
    return out


def _f(category, severity, asset, endpoint, title, reasoning, remediation):
    return {"title": title, "category": category, "severity_hint": severity, "affected_asset": asset,
            "endpoint": endpoint, "deterministic_reasoning": reasoning, "remediation_recommendation": remediation}


# ── GitLab ──────────────────────────────────────────────────────────────

def _gitlab(user_id):
    s = _load(user_id)
    base, token, projects = s.get("gitlab_url", "https://gitlab.com"), s.get("gitlab_token"), s.get("gitlab_projects") or []
    if not token or not projects:
        raise CicdAuditError("GitLab is not configured -- set a token and at least one project path first")
    h = {"PRIVATE-TOKEN": token}
    findings, notes = [], []
    for proj in projects:
        pid = urllib.parse.quote(proj, safe="")
        p = _json(*_request(f"{base}/api/v4/projects/{pid}", h), what=f"GitLab project {proj}")
        branch = p.get("default_branch") or "main"
        st, raw = _request(f"{base}/api/v4/projects/{pid}/repository/files/.gitlab-ci.yml/raw?ref="
                           f"{urllib.parse.quote(branch, safe='')}", h)
        if st == 200:
            findings += scan_pipeline_text(raw.decode("utf-8", "replace"), f"{proj}/.gitlab-ci.yml", proj)
        elif st == 404:
            notes.append(f"{proj}: no .gitlab-ci.yml on {branch}")
        else:
            notes.append(f"{proj}: .gitlab-ci.yml returned HTTP {st}")
        st, raw = _request(f"{base}/api/v4/projects/{pid}/variables?per_page=100", h)
        if st == 200:
            for var in json.loads(raw):
                key = var.get("key", "")
                var.pop("value", None)  # never kept -- not even in memory longer than this line
                if not _SECRETISH_NAME.search(key):
                    continue
                if not var.get("masked"):
                    findings.append(_f("cicd_unmasked_secret_variable", "HIGH", proj, f"{proj}:variables/{key}",
                                       f"GitLab CI/CD variable {key} in {proj} is not masked",
                                       f"{key} looks like a secret but is not masked, so its value is printed in "
                                       f"plain text in any job log that echoes it.",
                                       "Mark the variable as Masked (and Protected)."))
                if not var.get("protected"):
                    findings.append(_f("cicd_unprotected_variable", "MEDIUM", proj, f"{proj}:variables/{key}",
                                       f"GitLab CI/CD variable {key} in {proj} is not protected",
                                       f"{key} looks like a secret but is available to pipelines on every "
                                       f"branch — any developer can push a branch whose pipeline reads it.",
                                       "Mark it Protected so only protected branches/tags receive it."))
        elif st in (401, 403):
            notes.append(f"{proj}: CI/CD variables not readable (HTTP {st}; needs Maintainer role)")
        else:
            notes.append(f"{proj}: variables returned HTTP {st}")
        if p.get("visibility") == "public" and p.get("public_jobs", p.get("public_builds")):
            findings.append(_f("cicd_public_job_logs", "MEDIUM", proj, f"{proj}:settings/ci_cd",
                               f"Job logs of public GitLab project {proj} are visible to everyone",
                               "The project is public and 'Public pipelines' is on: anyone on the internet can "
                               "read every job log, including anything a job prints.",
                               "Turn off Settings > CI/CD > General pipelines > Public pipelines."))
    return findings, {"provider": "gitlab", "projects": projects, "notes": notes}


# ── CircleCI ────────────────────────────────────────────────────────────

def _circleci(user_id):
    s = _load(user_id)
    token, projects = s.get("circleci_token"), s.get("circleci_projects") or []
    if not token or not projects:
        raise CicdAuditError("CircleCI is not configured -- set a token and at least one project slug first")
    h = {"Circle-Token": token, "Accept": "application/json"}
    findings, notes = [], []
    for slug in projects:
        st, raw = _request(f"https://circleci.com/api/v2/project/{slug}/settings", h)
        adv = None
        if st == 200:
            adv = (json.loads(raw).get("advanced") or {})
            build_forks, fork_secrets = adv.get("build_fork_prs"), adv.get("forks_receive_secret_env_vars")
        else:
            vcs, org, repo = slug.split("/")
            v11 = {"gh": "github", "bb": "bitbucket"}.get(vcs, vcs)  # v1.1 spells the VCS out in full
            st1, raw1 = _request(f"https://circleci.com/api/v1.1/project/{v11}/{org}/{repo}/settings", h)
            if st1 == 200:
                ff = json.loads(raw1).get("feature_flags") or {}
                build_forks, fork_secrets = ff.get("build-fork-prs"), ff.get("forks-receive-secret-env-vars")
                adv = ff
            else:
                notes.append(f"{slug}: project settings not readable (v2 HTTP {st}, v1.1 HTTP {st1})")
        if adv is not None and build_forks and fork_secrets:
            findings.append(_f("cicd_fork_pr_secrets", "HIGH", slug, f"{slug}:settings/advanced",
                               f"CircleCI project {slug} passes secrets to builds of forked pull requests",
                               "'Build forked pull requests' and 'Pass secrets to builds from forked pull "
                               "requests' are both on: anyone can open a PR whose build prints or exfiltrates "
                               "every environment variable and context secret.",
                               "Turn off 'Pass secrets to builds from forked pull requests'."))
        st, raw = _request(f"https://circleci.com/api/v2/project/{slug}/pipeline", h)
        items = (json.loads(raw).get("items") or []) if st == 200 else []
        if not items:
            notes.append(f"{slug}: no pipeline found to read its config (HTTP {st})")
            continue
        st, raw = _request(f"https://circleci.com/api/v2/pipeline/{items[0]['id']}/config", h)
        if st == 200:
            findings += scan_pipeline_text(json.loads(raw).get("source", ""), f"{slug}/.circleci/config.yml", slug)
        else:
            notes.append(f"{slug}: latest pipeline config returned HTTP {st}")
    return findings, {"provider": "circleci", "projects": projects, "notes": notes}


# ── Jenkins ─────────────────────────────────────────────────────────────

def _jenkins(user_id):
    s = _load(user_id)
    base, user, token = s.get("jenkins_url"), s.get("jenkins_user"), s.get("jenkins_token")
    if not base:
        raise CicdAuditError("Jenkins is not configured -- set its URL first")
    findings, notes = [], []
    st, raw = _request(f"{base}/api/json?tree=useSecurity,jobs[name]")  # deliberately WITHOUT credentials
    if st == 200:
        doc = json.loads(raw)
        if doc.get("useSecurity") is False:
            findings.append(_f("cicd_jenkins_security_disabled", "CRITICAL", base, base,
                               f"Jenkins at {base} has security disabled",
                               "The API reports useSecurity=false: no login is required for anything, "
                               "including running jobs and the script console (code execution on the controller).",
                               "Enable security (Manage Jenkins > Security) with a real security realm."))
        else:
            findings.append(_f("cicd_anonymous_read_access", "HIGH", base, base,
                               f"Anonymous users can read Jenkins at {base}",
                               f"An unauthenticated request to {base}/api/json was answered (HTTP 200, "
                               f"{len(doc.get('jobs') or [])} job(s) listed): job names, configs and build logs "
                               f"are readable without logging in.",
                               "Remove Overall/Read and Job/Read from the Anonymous user (matrix or role-based "
                               "authorization)."))
    else:
        notes.append(f"anonymous access refused (HTTP {st}) -- good")
    if not (user and token):
        notes.append("no Jenkins user/API token set -- job configs not scanned")
        return findings, {"provider": "jenkins", "notes": notes}
    h = {"Authorization": "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()}
    jobs = _json(*_request(f"{base}/api/json?tree=jobs[name,url]", h), what="Jenkins job list").get("jobs") or []
    for job in jobs[:MAX_JENKINS_JOBS]:
        url = job.get("url") or f"{base}/job/{urllib.parse.quote(job.get('name', ''))}/"
        # never follow a job URL to another host
        if urllib.parse.urlsplit(url).hostname != urllib.parse.urlsplit(base).hostname:
            notes.append(f"skipped job {job.get('name')}: URL points to another host")
            continue
        st, raw = _request(url.rstrip("/") + "/config.xml", h)
        if st == 200:
            findings += scan_pipeline_text(raw.decode("utf-8", "replace"), f"jenkins:{job.get('name')}/config.xml",
                                           f"{base}/job/{job.get('name')}")
        else:
            notes.append(f"{job.get('name')}: config.xml returned HTTP {st}")
    if len(jobs) > MAX_JENKINS_JOBS:
        notes.append(f"only the first {MAX_JENKINS_JOBS} of {len(jobs)} jobs were scanned")
    return findings, {"provider": "jenkins", "jobs": len(jobs), "notes": notes}


_RUN = {"gitlab": _gitlab, "circleci": _circleci, "jenkins": _jenkins}


def scan_findings(user_id, provider):
    """Returns (raw_findings, summary)."""
    if provider not in _RUN:
        raise CicdAuditError(f"unknown provider {provider!r} -- only 'gitlab', 'circleci' or 'jenkins'")
    return _RUN[provider](user_id)
