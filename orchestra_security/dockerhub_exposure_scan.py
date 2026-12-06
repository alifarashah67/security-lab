# -*- coding: utf-8 -*-
"""
orchestra_security/dockerhub_exposure_scan.py — v33's live Docker Hub
public image exposure scan: finds repositories in a Docker Hub
namespace (organization or user) that ANYONE on the internet can pull,
and flags the ones that should not be public.

**Relationship to container_registry_scan.py (v25)**: that module pulls
VULNERABILITY findings from AWS ECR / GCP Artifact Analysis and
deliberately leaves Docker Hub out (no free API-accessible vulnerability
data — see its docstring). This module checks a different risk entirely,
EXPOSURE rather than vulnerabilities: a private image accidentally
flipped to public (or pushed to a public repo by mistake) leaks source
code, baked-in config and, far too often, credentials in image layers.

**The anonymous view IS the check — no Docker Hub credential needed or
stored**: the repository list is fetched WITHOUT authentication, which
returns exactly the repositories the public can see and pull. Anything
in that list is public by definition; no token could make that answer
more accurate, so this module asks for none (fewer secrets stored is
strictly better).

**Docker Hub's anonymous limits, verified against the live API on
2026-09-30 (not assumed)**: an anonymous listing
(`GET /v2/namespaces/<ns>/repositories`, `page_size` max 100) can only
see the FIRST 100 repositories of a namespace — any page past offset 100
returns HTTP 403 "pagination offset too large for anonymous requests".
Two things make the check still meaningful for larger namespaces:
(1) the list is requested with `ordering=last_updated`, which returns the
MOST RECENTLY updated repositories first, so the visible window is the
one where an accidental public flip or a fresh mistaken push shows up;
(2) every EXACT (non-pattern) name in `expected_private_repos` is also
looked up directly (`GET /v2/namespaces/<ns>/repositories/<repo>`: 200 =
public, 404 = private or nonexistent), which has no such cap — so the
HIGH "must be private but is public" check is complete for named repos
regardless of namespace size. When the listing is capped, the summary
says so and gives Docker Hub's own total public-repo count. The older
`GET /v2/repositories/<ns>/` endpoint is used as a fallback if the newer
one refuses an anonymous request. Docker Hub answers a NONEXISTENT
namespace with 200 and zero repositories, indistinguishable from one
with no public repos — the summary states that ambiguity rather than
claiming either.

**Settings** (per user, none secret): `namespace`, an
`expected_private_repos` list and an `allowed_public_repos` list (both
accept shell-style patterns, e.g. `internal-*`, matched
case-insensitively against the repo name). Each public repo gets at most
one finding:

- matches `expected_private_repos` → `dockerhub_expected_private_repo_public`
  (HIGH — a repo you told us must be private is public);
- else, not in `allowed_public_repos` and its name contains a
  sensitive-looking token (internal/private/secret/prod/staging/infra/
  backend/admin/…) → `dockerhub_sensitive_named_repo_public` (MEDIUM);
- else, not in `allowed_public_repos` → `dockerhub_unreviewed_public_repo`
  (LOW — public and nobody has confirmed it should be; add it to the
  allowlist once reviewed);
- matches `allowed_public_repos` → no finding.

Each finding carries the repo's public `pull_count` and `last_updated`
so a reviewer can see whether the exposure has actually been used.

**Read-only, by construction**: GET requests to hub.docker.com only;
nothing here can change a repository's visibility.

**What this does NOT do** (honesty, not a roadmap): does not look inside
public images for secrets (layer/secret scanning is a separate, heavier
job — a public-by-mistake finding here is the trigger to do that and to
rotate anything that was baked in); does not cover other public
registries (GHCR, Quay, ECR Public); cannot see private repos at all (by
design — it has no credential), so it cannot warn that an
`expected_private_repos` entry doesn't exist; the sensitive-name and
"unreviewed" checks only cover the 100 most recently updated public repos
(see above) and pattern entries in `expected_private_repos` (e.g.
`internal-*`) likewise only match within that window — exact names are
the reliable form; the sensitive-name check is a keyword heuristic, not
proof; at most `MAX_DIRECT_LOOKUPS` exact names are looked up per run.
"""

import fnmatch
import http.client
import json
import re
import urllib.parse

from . import storage

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "dockerhub_exposure_scan"
_HOST = "hub.docker.com"
_REQUEST_TIMEOUT_S = 20
PAGE_SIZE = 100  # Docker Hub's maximum
MAX_PAGES = 10  # only reachable if Docker Hub ever lifts its anonymous offset cap
MAX_DIRECT_LOOKUPS = 50

_NAMESPACE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,29}$")  # Docker Hub: at most 30 characters
_REPO_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,254}$")
_PATTERN_CHARS = set("*?[")
_SENSITIVE_TOKENS = {"internal", "private", "priv", "secret", "secrets", "confidential", "corp", "infra",
                     "backend", "admin", "prod", "production", "staging", "stage", "deploy", "ops", "vault"}


class DockerHubExposureError(Exception):
    pass


# ── settings (nothing secret) ──────────────────────────────────────────

def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def get_settings(user_id):
    s = _load(user_id)
    return {
        "namespace": s.get("namespace", ""),
        "expected_private_repos": list(s.get("expected_private_repos") or []),
        "allowed_public_repos": list(s.get("allowed_public_repos") or []),
    }


def _clean_patterns(values):
    if isinstance(values, str):
        values = re.split(r"[\s,]+", values)
    out = []
    for v in values or []:
        p = (v or "").strip().lower()
        if p and p not in out:
            out.append(p)
    return out


def set_settings(user_id, namespace=None, expected_private_repos=None, allowed_public_repos=None):
    s = _load(user_id)
    if namespace is not None:
        ns = namespace.strip().lower()
        if ns and not _NAMESPACE_RE.match(ns):
            raise DockerHubExposureError(f"{namespace!r} is not a valid Docker Hub namespace")
        s["namespace"] = ns
    if expected_private_repos is not None:
        s["expected_private_repos"] = _clean_patterns(expected_private_repos)
    if allowed_public_repos is not None:
        s["allowed_public_repos"] = _clean_patterns(allowed_public_repos)
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, s)
    return get_settings(user_id)


# ── HTTP (anonymous, GET only) ──────────────────────────────────────────

def _get(path):
    """Returns (status, parsed_json_or_None)."""
    conn = http.client.HTTPSConnection(_HOST, timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", path, headers={"Accept": "application/json",
                                            "User-Agent": "ai-orchestra-security-lab"})
        resp = conn.getresponse()
        raw = resp.read()
    except (OSError, http.client.HTTPException) as e:
        raise DockerHubExposureError(f"could not reach {_HOST}: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        return resp.status, None
    try:
        return 200, json.loads(raw)
    except json.JSONDecodeError as e:
        raise DockerHubExposureError(f"unexpected non-JSON response from {_HOST}{path}: {e}")


def _next_path(next_url):
    if not next_url:
        return None
    parts = urllib.parse.urlsplit(next_url)
    if parts.scheme != "https" or parts.hostname != _HOST:
        return None  # never follow a pagination link off Docker Hub
    return parts.path + (f"?{parts.query}" if parts.query else "")


def _repo_record(item):
    return {
        "name": item.get("name", ""),
        "pull_count": item.get("pull_count"),
        "last_updated": item.get("last_updated"),
        "description": item.get("description") or "",
    }


def list_public_repositories(namespace):
    """Returns (repos, total_public, truncated): the public repositories an
    anonymous caller can list in `namespace`, most recently updated first,
    as {"name", "pull_count", "last_updated", "description"}; Docker Hub's
    own total public count (or None if it didn't say); and whether the
    list stops short of that total (Docker Hub's anonymous offset cap --
    see the module docstring)."""
    ns = urllib.parse.quote(namespace, safe="")
    query = f"page_size={PAGE_SIZE}&ordering=last_updated"
    first_paths = [f"/v2/namespaces/{ns}/repositories?{query}", f"/v2/repositories/{ns}/?{query}"]
    doc = None
    statuses = []
    for path in first_paths:
        status, doc = _get(path)
        statuses.append(status)
        if status == 200:
            break
        if status not in (401, 403, 404):
            break  # e.g. 400 "invalid namespace" -- the fallback would say the same
    if doc is None:
        raise DockerHubExposureError(
            f"Docker Hub returned HTTP {statuses[-1]} listing namespace {namespace!r} "
            f"(400 usually means an invalid namespace name)"
        )
    total = doc.get("count") if isinstance(doc.get("count"), int) else None

    repos, pages = [], 1
    while True:
        repos.extend(_repo_record(item) for item in doc.get("results") or [] if not item.get("is_private"))
        path = _next_path(doc.get("next"))
        if not path:
            return repos, total, False
        if pages >= MAX_PAGES:
            return repos, total, True
        status, next_doc = _get(path)
        if status in (401, 403):
            return repos, total, True  # the anonymous pagination cap -- a known limit, not a failure
        if status != 200 or next_doc is None:
            raise DockerHubExposureError(f"Docker Hub returned HTTP {status} on page {pages + 1}")
        doc = next_doc
        pages += 1


def lookup_public_repository(namespace, repo):
    """Direct anonymous lookup of one repository. Returns its record if it
    is public, None if Docker Hub says it is not visible (private or
    nonexistent -- anonymously the two are indistinguishable)."""
    path = f"/v2/namespaces/{urllib.parse.quote(namespace, safe='')}/repositories/{urllib.parse.quote(repo, safe='')}"
    status, doc = _get(path)
    if status == 404:
        return None
    if status != 200 or doc is None:
        raise DockerHubExposureError(f"Docker Hub returned HTTP {status} looking up {namespace}/{repo}")
    if doc.get("is_private"):
        return None
    return _repo_record(doc)


# ── classification ──────────────────────────────────────────────────────

def _matches_any(name, patterns):
    return any(fnmatch.fnmatchcase(name.lower(), p) for p in patterns)


def _sensitive_tokens(name):
    return sorted(set(re.split(r"[-_.]+", name.lower())) & _SENSITIVE_TOKENS)


def classify(namespace, repos, expected_private, allowed_public):
    """Pure function -- returns raw-finding dicts for the public repos."""
    findings = []
    for repo in repos:
        name = repo["name"]
        if _matches_any(name, expected_private):
            category, severity = "dockerhub_expected_private_repo_public", "HIGH"
            why = "it matches your expected_private_repos list, yet it is publicly pullable"
        elif _matches_any(name, allowed_public):
            continue
        elif _sensitive_tokens(name):
            category, severity = "dockerhub_sensitive_named_repo_public", "MEDIUM"
            why = (f"its name contains {', '.join(_sensitive_tokens(name))}, which suggests an internal image, "
                   f"and it is not on your allowed_public_repos list")
        else:
            category, severity = "dockerhub_unreviewed_public_repo", "LOW"
            why = "it is not on your allowed_public_repos list (add it there once confirmed intentional)"
        full = f"{namespace}/{name}"
        pulls = repo.get("pull_count")
        findings.append({
            "title": f"Docker Hub repository {full} is public",
            "category": category, "severity_hint": severity,
            "affected_asset": full, "endpoint": f"https://hub.docker.com/r/{full}",
            "deterministic_reasoning": (
                f"Live anonymous Docker Hub listing of namespace '{namespace}' shows {full} as public "
                f"(anyone can `docker pull {full}`); flagged because {why}. Public pull count: "
                f"{pulls if pulls is not None else 'unknown'}; last updated: {repo.get('last_updated') or 'unknown'}."
            ),
            "remediation_recommendation": (
                "If it should not be public: make the repository private in Docker Hub now, then treat "
                "everything baked into its images (config, API keys, credentials) as leaked and rotate it. "
                "If it is meant to be public, add it to allowed_public_repos."
            ),
        })
    return findings


def scan_findings(user_id):
    """Returns (raw_findings, summary)."""
    settings = get_settings(user_id)
    namespace = settings["namespace"]
    if not namespace:
        raise DockerHubExposureError("no Docker Hub namespace configured -- set it first")
    repos, total, truncated = list_public_repositories(namespace)

    # exact (non-pattern) must-be-private names get a direct lookup, which
    # Docker Hub's anonymous 100-repo listing cap does not apply to
    listed = {r["name"].lower() for r in repos}
    exact = [p for p in settings["expected_private_repos"]
             if not (set(p) & _PATTERN_CHARS) and _REPO_RE.match(p) and p not in listed]
    looked_up = exact[:MAX_DIRECT_LOOKUPS]
    for name in looked_up:
        record = lookup_public_repository(namespace, name)
        if record:
            repos.append(record)

    findings = classify(namespace, repos, settings["expected_private_repos"], settings["allowed_public_repos"])
    summary = {
        "namespace": namespace, "public_repositories": len(repos),
        "public_repositories_total": total, "listing_truncated": truncated,
        "directly_checked_private_names": looked_up,
        "direct_lookups_truncated": len(exact) > MAX_DIRECT_LOOKUPS,
        "public_repository_names": [r["name"] for r in repos],
    }
    if truncated:
        summary["note"] = (f"Docker Hub only lets anonymous callers list the {PAGE_SIZE} most recently updated "
                           f"repositories; this namespace has {total} public. Exact names in "
                           f"expected_private_repos were still checked directly.")
    elif total == 0:
        summary["note"] = ("Docker Hub reports no public repositories -- either none are public, or the "
                           "namespace does not exist (anonymously, Docker Hub answers both the same way).")
    return findings, summary
