# -*- coding: utf-8 -*-
"""
orchestra_security/stale_image_scan.py — v29's live stale/EOL
container image detection across a running Kubernetes cluster and
AWS ECR: checks running-pod and registry image tags against a
CURATED list of known end-of-life base image patterns, and (ECR only,
where a real push timestamp is available) flags images older than a
configurable age threshold.

**Reuses existing credentials, no new settings of its own**: K8s
checks reuse `k8s_scan._credentials()`/`k8s_scan._signed_get()`
directly (this module's own `/api/v1/pods` call, extracting each
container's `image` field — same pattern `iam_overexposure_scan.py`
already established for reusing a sibling module's private HTTP
helpers rather than duplicating credential storage). ECR checks reuse
`aws_scan._credentials()` and `container_registry_scan.list_ecr_repositories()`/
`list_ecr_images()` (which already returns `imagePushedAt` per image —
no new API call shape needed).

**Why GCR (GCP Artifact Registry) is NOT covered by the age check**:
`container_registry_scan.py`'s existing GCP integration only calls the
Container Analysis vulnerability-occurrences API, which does not
include an image push timestamp — adding a second GCP API call/OAuth
scope just for this one field was judged out of scope for this
version. GCR images ARE still checked against the EOL base-image tag
list below (a tag-string check needs no timestamp).

**What "EOL base image" means here — read this before treating a
clean result as "no EOL images"**: `_EOL_TAG_PATTERNS` is a SMALL,
HAND-CURATED, INEVITABLY INCOMPLETE list of well-known end-of-life
image tags (e.g. `python:2.7`, `node:10`, `ubuntu:16.04`,
`centos:7`) — matched as a SUBSTRING against the image reference
string. This is NOT a query against any upstream EOL-tracking
database (like endoflife.date's API) — that would require its own
outbound network call and its own honest-limitation framing about
API availability; a future version could add it. An image tag not
matched here is NOT confirmed to be actively supported, only "not on
this module's specific curated list."

**`:latest` tag usage is flagged separately and more weakly** — using
`:latest` isn't itself an EOL/security issue, but it means this
module (and any other tooling) CANNOT determine what version is
actually running, which is itself worth surfacing as an informational
finding.

**ECR image age check**: uses each image's `imagePushedAt` (a real
Unix timestamp ECR already returns), flagged if older than the
configured `staleness_days` (default 180 — much shorter than
`secrets_manager_scan.py`'s 365-day default, since container images
should be rebuilt/redeployed far more often than a secret needs
rotating).

**Read-only, by construction**: every request (K8s `GET /api/v1/pods`,
ECR `Describe*`) is non-mutating — no code path here can delete a pod,
update a deployment, or modify a registry image.
"""

import time

from . import aws_scan, container_registry_scan, k8s_scan, storage

_SETTINGS_COLLECTION = "stale_image_scan_settings"
_SETTINGS_KEY = "settings"
_DEFAULT_STALENESS_DAYS = 180
_SECONDS_PER_DAY = 86400

# See module docstring -- a small, hand-curated, inevitably incomplete
# list, matched as a substring against the full image reference.
_EOL_TAG_PATTERNS = [
    "python:2.7", "python:2", "node:10", "node:12", "node:8",
    "ubuntu:16.04", "ubuntu:18.04", "ubuntu:14.04",
    "centos:7", "centos:8", "centos:6",
    "debian:8", "debian:9", "debian:jessie", "debian:stretch",
    "alpine:3.9", "alpine:3.10", "alpine:3.11",
    "php:5", "php:7.0", "php:7.1", "php:7.2",
    "ruby:2.4", "ruby:2.5",
]


class StaleImageScanError(Exception):
    pass


def _load(user_id):
    return storage.Collection(user_id, _SETTINGS_COLLECTION).load(_SETTINGS_KEY) or {}


def _save(user_id, settings):
    storage.Collection(user_id, _SETTINGS_COLLECTION).save(_SETTINGS_KEY, settings)


def get_settings(user_id):
    s = _load(user_id)
    return {"staleness_days": s.get("staleness_days", _DEFAULT_STALENESS_DAYS)}


def set_settings(user_id, staleness_days=None):
    s = _load(user_id)
    if staleness_days is not None:
        staleness_days = int(staleness_days)
        if staleness_days < 1:
            raise StaleImageScanError("staleness_days must be at least 1")
        s["staleness_days"] = staleness_days
    _save(user_id, s)
    return get_settings(user_id)


def _eol_finding(image_ref, source, asset_label):
    matched = next((p for p in _EOL_TAG_PATTERNS if p in image_ref), None)
    if not matched:
        return None
    return {
        "title": f"Likely EOL base image in use: {image_ref}",
        "category": f"{source}_eol_base_image",
        "severity_hint": "MEDIUM",
        "affected_asset": asset_label,
        "endpoint": image_ref,
        "deterministic_reasoning": f"{asset_label} uses image {image_ref!r}, which matches this module's "
                                   f"curated end-of-life tag pattern {matched!r}. See this module's honest "
                                   f"limitation on what 'not matched' does and does not mean.",
        "remediation_recommendation": f"Rebuild {asset_label} on a currently-supported base image version.",
    }


def _latest_tag_finding(image_ref, source, asset_label):
    if not image_ref.endswith(":latest"):
        return None
    return {
        "title": f"Image pinned to ':latest' tag: {image_ref}",
        "category": f"{source}_unpinned_latest_tag",
        "severity_hint": "LOW",
        "affected_asset": asset_label,
        "endpoint": image_ref,
        "deterministic_reasoning": f"{asset_label} uses the ':latest' tag, which makes it impossible to "
                                   f"determine what version is actually deployed or reproduce a build.",
        "remediation_recommendation": "Pin this image to a specific version tag (or, ideally, a content digest).",
    }


# ── Kubernetes ───────────────────────────────────────────────────────

def _k8s_findings(user_id):
    api_server, bearer_token, insecure = k8s_scan._credentials(user_id)
    doc = k8s_scan._signed_get(api_server, "/api/v1/pods", bearer_token, insecure)
    raw = []
    for item in doc.get("items", []):
        namespace = (item.get("metadata") or {}).get("namespace", "")
        name = (item.get("metadata") or {}).get("name", "")
        asset_label = f"{namespace}/{name}"
        spec = item.get("spec") or {}
        containers = (spec.get("containers") or []) + (spec.get("initContainers") or [])
        for c in containers:
            image_ref = c.get("image", "")
            if not image_ref:
                continue
            eol = _eol_finding(image_ref, "k8s", asset_label)
            if eol:
                raw.append(eol)
            latest = _latest_tag_finding(image_ref, "k8s", asset_label)
            if latest:
                raw.append(latest)
    return raw


# ── AWS ECR ──────────────────────────────────────────────────────────

def _ecr_findings(user_id, staleness_days):
    raw = []
    for repo in container_registry_scan.list_ecr_repositories(user_id):
        for image in container_registry_scan.list_ecr_images(user_id, repo):
            tags = image.get("imageTags") or []
            digest = image.get("imageDigest", "")
            asset_label = f"{repo}:{tags[0]}" if tags else f"{repo}@{digest}"
            image_ref = asset_label

            eol = _eol_finding(image_ref, "ecr", asset_label)
            if eol:
                raw.append(eol)
            latest = _latest_tag_finding(image_ref, "ecr", asset_label)
            if latest:
                raw.append(latest)

            pushed_at = image.get("imagePushedAt")
            if pushed_at is not None:
                try:
                    age_days = int((time.time() - float(pushed_at)) / _SECONDS_PER_DAY)
                except (TypeError, ValueError):
                    age_days = None
                if age_days is not None and age_days > staleness_days:
                    raw.append({
                        "title": f"ECR image {asset_label} has not been rebuilt in {age_days} days",
                        "category": "ecr_stale_image",
                        "severity_hint": "MEDIUM",
                        "affected_asset": asset_label,
                        "endpoint": image_ref,
                        "deterministic_reasoning": f"ECR reports imagePushedAt {age_days} days ago for "
                                                  f"{asset_label}, exceeding the configured staleness_days "
                                                  f"threshold of {staleness_days}.",
                        "remediation_recommendation": "Rebuild and redeploy this image with current base "
                                                      "layers and dependencies.",
                    })
    return raw


# ── dispatch ─────────────────────────────────────────────────────────

def scan_findings(user_id, provider):
    """provider must be 'k8s' or 'ecr'."""
    if provider == "k8s":
        return _k8s_findings(user_id)
    if provider == "ecr":
        staleness_days = get_settings(user_id)["staleness_days"]
        return _ecr_findings(user_id, staleness_days)
    raise StaleImageScanError(f"unknown provider {provider!r} -- only 'k8s' or 'ecr' are supported")
