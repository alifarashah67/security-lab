# -*- coding: utf-8 -*-
"""
orchestra_security/supply_chain_risk.py — v29's software supply chain
risk score: package-name TYPOSQUAT detection against the SAME SBOM
already imported via v14's `adapters/sbom_importer.py`, plus a small
composite score.

**No new credential, no new network call, reuses EXISTING evidence**:
unlike this version's other three live scanners (stale image, Linear/
auto-ticketing, Slack workspace), this module never talks to a network
target or a third-party API at all — it re-reads the SAME raw CycloneDX
SBOM bytes `sbom_importer.py` already stored as Evidence (via
`evidence.store_raw()`, `source_tool="sbom_importer"`) for this
assessment, and re-parses just the `components` array (name/version) --
`sbom_importer.py`'s own parsing only ever looks at the `vulnerabilities`
array, so this is genuinely new information extracted from data
already on disk, not a duplicate scan.

**Why this is NOT a `runner.py` adapter**: it needs no target, no
network call, and no per-user credential lookup — it only needs
`evidence.list_for_assessment()`/`evidence.load_raw()`, both plain
reads keyed by (user_id, assessment_id) already available to any route
handler. Making it an adapter would add ceremony (approval prompts,
rate limits meant for network actions) around what is, in truth, a
pure local computation over already-imported data — same reasoning
`cross_cloud_risk_score`-style aggregation routes in this codebase use
directly from `security_lab.py` without going through runner.py.

**Typosquat detection method — a curated popular-package allowlist,
NOT a live npm/PyPI registry query**: `_POPULAR_PACKAGES` is a SMALL,
HAND-CURATED, INEVITABLY INCOMPLETE list of well-known npm and PyPI
package names. For every component name actually present in the SBOM,
this module computes a Levenshtein edit distance against every name in
that list; a distance of exactly 1 (one character inserted, deleted,
substituted, or one adjacent pair transposed) to a DIFFERENT name is
flagged as a "looks like a typosquat of `<popular-name>`" LEAD --
explicitly NOT confirmed malicious, same "lead requiring human
investigation" framing `email_security_scan.py`'s v28 typosquat
detector already established for domain names. A package whose name
IS on the popular list is obviously never flagged against itself.

**v30: optional LIVE npm/PyPI registry-existence check, opt-in via
`scan_findings(..., live_registry_check=True)`** — for each typosquat
lead, queries the actual public registry (`registry.npmjs.org`/
`pypi.org`, fixed well-known hosts, not a user-supplied target, same
"operator-configured infrastructure" trust reasoning `notifications.py`
and `ticketing.py` already use for why `scope.py`'s SSRF machinery
doesn't apply) to confirm whether that exact name is actually
published. A CONFIRMED-published look-alike is upgraded to HIGH
severity (real, live, exploitable squatting infrastructure, not just a
theoretical one-edit-away name); an unpublished name stays MEDIUM (a
lead someone could still register later, or a private/internal
package name that happens to collide). **Ecosystem is read from the
SBOM component's own `purl` field** (`pkg:npm/...` or `pkg:pypi/...`)
-- a component with no `purl` or an unrecognized ecosystem prefix
CANNOT be live-checked and is honestly left at its original MEDIUM
"lead" severity with a note that the live check was skipped, not
silently guessed at. `live_registry_check=False` (the default)
preserves the original v29 behavior exactly -- no network call, no
behavior change for existing callers/tests.

**What this still does NOT do** (honesty, not a roadmap): does not
compute a dependency-confusion score (an INTERNAL/private package name
shadowed by a same-named PUBLIC registry package -- the inverse
direction of this check, and a materially different attack) or a
maintainer/publish-provenance score (npm provenance attestations, PyPI
trusted publishing) — both are legitimate future supply-chain checks
this module does not attempt.

**The "risk score"**: a simple, transparent, DOCUMENTED-not-hidden
composite: `min(100, len(flagged_components) * 20)` — capped at 100,
20 points per flagged component. Not a general vulnerability/CVSS-based
score (that already exists via `sbom_importer.py`'s own finding
creation from the SBOM's embedded `vulnerabilities` array, and via
`risk_score.py`'s workspace-wide composite) — this score is SPECIFIC
to typosquat-lead density in the most recently imported SBOM.
"""

import http.client
import json

from . import evidence as evidence_mod

_REQUEST_TIMEOUT_S = 8
_MAX_LIVE_CHECKS_PER_SCAN = 25  # generous cap -- avoids an unbounded burst of registry queries

# See module docstring -- a small, hand-curated, inevitably incomplete
# list of well-known npm and PyPI package names, used only as the
# comparison target for typosquat edit-distance matching.
_POPULAR_PACKAGES = {
    "react", "react-dom", "lodash", "express", "axios", "webpack", "babel",
    "eslint", "jest", "typescript", "chalk", "commander", "moment", "vue",
    "angular", "next", "redux", "jquery", "underscore", "async", "request",
    "requests", "numpy", "pandas", "flask", "django", "pytest", "boto3",
    "urllib3", "pyyaml", "click", "jinja2", "cryptography", "setuptools",
    "pip", "wheel", "six", "certifi", "idna", "charset-normalizer",
    "sqlalchemy", "celery", "gunicorn", "pillow", "scipy", "matplotlib",
}

_MAX_COMPONENTS_TO_CHECK = 2000  # generous cap -- avoids unbounded work on a very large SBOM


class SupplyChainRiskError(Exception):
    pass


def _levenshtein(a, b):
    """Damerau-Levenshtein edit distance (optimal string alignment
    variant), pure stdlib -- no third-party dependency for a check this
    small. Counts insertion, deletion, substitution, AND one adjacent
    transposition as a single edit each -- see this module's docstring
    ("...or one adjacent pair transposed"), needed so a name like
    'lodahs' (swap the last two letters of 'lodash') is caught as a
    distance-1 typosquat lead, not distance-2 as plain Levenshtein
    would score it."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    la, lb = len(a), len(b)
    # Full 2D table (not a rolling row) -- the transposition check needs
    # to look back two rows, not just one.
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,       # deletion
                d[i][j - 1] + 1,       # insertion
                d[i - 1][j - 1] + cost,  # substitution
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)  # adjacent transposition
    return d[la][lb]


def _latest_sbom_components(user_id, assessment_id):
    """Finds the most recently imported SBOM Evidence record for this
    assessment (source_tool == "sbom_importer") and re-parses its
    `components` array -- see module docstring for why this re-parses
    rather than reusing sbom_importer.py's own parse (which only looks
    at `vulnerabilities`, never `components`)."""
    candidates = [e for e in evidence_mod.list_for_assessment(user_id, assessment_id)
                  if e.get("source_tool") == "sbom_importer"]
    if not candidates:
        raise SupplyChainRiskError(
            "no SBOM has been imported for this assessment yet -- import one via the SBOM importer first"
        )
    latest = max(candidates, key=lambda e: e.get("created_at", 0))
    _, raw = evidence_mod.load_raw(user_id, latest["id"])
    if raw is None:
        raise SupplyChainRiskError("the imported SBOM's evidence blob could not be read from disk")
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as e:
        raise SupplyChainRiskError(f"could not parse the imported SBOM as JSON: {e}")
    components = []
    for comp in (doc.get("components") or [])[:_MAX_COMPONENTS_TO_CHECK]:
        name = (comp.get("name") or "").strip()
        if name:
            components.append({"name": name, "version": comp.get("version", ""), "purl": comp.get("purl", "")})
    return components


def _purl_ecosystem(purl):
    """Reads the ecosystem out of a CycloneDX `purl` field
    (`pkg:<type>/...`) -- returns "npm", "pypi", or None if the purl is
    missing/unrecognized. See module docstring's v30 honesty note on
    why an unrecognized ecosystem means the live check is SKIPPED, not
    guessed at."""
    if not purl or not purl.startswith("pkg:"):
        return None
    rest = purl[len("pkg:"):]
    ecosystem = rest.split("/", 1)[0].lower()
    return ecosystem if ecosystem in ("npm", "pypi") else None


def _registry_exists(ecosystem, name):
    """Live HTTP HEAD-equivalent check (a GET, since neither registry's
    API guarantees a cheap HEAD) against the actual public registry.
    Returns True/False on a clear answer, or None if the query itself
    failed (network error, unexpected status) -- None is treated by the
    caller as "could not confirm," never as "not published," matching
    this module's honest-uncertainty framing elsewhere."""
    try:
        if ecosystem == "npm":
            conn = http.client.HTTPSConnection("registry.npmjs.org", timeout=_REQUEST_TIMEOUT_S)
            path = f"/{name}"
        elif ecosystem == "pypi":
            conn = http.client.HTTPSConnection("pypi.org", timeout=_REQUEST_TIMEOUT_S)
            path = f"/pypi/{name}/json"
        else:
            return None
        try:
            conn.request("GET", path, headers={"User-Agent": "ai-orchestra-security-lab"})
            resp = conn.getresponse()
            resp.read()  # drain -- this connection is not reused
            status = resp.status
        finally:
            conn.close()
    except OSError:
        return None
    if status == 200:
        return True
    if status == 404:
        return False
    return None  # any other status (rate limited, 5xx, etc.) -- inconclusive, not "not published"


def _typosquat_matches(component_name):
    """Returns the sorted list of popular-package names this component
    name is a distance-1 typosquat candidate of (usually 0 or 1 match,
    a list in case of a genuine ambiguous collision against two
    popular names)."""
    lowered = component_name.lower()
    if lowered in _POPULAR_PACKAGES:
        return []  # exact match to a real popular package -- not a typosquat of itself
    return sorted(p for p in _POPULAR_PACKAGES if _levenshtein(lowered, p) == 1)


def scan_findings(user_id, assessment_id, live_registry_check=False):
    """Returns one finding per (component, matched popular package)
    typosquat lead. `live_registry_check=True` (v30) additionally
    queries the real npm/PyPI registry for each lead -- see module
    docstring's v30 section for the severity-escalation rule and the
    honest ecosystem-detection limitation."""
    components = _latest_sbom_components(user_id, assessment_id)
    findings = []
    live_checks_done = 0
    for comp in components:
        matches = _typosquat_matches(comp["name"])
        for matched in matches:
            asset = f"{comp['name']}@{comp['version']}" if comp["version"] else comp["name"]
            severity = "MEDIUM"
            reasoning = (f"'{comp['name']}' is one character away (Levenshtein distance 1) "
                         f"from the well-known package '{matched}' on this module's curated "
                         f"popular-package list. This is a LEAD, not confirmed malicious -- "
                         f"see this module's honest scope note on what is and is not checked.")
            if live_registry_check:
                ecosystem = _purl_ecosystem(comp.get("purl", ""))
                if ecosystem is None:
                    reasoning += (" Live npm/PyPI registry check was SKIPPED -- this component's "
                                  "SBOM entry has no purl (or an unrecognized ecosystem), so this "
                                  "module could not determine which registry to query.")
                elif live_checks_done >= _MAX_LIVE_CHECKS_PER_SCAN:
                    reasoning += " Live npm/PyPI registry check was SKIPPED -- per-scan check limit reached."
                else:
                    live_checks_done += 1
                    published = _registry_exists(ecosystem, comp["name"])
                    if published is True:
                        severity = "HIGH"
                        reasoning += (f" LIVE CHECK CONFIRMED: '{comp['name']}' IS actually published on "
                                      f"the {ecosystem} registry right now -- this is real, live "
                                      f"squatting infrastructure, not just a theoretical one-edit-away name.")
                    elif published is False:
                        reasoning += (f" Live check confirmed '{comp['name']}' is NOT currently published "
                                      f"on the {ecosystem} registry -- still worth confirming this is an "
                                      f"intentional internal/private dependency name.")
                    else:
                        reasoning += (f" Live {ecosystem} registry check was inconclusive (network error "
                                      f"or unexpected response) -- publication status unknown.")
            findings.append({
                "title": f"Dependency '{comp['name']}' looks like a typosquat of popular package '{matched}'",
                "category": "supply_chain_typosquat_dependency",
                "severity_hint": severity,
                "affected_asset": asset,
                "endpoint": comp["name"],
                "deterministic_reasoning": reasoning,
                "remediation_recommendation": f"Confirm '{comp['name']}' is the intentional dependency and not "
                                              f"a typo or supply-chain attack masquerading as '{matched}'; "
                                              f"consider pinning dependencies by hash/lockfile.",
            })
    return findings


def compute_risk_score(user_id, assessment_id, live_registry_check=False):
    """A transparent, documented composite score -- see module
    docstring's honest framing of what this score is and is not. A
    CONFIRMED-published (HIGH-severity) lead contributes DOUBLE the
    points of an unconfirmed MEDIUM one -- see the per-component
    weighting below -- since live_registry_check turns "theoretical
    one-edit-away name" into "real, currently-registered squatting
    infrastructure," a materially higher-confidence signal."""
    findings = scan_findings(user_id, assessment_id, live_registry_check=live_registry_check)
    by_component = {}
    for f in findings:
        # a component could theoretically match >1 popular name; keep its highest severity
        existing = by_component.get(f["endpoint"])
        if existing is None or (f["severity_hint"] == "HIGH" and existing != "HIGH"):
            by_component[f["endpoint"]] = f["severity_hint"]
    points = sum(40 if sev == "HIGH" else 20 for sev in by_component.values())
    score = min(100, points)
    return {
        "score": score,
        "flagged_component_count": len(by_component),
        "flagged_components": sorted(by_component.keys()),
    }
