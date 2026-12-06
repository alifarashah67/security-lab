# -*- coding: utf-8 -*-
"""
orchestra_security/ghsa_enrichment.py — GitHub Security Advisory (GHSA)
enrichment (v17).

Mirrors cve_enrichment.py's exact shape and posture on purpose: this is
the same pattern applied to a different identifier scheme. For a
finding that carries a GHSA ID (set explicitly by a human via
set_ghsa_id() -- see that function's docstring; nothing populates this
field automatically), this module fetches the advisory's summary,
GitHub's own severity rating, and (if GitHub has linked one) the CVE ID
associated with the advisory, from GitHub's public Advisory REST API
(api.github.com/advisories/{ghsa_id}).

This closes the gap noted in v14's own documented limitations: GHSA-only
advisories (GitHub frequently publishes an advisory before, or without
ever getting, a CVE assigned) were previously invisible to this
codebase's CVE-only enrichment pipeline.

Same trust-boundary reasoning as cve_enrichment.py: this is a READ-ONLY
GET request to a fixed, well-known, publicly-operated advisory database,
not to the target under assessment, so scope.py's SSRF/target-validation
machinery does not apply here.

Fully on-demand, never automatic: enrichment only happens when
enrich_finding()/enrich_due() is explicitly called by a route -- no
finding is ever enriched as a side effect of being created or imported.

HONEST LIMITATIONS:
- GitHub's public Advisory API serves unauthenticated GET requests
  without a token, but unauthenticated callers get GitHub's (fairly
  low) unauthenticated REST rate limit -- no API token is configured or
  used by this module, so a burst of enrich_due() calls across many
  findings can exhaust that limit; a rate-limited response degrades
  like any other fetch failure (see enrich_finding()'s docstring), it
  does not crash the caller.
- No local mirror/cache database is bundled -- every enrich call is a
  live network round-trip. Results ARE cached on the finding itself
  (`ghsa_enriched_at`), same TTL discipline as CVE enrichment.
- A GHSA ID that GitHub has withdrawn or that never existed results in
  a 404 from the API, which this module raises as EnrichmentError (the
  GHSA lookup is treated as authoritative/required, same posture as
  cve_enrichment.py's NVD lookup -- there is no lower-priority secondary
  source to degrade to here).
"""

import http.client
import json
import re
import time

_REQUEST_TIMEOUT_S = 10
DEFAULT_CACHE_TTL_S = 24 * 60 * 60  # re-fetch at most once/day per finding unless force=True

# GHSA IDs look like GHSA-xxxx-xxxx-xxxx where each x is a lowercase
# letter or digit (GitHub's own documented format).
_GHSA_ID_RE = re.compile(r"^GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}$", re.IGNORECASE)


class EnrichmentError(Exception):
    pass


def is_valid_ghsa_id(ghsa_id):
    return bool(ghsa_id) and bool(_GHSA_ID_RE.match(str(ghsa_id).strip()))


def _ghsa_lookup(ghsa_id):
    """GET https://api.github.com/advisories/{ghsa_id}"""
    conn = http.client.HTTPSConnection("api.github.com", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request(
            "GET", f"/advisories/{ghsa_id}",
            headers={
                "User-Agent": "ai-orchestra-security-lab",
                "Accept": "application/vnd.github+json",
            },
        )
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise EnrichmentError(f"could not reach GitHub Advisory API: {e}")
    finally:
        conn.close()
    if resp.status == 404:
        raise EnrichmentError(f"GitHub has no advisory {ghsa_id}")
    if resp.status != 200:
        raise EnrichmentError(f"GitHub Advisory API returned HTTP {resp.status}: {raw[:300]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise EnrichmentError("GitHub Advisory API returned an unparseable response")
    cve_id = (parsed.get("cve_id") or "").strip().upper()
    return {
        "summary": (parsed.get("summary") or "")[:2000],
        "severity": (parsed.get("severity") or "").upper(),
        "cve_id": cve_id,
    }


def fetch_enrichment(ghsa_id):
    """Raises EnrichmentError if the GHSA ID is malformed or the lookup
    fails -- unlike cve_enrichment.fetch_enrichment(), there is no
    secondary/optional source here to degrade to, so any failure is
    fatal to the whole call (same posture as the NVD half of the CVE
    enrichment call)."""
    if not is_valid_ghsa_id(ghsa_id):
        raise EnrichmentError(f"not a valid GHSA ID: {ghsa_id!r}")
    ghsa_id = str(ghsa_id).strip().upper()
    data = _ghsa_lookup(ghsa_id)
    return {
        "ghsa_id": ghsa_id,
        "ghsa_summary": data["summary"],
        "ghsa_severity": data["severity"],
        "ghsa_cve_id": data["cve_id"],
        "enriched_at": time.time(),
    }


def needs_enrichment(finding, ttl_s=DEFAULT_CACHE_TTL_S, now=None):
    now = now if now is not None else time.time()
    if not finding.get("ghsa_id"):
        return False
    last = finding.get("ghsa_enriched_at") or 0
    return (now - last) >= ttl_s


def enrich_finding(user_id, finding_id, force=False, now=None):
    """Fetches and records fresh GHSA data for one finding. No-op
    (returns the finding unchanged) if the finding already has
    enrichment fresher than DEFAULT_CACHE_TTL_S and force=False. Raises
    EnrichmentError if the finding has no ghsa_id set, or if the live
    lookup fails."""
    from . import findings as findings_mod
    finding = findings_mod.get_finding(user_id, finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    ghsa_id = finding.get("ghsa_id")
    if not ghsa_id:
        raise EnrichmentError("finding has no ghsa_id set -- call set_ghsa_id first")
    if not force and not needs_enrichment(finding, now=now):
        return finding
    enrichment = fetch_enrichment(ghsa_id)
    return findings_mod.record_ghsa_enrichment(user_id, finding_id, enrichment)


def enrich_due(user_id, assessment_id=None, limit=20):
    """Bulk helper: (re-)enriches every finding with a ghsa_id that's
    due for enrichment, capped at `limit` per call -- same per-call cap
    discipline as cve_enrichment.enrich_due(). Best-effort: one
    finding's failure doesn't stop the rest."""
    from . import findings as findings_mod
    items = findings_mod.list_findings(user_id, assessment_id)
    candidates = [f for f in items if f.get("ghsa_id") and needs_enrichment(f)]
    results = []
    for f in candidates[:limit]:
        try:
            updated = enrich_finding(user_id, f["id"], force=True)
            results.append({"finding_id": f["id"], "ok": True, "ghsa_id": updated.get("ghsa_id")})
        except EnrichmentError as e:
            results.append({"finding_id": f["id"], "ok": False, "error": str(e)})
    return results
