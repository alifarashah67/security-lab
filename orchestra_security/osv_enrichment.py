# -*- coding: utf-8 -*-
"""
orchestra_security/osv_enrichment.py — OSV.dev vulnerability database
enrichment (v18).

Mirrors cve_enrichment.py/ghsa_enrichment.py's exact shape and posture
on purpose. For a finding that carries an OSV ID (set explicitly by a
human via new findings.set_osv_id()), this module fetches the
vulnerability's summary, any published severity/CVSS data, and its
known aliases (other identifiers for the SAME vulnerability -- OSV
records commonly alias a CVE ID, a GHSA ID, and an ecosystem-specific ID
like PYSEC-/GO-/RUSTSEC- all together) from OSV.dev's public API
(api.osv.dev/v1/vulns/{id}).

WHY THIS IS USEFUL ON TOP OF v13's CVE enrichment and v17's GHSA
enrichment: OSV.dev is an aggregator across many ecosystem-specific
vulnerability databases (PyPI's PYSEC, Go's GO-, Rust's RUSTSEC, npm
advisories, and more) that often has NO CVE assigned at all --
`sbom_importer.py`'s own module docstring already notes "not every SBOM
vulnerability ID is a CVE (some are GHSA/OSV-only advisories)". This
closes that gap the same way v17's GHSA enrichment closed the
GHSA-only gap: a finding created from an SBOM import whose embedded
vulnerability ID is an OSV-native ID (or a PYSEC-/GO-/RUSTSEC- ID) can
now be enriched directly by that same ID, with no CVE/GHSA translation
required.

Deliberately independent of both `cve_id` and `ghsa_id` at the
data-model level -- three separate exclusive-owner functions
(`set_cve_id()`, `set_ghsa_id()`, `set_osv_id()`) write three separate
field groups, so a finding can carry any combination of the three, or
none.

Same trust-boundary reasoning as cve_enrichment.py/ghsa_enrichment.py:
this is a READ-ONLY GET request to a fixed, well-known, publicly-
operated aggregator, not to the target under assessment, so
scope.py's SSRF/target-validation machinery does not apply here.

Fully on-demand, never automatic: enrichment only happens when
enrich_finding()/enrich_due() is explicitly called by a route -- no
finding is ever enriched as a side effect of being created or imported.

HONEST LIMITATIONS:
- OSV ID syntax varies by source database (`GHSA-xxxx-xxxx-xxxx`,
  `PYSEC-2023-123`, `GO-2023-1234`, `RUSTSEC-2023-0001`,
  `OSV-2023-1234`, and others) -- there is no single strict format to
  validate against the way there is for a CVE ID. `is_valid_osv_id()`
  is deliberately permissive (non-empty, contains a hyphen, only
  letters/digits/hyphens/periods, reasonable length) rather than a
  precise per-source grammar; a malformed-looking-but-technically-legal
  string will only be caught by OSV.dev itself returning 404.
- OSV.dev's `severity` field is a list of scoring-system entries (most
  commonly a raw CVSS vector string, e.g. `CVSS:3.1/AV:N/AC:L/...`),
  NOT a single normalized CRITICAL/HIGH/MEDIUM/LOW label the way
  GitHub's Advisory API provides. This module stores the raw vector
  string(s) as-is in `osv_severity` rather than attempting to compute a
  numeric score from the vector -- that would duplicate `risk.py`'s
  existing (and already-labeled "simplified, not certified") CVSS
  approximation logic for a field this module has no business owning.
  A record with no `severity` entries at all (common for many
  ecosystem-specific advisories) leaves `osv_severity` empty, which is
  a normal outcome, not an error.
- Like GHSA enrichment (and unlike CVE enrichment's EPSS/KEV), there is
  no secondary/optional source to degrade to here -- any lookup failure
  fails the whole `enrich_finding()` call.
- No local mirror/cache database is bundled -- every enrich call is a
  live network round-trip. Results ARE cached on the finding itself
  (`osv_enriched_at`), same TTL discipline as CVE/GHSA enrichment.
"""

import http.client
import json
import re
import time

_REQUEST_TIMEOUT_S = 10
DEFAULT_CACHE_TTL_S = 24 * 60 * 60  # re-fetch at most once/day per finding unless force=True

# Deliberately permissive -- see module docstring's honest limitation
# about OSV ID syntax varying by source database.
_OSV_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{4,63}$")


class EnrichmentError(Exception):
    pass


def is_valid_osv_id(osv_id):
    return bool(osv_id) and "-" in osv_id and bool(_OSV_ID_RE.match(str(osv_id).strip()))


def _osv_lookup(osv_id):
    """GET https://api.osv.dev/v1/vulns/{osv_id}"""
    conn = http.client.HTTPSConnection("api.osv.dev", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", f"/v1/vulns/{osv_id}", headers={"User-Agent": "ai-orchestra-security-lab"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise EnrichmentError(f"could not reach OSV.dev: {e}")
    finally:
        conn.close()
    if resp.status == 404:
        raise EnrichmentError(f"OSV.dev has no record for {osv_id}")
    if resp.status != 200:
        raise EnrichmentError(f"OSV.dev API returned HTTP {resp.status}: {raw[:300]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise EnrichmentError("OSV.dev API returned an unparseable response")
    severity_entries = parsed.get("severity") or []
    severity = "; ".join(
        f"{s.get('type', '?')}: {s.get('score', '')}" for s in severity_entries if s.get("score")
    )
    aliases = sorted(set(parsed.get("aliases") or []))
    return {
        "summary": (parsed.get("summary") or parsed.get("details") or "")[:2000],
        "severity": severity,
        "aliases": aliases,
    }


def fetch_enrichment(osv_id):
    """Raises EnrichmentError if the OSV ID is malformed or the lookup
    fails -- same "no secondary source, any failure is fatal" posture
    as ghsa_enrichment.fetch_enrichment()."""
    if not is_valid_osv_id(osv_id):
        raise EnrichmentError(f"not a valid OSV ID: {osv_id!r}")
    osv_id = str(osv_id).strip()
    data = _osv_lookup(osv_id)
    return {
        "osv_id": osv_id,
        "osv_summary": data["summary"],
        "osv_severity": data["severity"],
        "osv_aliases": data["aliases"],
        "enriched_at": time.time(),
    }


def needs_enrichment(finding, ttl_s=DEFAULT_CACHE_TTL_S, now=None):
    now = now if now is not None else time.time()
    if not finding.get("osv_id"):
        return False
    last = finding.get("osv_enriched_at") or 0
    return (now - last) >= ttl_s


def enrich_finding(user_id, finding_id, force=False, now=None):
    """Fetches and records fresh OSV data for one finding. No-op
    (returns the finding unchanged) if the finding already has
    enrichment fresher than DEFAULT_CACHE_TTL_S and force=False. Raises
    EnrichmentError if the finding has no osv_id set, or if the live
    lookup fails."""
    from . import findings as findings_mod
    finding = findings_mod.get_finding(user_id, finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    osv_id = finding.get("osv_id")
    if not osv_id:
        raise EnrichmentError("finding has no osv_id set -- call set_osv_id first")
    if not force and not needs_enrichment(finding, now=now):
        return finding
    enrichment = fetch_enrichment(osv_id)
    return findings_mod.record_osv_enrichment(user_id, finding_id, enrichment)


def enrich_due(user_id, assessment_id=None, limit=20):
    """Bulk helper: (re-)enriches every finding with an osv_id that's
    due for enrichment, capped at `limit` per call -- same per-call cap
    discipline as cve_enrichment.enrich_due()/ghsa_enrichment.enrich_due()."""
    from . import findings as findings_mod
    items = findings_mod.list_findings(user_id, assessment_id)
    candidates = [f for f in items if f.get("osv_id") and needs_enrichment(f)]
    results = []
    for f in candidates[:limit]:
        try:
            updated = enrich_finding(user_id, f["id"], force=True)
            results.append({"finding_id": f["id"], "ok": True, "osv_id": updated.get("osv_id")})
        except EnrichmentError as e:
            results.append({"finding_id": f["id"], "ok": False, "error": str(e)})
    return results
