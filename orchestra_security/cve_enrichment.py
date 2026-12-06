# -*- coding: utf-8 -*-
"""
orchestra_security/cve_enrichment.py — CVE enrichment via NVD + EPSS (v13).

For a finding that carries a CVE ID (set explicitly by a human via
findings.set_cve_id() -- see that function's docstring; none of the
existing importers/adapters populate this field automatically today,
since not every finding has a CVE at all), this module fetches:

- from the NVD REST API (services.nvd.nist.gov): the CVE's own base
  CVSS score (v3.1 preferred, then v3.0, then v2) and a short English
  description.
- from FIRST.org's EPSS API (api.first.org): the Exploit Prediction
  Scoring System score (0..1 estimated probability of exploitation in
  the wild in the next 30 days) and its percentile rank among all
  scored CVEs.
- (v16) from CISA's Known Exploited Vulnerabilities (KEV) catalog
  (www.cisa.gov): whether this CVE is CURRENTLY listed as actively
  exploited in the wild, and the date CISA added it. This is arguably
  the single highest-signal urgency flag this codebase can surface for
  a CVE-tagged finding -- a KEV listing means a real attacker campaign
  is known to be using this exact vulnerability RIGHT NOW, independent
  of its CVSS severity score (a MEDIUM-severity CVE that's actively
  exploited is often a more urgent fix than a CRITICAL one that isn't).

All three are READ-ONLY GET requests to public, unauthenticated,
well-known vulnerability-intelligence services -- NOT requests to the
target under assessment. Same posture as notifications.py's outbound
webhook: this is a request FROM the server TO fixed, operator-trusted
third-party infrastructure, not to a user-supplied target, so
scope.py's SSRF/target-validation machinery deliberately does not
apply here (see notifications.py's own module docstring for the
identical reasoning applied to webhook URLs).

Fully on-demand, never automatic: enrichment only happens when
enrich_finding()/enrich_due() is explicitly called by a route (the
dashboard's "Enrich" button, or an external cron/Cowork scheduled task
hitting POST /security/api/assessments/<id>/cve/enrich-due) -- no
finding is ever enriched as a side effect of being created or
imported.

HONEST LIMITATIONS:
- No local NVD/EPSS mirror or cache database is bundled -- every
  enrich call is a live network round-trip to two external,
  third-party-operated services, either of which can be unreachable,
  rate-limited (NVD's public API applies fairly aggressive rate limits
  to unauthenticated callers), or return stale/incomplete data outside
  this project's control.
- Results ARE cached on the finding itself (`cve_enriched_at`) so a
  finding is not re-fetched on every single page view -- see
  needs_enrichment()'s ttl parameter. `force=True` bypasses the cache
  for an explicit manual re-check.
- The NVD lookup is treated as authoritative/required (a failure there
  raises); an EPSS failure or an EPSS record simply not existing for
  that CVE degrades to a zero score rather than failing the whole
  enrichment, since EPSS coverage is not universal and a CVE with no
  EPSS record yet is a normal, non-exceptional outcome, not an error.
- (v16) The KEV check ALSO degrades gracefully -- a catalog-fetch
  failure (network error, non-200, unparseable JSON) results in
  `cve_kev=False` rather than failing the whole enrichment, same
  reasoning as EPSS: KEV status is valuable but not essential, and a
  vulnerability-intel outage should never block CVSS/EPSS enrichment
  from completing. CISA's KEV catalog has no per-CVE query endpoint --
  it is one bulk JSON file covering every listed CVE, so this module
  fetches and caches the WHOLE catalog in memory (default 12-hour TTL,
  process-lifetime only, never persisted to disk) rather than
  re-downloading it on every single enrich call.
"""

import http.client
import json
import re
import time
import urllib.parse

_REQUEST_TIMEOUT_S = 10
DEFAULT_CACHE_TTL_S = 24 * 60 * 60  # re-fetch at most once/day per finding unless force=True

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


class EnrichmentError(Exception):
    pass


def is_valid_cve_id(cve_id):
    return bool(cve_id) and bool(_CVE_ID_RE.match(str(cve_id).strip()))


def _nvd_lookup(cve_id):
    """GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-xxxx-xxxx"""
    conn = http.client.HTTPSConnection("services.nvd.nist.gov", timeout=_REQUEST_TIMEOUT_S)
    try:
        path = "/rest/json/cves/2.0?" + urllib.parse.urlencode({"cveId": cve_id})
        conn.request("GET", path, headers={"User-Agent": "ai-orchestra-security-lab"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise EnrichmentError(f"could not reach NVD: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise EnrichmentError(f"NVD API returned HTTP {resp.status}: {raw[:300]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise EnrichmentError("NVD API returned an unparseable response")
    vulns = parsed.get("vulnerabilities") or []
    if not vulns:
        raise EnrichmentError(f"NVD has no record for {cve_id}")
    cve = vulns[0].get("cve") or {}
    descriptions = cve.get("descriptions") or []
    description = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
    metrics = cve.get("metrics") or {}
    cvss_score, cvss_version, cvss_severity = None, "", ""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0].get("cvssData") or {}
            cvss_score = data.get("baseScore")
            cvss_version = data.get("version", "")
            cvss_severity = entries[0].get("baseSeverity", data.get("baseSeverity", ""))
            break
    return {
        "description": description[:2000],
        "cvss_score": cvss_score,
        "cvss_version": cvss_version,
        "cvss_severity": cvss_severity,
    }


def _epss_lookup(cve_id):
    """GET https://api.first.org/data/v1/epss?cve=CVE-xxxx-xxxx. A CVE
    with no EPSS record returns zeros, not an error -- see module
    docstring."""
    conn = http.client.HTTPSConnection("api.first.org", timeout=_REQUEST_TIMEOUT_S)
    try:
        path = "/data/v1/epss?" + urllib.parse.urlencode({"cve": cve_id})
        conn.request("GET", path, headers={"User-Agent": "ai-orchestra-security-lab"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise EnrichmentError(f"could not reach EPSS: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise EnrichmentError(f"EPSS API returned HTTP {resp.status}: {raw[:300]!r}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise EnrichmentError("EPSS API returned an unparseable response")
    data = parsed.get("data") or []
    if not data:
        return {"epss_score": 0.0, "epss_percentile": 0.0}
    row = data[0]
    try:
        return {"epss_score": float(row.get("epss", 0.0)), "epss_percentile": float(row.get("percentile", 0.0))}
    except (TypeError, ValueError):
        return {"epss_score": 0.0, "epss_percentile": 0.0}


_KEV_CATALOG_URL_PATH = "/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_KEV_CATALOG_TTL_S = 12 * 60 * 60  # in-memory, process-lifetime only -- never persisted to disk
_kev_cache = {"data": None, "fetched_at": 0.0}


def _fetch_kev_catalog(force=False, now=None):
    """Returns a dict of {CVE_ID: dateAdded} covering CISA's entire
    published KEV catalog. Cached in-memory for _KEV_CATALOG_TTL_S so
    repeated enrich calls across many findings don't each re-download
    the whole (multi-hundred-KB) catalog file. Raises EnrichmentError
    on any fetch/parse failure -- callers (check_kev()) are responsible
    for degrading gracefully, this function itself stays strict so a
    genuine failure is never silently confused with "not in the
    catalog"."""
    now = now if now is not None else time.time()
    if not force and _kev_cache["data"] is not None and (now - _kev_cache["fetched_at"]) < _KEV_CATALOG_TTL_S:
        return _kev_cache["data"]
    conn = http.client.HTTPSConnection("www.cisa.gov", timeout=_REQUEST_TIMEOUT_S)
    try:
        conn.request("GET", _KEV_CATALOG_URL_PATH, headers={"User-Agent": "ai-orchestra-security-lab"})
        resp = conn.getresponse()
        raw = resp.read()
    except OSError as e:
        raise EnrichmentError(f"could not reach CISA KEV catalog: {e}")
    finally:
        conn.close()
    if resp.status != 200:
        raise EnrichmentError(f"CISA KEV catalog returned HTTP {resp.status}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        raise EnrichmentError("CISA KEV catalog returned an unparseable response")
    catalog = {}
    for vuln in parsed.get("vulnerabilities") or []:
        cve_id = (vuln.get("cveID") or "").strip().upper()
        if cve_id:
            catalog[cve_id] = vuln.get("dateAdded", "")
    _kev_cache["data"] = catalog
    _kev_cache["fetched_at"] = now
    return catalog


def check_kev(cve_id, now=None):
    """(v16) Returns (is_kev: bool, date_added: str). Degrades to
    (False, "") on ANY catalog-fetch failure -- see module docstring's
    honest limitation about why KEV status is treated as valuable-but-
    not-essential, same posture as this module's existing EPSS
    degradation."""
    try:
        catalog = _fetch_kev_catalog(now=now)
    except Exception:
        # Deliberately broad, not just EnrichmentError -- ANY failure
        # fetching/parsing the KEV catalog must degrade to "not KEV"
        # rather than propagate, per this module's documented KEV
        # degradation posture (see module docstring).
        return False, ""
    cve_id = (cve_id or "").strip().upper()
    date_added = catalog.get(cve_id)
    return (date_added is not None), (date_added or "")


def fetch_enrichment(cve_id):
    """Combines the NVD, EPSS, and (v16) KEV lookups into one dict.
    Raises EnrichmentError if the CVE ID is malformed OR if the NVD
    lookup fails; an EPSS or KEV failure downgrades gracefully rather
    than failing the whole call (see module docstring)."""
    if not is_valid_cve_id(cve_id):
        raise EnrichmentError(f"not a valid CVE ID: {cve_id!r}")
    cve_id = str(cve_id).strip().upper()
    nvd = _nvd_lookup(cve_id)
    try:
        epss = _epss_lookup(cve_id)
    except EnrichmentError:
        epss = {"epss_score": 0.0, "epss_percentile": 0.0}
    is_kev, kev_date = check_kev(cve_id)
    return {
        "cve_id": cve_id,
        "cve_description": nvd["description"],
        "cve_cvss_score": nvd["cvss_score"],
        "cve_cvss_version": nvd["cvss_version"],
        "cve_cvss_severity": nvd["cvss_severity"],
        "epss_score": epss["epss_score"],
        "epss_percentile": epss["epss_percentile"],
        "cve_kev": is_kev,
        "cve_kev_date_added": kev_date,
        "enriched_at": time.time(),
    }


def needs_enrichment(finding, ttl_s=DEFAULT_CACHE_TTL_S, now=None):
    now = now if now is not None else time.time()
    if not finding.get("cve_id"):
        return False
    last = finding.get("cve_enriched_at") or 0
    return (now - last) >= ttl_s


def enrich_finding(user_id, finding_id, force=False, now=None):
    """Fetches and records fresh NVD/EPSS data for one finding. No-op
    (returns the finding unchanged) if the finding already has
    enrichment data fresher than DEFAULT_CACHE_TTL_S and force=False.
    Raises EnrichmentError if the finding has no cve_id set, or if the
    live NVD lookup fails."""
    from . import findings as findings_mod
    finding = findings_mod.get_finding(user_id, finding_id)
    if not finding:
        raise KeyError(f"finding {finding_id} not found")
    cve_id = finding.get("cve_id")
    if not cve_id:
        raise EnrichmentError("finding has no cve_id set -- call set_cve_id first")
    if not force and not needs_enrichment(finding, now=now):
        return finding
    enrichment = fetch_enrichment(cve_id)
    return findings_mod.record_cve_enrichment(user_id, finding_id, enrichment)


def enrich_due(user_id, assessment_id=None, limit=20):
    """Bulk helper: (re-)enriches every finding with a cve_id that's
    due for enrichment, capped at `limit` per call so one call can't
    hammer NVD/EPSS with an unbounded burst -- same per-call cap
    discipline as bulk_ops.py. Best-effort: one finding's enrichment
    failure doesn't stop the rest; every attempt's outcome is reported
    individually rather than the whole call failing on the first
    error."""
    from . import findings as findings_mod
    items = findings_mod.list_findings(user_id, assessment_id)
    candidates = [f for f in items if f.get("cve_id") and needs_enrichment(f)]
    results = []
    for f in candidates[:limit]:
        try:
            updated = enrich_finding(user_id, f["id"], force=True)
            results.append({"finding_id": f["id"], "ok": True, "cve_id": updated.get("cve_id")})
        except EnrichmentError as e:
            results.append({"finding_id": f["id"], "ok": False, "error": str(e)})
    return results
