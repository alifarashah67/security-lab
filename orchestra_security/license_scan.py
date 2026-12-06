# -*- coding: utf-8 -*-
"""
orchestra_security/license_scan.py — open-source license risk
classification for CycloneDX SBOM components (v19).

Static, hand-curated Python data (same "zero network calls, zero
external attack surface" posture as playbooks.py) classifying a small,
common subset of SPDX license identifiers into a coarse risk tier:

- STRONG_COPYLEFT: GPL-family and AGPL-family licenses whose terms can
  require derivative/linked works to also be distributed under the
  same license ("viral" licensing) -- the tier most likely to create a
  real legal obligation a team didn't anticipate, especially AGPL's
  network-use trigger.
- WEAK_COPYLEFT: LGPL/MPL/EPL-family licenses, whose copyleft
  obligations are typically scoped to the licensed component itself
  (e.g. "if you modify THIS library"), not to everything that links
  against it -- lower-risk than strong copyleft, but still worth a
  reviewer's attention, especially for a distributed (not just
  internally-used) product.
- PERMISSIVE: MIT/BSD/Apache-2.0/ISC-family licenses with no copyleft
  obligation -- NOT flagged as a finding at all (this scan is about
  surfacing risk, not cataloging every license).
- UNKNOWN: a license identifier this module doesn't recognize, or a
  component with NO license information in the SBOM at all -- flagged
  as informational, since "we don't know the license" is itself a
  legal-review gap worth a human's attention, distinct from "we know
  it's risky."

HONEST LIMITATIONS:
- This is a SPDX-identifier lookup table, not a license-text parser --
  a component whose SBOM entry uses a custom/non-SPDX license `name`
  instead of a recognized `id`, or a compound SPDX `expression` this
  module doesn't parse (e.g. "MIT OR GPL-3.0" -- dual-licensing changes
  the actual obligation depending on which the ADOPTER chooses, which
  this module cannot determine), falls into UNKNOWN rather than being
  mis-classified.
- Legal risk from a given license depends heavily on HOW the software
  is distributed/used (internal tool vs. distributed product vs.
  SaaS), which this module has no way to know -- every classification
  here is a generic, license-only heuristic. This is NOT legal advice;
  a finding here is a prompt for a human (ideally with legal counsel)
  to review, not a verdict.
- Covers a deliberately small set of common SPDX IDs, not the full
  SPDX license list (hundreds of entries) -- see `_LICENSE_TIERS`.
"""

STRONG_COPYLEFT = "STRONG_COPYLEFT"
WEAK_COPYLEFT = "WEAK_COPYLEFT"
PERMISSIVE = "PERMISSIVE"
UNKNOWN = "UNKNOWN"

# Severity hint per risk tier -- PERMISSIVE deliberately has no entry
# here (see scan_components(): a permissive license never creates a
# finding at all).
_SEVERITY_BY_TIER = {
    STRONG_COPYLEFT: "HIGH",
    WEAK_COPYLEFT: "MEDIUM",
    UNKNOWN: "LOW",
}

_LICENSE_TIERS = {
    # Strong copyleft
    "gpl-2.0": STRONG_COPYLEFT, "gpl-2.0-only": STRONG_COPYLEFT, "gpl-2.0-or-later": STRONG_COPYLEFT,
    "gpl-3.0": STRONG_COPYLEFT, "gpl-3.0-only": STRONG_COPYLEFT, "gpl-3.0-or-later": STRONG_COPYLEFT,
    "agpl-3.0": STRONG_COPYLEFT, "agpl-3.0-only": STRONG_COPYLEFT, "agpl-3.0-or-later": STRONG_COPYLEFT,
    "sspl-1.0": STRONG_COPYLEFT,
    # Weak copyleft
    "lgpl-2.1": WEAK_COPYLEFT, "lgpl-2.1-only": WEAK_COPYLEFT, "lgpl-2.1-or-later": WEAK_COPYLEFT,
    "lgpl-3.0": WEAK_COPYLEFT, "lgpl-3.0-only": WEAK_COPYLEFT, "lgpl-3.0-or-later": WEAK_COPYLEFT,
    "mpl-2.0": WEAK_COPYLEFT, "epl-1.0": WEAK_COPYLEFT, "epl-2.0": WEAK_COPYLEFT,
    "cddl-1.0": WEAK_COPYLEFT, "cddl-1.1": WEAK_COPYLEFT,
    # Permissive -- never flagged, listed here so classify_license()
    # returns a confident PERMISSIVE rather than falling through to
    # UNKNOWN for these extremely common licenses.
    "mit": PERMISSIVE, "bsd-2-clause": PERMISSIVE, "bsd-3-clause": PERMISSIVE,
    "apache-2.0": PERMISSIVE, "isc": PERMISSIVE, "0bsd": PERMISSIVE,
    "unlicense": PERMISSIVE, "cc0-1.0": PERMISSIVE, "python-2.0": PERMISSIVE,
    "zlib": PERMISSIVE, "wtfpl": PERMISSIVE,
}


def classify_license(identifier):
    """Case-insensitive lookup. Returns UNKNOWN for anything not in the
    table above, INCLUDING a compound SPDX expression (see module
    docstring) or an empty/missing identifier."""
    if not identifier:
        return UNKNOWN
    return _LICENSE_TIERS.get(str(identifier).strip().lower(), UNKNOWN)


def _extract_license_strings(component):
    """CycloneDX component licenses can be shaped as either
    `{"license": {"id": "MIT"}}`, `{"license": {"name": "My Custom License"}}`,
    or `{"expression": "MIT OR GPL-3.0"}`. Returns a list of raw strings
    found, in whichever shape they appear -- classify_license() decides
    what to do with each."""
    found = []
    for entry in component.get("licenses") or []:
        if "expression" in entry:
            found.append(entry["expression"])
        elif "license" in entry:
            lic = entry["license"] or {}
            found.append(lic.get("id") or lic.get("name") or "")
    return [f for f in found if f]


def scan_components(doc):
    """`doc` is an already-JSON-decoded CycloneDX document. Returns a
    list of finding-shaped dicts (same shape as every other adapter's
    normalized_findings) -- one per (component, risky-or-unknown
    license) pair. A component with a PERMISSIVE license, or with
    multiple licenses where at least the most permissive interpretation
    still resolves to PERMISSIVE, produces NO finding -- this scan
    surfaces risk, not a full license inventory (that's what the raw
    SBOM itself already is)."""
    findings = []
    for comp in doc.get("components") or []:
        name = comp.get("name", "unknown component")
        version = comp.get("version", "")
        asset = f"{name}@{version}" if version else name
        license_strs = _extract_license_strings(comp)

        if not license_strs:
            findings.append(_finding_for(asset, UNKNOWN, "(no license information in SBOM)"))
            continue

        for lic in license_strs:
            tier = classify_license(lic)
            if tier == PERMISSIVE:
                continue
            findings.append(_finding_for(asset, tier, lic))
    return findings


def _finding_for(asset, tier, license_str):
    tier_label = tier.replace("_", " ").title()
    return {
        "title": f"{tier_label} license in {asset}: {license_str}",
        "category": f"license_{tier.lower()}",
        "severity_hint": _SEVERITY_BY_TIER[tier],
        "affected_asset": asset,
        "endpoint": asset,
        "deterministic_reasoning": (
            f"Component {asset} declares license {license_str!r} in the SBOM, classified as "
            f"{tier_label} by this codebase's static SPDX lookup table. See license_scan.py's "
            f"module docstring for what this tier means and its honest limitations -- this is a "
            f"prompt for legal/engineering review, not a legal determination."
        ),
        "remediation_recommendation": (
            "Have this component's actual license terms reviewed against how this product is "
            "distributed/used. Options if it's a genuine concern: replace the component with a "
            "permissively-licensed alternative, isolate it behind a process/service boundary "
            "consistent with the license's own scoping, or obtain a commercial/alternative license "
            "from the upstream project if one is offered."
        ) if tier != UNKNOWN else (
            "This component's license could not be determined from the SBOM. Identify its actual "
            "license (check the package's own repository/registry listing) before treating it as "
            "cleared for use."
        ),
    }
