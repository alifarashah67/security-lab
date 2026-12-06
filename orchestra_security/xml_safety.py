# -*- coding: utf-8 -*-
"""
orchestra_security/xml_safety.py — shared XXE-safe XML parsing backend
(v3). Factored out of burp_importer.py so nmap_scanner.py's `-oX` output
parsing gets the exact same defense for free instead of a second,
possibly-drifting copy of the same logic.

Prefers `defusedxml` when installed (auto-detected, never assumed —
not installed by any deployment package here). Falls back to stdlib
`xml.etree.ElementTree` plus a string-level DOCTYPE/ENTITY rejection
applied BEFORE parsing either way (belt-and-suspenders, see
SECURITY_MODEL.md for the honest comparison of the two paths).
"""

import re

try:
    import defusedxml.ElementTree as ET
    HAVE_DEFUSEDXML = True
except ImportError:
    import xml.etree.ElementTree as ET
    HAVE_DEFUSEDXML = False

XXE_DEFENSE_NAME = "defusedxml" if HAVE_DEFUSEDXML else "doctype_rejection_fallback"

_DOCTYPE_RE = re.compile(rb"<!DOCTYPE|<!ENTITY", re.IGNORECASE)


class UnsafeOrInvalidXML(ValueError):
    pass


def safe_fromstring(raw_bytes):
    """The one function every XML-consuming adapter in this package
    should call instead of ET.fromstring directly. Raises
    UnsafeOrInvalidXML (never lets a DOCTYPE/ENTITY document reach the
    parser, and wraps whatever exception type the active backend raises
    for a malformed/rejected document into one consistent type)."""
    if _DOCTYPE_RE.search(raw_bytes):
        raise UnsafeOrInvalidXML("rejected: document declares a DOCTYPE/ENTITY (XXE defense)")
    try:
        return ET.fromstring(raw_bytes.decode("utf-8", errors="replace"))
    except Exception as e:
        # Covers xml.etree.ElementTree.ParseError (stdlib fallback) and
        # defusedxml's own exception types (EntitiesForbidden,
        # DTDForbidden, ExternalReferenceForbidden, ...), which aren't
        # guaranteed to share a base class across defusedxml versions.
        raise UnsafeOrInvalidXML(f"invalid or unsafe XML ({XXE_DEFENSE_NAME}): {e}")
