# -*- coding: utf-8 -*-
import importlib
import sys

import pytest

VALID_XML = b"""<?xml version="1.0"?>
<issues>
  <issue>
    <name>Reflected XSS</name>
    <host>example.com</host>
    <path>/search</path>
    <severity>High</severity>
    <issueBackground>User input reflected without encoding.</issueBackground>
    <remediationBackground>Encode output.</remediationBackground>
  </issue>
</issues>
"""

XXE_PAYLOAD = b"""<?xml version="1.0"?>
<!DOCTYPE issues [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<issues><issue><name>&xxe;</name><host>example.com</host><path>/</path>
<severity>High</severity></issue></issues>
"""


def _fresh_burp_module():
    """Force a clean re-run of BOTH xml_safety.py's `try: import
    defusedxml ... except ImportError` detection (v3) and
    burp_importer.py's import-time reads of xml_safety.HAVE_DEFUSEDXML /
    XXE_DEFENSE_NAME -- lets one test file exercise both the
    defusedxml-present and defusedxml-absent code paths.

    xml_safety is reloaded IN PLACE (importlib.reload), not replaced via
    del sys.modules + reimport. Reload re-executes the module body (so
    HAVE_DEFUSEDXML and the UnsafeOrInvalidXML class both get refreshed)
    but keeps the same module OBJECT identity. That matters because
    other already-imported adapters (nmap_scanner.py, and any future
    ones) hold a `from .. import xml_safety` reference bound to that
    object, not to individual names inside it -- if reimporting swapped
    in a brand new module object here, those adapters would keep raising
    the OLD module's UnsafeOrInvalidXML class forever after, which is a
    different class than the one a test imports fresh via `from
    orchestra_security import xml_safety`, so `pytest.raises(...)` would
    silently stop catching it. Reload-in-place avoids that entirely.

    burp_importer.py itself still needs a true reimport (not just a
    reload) so its module-level `_HAVE_DEFUSEDXML` / `VERSION` constants
    -- captured once at import time, not looked up dynamically -- get
    recomputed. The same `hasattr(parent, name)` caching gotcha applies
    there, so its parent package attribute is explicitly cleared too."""
    import orchestra_security
    import orchestra_security.adapters as adapters_pkg
    from orchestra_security import xml_safety as xml_safety_mod

    importlib.reload(xml_safety_mod)

    name = "orchestra_security.adapters.burp_importer"
    if name in sys.modules:
        del sys.modules[name]
    if hasattr(adapters_pkg, "burp_importer"):
        delattr(adapters_pkg, "burp_importer")

    return importlib.import_module(name)


def test_uses_defusedxml_when_installed():
    mod = _fresh_burp_module()
    assert mod._HAVE_DEFUSEDXML is True
    adapter = mod.BurpImporterAdapter()
    assert adapter.xxe_defense == "defusedxml"
    assert "defusedxml" in adapter.version


def test_valid_report_parses_with_defusedxml():
    mod = _fresh_burp_module()
    adapter = mod.BurpImporterAdapter()
    result = adapter.run(target="example.com", params={"raw_bytes": VALID_XML, "format": "xml"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 1
    assert result.normalized_findings[0]["title"] == "Reflected XSS"
    assert result.normalized_findings[0]["severity_hint"] == "HIGH"


def test_xxe_payload_rejected_with_defusedxml():
    mod = _fresh_burp_module()
    adapter = mod.BurpImporterAdapter()
    result = adapter.run(target="example.com", params={"raw_bytes": XXE_PAYLOAD, "format": "xml"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "error"
    assert "DOCTYPE" in result.error_message or "ENTITY" in result.error_message


def test_falls_back_cleanly_when_defusedxml_unavailable(monkeypatch):
    """Simulates defusedxml NOT being installed by blocking its import,
    forcing the module to fall back to v1's stdlib-ElementTree +
    string-level DOCTYPE/ENTITY rejection path, then verifies that
    fallback still works correctly for both a clean and a malicious
    document."""
    real_import = __import__

    def blocking_import(name, *args, **kwargs):
        if name == "defusedxml" or name.startswith("defusedxml."):
            raise ImportError("simulated: defusedxml not installed")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr("builtins.__import__", blocking_import)
    try:
        mod = _fresh_burp_module()
        assert mod._HAVE_DEFUSEDXML is False
        adapter = mod.BurpImporterAdapter()
        assert adapter.xxe_defense == "doctype_rejection_fallback"
        assert "stdlib-fallback" in adapter.version

        ok_result = adapter.run(target="example.com", params={"raw_bytes": VALID_XML, "format": "xml"},
                                 scope_snapshot={}, timeout_s=10)
        assert ok_result.exit_status == "ok"
        assert len(ok_result.normalized_findings) == 1

        xxe_result = adapter.run(target="example.com", params={"raw_bytes": XXE_PAYLOAD, "format": "xml"},
                                  scope_snapshot={}, timeout_s=10)
        assert xxe_result.exit_status == "error"
    finally:
        # restore the real defusedxml-backed module for every test after this one
        _fresh_burp_module()


def test_json_format_unaffected_by_xxe_defense_choice():
    mod = _fresh_burp_module()
    adapter = mod.BurpImporterAdapter()
    import json
    payload = json.dumps({"issues": [{"name": "SQLi", "severity": "critical",
                                       "origin": "a.com", "path": "/login"}]}).encode()
    result = adapter.run(target="a.com", params={"raw_bytes": payload, "format": "json"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "ok"
    assert result.normalized_findings[0]["severity_hint"] == "CRITICAL"
