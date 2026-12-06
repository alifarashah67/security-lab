# -*- coding: utf-8 -*-
"""tests/test_nessus_qualys_import.py — v12's Nessus (.nessus XML) and
Qualys (CSV/XML) evidence importers
(orchestra_security/adapters/nessus_importer.py,
orchestra_security/adapters/qualys_importer.py), plus their wiring
into runner.py's IMPORT_ADAPTERS and the evidence-import route."""

import pytest

from orchestra_security import storage
from orchestra_security.adapters.nessus_importer import NessusImporterAdapter
from orchestra_security.adapters.qualys_importer import QualysImporterAdapter

_NESSUS_XML = b"""<?xml version="1.0"?>
<NessusClientData_v2>
  <Report name="Test Report">
    <ReportHost name="10.0.0.5">
      <ReportItem port="443" svc_name="https" protocol="tcp" severity="4"
                  pluginID="12345" pluginName="Critical RCE Vulnerability">
        <description>A critical remote code execution flaw was found.</description>
        <solution>Apply vendor patch immediately.</solution>
      </ReportItem>
      <ReportItem port="80" svc_name="http" protocol="tcp" severity="2"
                  pluginID="54321" pluginName="Medium Misconfiguration">
        <description>Some medium issue.</description>
        <solution>Fix the config.</solution>
      </ReportItem>
      <ReportItem port="0" svc_name="general" protocol="tcp" severity="0"
                  pluginID="99999" pluginName="Info: service detection">
        <description>Just bookkeeping.</description>
        <solution></solution>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>"""

_NESSUS_XML_WITH_DOCTYPE = b"""<?xml version="1.0"?>
<!DOCTYPE NessusClientData_v2 [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<NessusClientData_v2><Report><ReportHost name="x"></ReportHost></Report></NessusClientData_v2>"""

_QUALYS_CSV = (
    "IP,DNS,QID,Title,Severity,Port,Threat,Solution\n"
    '10.0.0.9,host.example.com,86000,SSL Certificate Expired,4,443,'
    '"Certificate has expired","Renew the certificate"\n'
    '10.0.0.9,host.example.com,86001,Weak Cipher Suite,2,443,'
    '"Weak cipher offered","Disable weak ciphers"\n'
)

_QUALYS_CSV_ALT_HEADERS = (
    "IP Address,Vuln ID,Vulnerability Title,Risk,Port,Diagnosis,Consequence\n"
    '10.0.0.10,45000,Outdated Software,5,8080,"Old version detected","Upgrade the software"\n'
)


# ── nessus_importer.py ───────────────────────────────────────────────

def test_nessus_importer_parses_findings_and_skips_info_severity():
    adapter = NessusImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _NESSUS_XML},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "ok"
    titles = [f["title"] for f in result.normalized_findings]
    assert "Critical RCE Vulnerability" in titles
    assert "Medium Misconfiguration" in titles
    assert "Info: service detection" not in titles  # severity 0 skipped
    assert len(result.normalized_findings) == 2


def test_nessus_importer_maps_severity_correctly():
    adapter = NessusImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _NESSUS_XML},
                          scope_snapshot={}, timeout_s=10)
    by_title = {f["title"]: f for f in result.normalized_findings}
    assert by_title["Critical RCE Vulnerability"]["severity_hint"] == "CRITICAL"
    assert by_title["Medium Misconfiguration"]["severity_hint"] == "MEDIUM"


def test_nessus_importer_builds_category_from_plugin_id():
    adapter = NessusImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _NESSUS_XML},
                          scope_snapshot={}, timeout_s=10)
    categories = {f["category"] for f in result.normalized_findings}
    assert "nessus_12345" in categories


def test_nessus_importer_includes_host_and_port_in_endpoint():
    adapter = NessusImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _NESSUS_XML},
                          scope_snapshot={}, timeout_s=10)
    finding = next(f for f in result.normalized_findings if f["category"] == "nessus_12345")
    assert finding["affected_asset"] == "10.0.0.5"
    assert finding["endpoint"].startswith("10.0.0.5:443")


def test_nessus_importer_rejects_doctype_xxe_payload():
    adapter = NessusImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _NESSUS_XML_WITH_DOCTYPE},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "error"


def test_nessus_importer_handles_malformed_xml_gracefully():
    adapter = NessusImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": b"not xml at all"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "error"
    assert result.normalized_findings == []


def test_nessus_importer_is_available():
    assert NessusImporterAdapter.is_available() is True


# ── qualys_importer.py (CSV) ──────────────────────────────────────────

def test_qualys_importer_parses_csv_findings():
    adapter = QualysImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _QUALYS_CSV.encode(), "format": "csv"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 2
    titles = [f["title"] for f in result.normalized_findings]
    assert "SSL Certificate Expired" in titles
    assert "Weak Cipher Suite" in titles


def test_qualys_importer_maps_severity_by_number():
    adapter = QualysImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": _QUALYS_CSV.encode(), "format": "csv"},
                          scope_snapshot={}, timeout_s=10)
    by_title = {f["title"]: f for f in result.normalized_findings}
    assert by_title["SSL Certificate Expired"]["severity_hint"] == "HIGH"     # Qualys 4 -> HIGH
    assert by_title["Weak Cipher Suite"]["severity_hint"] == "LOW"            # Qualys 2 -> LOW


def test_qualys_importer_accepts_alternate_column_names():
    adapter = QualysImporterAdapter()
    result = adapter.run(target="imported",
                          params={"raw_bytes": _QUALYS_CSV_ALT_HEADERS.encode(), "format": "csv"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 1
    f = result.normalized_findings[0]
    assert f["title"] == "Outdated Software"
    assert f["severity_hint"] == "CRITICAL"  # Qualys 5 -> CRITICAL
    assert f["affected_asset"] == "10.0.0.10"


def test_qualys_importer_csv_no_header_row_is_an_error():
    adapter = QualysImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": b"", "format": "csv"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "error"


def test_qualys_importer_skips_rows_without_qid_or_title():
    csv_data = "IP,QID,Title,Severity\n10.0.0.1,,,\n"
    adapter = QualysImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": csv_data.encode(), "format": "csv"},
                          scope_snapshot={}, timeout_s=10)
    assert result.normalized_findings == []


# ── qualys_importer.py (XML) ──────────────────────────────────────────

def test_qualys_importer_parses_xml_findings():
    xml_data = b"""<ASSET_DATA_REPORT>
      <HOST><IP>10.0.0.20</IP>
        <VULN_INFO><QID>77000</QID><TITLE>Sample Qualys XML Finding</TITLE>
          <SEVERITY>3</SEVERITY><PORT>22</PORT>
          <DIAGNOSIS>diagnosis text</DIAGNOSIS><SOLUTION>solution text</SOLUTION>
        </VULN_INFO>
      </HOST>
    </ASSET_DATA_REPORT>"""
    adapter = QualysImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": xml_data, "format": "xml"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) == 1
    f = result.normalized_findings[0]
    assert f["title"] == "Sample Qualys XML Finding"
    assert f["severity_hint"] == "MEDIUM"
    assert f["affected_asset"] == "10.0.0.20"


def test_qualys_importer_rejects_doctype_xxe_payload_in_xml_mode():
    xml_data = b'<!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><ASSET_DATA_REPORT></ASSET_DATA_REPORT>'
    adapter = QualysImporterAdapter()
    result = adapter.run(target="imported", params={"raw_bytes": xml_data, "format": "xml"},
                          scope_snapshot={}, timeout_s=10)
    assert result.exit_status == "error"


def test_qualys_importer_is_available():
    assert QualysImporterAdapter.is_available() is True


# ── wiring: runner.py / ADAPTERS registry ────────────────────────────

def test_nessus_and_qualys_are_registered_import_adapters():
    from orchestra_security import runner
    from orchestra_security.adapters import ADAPTERS
    assert "nessus_importer" in ADAPTERS
    assert "qualys_importer" in ADAPTERS
    assert "nessus_importer" in runner.IMPORT_ADAPTERS
    assert "qualys_importer" in runner.IMPORT_ADAPTERS
    assert "nessus_importer" not in runner.NETWORK_ADAPTERS
    assert "qualys_importer" not in runner.NETWORK_ADAPTERS


# ── route-level test ─────────────────────────────────────────────────

def test_import_route_accepts_nessus_and_qualys(client):
    from tests.conftest import login
    login(client, "route-import-user1")
    r = client.post("/security/api/assessments", json={"name": "Nessus Import Route Test"})
    aid = r.get_json()["assessment"]["id"]
    a = storage.Collection("route-import-user1", "assessments").load(aid)
    a["state"] = "EVIDENCE_READY"
    a["scope_snapshot"] = {"target_host": "localhost"}  # demo_mode requires localhost/.local
    storage.Collection("route-import-user1", "assessments").save(aid, a)

    r = client.post(
        f"/security/api/assessments/{aid}/evidence/import",
        data={"tool_name": "nessus_importer", "format": "xml",
              "file": (__import__("io").BytesIO(_NESSUS_XML), "report.nessus")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 200
    body = r.get_json()
    assert len(body["findings"]) == 2


def test_import_route_rejects_unknown_tool_name(client):
    from tests.conftest import login
    login(client, "route-import-user2")
    r = client.post("/security/api/assessments", json={"name": "Bad Import Route Test"})
    aid = r.get_json()["assessment"]["id"]
    a = storage.Collection("route-import-user2", "assessments").load(aid)
    a["state"] = "EVIDENCE_READY"
    a["scope_snapshot"] = {"target_host": "localhost"}
    storage.Collection("route-import-user2", "assessments").save(aid, a)
    r = client.post(
        f"/security/api/assessments/{aid}/evidence/import",
        data={"tool_name": "acunetix_importer",
              "file": (__import__("io").BytesIO(b"x"), "report.xml")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 400
