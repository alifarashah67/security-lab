# -*- coding: utf-8 -*-
"""tests/test_mobile_secrets.py — v40's MobSF-extras + APK/IPA archive secrets importer
(orchestra_security/mobile_secrets.py + adapters/mobile_secrets_adapter.py)."""

import io
import json
import zipfile

import pytest

from orchestra_security import compliance, mobile_secrets, storage
from orchestra_security.adapters import ADAPTERS
from orchestra_security.adapters.mobile_secrets_adapter import MobileSecretsAdapter

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
SECRET_LINE = f'aws_access_key_id = "{AWS_KEY}"'


def _zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, d in members.items():
            z.writestr(n, d)
    return buf.getvalue()


def test_mobsf_extras_sections():
    doc = {"app_name": "Demo",
           "secrets": [SECRET_LINE],
           "firebase_urls": [{"url": "https://demo.firebaseio.com", "open": True}, {"url": "https://ok.firebaseio.com", "open": False}],
           "network_security": {"network_findings": [{"severity": "high", "description": "Cleartext traffic permitted", "scope": "*"},
                                                      {"severity": "secure", "description": "fine"}]},
           "certificate_analysis": {"certificate_findings": [["high", "Signed with debug certificate", "debug key"]]}}
    findings, summary = mobile_secrets.analyze(json.dumps(doc).encode(), "mobsf")
    cats = [f["category"] for f in findings]
    assert "mobile_firebase_open_db" in cats and "mobile_network_config" in cats and "mobile_signing_weak" in cats
    assert cats.count("mobile_firebase_open_db") == 1
    assert summary["format"] == "mobsf"


def test_secret_is_redacted_everywhere():
    doc = {"secrets": [SECRET_LINE]}
    findings, summary = mobile_secrets.analyze(json.dumps(doc).encode(), "mobsf")
    assert any(f["category"] == "mobile_hardcoded_secret" for f in findings)
    assert AWS_KEY not in repr(findings) + repr(summary)


def test_archive_scan_finds_secret_and_redacts():
    raw = _zip({"assets/config.json": json.dumps({"k": SECRET_LINE}), "res/readme.txt": "nothing here"})
    findings, summary = mobile_secrets.analyze(raw, "auto", "demo.apk")
    assert summary["format"] == "archive"
    assert any(f["category"] == "mobile_hardcoded_secret" for f in findings)
    assert AWS_KEY not in repr(findings) + repr(summary)


def test_archive_binary_member_strings_scanned():
    raw = _zip({"classes.dex": b"\x00\x01\x02" + SECRET_LINE.encode() + b"\x00\xff\x00"})
    findings, _ = mobile_secrets.analyze(raw, "archive", "demo.apk")
    assert any(f["category"] == "mobile_hardcoded_secret" for f in findings)


def test_archive_path_traversal_skipped_and_clean_archive_is_clean():
    raw = _zip({"../../evil.txt": SECRET_LINE, "ok.txt": "hello"})
    findings, _ = mobile_secrets.analyze(raw, "archive", "x.zip")
    assert findings == []


def test_bad_inputs():
    with pytest.raises(mobile_secrets.MobileSecretsError):
        mobile_secrets.analyze(b"not json", "mobsf")
    with pytest.raises(mobile_secrets.MobileSecretsError, match="unsupported"):
        mobile_secrets.analyze(b"{}", "exe")
    with pytest.raises(mobile_secrets.MobileSecretsError, match="none of the sections"):
        mobile_secrets.analyze(b'{"foo": 1}', "mobsf")
    with pytest.raises(mobile_secrets.MobileSecretsError):
        mobile_secrets.analyze(b"PK\x03\x04garbage-not-a-zip", "auto")


def test_adapter_registered_and_stores_redacted_report():
    assert ADAPTERS["mobile_secrets"] is MobileSecretsAdapter and MobileSecretsAdapter.is_available()
    raw = _zip({"a.json": SECRET_LINE})
    res = MobileSecretsAdapter().run(target=None, params={"raw_bytes": raw, "format": "auto", "filename": "a.apk"},
                                     scope_snapshot={}, timeout_s=30)
    assert res.exit_status == "ok" and res.normalized_findings
    assert AWS_KEY.encode() not in res.raw_stdout
    bad = MobileSecretsAdapter().run(target=None, params={"raw_bytes": b"zzz", "format": "mobsf"}, scope_snapshot={}, timeout_s=5)
    assert bad.exit_status == "error"


@pytest.mark.parametrize("cat", ["mobile_hardcoded_secret", "mobile_firebase_open_db"])
def test_exact_compliance_rules(cat):
    assert compliance.map_finding_category(cat)[4] == "exact"


def test_import_route(client):
    from tests.conftest import login
    login(client, "mobsec-route")
    aid = client.post("/security/api/assessments", json={"name": "Mobile secrets"}).get_json()["assessment"]["id"]
    coll = storage.Collection("mobsec-route", "assessments"); a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"; a["scope_snapshot"] = {"target_host": "127.0.0.1"}; coll.save(aid, a)
    r = client.post(f"/security/api/assessments/{aid}/evidence/import",
                    data={"tool_name": "mobile_secrets", "file": (io.BytesIO(_zip({"a.json": SECRET_LINE})), "demo.apk")},
                    content_type="multipart/form-data")
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()["findings"]
    assert AWS_KEY not in r.get_data(as_text=True)
