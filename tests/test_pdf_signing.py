# -*- coding: utf-8 -*-
"""tests/test_pdf_signing.py — v26's real cryptographic PDF report
signing (orchestra_security/pdf_signing.py): keypair generation/
rotation, sign/verify round-trip correctness, tamper detection, and the
signed-bundle .zip (reporting.signed_pdf_bundle_zip()). Skips entirely
if the optional 'cryptography' package is not installed on this test
environment -- same "optional dependency, tests skip cleanly rather
than fail" convention test_gcp_scan.py already establishes."""

import io
import json
import zipfile

import pytest

from orchestra_security import pdf_signing

_needs_crypto = pytest.mark.skipif(not pdf_signing.HAVE_CRYPTOGRAPHY, reason="cryptography package not installed")


def test_rotate_raises_clear_error_without_cryptography(monkeypatch):
    """Independent of whether 'cryptography' is actually installed in
    this test environment -- monkeypatches the flag directly so this
    one test always exercises the missing-dependency error path,
    same convention test_gcp_scan.py's own equivalent test uses."""
    monkeypatch.setattr(pdf_signing, "HAVE_CRYPTOGRAPHY", False)
    with pytest.raises(pdf_signing.PDFSigningError, match="optional 'cryptography' package"):
        pdf_signing.rotate_keypair("pdfsig-nocrypto-user")


# ── settings / keypair lifecycle ────────────────────────────────────

@_needs_crypto
def test_default_settings_not_configured():
    s = pdf_signing.get_settings("pdfsig-user1")
    assert s["configured"] is False
    assert s["public_key_pem"] == ""


@_needs_crypto
def test_get_or_create_keypair_is_idempotent():
    s1 = pdf_signing.get_or_create_keypair("pdfsig-user2")
    s2 = pdf_signing.get_or_create_keypair("pdfsig-user2")
    assert s1["public_key_pem"] == s2["public_key_pem"]


@_needs_crypto
def test_get_or_create_keypair_updates_settings():
    pdf_signing.get_or_create_keypair("pdfsig-user3")
    s = pdf_signing.get_settings("pdfsig-user3")
    assert s["configured"] is True
    assert "BEGIN PUBLIC KEY" in s["public_key_pem"]
    assert s["public_key_fingerprint"]


@_needs_crypto
def test_settings_never_echo_private_key():
    pdf_signing.get_or_create_keypair("pdfsig-user4")
    s = pdf_signing.get_settings("pdfsig-user4")
    assert "private_key_pem" not in s
    assert "PRIVATE KEY" not in json.dumps(s)


@_needs_crypto
def test_rotate_keypair_changes_public_key():
    s1 = pdf_signing.get_or_create_keypair("pdfsig-user5")
    s2 = pdf_signing.rotate_keypair("pdfsig-user5")
    assert s1["public_key_pem"] != s2["public_key_pem"]


# ── sign / verify round-trip ────────────────────────────────────────

@_needs_crypto
def test_sign_and_verify_round_trip():
    pdf_bytes = b"%PDF-1.4 fake pdf content for testing"
    manifest = pdf_signing.sign_pdf_bytes("pdfsig-user6", pdf_bytes)
    assert manifest["algorithm"] == "RSA-PKCS1v15-SHA256"
    assert manifest["pdf_sha256"] == __import__("hashlib").sha256(pdf_bytes).hexdigest()
    ok = pdf_signing.verify_signature(manifest["public_key_pem"], pdf_bytes, manifest["signature_b64"])
    assert ok is True


@_needs_crypto
def test_verify_fails_on_tampered_bytes():
    pdf_bytes = b"%PDF-1.4 original content"
    manifest = pdf_signing.sign_pdf_bytes("pdfsig-user7", pdf_bytes)
    tampered = b"%PDF-1.4 TAMPERED content"
    ok = pdf_signing.verify_signature(manifest["public_key_pem"], tampered, manifest["signature_b64"])
    assert ok is False


@_needs_crypto
def test_verify_fails_with_wrong_public_key():
    pdf_bytes = b"%PDF-1.4 content"
    manifest = pdf_signing.sign_pdf_bytes("pdfsig-user8", pdf_bytes)
    other = pdf_signing.rotate_keypair("pdfsig-user9")  # a different user's different keypair
    ok = pdf_signing.verify_signature(other["public_key_pem"], pdf_bytes, manifest["signature_b64"])
    assert ok is False


@_needs_crypto
def test_signature_manifest_fingerprint_matches_settings():
    manifest = pdf_signing.sign_pdf_bytes("pdfsig-user10", b"content")
    settings = pdf_signing.get_settings("pdfsig-user10")
    assert manifest["public_key_fingerprint"] == settings["public_key_fingerprint"]


@_needs_crypto
def test_old_signature_still_verifies_after_rotation():
    """Rotating the keypair must not invalidate an EARLIER signature --
    verify_signature() takes the public key explicitly, it never looks
    up "the current" key (see pdf_signing.py's docstring)."""
    pdf_bytes = b"content signed before rotation"
    manifest = pdf_signing.sign_pdf_bytes("pdfsig-user11", pdf_bytes)
    pdf_signing.rotate_keypair("pdfsig-user11")
    ok = pdf_signing.verify_signature(manifest["public_key_pem"], pdf_bytes, manifest["signature_b64"])
    assert ok is True


# ── reporting.signed_pdf_bundle_zip() ───────────────────────────────

@_needs_crypto
def test_signed_pdf_bundle_zip_contents():
    from orchestra_security import reporting
    from orchestra_security.models import Assessment, new_id

    a = Assessment(id=new_id("asm"), owner_user_id="pdfsig-user12", name="Test").to_dict()
    zip_bytes = reporting.signed_pdf_bundle_zip("pdfsig-user12", a)
    zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    names = set(zf.namelist())
    assert names == {"report.pdf", "signature.json", "README.txt"}

    pdf_bytes = zf.read("report.pdf")
    manifest = json.loads(zf.read("signature.json"))
    assert pdf_signing.verify_signature(manifest["public_key_pem"], pdf_bytes, manifest["signature_b64"])


# ── route-level tests ───────────────────────────────────────────────────

def test_settings_route(client):
    from tests.conftest import login
    login(client, "pdfsig-route-user1")
    r = client.get("/security/api/settings/pdf-signing")
    assert r.status_code == 200
    assert r.get_json()["settings"]["configured"] is False


@_needs_crypto
def test_rotate_route(client):
    from tests.conftest import login
    login(client, "pdfsig-route-user2")
    r = client.post("/security/api/settings/pdf-signing/rotate-keypair", json={})
    assert r.status_code == 200
    assert r.get_json()["settings"]["configured"] is True


@_needs_crypto
def test_pdf_signed_report_route(client):
    from tests.conftest import login
    login(client, "pdfsig-route-user3")
    r = client.post("/security/api/assessments", json={"name": "Signed PDF Route Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.get(f"/security/api/assessments/{aid}/report?type=pdf_signed")
    assert r.status_code == 200
    assert r.mimetype == "application/zip"
    zf = zipfile.ZipFile(io.BytesIO(r.data))
    assert "signature.json" in zf.namelist()
