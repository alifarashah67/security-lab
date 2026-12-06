# -*- coding: utf-8 -*-
"""tests/test_tls_inspector.py — v31's TLS certificate expiry &
misconfiguration extensions to orchestra_security/adapters/tls_inspector.py
(v1 only checked an outdated protocol version and an ALREADY-expired
certificate; v31 adds expiry WARNING windows, self-signed detection,
hostname-mismatch detection, and optional cryptography-backed weak-
signature/weak-key checks). No prior test file existed for this adapter
(see CHANGELOG.md) -- this is the first.

Most coverage is direct unit testing of the pure classification helpers
against synthetic `cert` dicts shaped exactly like `ssl.getpeercert()`'s
own dict (same style test_domain_expiry_check.py already uses for
`_build_findings()`), since that's where all the actual logic lives.
A handful of adapter.run() tests monkeypatch the socket/SSL layer end to
end, never a real network connection."""

import datetime
import ssl
import socket

import pytest

from orchestra_security import scope as scope_mod
from orchestra_security.adapters.tls_inspector import (
    TlsInspectorAdapter, _classify_cert, _expiry_findings, _hostname_matches,
    _hostname_mismatch_finding, _self_signed_finding, HAVE_CRYPTOGRAPHY,
)

LAB_SCOPE = {
    "target_host": "example.com",
    "allowed_ports": [], "allowed_protocols": ["http", "https"], "allowed_paths": [],
    "excluded_targets": [], "max_request_rate_per_min": 30, "start_time": 0, "end_time": 0,
    "mode": "active", "ownership_confirmation": True, "scope_note": "tls test",
    "user_confirmed": True, "allow_private_ips": True, "resolved_ips": [],
}


def _not_after_str(days_from_now):
    dt = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days_from_now)
    return dt.strftime("%b %d %H:%M:%S %Y GMT")


def _cert(subject_cn="example.com", issuer_cn="Example CA", not_after=None, san=None):
    return {
        "subject": ((("commonName", subject_cn),),),
        "issuer": ((("commonName", issuer_cn),),),
        "notAfter": not_after or _not_after_str(365),
        "subjectAltName": san or (("DNS", subject_cn),),
    }


# ── _expiry_findings() severity tiers (same day-window pattern as
# domain_expiry_check.py's _build_findings()) ─────────────────────────

def test_expiry_already_expired():
    cert = _cert(not_after=_not_after_str(-5))
    findings = _expiry_findings(cert, "example.com:443", warning_window_days=30, critical_window_days=7)
    assert len(findings) == 1
    assert findings[0]["category"] == "expired_certificate"
    assert findings[0]["severity_hint"] == "CRITICAL"


def test_expiry_critical_window():
    cert = _cert(not_after=_not_after_str(3))
    findings = _expiry_findings(cert, "example.com:443", warning_window_days=30, critical_window_days=7)
    assert findings[0]["category"] == "tls_cert_expiry_warning"
    assert findings[0]["severity_hint"] == "HIGH"


def test_expiry_warning_window():
    cert = _cert(not_after=_not_after_str(20))
    findings = _expiry_findings(cert, "example.com:443", warning_window_days=30, critical_window_days=7)
    assert findings[0]["category"] == "tls_cert_expiry_warning"
    assert findings[0]["severity_hint"] == "MEDIUM"


def test_expiry_outside_all_windows_no_finding():
    cert = _cert(not_after=_not_after_str(365))
    assert _expiry_findings(cert, "example.com:443", 30, 7) == []


def test_expiry_missing_not_after_no_finding():
    assert _expiry_findings({}, "example.com:443", 30, 7) == []


def test_expiry_unparseable_not_after_no_finding():
    cert = _cert(not_after="not-a-date")
    assert _expiry_findings(cert, "example.com:443", 30, 7) == []


# ── self-signed detection ─────────────────────────────────────────────

def test_self_signed_when_issuer_equals_subject():
    cert = _cert(subject_cn="example.com", issuer_cn="example.com")
    findings = _self_signed_finding(cert, "example.com:443")
    assert len(findings) == 1
    assert findings[0]["category"] == "tls_self_signed_certificate"
    assert findings[0]["severity_hint"] == "MEDIUM"


def test_not_self_signed_when_issuer_differs():
    cert = _cert(subject_cn="example.com", issuer_cn="DigiCert")
    assert _self_signed_finding(cert, "example.com:443") == []


def test_self_signed_no_finding_when_no_subject():
    assert _self_signed_finding({"subject": (), "issuer": ()}, "example.com:443") == []


# ── hostname mismatch detection ────────────────────────────────────────

def test_hostname_matches_exact():
    assert _hostname_matches("example.com", "example.com") is True


def test_hostname_matches_wildcard():
    assert _hostname_matches("*.example.com", "www.example.com") is True
    assert _hostname_matches("*.example.com", "a.b.example.com") is False  # only one label deep
    assert _hostname_matches("*.example.com", "example.com") is False  # wildcard needs a subdomain


def test_hostname_mismatch_flagged():
    cert = _cert(subject_cn="other.com", san=(("DNS", "other.com"),))
    findings = _hostname_mismatch_finding(cert, "example.com", "example.com:443")
    assert len(findings) == 1
    assert findings[0]["category"] == "tls_hostname_mismatch"
    assert findings[0]["severity_hint"] == "HIGH"


def test_hostname_match_via_san_no_finding():
    cert = _cert(subject_cn="other-cn.com", san=(("DNS", "example.com"), ("DNS", "other-cn.com")))
    assert _hostname_mismatch_finding(cert, "example.com", "example.com:443") == []


def test_hostname_mismatch_no_names_at_all_no_finding():
    assert _hostname_mismatch_finding({"subject": (), "subjectAltName": ()}, "example.com", "e:443") == []


# ── _classify_cert() end to end (no cryptography needed) ─────────────

def test_classify_cert_flags_outdated_protocol():
    cert = _cert()
    findings = _classify_cert(cert, None, "TLSv1.1", "example.com", 443)
    categories = {f["category"] for f in findings}
    assert "weak_tls_config" in categories


def test_classify_cert_healthy_cert_no_findings():
    cert = _cert(not_after=_not_after_str(365))
    findings = _classify_cert(cert, None, "TLSv1.3", "example.com", 443)
    assert findings == []


def test_classify_cert_combines_expiry_and_hostname_mismatch():
    cert = _cert(subject_cn="other.com", issuer_cn="Some CA",
                  not_after=_not_after_str(2), san=(("DNS", "other.com"),))
    findings = _classify_cert(cert, None, "TLSv1.3", "example.com", 443)
    categories = {f["category"] for f in findings}
    assert categories == {"tls_cert_expiry_warning", "tls_hostname_mismatch"}


# ── optional cryptography-backed checks ───────────────────────────────

@pytest.mark.skipif(not HAVE_CRYPTOGRAPHY, reason="cryptography not installed in this environment")
def test_crypto_findings_flag_weak_key_size():
    """A real, genuinely weak 1024-bit RSA key, signed with SHA-256 --
    modern OpenSSL/cryptography refuses to CREATE a SHA-1-signed
    certificate at all (even for a test fixture representing a
    legacy/malicious one), so the weak-SIGNATURE-hash path is tested
    separately below against a stubbed parsed-certificate object rather
    than a real one."""
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # deliberately weak
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(issuer).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
        .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)

    findings = _classify_cert(_cert(not_after=_not_after_str(365)), der, "TLSv1.3", "example.com", 443)
    categories = {f["category"] for f in findings}
    assert "tls_weak_key_size" in categories
    assert "tls_weak_signature_algorithm" not in categories  # SHA-256 is not weak


@pytest.mark.skipif(not HAVE_CRYPTOGRAPHY, reason="cryptography not installed in this environment")
def test_crypto_findings_flag_weak_signature_algorithm(monkeypatch):
    """Stubs the PARSED certificate object rather than constructing a
    real SHA-1-signed one (which modern OpenSSL refuses to create at
    all -- see test_crypto_findings_flag_weak_key_size's docstring)."""
    import orchestra_security.adapters.tls_inspector as mod

    class _FakeHashAlgo:
        name = "sha1"

    class _FakeStrongKey:
        key_size = 2048

    class _FakeParsedCert:
        signature_hash_algorithm = _FakeHashAlgo()

        def public_key(self):
            return _FakeStrongKey()

    monkeypatch.setattr(mod.x509, "load_der_x509_certificate", lambda der: _FakeParsedCert())
    # _FakeStrongKey does not inherit from rsa.RSAPublicKey, so the
    # isinstance() check in _crypto_findings() naturally skips the
    # key-size branch here -- this test isolates the signature-hash check.
    findings = mod._crypto_findings(b"irrelevant-bytes", "example.com:443")
    categories = {f["category"] for f in findings}
    assert categories == {"tls_weak_signature_algorithm"}


@pytest.mark.skipif(not HAVE_CRYPTOGRAPHY, reason="cryptography not installed in this environment")
def test_crypto_findings_no_finding_for_strong_cert():
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(issuer).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
        .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    findings = _classify_cert(_cert(not_after=_not_after_str(365)), der, "TLSv1.3", "example.com", 443)
    categories = {f["category"] for f in findings}
    assert "tls_weak_signature_algorithm" not in categories
    assert "tls_weak_key_size" not in categories


# ── adapter.run() end to end ───────────────────────────────────────────

class _FakeSSLSocket:
    def __init__(self, cert, der_cert, tls_version):
        self._cert = cert
        self._der_cert = der_cert
        self._tls_version = tls_version

    def getpeercert(self, binary_form=False):
        return self._der_cert if binary_form else self._cert

    def cipher(self):
        return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    def version(self):
        return self._tls_version

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _FakeRawSocket:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _patch_handshake(monkeypatch, cert, der_cert=None, tls_version="TLSv1.3"):
    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout=None: _FakeRawSocket())
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket",
                         lambda self, sock, server_hostname=None: _FakeSSLSocket(cert, der_cert, tls_version))


def test_run_reports_expiry_warning(monkeypatch):
    _patch_handshake(monkeypatch, _cert(not_after=_not_after_str(5)))
    adapter = TlsInspectorAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "ok"
    categories = {f["category"] for f in result.normalized_findings}
    assert "tls_cert_expiry_warning" in categories


def test_run_respects_custom_window_params(monkeypatch):
    _patch_handshake(monkeypatch, _cert(not_after=_not_after_str(5)))
    adapter = TlsInspectorAdapter()
    result = adapter.run(target="example.com", params={"critical_window_days": 3, "warning_window_days": 10},
                          scope_snapshot=LAB_SCOPE, timeout_s=5)
    f = next(f for f in result.normalized_findings if f["category"] == "tls_cert_expiry_warning")
    assert f["severity_hint"] == "MEDIUM"  # 5 days out, not within critical_window_days=3


def test_run_blocks_out_of_scope_target(monkeypatch):
    _patch_handshake(monkeypatch, _cert())
    adapter = TlsInspectorAdapter()
    result = adapter.run(target="not-in-scope.net", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "blocked"


def test_run_handles_connection_error(monkeypatch):
    def boom(addr, timeout=None):
        raise OSError("connection refused")
    monkeypatch.setattr(socket, "create_connection", boom)
    adapter = TlsInspectorAdapter()
    result = adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert result.exit_status == "error"


def test_run_uses_cert_none_verify_mode(monkeypatch):
    """(v31) The whole point of the switch away from the default
    verifying context -- see module docstring. Asserts the adapter
    configures check_hostname=False / verify_mode=CERT_NONE on the
    context it builds, rather than asserting indirectly."""
    captured = {}
    real_wrap_socket = ssl.SSLContext.wrap_socket

    def fake_wrap_socket(self, sock, server_hostname=None):
        captured["check_hostname"] = self.check_hostname
        captured["verify_mode"] = self.verify_mode
        return _FakeSSLSocket(_cert(), None, "TLSv1.3")

    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout=None: _FakeRawSocket())
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", fake_wrap_socket)
    adapter = TlsInspectorAdapter()
    adapter.run(target="example.com", params={}, scope_snapshot=LAB_SCOPE, timeout_s=5)
    assert captured["check_hostname"] is False
    assert captured["verify_mode"] == ssl.CERT_NONE
