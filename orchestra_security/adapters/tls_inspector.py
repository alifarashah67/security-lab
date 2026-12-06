# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/tls_inspector.py — safe TLS/certificate
inspection. Stdlib ssl+socket only, read-only handshake, no exploitation
of TLS behavior (no downgrade attempts, no cipher fuzzing).

**(v31) Live TLS certificate expiry & misconfiguration scan.** Originally
(v1) this adapter only flagged an outdated negotiated protocol version
and an ALREADY-expired certificate. v31 significantly extends the
certificate classification into a genuine expiry/misconfig scan:

- **Expiry now has WARNING windows, not just "already expired"** --
  the same day-window severity scaling `adapters/domain_expiry_check.py`
  (v26) already established for domain expiry: CRITICAL if already
  expired, HIGH if within `critical_window_days` (default 7), MEDIUM if
  within `warning_window_days` (default 30), no finding otherwise.
- **Self-signed certificate detection** -- issuer == subject on the
  presented certificate. A structural, not cryptographic, check (this
  does not verify the self-signature itself, only that no distinct
  issuer is claimed) -- sufficient to flag the common case, honestly
  scoped in the "what this does NOT do" note below.
- **Hostname mismatch detection** -- the requested host is checked
  against the certificate's `commonName` and every `DNS` entry in
  `subjectAltName` (with basic `*.example.com` left-most-label wildcard
  support, no deeper wildcard matching).
- **(optional, `cryptography` package) weak signature algorithm /
  weak key size** -- same "prefer the optional `cryptography` package
  when installed, degrade to an honest skip otherwise" pattern
  `gcp_scan.py`/`pdf_signing.py` already use. Flags an MD5/SHA-1
  certificate signature hash, and an RSA key smaller than 2048 bits.
  EC keys are not size-checked (a 256-bit EC key is not "weak" the way
  a 256-bit RSA key would be -- comparing key sizes across algorithms
  is meaningless).

**Why this now connects WITHOUT certificate verification** (a
deliberate v31 change from v1's `ssl.create_default_context()`, which
verifies by default): a self-signed or hostname-mismatched certificate
made `wrap_socket()` itself raise `ssl.SSLCertVerificationError` under
the old default-verifying context, which this adapter caught and
reported as `exit_status="error"` -- meaning v1 could never actually
PRODUCE a self-signed or hostname-mismatch FINDING; it could only ever
fail to connect. v31 connects with `CERT_NONE` / `check_hostname=False`
instead (the same posture professional TLS-scanning tools like
sslyze/testssl.sh use -- the scan's job is to report what certificate
IS presented, not to enforce a browser's trust policy) and does its
OWN manual expiry/self-signed/hostname classification against whatever
certificate comes back, over the same encrypted TLS channel a verifying
client would also use.

**What this does NOT do** (honesty, not a roadmap): does not build or
validate a full certificate CHAIN (no intermediate/root fetching, no
revocation/OCSP/CRL checking) -- self-signed detection is the single
structural "issuer == subject" check on the leaf certificate only, not
a substitute for real chain-of-trust validation. Does not enumerate
supported cipher suites or attempt a downgrade handshake (this makes
exactly one handshake, with Python's default cipher/protocol
negotiation) -- "weak TLS protocol" is what THIS handshake negotiated,
not an exhaustive survey of every protocol/cipher the server would
accept. Wildcard hostname matching only supports the single
left-most-label form (`*.example.com`); does not implement RFC 6125's
full matching rules.
"""

import datetime
import socket
import ssl
import time

from .. import scope as scope_mod
from .base import AdapterResult, BaseAdapter

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import rsa
    HAVE_CRYPTOGRAPHY = True
except ImportError:
    HAVE_CRYPTOGRAPHY = False

VERSION = "2.0-stdlib-expiry-misconfig"

_DEFAULT_WARNING_WINDOW_DAYS = 30
_DEFAULT_CRITICAL_WINDOW_DAYS = 7
_WEAK_SIGNATURE_HASHES = {"md5", "sha1"}
_MIN_RSA_KEY_BITS = 2048


class TlsInspectorAdapter(BaseAdapter):
    name = "tls_inspector"
    version = VERSION
    category = "tls_inspection"

    @classmethod
    def is_available(cls):
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        host = target
        params = params or {}
        port = int(params.get("port") or 443)
        warning_window_days = int(params.get("warning_window_days", _DEFAULT_WARNING_WINDOW_DAYS))
        critical_window_days = int(params.get("critical_window_days", _DEFAULT_CRITICAL_WINDOW_DAYS))
        expected_ips = scope_snapshot.get("resolved_ips") or []
        try:
            scope_mod.validate_target(scope_snapshot, host, port=port, protocol="https",
                                       recheck_dns=True, expected_ips=expected_ips)

            # (v31) Deliberately NOT the default verifying context -- see
            # module docstring's "why this now connects WITHOUT
            # certificate verification" note. Still a real TLS handshake
            # (confidentiality of the observation channel is unaffected);
            # only the client-side TRUST decision is disabled so a
            # self-signed/expired/mismatched cert can be INSPECTED and
            # reported as a finding instead of aborting the connection.
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=timeout_s) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    der_cert = ssock.getpeercert(binary_form=True)
                    cipher = ssock.cipher()
                    tls_version = ssock.version()

            lines = [f"host={host} port={port} tls_version={tls_version} cipher={cipher}"]
            for k, v in (cert or {}).items():
                lines.append(f"{k}: {v}")

            findings = _classify_cert(
                cert, der_cert, tls_version, host, port,
                warning_window_days=warning_window_days, critical_window_days=critical_window_days,
            )
            return AdapterResult(
                exit_status="ok", tool_name=self.name, tool_version=self.version,
                raw_stdout="\n".join(lines).encode("utf-8"),
                normalized_findings=findings,
                started_at=started, finished_at=time.time(),
            )
        except scope_mod.ScopeViolation as e:
            return AdapterResult(exit_status="blocked", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())
        except (OSError, ssl.SSLError) as e:
            return AdapterResult(exit_status="error", tool_name=self.name, tool_version=self.version,
                                  error_message=str(e), started_at=started, finished_at=time.time())


def _classify_cert(cert, der_cert, tls_version, host, port, *,
                    warning_window_days=_DEFAULT_WARNING_WINDOW_DAYS,
                    critical_window_days=_DEFAULT_CRITICAL_WINDOW_DAYS):
    findings = []
    endpoint = f"{host}:{port}"
    cert = cert or {}

    if tls_version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        findings.append({
            "title": f"Outdated TLS protocol negotiated: {tls_version}",
            "category": "weak_tls_config",
            "affected_asset": endpoint, "endpoint": endpoint,
            "severity_hint": "HIGH",
            "deterministic_reasoning": f"Handshake negotiated {tls_version}, which is deprecated.",
            "remediation_recommendation": "Disable TLS versions below 1.2 on this server.",
        })

    findings.extend(_expiry_findings(cert, endpoint, warning_window_days, critical_window_days))
    findings.extend(_self_signed_finding(cert, endpoint))
    findings.extend(_hostname_mismatch_finding(cert, host, endpoint))
    if HAVE_CRYPTOGRAPHY and der_cert:
        findings.extend(_crypto_findings(der_cert, endpoint))
    return findings


def _parse_not_after(not_after):
    return datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=datetime.timezone.utc)


def _expiry_findings(cert, endpoint, warning_window_days, critical_window_days):
    not_after = cert.get("notAfter")
    if not not_after:
        return []
    try:
        expiry = _parse_not_after(not_after)
    except ValueError:
        return []  # unparseable date -- do not fabricate a finding from data we can't trust

    days_left = (expiry - datetime.datetime.now(datetime.timezone.utc)).days
    if days_left < 0:
        return [{
            "title": "TLS certificate has expired",
            "category": "expired_certificate",
            "affected_asset": endpoint, "endpoint": endpoint,
            "severity_hint": "CRITICAL",
            "deterministic_reasoning": f"Certificate notAfter={not_after} is {abs(days_left)} day(s) "
                                       f"in the past.",
            "remediation_recommendation": "Renew this certificate immediately.",
        }]
    if days_left <= critical_window_days:
        return [{
            "title": f"TLS certificate expires in {days_left} day(s)",
            "category": "tls_cert_expiry_warning",
            "affected_asset": endpoint, "endpoint": endpoint,
            "severity_hint": "HIGH",
            "deterministic_reasoning": f"Certificate notAfter={not_after}, {days_left} day(s) from "
                                       f"now -- within the {critical_window_days}-day critical window.",
            "remediation_recommendation": "Renew this certificate now -- it is inside the critical "
                                          "expiry window.",
        }]
    if days_left <= warning_window_days:
        return [{
            "title": f"TLS certificate expires in {days_left} day(s)",
            "category": "tls_cert_expiry_warning",
            "affected_asset": endpoint, "endpoint": endpoint,
            "severity_hint": "MEDIUM",
            "deterministic_reasoning": f"Certificate notAfter={not_after}, {days_left} day(s) from "
                                       f"now -- within the {warning_window_days}-day warning window.",
            "remediation_recommendation": "Confirm auto-renewal is enabled, or renew manually before "
                                          "this certificate reaches its critical expiry window.",
        }]
    return []


def _dn_to_dict(dn_sequence):
    d = {}
    for rdn in dn_sequence or ():
        for key, value in rdn:
            d[key] = value
    return d


def _self_signed_finding(cert, endpoint):
    subject = _dn_to_dict(cert.get("subject"))
    issuer = _dn_to_dict(cert.get("issuer"))
    if subject and subject == issuer:
        return [{
            "title": "TLS certificate is self-signed",
            "category": "tls_self_signed_certificate",
            "affected_asset": endpoint, "endpoint": endpoint,
            "severity_hint": "MEDIUM",
            "deterministic_reasoning": f"Certificate subject ({subject}) is identical to its issuer -- "
                                       f"no distinct, third-party-issued chain of trust. (Structural "
                                       f"check only -- the self-signature itself is not cryptographically "
                                       f"verified; see module docstring.)",
            "remediation_recommendation": "Replace with a certificate issued by a trusted CA (or an "
                                          "internal CA distributed to and trusted by every client) "
                                          "unless self-signing is a deliberate, documented choice for "
                                          "an internal-only service.",
        }]
    return []


def _cert_dns_names(cert):
    names = []
    common_name = _dn_to_dict(cert.get("subject")).get("commonName")
    if common_name:
        names.append(common_name)
    for entry_type, value in cert.get("subjectAltName") or ():
        if entry_type == "DNS":
            names.append(value)
    return names


def _hostname_matches(pattern, host):
    pattern = (pattern or "").lower()
    host = (host or "").lower()
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        return host.endswith(suffix) and host.count(".") == pattern.count(".")
    return False


def _hostname_mismatch_finding(cert, host, endpoint):
    names = _cert_dns_names(cert)
    if not names:
        return []  # no identity claimed at all -- nothing to compare against
    if any(_hostname_matches(n, host) for n in names):
        return []
    return [{
        "title": f"TLS certificate does not match hostname {host}",
        "category": "tls_hostname_mismatch",
        "affected_asset": endpoint, "endpoint": endpoint,
        "severity_hint": "HIGH",
        "deterministic_reasoning": f"Connected to {host}, but the presented certificate's identity "
                                   f"names are {names}, none of which match {host}.",
        "remediation_recommendation": "Serve a certificate whose subjectAltName includes this "
                                      "hostname, or correct the DNS/routing so this hostname reaches "
                                      "the server holding the matching certificate.",
    }]


def _crypto_findings(der_cert, endpoint):
    """Only reached when HAVE_CRYPTOGRAPHY is True -- see module
    docstring's "optional cryptography package" note. Never raises: a
    certificate `cryptography` itself can't parse produces no finding
    here rather than aborting the whole scan (the stdlib-derived
    findings above still stand)."""
    try:
        parsed = x509.load_der_x509_certificate(der_cert)
    except ValueError:
        return []

    findings = []
    try:
        hash_algo = parsed.signature_hash_algorithm
        algo_name = (hash_algo.name if hash_algo else "").lower()
    except Exception:
        algo_name = ""
    if algo_name in _WEAK_SIGNATURE_HASHES:
        findings.append({
            "title": f"TLS certificate signed with weak hash algorithm ({algo_name})",
            "category": "tls_weak_signature_algorithm",
            "affected_asset": endpoint, "endpoint": endpoint,
            "severity_hint": "MEDIUM",
            "deterministic_reasoning": f"Certificate signature_hash_algorithm is {algo_name!r}, "
                                       f"which is cryptographically broken/deprecated for signing.",
            "remediation_recommendation": "Re-issue this certificate using SHA-256 or stronger.",
        })

    try:
        public_key = parsed.public_key()
    except Exception:
        public_key = None
    if isinstance(public_key, rsa.RSAPublicKey) and public_key.key_size < _MIN_RSA_KEY_BITS:
        findings.append({
            "title": f"TLS certificate uses a weak RSA key ({public_key.key_size} bits)",
            "category": "tls_weak_key_size",
            "affected_asset": endpoint, "endpoint": endpoint,
            "severity_hint": "MEDIUM",
            "deterministic_reasoning": f"Certificate's RSA public key is {public_key.key_size} bits, "
                                       f"below the {_MIN_RSA_KEY_BITS}-bit minimum considered safe.",
            "remediation_recommendation": f"Re-issue this certificate with an RSA key of at least "
                                          f"{_MIN_RSA_KEY_BITS} bits, or switch to an EC key (P-256 or "
                                          f"stronger).",
        })
    return findings
