# -*- coding: utf-8 -*-
"""tests/test_vpn_audit.py — v40's offline VPN configuration audit (orchestra_security/vpn_audit.py)."""

import pytest

from orchestra_security import compliance, storage, vpn_audit

OVPN_BAD = """client
dev tun
proto udp
remote vpn.example.com 1194
cipher BF-CBC
auth SHA1
comp-lzo
auth-user-pass
<key>
-----BEGIN PRIVATE KEY-----
TOPSECRETKEYMATERIAL
-----END PRIVATE KEY-----
</key>
"""

OVPN_GOOD = """client
dev tun
proto udp
remote vpn.example.com 1194
remote-cert-tls server
tls-version-min 1.2
cipher AES-256-GCM
data-ciphers AES-256-GCM:CHACHA20-POLY1305
auth SHA256
tls-crypt ta.key
redirect-gateway def1
dhcp-option DNS 10.8.0.1
block-ipv6
"""

WG_BAD = """[Interface]
PrivateKey = aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdef=
Address = 10.0.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = xyz=
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.1:51820
"""

IPSEC_BAD = """config setup
conn legacy
    keyexchange=ikev1
    aggressive=yes
    ike=3des-md5-modp1024
    esp=3des-sha1
    authby=secret
    dpdaction=none
    right=%any
"""


def _cats(findings):
    return {f["category"] for f in findings}


def test_openvpn_weak_config_flags():
    findings, summary = vpn_audit.scan_findings("v1", OVPN_BAD)
    cats = _cats(findings)
    assert summary["format"] == "openvpn"
    assert {"vpn_weak_cipher", "vpn_weak_digest", "vpn_compression_enabled", "vpn_missing_server_check",
            "vpn_key_in_config", "vpn_no_control_channel_guard"} <= cats


def test_openvpn_never_echoes_secret_material():
    findings, summary = vpn_audit.scan_findings("v1", OVPN_BAD)
    blob = repr(findings) + repr(summary)
    assert "TOPSECRETKEYMATERIAL" not in blob


def test_openvpn_good_config_has_no_serious_findings():
    findings, _ = vpn_audit.scan_findings("v1", OVPN_GOOD)
    assert not [f for f in findings if f["severity_hint"] in ("HIGH", "CRITICAL")]
    assert "vpn_weak_cipher" not in _cats(findings) and "vpn_missing_server_check" not in _cats(findings)


def test_wireguard_flags_and_no_key_leak():
    findings, summary = vpn_audit.scan_findings("v1", WG_BAD)
    assert summary["format"] == "wireguard"
    assert {"vpn_ipv6_leak_risk", "vpn_no_preshared_key"} <= _cats(findings)
    assert "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdef" not in repr(findings)


def test_ipsec_flags():
    findings, summary = vpn_audit.scan_findings("v1", IPSEC_BAD)
    assert summary["format"] == "ipsec"
    cats = _cats(findings)
    assert {"vpn_aggressive_mode", "vpn_old_protocol_version", "vpn_weak_dh_group"} <= cats
    assert {"vpn_weak_cipher", "vpn_weak_digest"} & cats


def test_explicit_format_and_label():
    findings, summary = vpn_audit.scan_findings("v1", OVPN_BAD, fmt="openvpn", label="HQ gateway")
    assert summary["label"] == "HQ gateway" and all(f["affected_asset"] == "HQ gateway" for f in findings)


def test_input_validation():
    with pytest.raises(vpn_audit.VpnAuditError, match="required"):
        vpn_audit.scan_findings("v1", "   ")
    with pytest.raises(vpn_audit.VpnAuditError, match="exceeds"):
        vpn_audit.scan_findings("v1", "x" * (vpn_audit.MAX_TEXT_CHARS + 1))
    with pytest.raises(vpn_audit.VpnAuditError, match="format"):
        vpn_audit.scan_findings("v1", OVPN_GOOD, fmt="pptp")
    with pytest.raises(vpn_audit.VpnAuditError, match="recognise"):
        vpn_audit.scan_findings("v1", "hello world, not a vpn config")


def test_findings_have_required_fields():
    findings, _ = vpn_audit.scan_findings("v1", OVPN_BAD)
    for f in findings:
        for k in ("title", "category", "severity_hint", "affected_asset", "endpoint",
                  "deterministic_reasoning", "remediation_recommendation"):
            assert f.get(k), (k, f)


@pytest.mark.parametrize("cat,bucket", [
    ("vpn_weak_cipher", "prefix_fallback"), ("vpn_aggressive_mode", "prefix_fallback"),
    ("vpn_key_in_config", "exact"), ("vpn_credentials_in_config", "exact"),
    ("vpn_weak_psk", "exact"), ("vpn_client_not_verified", "exact")])
def test_compliance_mapping(cat, bucket):
    assert compliance.map_finding_category(cat)[4] == bucket


def test_route(client):
    from tests.conftest import login
    login(client, "vpn-route")
    aid = client.post("/security/api/assessments", json={"name": "VPN"}).get_json()["assessment"]["id"]
    coll = storage.Collection("vpn-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    r = client.post(f"/security/api/assessments/{aid}/vpn-audit/run", json={"config_text": OVPN_BAD, "label": "gw"})
    assert r.status_code == 200
    body = r.get_json()
    assert any(f["category"] == "vpn_weak_cipher" for f in body["findings"])
    assert "TOPSECRETKEYMATERIAL" not in r.get_data(as_text=True)
    assert client.post(f"/security/api/assessments/{aid}/vpn-audit/run", json={"config_text": ""}).status_code == 400
