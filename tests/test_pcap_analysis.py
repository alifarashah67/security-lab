# -*- coding: utf-8 -*-
"""tests/test_pcap_analysis.py — v22's pcap network traffic import and
deterministic analysis (orchestra_security/pcap_analysis.py), its
adapter (adapters/pcap_adapter.py), and the import route. Builds
synthetic classic-pcap byte streams by hand (struct-packed Ethernet/
IPv4/TCP/UDP frames) rather than shipping a binary fixture file, same
spirit as test_container_scan.py building JSON docs inline."""

import io
import struct

import pytest

from orchestra_security import compliance, pcap_analysis, storage
from orchestra_security.adapters.pcap_adapter import PcapAdapter

_PCAP_MAGIC = 0xa1b2c3d4
_ETHERTYPE_IPV4 = 0x0800


def _ip_bytes(ip):
    return bytes(int(o) for o in ip.split("."))


def _ipv4_header(proto, src_ip, dst_ip, payload_len_after_ip_header):
    total_len = 20 + payload_len_after_ip_header
    return struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0, total_len, 0, 0, 64, proto, 0, _ip_bytes(src_ip), _ip_bytes(dst_ip),
    )


def _tcp_segment(src_port, dst_port, payload):
    header = struct.pack(">HHIIBBHHH", src_port, dst_port, 0, 0, 0x50, 0x18, 8192, 0, 0)
    return header + payload


def _udp_datagram(src_port, dst_port, payload):
    header = struct.pack(">HHHH", src_port, dst_port, 8 + len(payload), 0)
    return header + payload


def _ethernet_frame(ip_packet):
    return (b"\x00" * 6) + (b"\x11" * 6) + struct.pack(">H", _ETHERTYPE_IPV4) + ip_packet


def _global_header(network=1):
    return struct.pack("<IHHiIII", _PCAP_MAGIC, 2, 4, 0, 0, 65535, network)


def _record(frame):
    return struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame


def _build_pcap(segments, network=1):
    """segments: list of (proto_num, src_ip, src_port, dst_ip, dst_port, transport_bytes)"""
    out = _global_header(network)
    for proto_num, src_ip, dst_ip, transport_bytes in segments:
        ip_hdr = _ipv4_header(proto_num, src_ip, dst_ip, len(transport_bytes))
        frame = _ethernet_frame(ip_hdr + transport_bytes)
        out += _record(frame)
    return out


def _tcp_pcap(src_ip, src_port, dst_ip, dst_port, payload=b""):
    transport = _tcp_segment(src_port, dst_port, payload)
    return _build_pcap([(6, src_ip, dst_ip, transport)])


def _udp_pcap(src_ip, src_port, dst_ip, dst_port, payload=b""):
    transport = _udp_datagram(src_port, dst_port, payload)
    return _build_pcap([(17, src_ip, dst_ip, transport)])


# ── parse_pcap() ──────────────────────────────────────────────────────

def test_parse_pcap_rejects_too_small_file():
    with pytest.raises(pcap_analysis.PcapParseError):
        pcap_analysis.parse_pcap(b"short")


def test_parse_pcap_rejects_pcapng():
    pcapng_header = struct.pack("<I", 0x0A0D0D0A) + b"\x00" * 20
    with pytest.raises(pcap_analysis.PcapParseError, match="pcapng"):
        pcap_analysis.parse_pcap(pcapng_header)


def test_parse_pcap_rejects_bad_magic():
    with pytest.raises(pcap_analysis.PcapParseError, match="magic"):
        pcap_analysis.parse_pcap(b"\xff\xff\xff\xff" + b"\x00" * 20)


def test_parse_pcap_rejects_non_ethernet_linktype():
    raw = _global_header(network=101)  # LINKTYPE_RAW, not supported
    with pytest.raises(pcap_analysis.PcapParseError, match="link-layer"):
        pcap_analysis.parse_pcap(raw)


def test_parse_pcap_rejects_truncated_packet_data():
    raw = _global_header() + struct.pack("<IIII", 0, 0, 100, 100) + b"\x00" * 10
    with pytest.raises(pcap_analysis.PcapParseError, match="truncated"):
        pcap_analysis.parse_pcap(raw)


def test_parse_pcap_extracts_tcp_packet():
    raw = _tcp_pcap("10.0.0.1", 55555, "93.184.216.34", 80, b"GET / HTTP/1.1\r\n")
    packets = pcap_analysis.parse_pcap(raw)
    assert len(packets) == 1
    p = packets[0]
    assert p["protocol"] == "TCP"
    assert p["src_ip"] == "10.0.0.1"
    assert p["dst_ip"] == "93.184.216.34"
    assert p["dst_port"] == 80
    assert p["payload"] == b"GET / HTTP/1.1\r\n"


def test_parse_pcap_extracts_udp_packet():
    raw = _udp_pcap("10.0.0.1", 55555, "8.8.8.8", 53, b"\x00\x01dnsquery")
    packets = pcap_analysis.parse_pcap(raw)
    assert len(packets) == 1
    assert packets[0]["protocol"] == "UDP"
    assert packets[0]["dst_port"] == 53


def test_parse_pcap_skips_non_ipv4_ethertype():
    frame = (b"\x00" * 6) + (b"\x11" * 6) + struct.pack(">H", 0x0806) + b"\x00" * 28  # ARP
    raw = _global_header() + _record(frame)
    packets = pcap_analysis.parse_pcap(raw)
    assert packets == []


def test_parse_pcap_multiple_packets():
    raw = _global_header()
    raw += _record(_ethernet_frame(_ipv4_header(6, "10.0.0.1", "1.2.3.4", 20) + _tcp_segment(1000, 80, b"")))
    raw += _record(_ethernet_frame(_ipv4_header(17, "10.0.0.1", "8.8.8.8", 8) + _udp_datagram(1001, 53, b"")))
    packets = pcap_analysis.parse_pcap(raw)
    assert len(packets) == 2


# ── analyze_packets() — insecure protocol detection ───────────────────

def test_analyze_flags_ftp_traffic():
    raw = _tcp_pcap("10.0.0.5", 40000, "203.0.113.10", 21, b"USER admin\r\n")
    packets = pcap_analysis.parse_pcap(raw)
    findings = pcap_analysis.analyze_packets(packets)
    categories = {f["category"] for f in findings}
    assert "pcap_insecure_protocol" in categories
    assert "pcap_cleartext_credentials" in categories  # USER marker also present


def test_analyze_flags_telnet_traffic():
    raw = _tcp_pcap("10.0.0.5", 40001, "203.0.113.11", 23, b"login: root")
    packets = pcap_analysis.parse_pcap(raw)
    findings = pcap_analysis.analyze_packets(packets)
    assert any(f["category"] == "pcap_insecure_protocol" for f in findings)
    assert all("root" not in f["title"] and "root" not in f["deterministic_reasoning"] for f in findings)


def test_analyze_ignores_https_traffic():
    raw = _tcp_pcap("10.0.0.5", 40002, "203.0.113.12", 443, b"\x16\x03\x01encryptedtlsdata")
    packets = pcap_analysis.parse_pcap(raw)
    findings = pcap_analysis.analyze_packets(packets)
    assert findings == []


def test_analyze_flags_http_basic_auth_without_leaking_credential():
    raw = _tcp_pcap("10.0.0.5", 40003, "203.0.113.13", 80,
                     b"GET /secret HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNzd29yZA==\r\n\r\n")
    packets = pcap_analysis.parse_pcap(raw)
    findings = pcap_analysis.analyze_packets(packets)
    cred_findings = [f for f in findings if f["category"] == "pcap_cleartext_credentials"]
    assert len(cred_findings) == 1
    assert cred_findings[0]["severity_hint"] == "CRITICAL"
    # the actual base64 credential must never appear in the finding
    combined = cred_findings[0]["title"] + cred_findings[0]["deterministic_reasoning"]
    assert "dXNlcjpwYXNzd29yZA==" not in combined


def test_analyze_groups_multiple_packets_into_one_finding():
    raw = _build_pcap([
        (6, "10.0.0.1", "203.0.113.20", _tcp_segment(1, 21, b"USER a\r\n")),
        (6, "10.0.0.1", "203.0.113.20", _tcp_segment(2, 21, b"PASS b\r\n")),
    ])
    packets = pcap_analysis.parse_pcap(raw)
    findings = pcap_analysis.analyze_packets(packets)
    proto_findings = [f for f in findings if f["category"] == "pcap_insecure_protocol"]
    assert len(proto_findings) == 1  # grouped by (dst_ip, dst_port, proto), not one per packet
    assert "2 packet" in proto_findings[0]["deterministic_reasoning"]


# ── compliance mapping ────────────────────────────────────────────────

def test_pcap_categories_map_to_different_compliance_buckets():
    owasp_cred, *_rest_cred = compliance.map_finding_category("pcap_cleartext_credentials")[:1]
    owasp_proto, *_rest_proto = compliance.map_finding_category("pcap_insecure_protocol")[:1]
    assert owasp_cred == "A02"  # cryptographic failure
    assert owasp_proto == "A05"  # misconfiguration


# ── adapter ────────────────────────────────────────────────────────────

def test_adapter_rejects_wrong_format():
    result = PcapAdapter().run(target="x", params={"raw_bytes": b"", "format": "pcapng"},
                                scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "error"


def test_adapter_rejects_malformed_pcap():
    result = PcapAdapter().run(target="x", params={"raw_bytes": b"not a pcap file", "format": "pcap"},
                                scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "error"


def test_adapter_success():
    raw = _tcp_pcap("10.0.0.1", 4000, "203.0.113.30", 21, b"USER a\r\n")
    result = PcapAdapter().run(target="x", params={"raw_bytes": raw, "format": "pcap"},
                                scope_snapshot={}, timeout_s=5)
    assert result.exit_status == "ok"
    assert len(result.normalized_findings) >= 1


# ── route-level test ──────────────────────────────────────────────────

def test_pcap_import_route(client):
    from tests.conftest import login
    login(client, "pcap-route-user1")
    r = client.post("/security/api/assessments", json={"name": "Pcap Route Test"})
    aid = r.get_json()["assessment"]["id"]

    coll = storage.Collection("pcap-route-user1", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    a["scope_snapshot"] = {"target_host": "127.0.0.1"}
    coll.save(aid, a)

    raw = _tcp_pcap("10.0.0.1", 4000, "203.0.113.30", 21, b"USER a\r\n")
    r = client.post(
        f"/security/api/assessments/{aid}/evidence/import",
        data={"tool_name": "pcap_import", "format": "pcap", "file": (io.BytesIO(raw), "capture.pcap")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 200, r.get_data(as_text=True)
    findings = r.get_json()["findings"]
    assert len(findings) >= 1
    assert any(f["category"] in ("pcap_insecure_protocol", "pcap_cleartext_credentials") for f in findings)


def test_pcap_import_route_rejects_pcapng(client):
    from tests.conftest import login
    login(client, "pcap-route-user2")
    r = client.post("/security/api/assessments", json={"name": "Pcap Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    coll = storage.Collection("pcap-route-user2", "assessments")
    a = coll.load(aid)
    a["state"] = "EVIDENCE_READY"
    a["scope_snapshot"] = {"target_host": "127.0.0.1"}
    coll.save(aid, a)

    pcapng_bytes = struct.pack("<I", 0x0A0D0D0A) + b"\x00" * 40
    r = client.post(
        f"/security/api/assessments/{aid}/evidence/import",
        data={"tool_name": "pcap_import", "format": "pcap", "file": (io.BytesIO(pcapng_bytes), "capture.pcapng")},
        content_type="multipart/form-data",
    )
    # the adapter surfaces the parse failure on the execution record (same convention as
    # every other import adapter's malformed-input handling) rather than an HTTP error status
    assert r.status_code == 200
    body = r.get_json()
    assert body["execution"]["exit_status"] == "error"
    assert body["findings"] == []
