# -*- coding: utf-8 -*-
"""
orchestra_security/pcap_analysis.py — network traffic (.pcap) import
and deterministic analysis (v22).

**Zero third-party dependencies, by design**: parses the classic
libpcap file format (magic `0xa1b2c3d4`/`0xd4c3b2a1`), Ethernet II
framing, IPv4, and TCP/UDP headers using only Python's stdlib `struct`
module — no `scapy`, no `dpkt`, no `pyshark` (which itself shells out
to `tshark`). Same "static-data-only, zero network/subprocess calls"
posture as iac_scan.py/mobile_scan.py: this module never opens a
socket, never spawns a process, and never touches anything but the
bytes it is given.

**What this does NOT support** (honesty, not a roadmap): pcapng
(`0x0A0D0D0A` magic — the modern Wireshark default save format) is
explicitly detected and rejected with a clear error rather than
silently producing zero results — a user exporting from Wireshark must
use "File > Export Specified Packets... > .pcap (not .pcapng)" or
`editcap`/`tshark -F pcap` first. Only Ethernet II link-layer framing
(the overwhelming majority of real captures) is parsed; other
`network` link-types in the global header are rejected the same
explicit way. Only IPv4 is parsed (no IPv6). VLAN tags (802.1Q),
IP options, and TCP options are skipped structurally (their length is
read from the header, but their content is not interpreted) rather
than mis-parsed as payload.

**What "analysis" means here**: this module does NOT reassemble TCP
streams, decrypt anything, or attempt any protocol dissection beyond
looking at (a) the destination port to recognize a small set of
well-known plaintext protocols, and (b) the raw per-packet payload
bytes for a small set of fixed, well-known plaintext-credential
markers (`Authorization: Basic `, FTP's `USER `/`PASS ` commands). This
is a deliberately narrow, deterministic pattern match — the same
"deterministic evidence, not an AI guess" posture every other adapter
in this codebase follows — not a full protocol analyzer. It will not
catch a plaintext credential sent in a non-standard format, split
across TCP segments, or over a protocol/port this module doesn't
recognize.

**Findings never include the actual secret value**: when a cleartext
Authorization/FTP credential marker is found, the finding says WHERE
and HOW MANY times (host:port, protocol, packet count) — it never
decodes or reproduces the actual Base64 credential or FTP password
into any finding, evidence summary, or log line, so a review of this
tool's own output cannot itself leak the captured secret.
"""

import struct

_PCAP_MAGIC_LE = 0xa1b2c3d4  # little-endian native
_PCAP_MAGIC_BE = 0xd4c3b2a1  # byte-swapped (file endianness differs from parser's)
_PCAPNG_MAGIC = 0x0A0D0D0A
_LINKTYPE_ETHERNET = 1

_ETHERTYPE_IPV4 = 0x0800
_IPPROTO_TCP = 6
_IPPROTO_UDP = 17

# port -> (protocol name, is inherently plaintext)
_WELL_KNOWN_PLAINTEXT_PORTS = {
    21: "FTP", 23: "Telnet", 80: "HTTP", 161: "SNMP", 143: "IMAP", 110: "POP3",
}

_SENSITIVE_FTP_MARKERS = (b"USER ", b"PASS ")
_HTTP_BASIC_AUTH_MARKER = b"Authorization: Basic "


class PcapParseError(ValueError):
    pass


def parse_pcap(raw_bytes):
    """Returns a list of packet dicts:
    {protocol: "TCP"/"UDP", src_ip, src_port, dst_ip, dst_port, payload}
    (payload is the raw bytes after the transport header -- TCP/UDP
    options are not further interpreted). Raises PcapParseError for
    pcapng input, an unsupported link type, or a truncated/malformed
    file -- never silently returns a partial result for a corrupt
    file."""
    if len(raw_bytes) < 24:
        raise PcapParseError("file is too small to contain a valid pcap global header")

    magic = struct.unpack("<I", raw_bytes[0:4])[0]
    if magic == _PCAPNG_MAGIC or struct.unpack(">I", raw_bytes[0:4])[0] == _PCAPNG_MAGIC:
        raise PcapParseError(
            "this is a pcapng file, not classic pcap -- re-export as 'pcap' "
            "(not 'pcapng') from Wireshark, or convert with `tshark -F pcap`"
        )
    if magic == _PCAP_MAGIC_LE:
        endian = "<"
    elif magic == _PCAP_MAGIC_BE:
        endian = ">"
    else:
        raise PcapParseError(f"not a recognized pcap file (unexpected magic number {magic:#010x})")

    (_maj, _min, _tz, _sigfigs, _snaplen, network) = struct.unpack(endian + "HHiIII", raw_bytes[4:24])
    if network != _LINKTYPE_ETHERNET:
        raise PcapParseError(
            f"unsupported link-layer type {network} -- only Ethernet (type 1) captures are parsed"
        )

    packets = []
    offset = 24
    while offset < len(raw_bytes):
        if offset + 16 > len(raw_bytes):
            raise PcapParseError(f"truncated packet record header at byte offset {offset}")
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", raw_bytes[offset:offset + 16])
        offset += 16
        if offset + incl_len > len(raw_bytes):
            raise PcapParseError(f"truncated packet data at byte offset {offset} (declared {incl_len} bytes)")
        frame = raw_bytes[offset:offset + incl_len]
        offset += incl_len

        pkt = _parse_ethernet_frame(frame)
        if pkt is not None:
            packets.append(pkt)

    return packets


def _parse_ethernet_frame(frame):
    if len(frame) < 14:
        return None  # too short to contain an Ethernet header -- skip, don't fail the whole capture
    ethertype = struct.unpack(">H", frame[12:14])[0]
    payload = frame[14:]
    if ethertype == 0x8100:  # single 802.1Q VLAN tag -- skip the 4-byte tag, re-read ethertype
        if len(payload) < 4:
            return None
        ethertype = struct.unpack(">H", payload[2:4])[0]
        payload = payload[4:]
    if ethertype != _ETHERTYPE_IPV4:
        return None  # not IPv4 (ARP, IPv6, etc.) -- out of scope, skip rather than fail
    return _parse_ipv4(payload)


def _parse_ipv4(data):
    if len(data) < 20:
        return None
    ver_ihl = data[0]
    version = ver_ihl >> 4
    ihl_words = ver_ihl & 0x0F
    if version != 4 or ihl_words < 5:
        return None
    ihl_bytes = ihl_words * 4
    if len(data) < ihl_bytes:
        return None
    proto = data[9]
    src_ip = ".".join(str(b) for b in data[12:16])
    dst_ip = ".".join(str(b) for b in data[16:20])
    transport = data[ihl_bytes:]

    if proto == _IPPROTO_TCP:
        return _parse_tcp(transport, src_ip, dst_ip)
    if proto == _IPPROTO_UDP:
        return _parse_udp(transport, src_ip, dst_ip)
    return None  # ICMP or another IP protocol -- out of scope for this module


def _parse_tcp(data, src_ip, dst_ip):
    if len(data) < 20:
        return None
    src_port, dst_port = struct.unpack(">HH", data[0:4])
    data_offset_words = (data[12] >> 4)
    header_bytes = data_offset_words * 4
    if header_bytes < 20 or len(data) < header_bytes:
        return None
    payload = data[header_bytes:]
    return {"protocol": "TCP", "src_ip": src_ip, "src_port": src_port,
            "dst_ip": dst_ip, "dst_port": dst_port, "payload": payload}


def _parse_udp(data, src_ip, dst_ip):
    if len(data) < 8:
        return None
    src_port, dst_port, length, _checksum = struct.unpack(">HHHH", data[0:8])
    payload = data[8:]
    return {"protocol": "UDP", "src_ip": src_ip, "src_port": src_port,
            "dst_ip": dst_ip, "dst_port": dst_port, "payload": payload}


# ── deterministic classification over the parsed packets ─────────────

def analyze_packets(packets):
    """Returns a list of raw-finding dicts (same shape every other
    import adapter in this codebase produces). Groups by
    (dst_ip, dst_port, category) so ONE finding is created per
    endpoint+issue, with a packet_count, rather than one finding per
    packet (which would flood an assessment with thousands of
    near-duplicate findings for a single chatty plaintext session)."""
    plaintext_protocol_hits = {}   # (dst_ip, dst_port, proto_name) -> count
    cleartext_cred_hits = {}       # (dst_ip, dst_port, marker_label) -> count

    for pkt in packets:
        dst_port = pkt["dst_port"]
        proto_name = _WELL_KNOWN_PLAINTEXT_PORTS.get(dst_port)
        if proto_name:
            key = (pkt["dst_ip"], dst_port, proto_name)
            plaintext_protocol_hits[key] = plaintext_protocol_hits.get(key, 0) + 1

        payload = pkt["payload"]
        if _HTTP_BASIC_AUTH_MARKER in payload:
            key = (pkt["dst_ip"], dst_port, "HTTP Basic Authentication")
            cleartext_cred_hits[key] = cleartext_cred_hits.get(key, 0) + 1
        for marker in _SENSITIVE_FTP_MARKERS:
            if marker in payload:
                key = (pkt["dst_ip"], dst_port, "FTP USER/PASS command")
                cleartext_cred_hits[key] = cleartext_cred_hits.get(key, 0) + 1
                break  # count once per packet even if both USER and PASS markers somehow both match

    findings = []
    for (dst_ip, dst_port, proto_name), count in sorted(plaintext_protocol_hits.items()):
        findings.append({
            "title": f"Unencrypted {proto_name} traffic observed to {dst_ip}:{dst_port}",
            "category": "pcap_insecure_protocol",
            "severity_hint": "MEDIUM",
            "affected_asset": dst_ip,
            "endpoint": f"{dst_ip}:{dst_port}",
            "deterministic_reasoning": (
                f"Packet capture analysis found {count} packet(s) sent to {dst_ip}:{dst_port}, "
                f"the well-known port for {proto_name}, which transmits data (including any "
                f"credentials) in cleartext by design."
            ),
            "remediation_recommendation": (
                f"Replace {proto_name} with its encrypted equivalent (e.g. SFTP/FTPS instead of "
                f"FTP, SSH instead of Telnet, HTTPS instead of HTTP, SNMPv3 instead of SNMPv1/v2c) "
                f"or tunnel it over an encrypted channel (VPN, SSH port-forward)."
            ),
        })

    for (dst_ip, dst_port, marker_label), count in sorted(cleartext_cred_hits.items()):
        findings.append({
            "title": f"Cleartext credential marker ({marker_label}) observed to {dst_ip}:{dst_port}",
            "category": "pcap_cleartext_credentials",
            "severity_hint": "CRITICAL",
            "affected_asset": dst_ip,
            "endpoint": f"{dst_ip}:{dst_port}",
            "deterministic_reasoning": (
                f"Packet capture analysis found {count} packet(s) containing a {marker_label} "
                f"pattern sent to {dst_ip}:{dst_port} over an unencrypted connection. The actual "
                f"credential value is deliberately NOT reproduced in this finding."
            ),
            "remediation_recommendation": (
                "Rotate any credential that may have been transmitted in this capture immediately, "
                "and move this authentication flow to an encrypted transport (HTTPS/TLS, SFTP, SSH) "
                "so credentials are never sent in cleartext."
            ),
        })

    return findings
