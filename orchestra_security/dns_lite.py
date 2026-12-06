# -*- coding: utf-8 -*-
"""
orchestra_security/dns_lite.py — minimal, stdlib-only DNS resolver
(v18), supporting exactly the record types `adapters/dns_security_check.py`
needs (TXT and CAA), extended in v23 with CNAME support for
`subdomain_takeover.py`. Python's stdlib `socket.getaddrinfo()` (already used
elsewhere in this codebase for A/AAAA resolution -- see scope.py) has no
support for arbitrary record types, and this project deliberately avoids
adding a third-party dependency (like `dnspython`) for one adapter --
same "stdlib only, no shell, no external process" discipline every
other adapter in this package already follows.

Implements just enough of RFC 1035's wire format to build a query and
parse a response: a single question, DNS name compression-pointer
following in answer records (required -- most real-world resolvers
compress the queried name in every answer), and RDATA parsing for TXT
(one or more length-prefixed character-strings, concatenated) and CAA
(flags byte + length-prefixed tag + value) records. It is NOT a general
DNS library -- no retries beyond one, no TCP fallback for truncated
responses, no DNSSEC validation, no caching. Good enough for "does this
domain publish an SPF/DMARC/CAA record and what does it say," not a
replacement for a real resolver library.

Queries a fixed, well-known public DNS resolver (Cloudflare's
1.1.1.1:53 by default) over UDP -- same "operator-configured, well-known
third-party infrastructure" trust model as every other outbound-call
module in this codebase (cve_enrichment.py, ghsa_enrichment.py,
osv_enrichment.py, ct_recon.py's crt.sh call). This module does NOT
query the target domain's own authoritative nameservers directly (which
would arguably be a more "direct" check but would mean sending a raw
UDP packet AT infrastructure the target organization runs, which is
exactly the kind of direct-target network contact this project's scope
model exists to gate) -- asking a public recursive resolver what it
sees is a strictly passive, standard, non-invasive way any browser or
mail server already does this lookup.
"""

import random
import socket
import struct

DEFAULT_RESOLVER = ("1.1.1.1", 53)
_REQUEST_TIMEOUT_S = 5

TYPE_A = 1
TYPE_MX = 15  # v28 -- email_security_scan.py
TYPE_CNAME = 5  # v23 -- subdomain_takeover.py
TYPE_TXT = 16
TYPE_CAA = 257
CLASS_IN = 1


class DnsQueryError(Exception):
    pass


def _encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        encoded = label.encode("idna") if not label.isascii() else label.encode("ascii")
        if len(encoded) > 63:
            raise DnsQueryError(f"DNS label too long: {label!r}")
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def _decode_name(msg, offset):
    """Returns (name_str, next_offset). Follows ONE level of compression
    pointer chains (a pointer to another pointer is followed too, up to
    a small hop cap to avoid an infinite loop on a malformed response)."""
    labels = []
    hops = 0
    jumped = False
    original_next = None
    while True:
        if offset >= len(msg):
            raise DnsQueryError("truncated DNS message while decoding a name")
        length = msg[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:  # compression pointer
            hops += 1
            if hops > 20:
                raise DnsQueryError("DNS name compression pointer loop")
            if not jumped:
                original_next = offset + 2
                jumped = True
            pointer = ((length & 0x3F) << 8) | msg[offset + 1]
            offset = pointer
            continue
        offset += 1
        labels.append(msg[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), (original_next if jumped else offset)


def query(name, rtype, resolver=DEFAULT_RESOLVER, timeout_s=_REQUEST_TIMEOUT_S):
    """Sends one UDP DNS query for `name`/`rtype` to `resolver` and
    returns a list of decoded RDATA values (strings for TXT/CAA; empty
    list if the name has no records of that type -- NOT an error, same
    "no record found is a normal outcome" framing as every enrichment
    module's "not found" case in this codebase). Raises DnsQueryError on
    a genuine transport/parse failure or a non-zero RCODE other than
    NXDOMAIN (which also just returns [])."""
    txid = random.randint(0, 0xFFFF)
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)  # RD=1 (recursion desired)
    question = _encode_name(name) + struct.pack(">HH", rtype, CLASS_IN)
    packet = header + question

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout_s)
    try:
        sock.sendto(packet, resolver)
        data, _ = sock.recvfrom(65535)
    except OSError as e:
        raise DnsQueryError(f"could not reach DNS resolver {resolver}: {e}")
    finally:
        sock.close()

    if len(data) < 12:
        raise DnsQueryError("truncated DNS response")
    resp_id, flags, qdcount, ancount, _, _ = struct.unpack(">HHHHHH", data[:12])
    if resp_id != txid:
        raise DnsQueryError("DNS response transaction ID mismatch")
    rcode = flags & 0x000F
    if rcode == 3:  # NXDOMAIN
        return []
    if rcode != 0:
        raise DnsQueryError(f"DNS resolver returned RCODE {rcode}")

    offset = 12
    for _ in range(qdcount):
        _, offset = _decode_name(data, offset)
        offset += 4  # QTYPE + QCLASS

    results = []
    for _ in range(ancount):
        _, offset = _decode_name(data, offset)
        if offset + 10 > len(data):
            raise DnsQueryError("truncated DNS answer record")
        atype, aclass, ttl, rdlength = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        offset += rdlength
        if atype != rtype:
            continue
        if rtype == TYPE_TXT:
            results.append(_parse_txt_rdata(rdata))
        elif rtype == TYPE_CAA:
            results.append(_parse_caa_rdata(rdata))
        elif rtype == TYPE_A:
            results.append(".".join(str(b) for b in rdata))
        elif rtype == TYPE_CNAME:
            # the CNAME target is itself a (possibly compressed) DNS name,
            # so decode it from its actual position in the message rather
            # than treating rdata as a standalone buffer
            name, _ = _decode_name(data, offset - rdlength)
            results.append(name)
        elif rtype == TYPE_MX:
            # MX RDATA = 2-byte preference, then a (possibly compressed)
            # exchange domain-name -- same "decode from its actual message
            # position" reasoning as CNAME above, offset by the 2 leading
            # preference bytes.
            if rdlength < 2:
                continue
            preference = struct.unpack(">H", rdata[:2])[0]
            exchange, _ = _decode_name(data, offset - rdlength + 2)
            results.append(f"{preference} {exchange}")
    return results


def _parse_txt_rdata(rdata):
    parts = []
    i = 0
    while i < len(rdata):
        length = rdata[i]
        i += 1
        parts.append(rdata[i:i + length].decode("utf-8", errors="replace"))
        i += length
    return "".join(parts)


def _parse_caa_rdata(rdata):
    if len(rdata) < 2:
        return ""
    flags = rdata[0]
    tag_len = rdata[1]
    tag = rdata[2:2 + tag_len].decode("ascii", errors="replace")
    value = rdata[2 + tag_len:].decode("ascii", errors="replace")
    return f"{flags} {tag} \"{value}\""
