# -*- coding: utf-8 -*-
"""tests/test_dns_lite.py — v18's minimal stdlib DNS resolver
(orchestra_security/dns_lite.py). Builds real DNS wire-format response
packets by hand (no real network call, no socket monkeypatching needed
at this layer since we test the pure encode/decode functions directly,
plus one socket-level test using a monkeypatched socket)."""

import socket
import struct

import pytest

from orchestra_security import dns_lite


def _build_response(txid, qname, qtype, answers, rcode=0):
    """answers: list of (name, rtype, rdata_bytes)"""
    flags = 0x8180 | rcode  # QR=1, RD=1, RA=1
    header = struct.pack(">HHHHHH", txid, flags, 1, len(answers), 0, 0)
    question = dns_lite._encode_name(qname) + struct.pack(">HH", qtype, dns_lite.CLASS_IN)
    body = b""
    for name, rtype, rdata in answers:
        body += dns_lite._encode_name(name) + struct.pack(">HHIH", rtype, dns_lite.CLASS_IN, 300, len(rdata)) + rdata
    return header + question + body


def _txt_rdata(text):
    encoded = text.encode("utf-8")
    return bytes([len(encoded)]) + encoded


def _caa_rdata(flags, tag, value):
    tag_b = tag.encode("ascii")
    return bytes([flags, len(tag_b)]) + tag_b + value.encode("ascii")


class _FakeSocket:
    def __init__(self, response_bytes):
        self._response = response_bytes
        self.sent = None

    def settimeout(self, t):
        pass

    def sendto(self, data, addr):
        self.sent = (data, addr)

    def recvfrom(self, bufsize):
        return self._response, ("1.1.1.1", 53)

    def close(self):
        pass


# ── name encode/decode ───────────────────────────────────────────────

def test_encode_decode_name_roundtrip():
    encoded = dns_lite._encode_name("example.com")
    name, next_offset = dns_lite._decode_name(encoded, 0)
    assert name == "example.com"
    assert next_offset == len(encoded)


def test_decode_name_follows_compression_pointer():
    # First name at offset 0, second name at some later offset uses a
    # pointer back to offset 0.
    first = dns_lite._encode_name("example.com")
    pointer = struct.pack(">H", 0xC000 | 0)  # pointer to offset 0
    msg = first + pointer
    name, _ = dns_lite._decode_name(msg, len(first))
    assert name == "example.com"


# ── TXT / CAA rdata parsing ───────────────────────────────────────────

def test_parse_txt_rdata_single_string():
    assert dns_lite._parse_txt_rdata(_txt_rdata("v=spf1 -all")) == "v=spf1 -all"


def test_parse_txt_rdata_multiple_strings_concatenated():
    rdata = _txt_rdata("v=spf1 ") + _txt_rdata("include:_spf.example.com -all")
    assert dns_lite._parse_txt_rdata(rdata) == "v=spf1 include:_spf.example.com -all"


def test_parse_caa_rdata():
    rdata = _caa_rdata(0, "issue", "letsencrypt.org")
    assert dns_lite._parse_caa_rdata(rdata) == '0 issue "letsencrypt.org"'


# ── query() end-to-end against a fake socket ──────────────────────────

def test_query_returns_txt_records(monkeypatch):
    captured = {}

    def fake_socket_factory(*a, **k):
        sock = _FakeSocket(b"")  # placeholder, replaced below
        captured["sock"] = sock
        return sock

    monkeypatch.setattr(dns_lite.random, "randint", lambda a, b: 0x1234)
    response = _build_response(0x1234, "example.com", dns_lite.TYPE_TXT,
                                [("example.com", dns_lite.TYPE_TXT, _txt_rdata("v=spf1 -all"))])

    def fake_socket_ctor(*a, **k):
        return _FakeSocket(response)

    monkeypatch.setattr(dns_lite.socket, "socket", fake_socket_ctor)
    result = dns_lite.query("example.com", dns_lite.TYPE_TXT)
    assert result == ["v=spf1 -all"]


def test_query_returns_empty_list_for_nxdomain(monkeypatch):
    monkeypatch.setattr(dns_lite.random, "randint", lambda a, b: 0x5678)
    response = _build_response(0x5678, "nonexistent.example", dns_lite.TYPE_TXT, [], rcode=3)
    monkeypatch.setattr(dns_lite.socket, "socket", lambda *a, **k: _FakeSocket(response))
    result = dns_lite.query("nonexistent.example", dns_lite.TYPE_TXT)
    assert result == []


def test_query_raises_on_socket_error(monkeypatch):
    class BoomSocket:
        def settimeout(self, t):
            pass

        def sendto(self, *a, **k):
            raise OSError("network unreachable")

        def close(self):
            pass

    monkeypatch.setattr(dns_lite.socket, "socket", lambda *a, **k: BoomSocket())
    with pytest.raises(dns_lite.DnsQueryError):
        dns_lite.query("example.com", dns_lite.TYPE_TXT)


def test_query_raises_on_txid_mismatch(monkeypatch):
    monkeypatch.setattr(dns_lite.random, "randint", lambda a, b: 0x1111)
    response = _build_response(0x2222, "example.com", dns_lite.TYPE_TXT, [])  # wrong txid
    monkeypatch.setattr(dns_lite.socket, "socket", lambda *a, **k: _FakeSocket(response))
    with pytest.raises(dns_lite.DnsQueryError):
        dns_lite.query("example.com", dns_lite.TYPE_TXT)


# ── CNAME (v23) ────────────────────────────────────────────────────────

def test_query_returns_cname_record(monkeypatch):
    monkeypatch.setattr(dns_lite.random, "randint", lambda a, b: 0x3333)
    cname_target = dns_lite._encode_name("retired-app.herokuapp.com")
    response = _build_response(0x3333, "old.example.com", dns_lite.TYPE_CNAME,
                                [("old.example.com", dns_lite.TYPE_CNAME, cname_target)])
    monkeypatch.setattr(dns_lite.socket, "socket", lambda *a, **k: _FakeSocket(response))
    result = dns_lite.query("old.example.com", dns_lite.TYPE_CNAME)
    assert result == ["retired-app.herokuapp.com"]


def test_query_returns_cname_record_with_compressed_target(monkeypatch):
    """The CNAME target name in real-world responses is very often
    compressed against an earlier name in the message -- confirm this
    still decodes correctly, not just an uncompressed target."""
    monkeypatch.setattr(dns_lite.random, "randint", lambda a, b: 0x4444)
    question_name = dns_lite._encode_name("old.example.com")
    # header(12) + question name + qtype/qclass(4) = offset where the answer section starts
    answer_name_offset = 12 + len(question_name) + 4
    answer_name = dns_lite._encode_name("old.example.com")
    pointer_to_question = struct.pack(">H", 0xC000 | 12)  # point back at the question's name
    rdata = pointer_to_question
    flags = 0x8180
    header = struct.pack(">HHHHHH", 0x4444, flags, 1, 1, 0, 0)
    question = question_name + struct.pack(">HH", dns_lite.TYPE_CNAME, dns_lite.CLASS_IN)
    body = answer_name + struct.pack(">HHIH", dns_lite.TYPE_CNAME, dns_lite.CLASS_IN, 300, len(rdata)) + rdata
    response = header + question + body
    monkeypatch.setattr(dns_lite.socket, "socket", lambda *a, **k: _FakeSocket(response))
    result = dns_lite.query("old.example.com", dns_lite.TYPE_CNAME)
    assert result == ["old.example.com"]


# ── MX (v28) ─────────────────────────────────────────────────────────

def test_query_returns_mx_record(monkeypatch):
    monkeypatch.setattr(dns_lite.random, "randint", lambda a, b: 0x5555)
    exchange = dns_lite._encode_name("mail.example.com")
    rdata = struct.pack(">H", 10) + exchange  # preference=10
    response = _build_response(0x5555, "example.com", dns_lite.TYPE_MX,
                                [("example.com", dns_lite.TYPE_MX, rdata)])
    monkeypatch.setattr(dns_lite.socket, "socket", lambda *a, **k: _FakeSocket(response))
    result = dns_lite.query("example.com", dns_lite.TYPE_MX)
    assert result == ["10 mail.example.com"]


def test_query_returns_multiple_mx_records_sorted_by_wire_order(monkeypatch):
    monkeypatch.setattr(dns_lite.random, "randint", lambda a, b: 0x6666)
    ex1 = struct.pack(">H", 10) + dns_lite._encode_name("mx1.example.com")
    ex2 = struct.pack(">H", 20) + dns_lite._encode_name("mx2.example.com")
    response = _build_response(0x6666, "example.com", dns_lite.TYPE_MX,
                                [("example.com", dns_lite.TYPE_MX, ex1),
                                 ("example.com", dns_lite.TYPE_MX, ex2)])
    monkeypatch.setattr(dns_lite.socket, "socket", lambda *a, **k: _FakeSocket(response))
    result = dns_lite.query("example.com", dns_lite.TYPE_MX)
    assert result == ["10 mx1.example.com", "20 mx2.example.com"]


def test_query_returns_empty_list_for_domain_with_no_mx(monkeypatch):
    monkeypatch.setattr(dns_lite.random, "randint", lambda a, b: 0x7777)
    response = _build_response(0x7777, "no-mail.example.com", dns_lite.TYPE_MX, [])
    monkeypatch.setattr(dns_lite.socket, "socket", lambda *a, **k: _FakeSocket(response))
    result = dns_lite.query("no-mail.example.com", dns_lite.TYPE_MX)
    assert result == []
