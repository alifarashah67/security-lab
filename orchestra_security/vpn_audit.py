# -*- coding: utf-8 -*-
"""
orchestra_security/vpn_audit.py — v40's VPN CONFIGURATION audit: a reviewer
pastes (or uploads the text of) an OpenVPN profile / server config, a
WireGuard config or a strongSwan `ipsec.conf` (+ `ipsec.secrets`), and this
module reports weak cryptography, missing peer verification, leak-prone
routing and secrets sitting in the file.

Pure offline text analysis: no network access, no connection to any VPN
server, no credential. The configuration text is NOT stored — only findings
are, and a finding never contains a secret value: it names the directive and
its line number (and, for a pre-shared key, only its length). That matters
because VPN profiles routinely carry private keys and passwords.

Formats (`format`: `auto` | `openvpn` | `wireguard` | `ipsec`; auto-detected):

OpenVPN — `vpn_weak_cipher` (HIGH; CRITICAL for `cipher none`: BF/DES/3DES/RC2/
CAST5/IDEA/SEED ciphers or a weak entry in data-ciphers / tls-cipher),
`vpn_weak_digest` (MEDIUM; HIGH for `auth none`: MD5/MD4/SHA1 HMAC),
`vpn_old_protocol_version` (MEDIUM if `tls-version-min` < 1.2, LOW if unset),
`vpn_compression_enabled` (MEDIUM: comp-lzo / compress — the VORACLE class),
`vpn_missing_server_check` (MEDIUM: a client that never checks the server is
a server — no `remote-cert-tls server` / `verify-x509-name`),
`vpn_client_not_verified` (HIGH: a server config that does not require a client
certificate), `vpn_no_control_channel_guard` (LOW: no tls-crypt / tls-auth),
`vpn_key_in_config` (MEDIUM: an unencrypted private key embedded in the
profile), `vpn_credentials_in_config` (HIGH: a username/password embedded),
`vpn_dns_leak_risk` (MEDIUM: full-tunnel routing while the DNS push is
missing / filtered).

WireGuard — `vpn_dns_leak_risk` (MEDIUM: full tunnel, no `DNS =`),
`vpn_ipv6_leak_risk` (MEDIUM: 0.0.0.0/0 routed but not ::/0), 
`vpn_no_preshared_key` (LOW: no PresharedKey on a peer),
`vpn_peer_claims_any_address` (MEDIUM: a peer of a server config may use any
source address).

IPsec (strongSwan syntax) — `vpn_weak_cipher` (HIGH: DES/3DES/NULL/RC2/Blowfish
in ike/esp), `vpn_weak_digest` (MEDIUM: MD5/SHA1), `vpn_weak_dh_group` (MEDIUM:
MODP768/1024/1536), `vpn_old_protocol_version` (MEDIUM: IKEv1),
`vpn_aggressive_mode` (HIGH: aggressive=yes — an offline-crackable PSK hash is
handed to anyone who asks), `vpn_shared_secret_in_use` (LOW: pre-shared key
instead of certificates), `vpn_weak_psk` (HIGH: a PSK under 20 characters in
ipsec.secrets), `vpn_dead_peer_detection_off` (LOW).

**What this does NOT do** (honesty, not a roadmap): it reads the text only —
a certificate's validity, key size or expiry, the contents of files the
config merely points to (`ca ca.crt`, `dh dh.pem`), the server's actual
behaviour and firewall rules are all out of scope. Defaults of the VPN
software version in use are not assumed beyond what is written, so an absent
directive is reported only where its absence is a known weakness. Config
produced by GUI front-ends (NetworkManager, Windows) is not parsed.
"""

import re

PROVIDERS = ()          # not a cloud scan -- kept so tooling that lists modules treats every audit alike
FORMATS = ("auto", "openvpn", "wireguard", "ipsec")
MAX_TEXT_CHARS = 200_000
_MAX_LISTED = 5

_WEAK_CIPHERS = {"BF-CBC", "DES-CBC", "DES-EDE-CBC", "DES-EDE3-CBC", "DESX-CBC", "RC2-CBC", "RC2-40-CBC",
                 "RC2-64-CBC", "CAST5-CBC", "IDEA-CBC", "SEED-CBC", "RC4", "RC4-40"}
_WEAK_TLS_CIPHER_RE = re.compile(r"(?i)(DES-CBC3|DES-CBC|RC4|NULL|EXPORT|MD5|anon|3DES)")
_WEAK_DIGESTS = {"MD4", "MD5", "SHA1"}


class VpnAuditError(ValueError):
    pass


def _f(category, severity, asset, endpoint, title, reasoning, remediation):
    return {"title": title, "category": category, "severity_hint": severity, "affected_asset": asset,
            "endpoint": endpoint, "deterministic_reasoning": reasoning, "remediation_recommendation": remediation}


def detect_format(text):
    if re.search(r"(?im)^\s*\[Interface\]", text) and re.search(r"(?im)^\s*(PrivateKey|\[Peer\])", text):
        return "wireguard"
    if re.search(r"(?im)^\s*(conn\s+\S+|config\s+setup)\b", text) or re.search(r"(?im)^\s*(ike|esp)\s*=", text):
        return "ipsec"
    if re.search(r"(?im)^\s*(client|remote\s+\S+|dev\s+(tun|tap)|proto\s+(udp|tcp)|port\s+\d+|server\s+\d)", text):
        return "openvpn"
    raise VpnAuditError("could not recognise the format (expected an OpenVPN, WireGuard or strongSwan ipsec.conf "
                        "text) -- pass `format` explicitly")


# ── OpenVPN ──────────────────────────────────────────────────────────────

_INLINE_TAGS = ("ca", "cert", "key", "dh", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret", "pkcs12",
                "auth-user-pass", "http-proxy-user-pass", "extra-certs", "crl-verify", "connection")


def _openvpn_parse(text):
    """-> (directives: {name: [(lineno, [args])]}, inline: {tag: (lineno, body_lines)})"""
    directives, inline = {}, {}
    current = None
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if current is not None:
            if line.lower() == f"</{current[0]}>":
                inline[current[0]] = (current[1], current[2])
                current = None
            else:
                current[2].append(line)
            continue
        if not line or line[0] in "#;":
            continue
        m = re.match(r"<([a-z0-9\-]+)>$", line, re.I)
        if m and m.group(1).lower() in _INLINE_TAGS:
            current = (m.group(1).lower(), no, [])
            continue
        parts = line.split()
        directives.setdefault(parts[0].lower(), []).append((no, parts[1:]))
    return directives, inline


def _first(directives, name):
    return directives.get(name, [(None, [])])[0]


def _openvpn(text, asset):
    d, inline = _openvpn_parse(text)
    out = []
    is_server = "server" in d or "server-bridge" in d or "mode" in d and ["server"] in [a for _n, a in d["mode"]]
    is_client = "client" in d or "remote" in d or "pull" in d

    # ciphers
    weak = []
    for name in ("cipher", "data-ciphers", "ncp-ciphers", "data-ciphers-fallback"):
        for no, args in d.get(name, []):
            for token in re.split(r"[:,\s]+", " ".join(args)):
                t = token.strip().upper().strip("\"'")
                if t == "NONE":
                    out.append(_f("vpn_weak_cipher", "CRITICAL", asset, f"{name} (line {no})",
                                  "OpenVPN data channel encryption is disabled (cipher none)",
                                  f"`{name} none` on line {no} sends tunnel traffic unencrypted.",
                                  "Use AES-256-GCM or CHACHA20-POLY1305 (`data-ciphers AES-256-GCM:CHACHA20-POLY1305`)."))
                elif t in _WEAK_CIPHERS:
                    weak.append((no, name, t))
    for no, args in d.get("tls-cipher", []) + d.get("tls-ciphersuites", []):
        if _WEAK_TLS_CIPHER_RE.search(" ".join(args)):
            weak.append((no, "tls-cipher", "weak control-channel suite"))
    if weak:
        shown = "; ".join(f"line {n}: {name} {c}" for n, name, c in weak[:_MAX_LISTED])
        out.append(_f("vpn_weak_cipher", "HIGH", asset, shown,
                      f"OpenVPN configuration allows {len(weak)} weak cipher setting(s)",
                      f"Legacy 64-bit-block or broken ciphers are allowed ({shown}); 64-bit block ciphers are "
                      f"exposed to birthday attacks (Sweet32) on long-lived tunnels.",
                      "Allow only AES-GCM / ChaCha20-Poly1305 in `data-ciphers`, remove `cipher BF-CBC`."))
    for no, args in d.get("auth", []):
        v = (args[0] if args else "").upper()
        if v == "NONE":
            out.append(_f("vpn_weak_digest", "HIGH", asset, f"auth (line {no})",
                          "OpenVPN packet authentication is disabled (auth none)",
                          f"`auth none` on line {no}: tunnel packets carry no HMAC.",
                          "Use `auth SHA256` or stronger (ignored with AEAD ciphers, harmless to keep)."))
        elif v in _WEAK_DIGESTS:
            out.append(_f("vpn_weak_digest", "MEDIUM", asset, f"auth (line {no})",
                          f"OpenVPN uses a weak HMAC digest ({v})",
                          f"`auth {v}` on line {no}.", "Use `auth SHA256` or `auth SHA512`."))
    # protocol version floor
    no, args = _first(d, "tls-version-min")
    if no is None:
        out.append(_f("vpn_old_protocol_version", "LOW", asset, "tls-version-min",
                      "No minimum TLS version is set for the OpenVPN control channel",
                      "`tls-version-min` is absent, so the floor depends on the OpenVPN version in use "
                      "(older releases accept TLS 1.0).", "Add `tls-version-min 1.2`."))
    else:
        try:
            ver = float(args[0])
        except (IndexError, ValueError):
            ver = 99.0
        if ver < 1.2:
            out.append(_f("vpn_old_protocol_version", "MEDIUM", asset, f"tls-version-min (line {no})",
                          f"OpenVPN control channel accepts TLS {args[0]}",
                          f"`tls-version-min {args[0]}` on line {no}.", "Set `tls-version-min 1.2` (or 1.3)."))
    # compression
    for name in ("comp-lzo", "compress"):
        for no, args in d.get(name, []):
            a0 = (args[0].lower() if args else "")
            if name == "comp-lzo" and a0 == "no":
                continue
            if name == "compress" and a0 in ("stub", "stub-v2"):
                continue
            allow = [a for _n, a in d.get("allow-compression", [])]
            if allow and allow[0] and allow[0][0].lower() == "no":
                continue
            out.append(_f("vpn_compression_enabled", "MEDIUM", asset, f"{name} (line {no})",
                          "OpenVPN compression is enabled",
                          f"`{name}` on line {no}: compressing before encrypting enables VORACLE-style "
                          f"chosen-plaintext attacks.", "Remove compression (`allow-compression no`)."))
            break
    # peer verification
    if is_client and not is_server:
        if not any(k in d for k in ("remote-cert-tls", "ns-cert-type", "verify-x509-name")):
            out.append(_f("vpn_missing_server_check", "MEDIUM", asset, "remote-cert-tls",
                          "OpenVPN client does not verify that the server presented a server certificate",
                          "None of `remote-cert-tls server`, `ns-cert-type server` or `verify-x509-name` is set: "
                          "any holder of a certificate from the same CA can impersonate the server.",
                          "Add `remote-cert-tls server` (and `verify-x509-name` for the server's name)."))
    if is_server:
        for name in ("client-cert-not-required", "verify-client-cert"):
            for no, args in d.get(name, []):
                if name == "client-cert-not-required" or (args and args[0].lower() == "none"):
                    out.append(_f("vpn_client_not_verified", "HIGH", asset, f"{name} (line {no})",
                                  "OpenVPN server does not require a client certificate",
                                  f"`{name}` on line {no}: clients are authenticated by username/password alone "
                                  f"(or not at all).", "Require client certificates (remove the directive)."))
    if not any(k in d for k in ("tls-crypt", "tls-auth", "tls-crypt-v2")) and not any(
            t in inline for t in ("tls-crypt", "tls-auth", "tls-crypt-v2")):
        out.append(_f("vpn_no_control_channel_guard", "LOW", asset, "tls-crypt",
                      "No tls-crypt / tls-auth key protects the OpenVPN control channel",
                      "Without a pre-shared control-channel key the port answers any TLS handshake, which makes "
                      "scanning, DoS and fingerprinting easier.", "Generate a key and use `tls-crypt`."))
    # secrets embedded in the file (never echo values)
    key_body = "\n".join(inline.get("key", (0, []))[1])
    if "BEGIN PRIVATE KEY" in key_body or ("BEGIN RSA PRIVATE KEY" in key_body and "ENCRYPTED" not in key_body) \
            or "BEGIN EC PRIVATE KEY" in key_body:
        out.append(_f("vpn_key_in_config", "MEDIUM", asset, f"<key> (line {inline['key'][0]})",
                      "An unencrypted private key is embedded in the OpenVPN profile",
                      "The profile contains the client's private key with no passphrase: anyone who obtains the "
                      "file is the user.", "Protect the key with a passphrase (`askpass`) or deliver profiles "
                      "through a channel that does not leave copies; revoke leaked profiles."))
    if "auth-user-pass" in inline and len([l for l in inline["auth-user-pass"][1] if l]) >= 2:
        out.append(_f("vpn_credentials_in_config", "HIGH", asset, f"<auth-user-pass> (line {inline['auth-user-pass'][0]})",
                      "A username and password are embedded in the OpenVPN profile",
                      "The profile holds working credentials in clear text.",
                      "Remove them; prompt the user or use certificate / SSO authentication; rotate the password."))
    if "http-proxy-user-pass" in inline:
        out.append(_f("vpn_credentials_in_config", "HIGH", asset,
                      f"<http-proxy-user-pass> (line {inline['http-proxy-user-pass'][0]})",
                      "Proxy credentials are embedded in the OpenVPN profile",
                      "The profile holds proxy credentials in clear text.", "Remove them and rotate the password."))
    # DNS leaks
    full_tunnel_client = "redirect-gateway" in d
    dns_ignored = any("dhcp-option" in " ".join(a) for _n, a in d.get("pull-filter", []))
    if is_client and full_tunnel_client and (dns_ignored or ("pull" not in d and "dhcp-option" not in d and "client" not in d)):
        out.append(_f("vpn_dns_leak_risk", "MEDIUM", asset, "redirect-gateway / dhcp-option",
                      "OpenVPN client routes all traffic through the tunnel but ignores the pushed DNS servers",
                      "`redirect-gateway` is set while DNS options are filtered out: name lookups keep going to "
                      "the local resolver.", "Accept the pushed `dhcp-option DNS`, add `block-outside-dns` on Windows."))
    pushes = [" ".join(a) for _n, a in d.get("push", [])]
    if is_server and any("redirect-gateway" in p for p in pushes) and not any("dhcp-option DNS" in p for p in pushes):
        out.append(_f("vpn_dns_leak_risk", "MEDIUM", asset, "push redirect-gateway",
                      "OpenVPN server pushes full-tunnel routing but no DNS server",
                      "Clients send all traffic into the tunnel yet keep using their local resolver for lookups.",
                      "Add `push \"dhcp-option DNS <resolver>\"` (and `push \"block-outside-dns\"` for Windows)."))
    return out, {"directives": sum(len(v) for v in d.values()), "role": "server" if is_server else "client" if is_client else "unknown"}


# ── WireGuard ────────────────────────────────────────────────────────────

def _wireguard_parse(text):
    sections, cur = [], None
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"\[(\w+)\]$", line)
        if m:
            cur = {"type": m.group(1).lower(), "line": no, "kv": {}}
            sections.append(cur)
        elif cur is not None and "=" in line:
            k, v = line.split("=", 1)
            cur["kv"][k.strip().lower()] = v.strip()
    return sections


def _wireguard(text, asset):
    sections = _wireguard_parse(text)
    iface = next((s for s in sections if s["type"] == "interface"), None)
    peers = [s for s in sections if s["type"] == "peer"]
    if iface is None:
        raise VpnAuditError("no [Interface] section found")
    out = []
    is_server = "listenport" in iface["kv"]
    def ips(p):
        return [x.strip() for x in p["kv"].get("allowedips", "").split(",") if x.strip()]
    if not is_server:
        full4 = any("0.0.0.0/0" in ips(p) for p in peers)
        full6 = any("::/0" in ips(p) for p in peers)
        if (full4 or full6) and not iface["kv"].get("dns"):
            out.append(_f("vpn_dns_leak_risk", "MEDIUM", asset, "[Interface] DNS",
                          "WireGuard client routes everything through the tunnel but sets no DNS server",
                          "AllowedIPs contains a default route and [Interface] has no `DNS =`: lookups use the "
                          "local resolver and reveal every site visited.", "Add `DNS = <resolver inside the tunnel>`."))
        if full4 and not full6:
            out.append(_f("vpn_ipv6_leak_risk", "MEDIUM", asset, "[Peer] AllowedIPs",
                          "WireGuard full tunnel covers IPv4 only",
                          "AllowedIPs has 0.0.0.0/0 but no ::/0: IPv6 traffic bypasses the tunnel.",
                          "Add `::/0` to AllowedIPs, or disable IPv6 on the client."))
    else:
        broad = [p for p in peers if "0.0.0.0/0" in ips(p) or "::/0" in ips(p)]
        if broad:
            out.append(_f("vpn_peer_claims_any_address", "MEDIUM", asset, f"{len(broad)} [Peer] section(s)",
                          "WireGuard server accepts any source address from a peer",
                          f"{len(broad)} peer(s) have a default route in AllowedIPs: a peer can send traffic "
                          f"with any source address (and receives all return traffic).",
                          "Restrict each peer's AllowedIPs to its own tunnel address(es)."))
    missing_psk = [p for p in peers if not p["kv"].get("presharedkey")]
    if peers and missing_psk:
        out.append(_f("vpn_no_preshared_key", "LOW", asset, f"{len(missing_psk)} of {len(peers)} [Peer] section(s)",
                      "WireGuard peers have no PresharedKey",
                      "A PresharedKey adds a symmetric layer that protects recorded traffic from a future "
                      "break of the public-key handshake.", "Generate one with `wg genpsk` per peer pair."))
    return out, {"peers": len(peers), "role": "server" if is_server else "client"}


# ── IPsec (strongSwan ipsec.conf / ipsec.secrets) ────────────────────────

def _ipsec(text, asset):
    out = []
    conns, cur = [], None
    psk_lengths = []
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        m = re.match(r"^\s*:?\s*PSK\s+(\"([^\"]*)\"|'([^']*)'|(\S+))", line)
        if m and not line.lstrip().startswith(("ike", "esp")):
            val = m.group(2) if m.group(2) is not None else m.group(3) if m.group(3) is not None else m.group(4)
            psk_lengths.append((no, len(val or "")))
            continue
        c = re.match(r"^(conn|config)\s+(\S+)", line)
        if c:
            cur = {"name": c.group(2), "line": no, "kv": {}}
            conns.append(cur)
        elif cur is not None and "=" in line:
            k, v = line.split("=", 1)
            cur["kv"][k.strip().lower()] = (v.strip(), no)
    weak_c, weak_d, weak_dh, v1, aggressive, psk_auth, no_dpd = [], [], [], [], [], [], []
    for c in conns:
        kv, name = c["kv"], c["name"]
        props = " ".join(kv[k][0] for k in ("ike", "esp", "ah", "phase2alg") if k in kv).lower()
        tokens = set(re.split(r"[-,!\s]+", props))
        if tokens & {"des", "3des", "null", "rc2", "blowfish", "blowfish128", "blowfish256", "cast128"}:
            weak_c.append(name)
        if tokens & {"md5", "sha1", "sha"}:
            weak_d.append(name)
        if tokens & {"modp768", "modp1024", "modp1536"}:
            weak_dh.append(name)
        if kv.get("keyexchange", ("",))[0].lower() == "ikev1" or kv.get("ike", ("",))[0].lower().startswith("ikev1"):
            v1.append(name)
        if kv.get("aggressive", ("",))[0].lower() == "yes":
            aggressive.append(name)
        if kv.get("authby", ("",))[0].lower() in ("secret", "psk"):
            psk_auth.append(name)
        if name != "%default" and kv.get("dpdaction", ("none",))[0].lower() in ("none", ""):
            no_dpd.append(name)
    def shown(lst):
        return ", ".join(lst[:_MAX_LISTED]) + (" …" if len(lst) > _MAX_LISTED else "")
    if weak_c:
        out.append(_f("vpn_weak_cipher", "HIGH", asset, f"conn {shown(weak_c)}",
                      f"{len(weak_c)} IPsec connection(s) allow a broken or legacy cipher",
                      f"ike/esp proposals of {shown(weak_c)} include DES, 3DES, RC2, Blowfish, CAST or NULL.",
                      "Use AES-GCM / AES-CBC with SHA-2 (e.g. `aes256gcm16-prfsha384-ecp384`)."))
    if weak_d:
        out.append(_f("vpn_weak_digest", "MEDIUM", asset, f"conn {shown(weak_d)}",
                      f"{len(weak_d)} IPsec connection(s) use MD5/SHA-1 in their proposals",
                      f"Proposals of {shown(weak_d)} include MD5 or SHA-1.", "Use SHA-256 or stronger."))
    if weak_dh:
        out.append(_f("vpn_weak_dh_group", "MEDIUM", asset, f"conn {shown(weak_dh)}",
                      f"{len(weak_dh)} IPsec connection(s) allow a weak Diffie-Hellman group",
                      f"MODP768/1024/1536 groups on {shown(weak_dh)} are within reach of well-resourced attackers "
                      f"(Logjam-class downgrade).", "Use MODP2048+ or an elliptic-curve group (ecp256/384, curve25519)."))
    if v1:
        out.append(_f("vpn_old_protocol_version", "MEDIUM", asset, f"conn {shown(v1)}",
                      f"{len(v1)} IPsec connection(s) use IKEv1",
                      f"IKEv1 on {shown(v1)}: legacy exchange with known weaknesses and weaker DoS resistance.",
                      "Migrate to IKEv2 (`keyexchange=ikev2`)."))
    if aggressive:
        out.append(_f("vpn_aggressive_mode", "HIGH", asset, f"conn {shown(aggressive)}",
                      f"{len(aggressive)} IPsec connection(s) use IKE aggressive mode",
                      f"aggressive=yes on {shown(aggressive)}: the responder sends a hash of the pre-shared key to "
                      f"anyone who starts a handshake, which can be cracked offline.",
                      "Use main mode / IKEv2 with certificates; if a PSK is unavoidable make it 32+ random characters."))
    if psk_auth:
        out.append(_f("vpn_shared_secret_in_use", "LOW", asset, f"conn {shown(psk_auth)}",
                      f"{len(psk_auth)} IPsec connection(s) authenticate with a pre-shared key",
                      f"authby=secret on {shown(psk_auth)}: one secret shared by every holder, impossible to revoke "
                      f"per user.", "Use certificates (authby=pubkey) or EAP."))
    short = [(no, n) for no, n in psk_lengths if n < 20]
    if short:
        out.append(_f("vpn_weak_psk", "HIGH", asset, ", ".join(f"line {no}" for no, _n in short[:_MAX_LISTED]),
                      f"{len(short)} IPsec pre-shared key(s) are shorter than 20 characters",
                      "Short PSKs fall to offline dictionary/brute-force attacks once a handshake is captured "
                      "(lengths: " + ", ".join(f"line {no}={n}" for no, n in short[:_MAX_LISTED]) + " characters).",
                      "Replace with 32+ random characters (`openssl rand -base64 32`) and rotate."))
    if no_dpd:
        out.append(_f("vpn_dead_peer_detection_off", "LOW", asset, f"conn {shown(no_dpd)}",
                      f"{len(no_dpd)} IPsec connection(s) have dead-peer detection off",
                      f"dpdaction is unset/none on {shown(no_dpd)}: tunnels to vanished peers stay half-open.",
                      "Set `dpdaction=restart` (or `clear`) with a `dpddelay`."))
    return out, {"connections": len([c for c in conns if c["name"] != "%default"]), "psk_entries": len(psk_lengths)}


_PARSERS = {"openvpn": _openvpn, "wireguard": _wireguard, "ipsec": _ipsec}


def scan_findings(user_id, config_text, fmt="auto", label=""):
    """`user_id` is accepted for signature parity with the other audits; the analysis is offline."""
    if not isinstance(config_text, str) or not config_text.strip():
        raise VpnAuditError("config_text is required")
    if len(config_text) > MAX_TEXT_CHARS:
        raise VpnAuditError(f"config_text exceeds {MAX_TEXT_CHARS} characters")
    fmt = (fmt or "auto").lower()
    if fmt not in FORMATS:
        raise VpnAuditError(f"format must be one of {', '.join(FORMATS)}")
    if fmt == "auto":
        fmt = detect_format(config_text)
    asset = (label or "").strip()[:120] or f"{fmt} configuration"
    findings, info = _PARSERS[fmt](config_text, asset)
    summary = {"format": fmt, "lines": config_text.count("\n") + 1, "label": asset, "notes": [], **info}
    return findings, summary
