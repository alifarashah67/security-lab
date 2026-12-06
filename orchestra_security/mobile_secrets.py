# -*- coding: utf-8 -*-
"""
orchestra_security/mobile_secrets.py — v40's mobile app SECRETS & EXTRAS
importer. mobile_scan.py (v21) deliberately reads only MobSF's manifest, code
and permission sections and names `secrets`, `firebase_analysis`,
`network_security` and `certificate_analysis` as out of scope. This module
fills exactly those four gaps, and adds a second input: the app package
itself.

Two input formats (`format` form field of the evidence-import route):

- `mobsf` — a MobSF static-analysis JSON report (the same file mobile_scan.py
  takes). Reads: `secrets` (hard-coded keys/tokens MobSF found), Firebase
  results (`firebase_urls` / `firebase_analysis`: databases open to anonymous
  access), `network_security` (cleartext traffic allowed, user CAs trusted,
  pinning absent) and `certificate_analysis` (debug / weakly signed builds).
- `archive` — an .apk / .ipa / .zip / .aab the reviewer is authorised to
  assess. The ZIP container is read in memory (never extracted to disk,
  never executed, size/count capped): text-like members (JSON, XML, plist,
  properties, JS bundles, config files …) are scanned directly and binary
  members (classes*.dex, resources.arsc, the iOS Mach-O executable) through
  their printable strings, with secrets_scan.py's own patterns.
- `auto` — ZIP magic bytes -> archive, otherwise MobSF JSON.

Findings: `mobile_hardcoded_secret` (severity from the matched pattern:
CRITICAL cloud keys / private keys, HIGH vendor tokens, PROVISIONAL generic
assignments), `mobile_firebase_open_db` (HIGH), `mobile_network_config`
(MobSF's own severity mapped like mobile_scan.py: high->HIGH, warning->MEDIUM,
info->LOW), `mobile_signing_weak` (same mapping).

**Safety property** (same as secrets_scan.py): a matched secret is never stored
in full — every finding and the evidence blob carry only the redacted form
(first/last 4 characters). Unlike most importers this one does NOT keep the
uploaded file as evidence: an APK would contain the secret it is being
scanned for. The stored evidence is the redacted findings report.

**What this does NOT do** (honesty, not a roadmap): regexes only — a secret
that is encrypted, split across strings, fetched at runtime or kept in a
native library's data section is not found, and every match is a heuristic
(shape, not validity: nothing is ever sent to the issuing service). A Google
API key in an app is normal for client SDKs; it is reported so the key's
package/SHA-1 restrictions can be verified. The package is not decompiled,
installed or run, certificates inside it are not parsed, and nothing is
fetched from the network (Firebase openness is read from MobSF's report, not
tested by this module).
"""

import io
import json
import re
import zipfile

from . import secrets_scan

FORMATS = ("auto", "mobsf", "archive")
_MAX_MEMBERS = 4000
_MAX_MEMBER_READ = 4 * 1024 * 1024
_MAX_TOTAL_READ = 80 * 1024 * 1024
_MAX_MATCHES = 300
_TEXT_EXT = {".json", ".xml", ".plist", ".properties", ".txt", ".js", ".html", ".htm", ".yml", ".yaml", ".config",
             ".conf", ".ini", ".cfg", ".env", ".gradle", ".strings", ".pem", ".mjs", ".ts", ".map", ".md", ".sh",
             ".py", ".rb", ".php", ".kt", ".java", ".swift", ".m", ".h", ".sql", ".csv"}
_TEXT_NAMES = {"index.android.bundle", "main.jsbundle"}
_BINARY_EXT = {".dex", ".arsc", ".so", ".bin", ".dylib"}
_PRINTABLE = re.compile(rb"[\x20-\x7e]{8,}")
_SEVERITY = {"high": "HIGH", "warning": "MEDIUM", "info": "LOW"}


class MobileSecretsError(ValueError):
    pass


def _f(category, severity, asset, endpoint, title, reasoning, remediation):
    return {"title": title[:300], "category": category, "severity_hint": severity, "affected_asset": asset,
            "endpoint": endpoint, "deterministic_reasoning": reasoning[:1500],
            "remediation_recommendation": remediation}


_REMEDIATION = ("If this is a real, still-active credential, rotate it at the issuing service, ship the app without "
                "it (fetch short-lived tokens from your own backend after sign-in) and treat every released build "
                "containing it as exposed. If it is a test value or an already-restricted client key, mark the "
                "finding as a false positive.")


def _secret_finding(match, asset, where):
    name = match["pattern_name"]
    note = (" Client API keys for Google/Firebase SDKs are normally embedded in apps; what matters is that the key is "
            "restricted to this app's package name and signing certificate and to the APIs it needs."
            if name == "Google API Key" else "")
    return _f("mobile_hardcoded_secret", match["severity"], asset, f"{where}:{match['line']}",
              f"Possible {name} hard-coded in the app ({where})",
              f"Pattern '{name}' matched at {where}:{match['line']}. Heuristic shape match, not a validity check. "
              f"Redacted value: {match['redacted']}.{note}", _REMEDIATION)


# ── archive scan ─────────────────────────────────────────────────────────

def _is_text(name):
    low = name.lower()
    base = low.rsplit("/", 1)[-1]
    ext = "." + base.rsplit(".", 1)[-1] if "." in base else ""
    return base in _TEXT_NAMES or ext in _TEXT_EXT


def _is_binary(name, size):
    low = name.lower()
    base = low.rsplit("/", 1)[-1]
    ext = "." + base.rsplit(".", 1)[-1] if "." in base else ""
    if ext in _BINARY_EXT:
        return ext != ".so" or size <= _MAX_MEMBER_READ
    # the iOS app executable: Payload/<App>.app/<App>  (no extension)
    return bool(re.match(r"^payload/[^/]+\.app/[^/.]+$", low))


def scan_archive(raw_bytes, filename="app package"):
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
    except zipfile.BadZipFile:
        raise MobileSecretsError("not a ZIP container (an .apk/.ipa/.aab/.zip is expected)")
    infos = zf.infolist()
    if len(infos) > _MAX_MEMBERS:
        raise MobileSecretsError(f"archive has {len(infos)} entries, above the {_MAX_MEMBERS} limit")
    findings, seen = [], set()
    scanned = skipped = total = 0
    for info in infos:
        if info.is_dir() or info.flag_bits & 0x1:      # directory / encrypted member
            continue
        name = info.filename
        if ".." in name.split("/") or name.startswith("/"):
            skipped += 1
            continue
        text_like, binary = _is_text(name), _is_binary(name, info.file_size)
        if not (text_like or binary) or total >= _MAX_TOTAL_READ:
            skipped += 1
            continue
        try:
            with zf.open(info) as fh:
                data = fh.read(_MAX_MEMBER_READ)
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError):
            skipped += 1
            continue
        total += len(data)
        scanned += 1
        text = data.decode("utf-8", errors="replace") if text_like else "\n".join(
            s.decode("ascii") for s in _PRINTABLE.findall(data))
        for m in secrets_scan.scan_text(text, max_matches=_MAX_MATCHES):
            key = (m["pattern_name"], m["redacted"])
            if key in seen:
                continue
            seen.add(key)
            findings.append(_secret_finding(m, filename, name))
            if len(findings) >= _MAX_MATCHES:
                break
        if len(findings) >= _MAX_MATCHES:
            break
    return findings, {"format": "archive", "members": len(infos), "scanned": scanned, "skipped": skipped,
                      "bytes_read": total, "matches": len(findings), "notes": []}


# ── MobSF extras ─────────────────────────────────────────────────────────

def _asset(doc):
    app = doc.get("app_name") or doc.get("title") or "mobile app"
    pkg = doc.get("package_name") or doc.get("packagename") or ""
    return f"{app} ({pkg})" if pkg else app


def _secret_strings(section):
    """MobSF stores `secrets` as a list of strings (older: dict of name->value)."""
    if isinstance(section, dict):
        return [f"{k} = {v}" for k, v in section.items()]
    if isinstance(section, list):
        return [x if isinstance(x, str) else json.dumps(x, default=str) for x in section]
    return []


def _truthy_open(entry):
    if isinstance(entry, dict):
        for k, v in entry.items():
            if any(w in str(k).lower() for w in ("open", "vulnerable", "exposed")) and str(v).lower() in ("true", "yes", "1", "open"):
                return True
        return False
    return isinstance(entry, str) and bool(re.search(r"(?i)\b(open|vulnerable|exposed)\b", entry))


def _url_of(entry):
    if isinstance(entry, dict):
        for k in ("url", "firebase_url", "name"):
            if entry.get(k):
                return str(entry[k])[:200]
        return "firebase database"
    return str(entry)[:200]


def parse_mobsf_extras(doc):
    if not isinstance(doc, dict):
        raise MobileSecretsError("MobSF report JSON must be a top-level object")
    keys = ("secrets", "firebase_urls", "firebase_analysis", "network_security", "certificate_analysis")
    if not any(k in doc for k in keys):
        raise MobileSecretsError("none of the sections this importer reads were found (expected at least one of "
                                 + ", ".join(f"'{k}'" for k in keys) + ") -- is this a MobSF JSON report?")
    asset = _asset(doc)
    findings, seen = [], set()
    for line_no, text in enumerate(_secret_strings(doc.get("secrets")), 1):
        for m in secrets_scan.scan_text(text, max_matches=20):
            key = (m["pattern_name"], m["redacted"])
            if key in seen:
                continue
            seen.add(key)
            m = dict(m, line=line_no)
            findings.append(_secret_finding(m, asset, "MobSF secrets"))
    fb = doc.get("firebase_urls")
    if fb is None:
        fb = (doc.get("firebase_analysis") or {}).get("firebase_urls") if isinstance(doc.get("firebase_analysis"), dict) \
            else doc.get("firebase_analysis")
    for entry in fb if isinstance(fb, list) else []:
        if _truthy_open(entry):
            url = _url_of(entry)
            findings.append(_f("mobile_firebase_open_db", "HIGH", asset, url,
                               "Firebase database referenced by the app is open to anonymous access",
                               f"MobSF flags {url} as open: anyone can read (and often write) its contents without "
                               f"signing in.",
                               "Set Realtime Database / Firestore security rules to require authentication and "
                               "per-user checks, then review what was exposed."))
    netsec = doc.get("network_security")
    items = netsec.get("network_findings") if isinstance(netsec, dict) else netsec
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        sev = _SEVERITY.get(str(item.get("severity", "")).strip().lower())
        if not sev:
            continue
        desc = str(item.get("description") or item.get("title") or "Network security configuration finding")
        findings.append(_f("mobile_network_config", sev, asset, str(item.get("scope") or "network_security_config")[:200],
                           desc[:200], desc, "Tighten network_security_config: disallow cleartext traffic, trust "
                           "only system CAs and pin certificates for your own domains."))
    cert = doc.get("certificate_analysis")
    rows = cert.get("certificate_findings") if isinstance(cert, dict) else None
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, (list, tuple)) and len(row) >= 2:
            sev_raw, title, desc = str(row[0]).lower(), str(row[1]), str(row[2]) if len(row) > 2 else ""
        elif isinstance(row, dict):
            sev_raw, title, desc = str(row.get("severity", "")).lower(), str(row.get("title", "")), str(row.get("description", ""))
        else:
            continue
        sev = _SEVERITY.get(sev_raw)
        if sev:
            findings.append(_f("mobile_signing_weak", sev, asset, "signing certificate", title[:200] or "Signing issue",
                               desc or title, "Sign release builds with a strong key (v2/v3 scheme, SHA-256+) held "
                               "in a keystore that is not the debug one."))
    return findings, {"format": "mobsf", "matches": len(findings), "notes": []}


# ── dispatcher ───────────────────────────────────────────────────────────

def analyze(raw_bytes, fmt="auto", filename="uploaded app"):
    fmt = (fmt or "auto").lower()
    if fmt not in FORMATS:
        raise MobileSecretsError(f"unsupported format: {fmt!r} (use one of {', '.join(FORMATS)})")
    if fmt == "auto":
        fmt = "archive" if raw_bytes[:4] == b"PK\x03\x04" else "mobsf"
    if fmt == "archive":
        return scan_archive(raw_bytes, filename or "app package")
    try:
        doc = json.loads(raw_bytes)
    except (ValueError, UnicodeDecodeError, TypeError) as e:
        raise MobileSecretsError(f"could not parse MobSF JSON: {e}")
    return parse_mobsf_extras(doc)
