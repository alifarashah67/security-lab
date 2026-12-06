# -*- coding: utf-8 -*-
"""
orchestra_security/dmarc_report_analyzer.py — v36's DMARC AGGREGATE-REPORT
analyzer: collects the daily XML reports mailbox providers send to your
`rua=` address, and answers the one question those reports exist for —
**which servers send mail as my domain, does that mail pass DMARC, and am I
ready to move to p=quarantine / p=reject without losing real mail?**

**Relationship to email_policy_audit.py (v35)**: that module reads your
PUBLISHED policy from DNS. This one reads what receivers actually SAW: per
source IP, how many messages, and whether they passed SPF / DKIM *alignment*
(the `policy_evaluated` result DMARC itself uses). The first is the rule,
this is the evidence for tightening it.

**Collection — Gmail over IMAP, read-only.** Reports forwarded to a Gmail
inbox are fetched with Python's stdlib `imaplib` using a Gmail **App
Password** (Google account → Security → 2-Step Verification → App
passwords), stored per user in plaintext and never echoed back — the same
convention as every other credential here. Why not the main app's Google
OAuth connection (which already has gmail.readonly): that token belongs to
the main app's OWNER, while Security Lab data is per user, so reusing it
would let any Security Lab user read the owner's mail — and Security Lab is
built to install standalone, without the main app's storage format.
Read-only by construction: the mailbox is opened with EXAMINE
(`select(readonly=True)`), messages are fetched with `BODY.PEEK[]` (nothing
is marked read), and there is no store/copy/move/delete code path. Search is
Gmail's own `X-GM-RAW "to:<report address> has:attachment"` (falls back to a
plain IMAP `TO` search on other servers), in the folder carrying the `\\All`
special-use flag (Gmail's "All Mail", whatever its localized name) so
archived reports are found too; only UIDs above the last one seen are
fetched (reset safely if the folder's UIDVALIDITY changes). Reports can also
be UPLOADED by hand (.xml / .xml.gz / .zip), with no mail credential at all.

**Attachments**: `.zip` (≤ 5 entries), `.gz`, plain `.xml`; each capped at
MAX_XML_BYTES decompressed (zip-bomb safe), parsed with xml_safety.py
(entity-expansion safe), namespaces stripped so both the RFC 7489 format and
DMARCbis' namespaced one parse. Each report is stored once per user, keyed
by reporter + report id (re-delivered reports are not double-counted), for
RETENTION_DAYS.

**Analysis** (over `window_days`, default 30): per source IP — messages, %
aligned-DKIM pass, % aligned-SPF pass, % DMARC pass, reverse-DNS name,
DKIM signing domains — classified against your `known_senders` list (IP/CIDR,
hostname patterns like `*.google.com`, or DKIM domains like `sendgrid.net`):

- `dmarc_agg_sender_alignment_failing` — a sender that is known, or passes
  for part of its mail, but fails DMARC for more than FAIL_TOLERANCE of it:
  real mail that p=quarantine/reject WOULD block (HIGH when it is ≥ 1% of
  all volume, else MEDIUM). Typical causes are named in the reasoning
  (DKIM not set up for that service, SPF include missing, forwarding).
- `dmarc_agg_unknown_sender` — not known and (almost) never passes: either
  spoofing (exactly what enforcement blocks) or a forgotten service of
  yours — confirm before enforcing (MEDIUM, LOW below 5 messages).
- `dmarc_agg_policy_upgrade_ready` (INFO) — the evidence supports the next
  step; the reasoning says which (none → quarantine with a pct ramp, or
  quarantine → reject).

The run summary carries the full per-sender table and a verdict:
READY · READY_AFTER_REVIEW (only unknown senders fail) · NOT_READY (real
senders fail) · INSUFFICIENT_DATA (fewer than MIN_DAYS days or MIN_MESSAGES
messages of reports).

**What this does NOT do** (honesty, not a roadmap): does not read forensic
(ruf) reports; reverse DNS is best-effort (top MAX_RDNS senders, short
timeout) and only a hint; it cannot see mail that receivers never reported
on (not every provider sends reports); it does not change your DNS.
"""

import datetime
import email
import fnmatch
import gzip
import imaplib
import io
import ipaddress
import re
import socket
import zipfile
from concurrent.futures import ThreadPoolExecutor
from email import policy as email_policy

from . import storage, xml_safety

_SETTINGS_COLLECTION = "settings"
_SETTINGS_KEY = "dmarc_report_analyzer"
_STATE_KEY = "dmarc_report_analyzer_state"
_REPORTS = "dmarc_agg_reports"
IMAP_HOST = "imap.gmail.com"
IMAP_TIMEOUT_S = 30
MAX_MESSAGES_PER_RUN = 200
MAX_XML_BYTES = 20 * 1024 * 1024
MAX_ZIP_ENTRIES = 5
RETENTION_DAYS = 180
DEFAULT_WINDOW_DAYS = 30
DEFAULT_INTERVAL_S = 86400
MIN_INTERVAL_S = 3600
MIN_DAYS = 7
MIN_MESSAGES = 50
FAIL_TOLERANCE = 0.02
MAX_RDNS = 40
MAX_SENDER_FINDINGS = 20
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class DmarcReportError(Exception):
    pass


# ── settings & state (app password never echoed) ───────────────────────

def _coll(user_id, name=_SETTINGS_COLLECTION):
    return storage.Collection(user_id, name)


def _list(values):
    if isinstance(values, str):
        values = re.split(r"[\s,]+", values)
    out = []
    for v in values or []:
        v = (v or "").strip()
        if v and v not in out:
            out.append(v)
    return out


def get_settings(user_id):
    s = _coll(user_id).load(_SETTINGS_KEY) or {}
    return {
        "gmail_address": s.get("gmail_address", ""),
        "app_password_configured": bool(s.get("app_password")),
        "report_address": s.get("report_address", ""),
        "mailbox": s.get("mailbox", ""),
        "known_senders": list(s.get("known_senders") or []),
        "window_days": int(s.get("window_days") or DEFAULT_WINDOW_DAYS),
        "enabled": bool(s.get("enabled", False)),
        "interval_s": int(s.get("interval_s") or DEFAULT_INTERVAL_S),
        "last_collected_at": s.get("last_collected_at"),
    }


def set_settings(user_id, gmail_address=None, app_password=None, report_address=None, mailbox=None,
                 known_senders=None, window_days=None, enabled=None, interval_s=None):
    s = _coll(user_id).load(_SETTINGS_KEY) or {}
    for key, val in (("gmail_address", gmail_address), ("report_address", report_address)):
        if val is not None:
            val = val.strip().lower()
            if val and not _EMAIL_RE.match(val):
                raise DmarcReportError(f"{key} {val!r} is not an email address")
            s[key] = val
    if app_password:  # blank = keep current
        s["app_password"] = app_password.replace(" ", "")  # Google shows it in groups of 4
    if mailbox is not None:
        s["mailbox"] = mailbox.strip()
    if known_senders is not None:
        vals = _list(known_senders)
        for v in vals:
            if "/" in v or re.match(r"^[0-9a-fA-F:.]+$", v):
                try:
                    ipaddress.ip_network(v, strict=False)
                except ValueError:
                    raise DmarcReportError(f"known sender {v!r} looks like an IP/CIDR but is not valid")
        s["known_senders"] = vals
    if window_days is not None:
        n = int(window_days)
        if not 1 <= n <= RETENTION_DAYS:
            raise DmarcReportError(f"window_days must be between 1 and {RETENTION_DAYS}")
        s["window_days"] = n
    if interval_s is not None:
        n = int(interval_s)
        if n < MIN_INTERVAL_S:
            raise DmarcReportError(f"interval_s must be at least {MIN_INTERVAL_S} seconds")
        s["interval_s"] = n
    if enabled is not None:
        s["enabled"] = bool(enabled)
    _coll(user_id).save(_SETTINGS_KEY, s)
    return get_settings(user_id)


# ── attachments & XML ─────────────────────────────────────────────────────

def _read_capped(fh):
    data = fh.read(MAX_XML_BYTES + 1)
    if len(data) > MAX_XML_BYTES:
        raise DmarcReportError("report larger than the decompressed size limit (possible zip bomb)")
    return data


def extract_xml(filename, payload):
    """Returns a list of XML byte strings from one attachment / upload."""
    name = (filename or "").lower()
    if name.endswith(".zip") or payload[:4] == b"PK\x03\x04":
        try:
            zf = zipfile.ZipFile(io.BytesIO(payload))
        except zipfile.BadZipFile:
            raise DmarcReportError(f"{filename}: not a valid zip")
        out = []
        for info in zf.infolist()[:MAX_ZIP_ENTRIES]:
            if info.is_dir() or not info.filename.lower().endswith(".xml"):
                continue
            if info.file_size > MAX_XML_BYTES:
                raise DmarcReportError(f"{filename}: {info.filename} too large")
            with zf.open(info) as fh:
                out.append(_read_capped(fh))
        return out
    if name.endswith(".gz") or payload[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(payload)) as fh:
                return [_read_capped(fh)]
        except (OSError, EOFError):
            raise DmarcReportError(f"{filename}: not a valid gzip file")
    if name.endswith(".xml") or payload.lstrip()[:5] in (b"<?xml", b"<feed"):
        if len(payload) > MAX_XML_BYTES:
            raise DmarcReportError(f"{filename}: report larger than the size limit")
        return [payload]
    return []


def _strip_ns(root):
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root


def _t(el, path, default=""):
    v = el.findtext(path)
    return v.strip() if v else default


def parse_report(xml_bytes):
    """One aggregate report -> dict. Raises DmarcReportError if it is not one."""
    try:
        root = _strip_ns(xml_safety.safe_fromstring(xml_bytes))
    except Exception as e:  # noqa: BLE001 -- any parse failure is "not a report"
        raise DmarcReportError(f"not parseable XML: {e.__class__.__name__}")
    if root.tag != "feedback" or root.find("report_metadata") is None:
        raise DmarcReportError("XML is not a DMARC aggregate report (<feedback> with <report_metadata>)")
    md, pp = root.find("report_metadata"), root.find("policy_published")
    try:
        begin = int(_t(md, "date_range/begin", "0"))
        end = int(_t(md, "date_range/end", "0"))
    except ValueError:
        raise DmarcReportError("report has an invalid date_range")
    records = []
    for rec in root.findall("record"):
        row = rec.find("row")
        if row is None:
            continue
        try:
            count = int(_t(row, "count", "0"))
        except ValueError:
            continue
        pe = row.find("policy_evaluated")
        records.append({
            "source_ip": _t(row, "source_ip"),
            "count": count,
            "disposition": _t(pe, "disposition", "none") if pe is not None else "none",
            "dkim_aligned": (_t(pe, "dkim").lower() == "pass") if pe is not None else False,
            "spf_aligned": (_t(pe, "spf").lower() == "pass") if pe is not None else False,
            "header_from": _t(rec, "identifiers/header_from").lower(),
            "dkim_domains": sorted({(_t(d, "domain").lower(), _t(d, "result").lower())
                                    for d in rec.findall("auth_results/dkim")}),
            "spf_domains": sorted({(_t(d, "domain").lower(), _t(d, "result").lower())
                                   for d in rec.findall("auth_results/spf")}),
        })
    return {
        "org": _t(md, "org_name") or "unknown reporter", "report_id": _t(md, "report_id"),
        "begin": begin, "end": end,
        "policy": {k: _t(pp, k) for k in ("domain", "p", "sp", "pct", "adkim", "aspf")} if pp is not None else {},
        "records": records,
    }


def store_reports(user_id, reports, now=None):
    """Stores parsed reports once each. Returns (new, duplicates)."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    coll = _coll(user_id, _REPORTS)
    new = dup = 0
    for r in reports:
        key = f"{r['org']}|{r['report_id'] or r['begin']}"
        if coll.exists(key):
            dup += 1
            continue
        coll.save(key, r)
        new += 1
    cutoff = (now - datetime.timedelta(days=RETENTION_DAYS)).timestamp()
    for rid in coll.list_ids():
        doc = coll.load(rid) or {}
        if doc.get("end", 0) and doc["end"] < cutoff:
            coll.delete(rid)
    return new, dup


def import_upload(user_id, filename, payload):
    """Manual upload of one .xml/.xml.gz/.zip. Returns (new, duplicates)."""
    xmls = extract_xml(filename, payload)
    if not xmls:
        raise DmarcReportError(f"{filename}: expected a .xml, .xml.gz/.gz or .zip DMARC report")
    return store_reports(user_id, [parse_report(x) for x in xmls])


# ── Gmail (IMAP, read-only) ──────────────────────────────────────────────

def _all_mail_folder(conn):
    typ, data = conn.list()
    if typ == "OK":
        for line in data or []:
            text = line.decode("utf-8", "replace") if isinstance(line, bytes) else str(line)
            if "\\All" in text.split(")")[0]:
                m = re.search(r'"([^"]+)"\s*$', text) or re.search(r"(\S+)\s*$", text)
                if m:
                    return m.group(1)
    return "INBOX"


def collect_from_gmail(user_id, imap_factory=None):
    """Fetches new report mails, stores their reports. Returns stats."""
    s = _coll(user_id).load(_SETTINGS_KEY) or {}
    addr, pw, to = s.get("gmail_address"), s.get("app_password"), s.get("report_address")
    if not (addr and pw and to):
        raise DmarcReportError("Gmail is not configured -- set the Gmail address, an App Password and the "
                               "report address (your rua= mailbox) first")
    factory = imap_factory or imaplib.IMAP4_SSL
    try:
        conn = factory(IMAP_HOST, 993, timeout=IMAP_TIMEOUT_S)
    except (OSError, imaplib.IMAP4.error) as e:
        raise DmarcReportError(f"could not reach {IMAP_HOST}: {e}")
    stats = {"messages_checked": 0, "attachments": 0, "reports_new": 0, "reports_duplicate": 0, "errors": []}
    try:
        try:
            conn.login(addr, pw)
        except imaplib.IMAP4.error:
            raise DmarcReportError("Gmail login failed -- use an App Password (Google account > Security > "
                                   "2-Step Verification > App passwords), not your normal password")
        folder = s.get("mailbox") or _all_mail_folder(conn)
        typ, _ = conn.select(f'"{folder}"', readonly=True)  # EXAMINE: nothing can change
        if typ != "OK":
            raise DmarcReportError(f"could not open mailbox {folder!r}")
        uidvalidity = (conn.response("UIDVALIDITY")[1] or [b"0"])[0]
        uidvalidity = uidvalidity.decode() if isinstance(uidvalidity, bytes) else str(uidvalidity)
        state = _coll(user_id).load(_STATE_KEY) or {}
        last_uid = int(state.get("last_uid", 0)) if state.get("uidvalidity") == uidvalidity and \
            state.get("folder") == folder else 0
        rng = f"{last_uid + 1}:*"
        try:
            typ, data = conn.uid("SEARCH", "UID", rng, "X-GM-RAW", f'"to:{to} has:attachment"')
        except imaplib.IMAP4.error:
            typ, data = conn.uid("SEARCH", "UID", rng, "TO", f'"{to}"')
        uids = sorted(int(u) for u in ((data or [b""])[0] or b"").split() if int(u) > last_uid)
        uids = uids[:MAX_MESSAGES_PER_RUN]
        parsed = []
        for uid in uids:
            typ, msg_data = conn.uid("FETCH", str(uid), "(BODY.PEEK[])")  # PEEK: never marks as read
            raw = next((part[1] for part in msg_data or [] if isinstance(part, tuple)), None)
            stats["messages_checked"] += 1
            if not raw:
                continue
            msg = email.message_from_bytes(raw, policy=email_policy.default)
            for part in msg.walk():
                fname = part.get_filename()
                if part.is_multipart() or not (fname or part.get_content_type() in
                                               ("application/zip", "application/gzip", "application/x-gzip",
                                                "text/xml", "application/xml")):
                    continue
                payload = part.get_payload(decode=True) or b""
                stats["attachments"] += 1
                try:
                    parsed += [parse_report(x) for x in extract_xml(fname or "report.xml", payload)]
                except DmarcReportError as e:
                    stats["errors"].append(f"uid {uid} {fname}: {e}")
        new, dup = store_reports(user_id, parsed)
        stats["reports_new"], stats["reports_duplicate"] = new, dup
        if uids:
            state = {"folder": folder, "uidvalidity": uidvalidity, "last_uid": uids[-1]}
            _coll(user_id).save(_STATE_KEY, state)
        stats["folder"] = folder
        return stats
    finally:
        try:
            conn.logout()
        except Exception:  # noqa: BLE001 -- logout failing must not hide the real result
            pass


def _mark_collected(user_id, now):
    s = _coll(user_id).load(_SETTINGS_KEY) or {}
    s["last_collected_at"] = now.timestamp()
    _coll(user_id).save(_SETTINGS_KEY, s)


def check_if_due(user_id, now=None):
    """Scheduler hook: collect (never analyze) when enabled and due."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    s = get_settings(user_id)
    if not s["enabled"] or not s["app_password_configured"]:
        return None
    if s["last_collected_at"] and now.timestamp() - s["last_collected_at"] < s["interval_s"]:
        return None
    try:
        return collect_from_gmail(user_id)
    finally:
        _mark_collected(user_id, now)


# ── analysis ─────────────────────────────────────────────────────────────

def _reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0].lower()
    except (OSError, UnicodeError):
        return ""


def _rdns_map(ips):
    out = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = {ip: pool.submit(_reverse_dns, ip) for ip in ips[:MAX_RDNS]}
        for ip, fut in futures.items():
            try:
                out[ip] = fut.result(timeout=5)
            except Exception:  # noqa: BLE001 -- best-effort hint only
                out[ip] = ""
    return out


def _is_known(ip, rdns, dkim_domains, known):
    for k in known:
        if "/" in k or re.match(r"^[0-9a-fA-F:.]+$", k):
            try:
                if ipaddress.ip_address(ip) in ipaddress.ip_network(k, strict=False):
                    return True
            except ValueError:
                continue
        else:
            pat = k.lower()
            if rdns and fnmatch.fnmatch(rdns, pat):
                return True
            if any(d == pat or fnmatch.fnmatch(d, pat) or d.endswith("." + pat) for d in dkim_domains):
                return True
    return False


def _pct(a, b):
    return round(100.0 * a / b, 1) if b else 0.0


def analyze(reports, known_senders, window_days, now=None, rdns=None):
    """Pure decision step over stored reports. Returns (findings, summary)."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    cutoff = (now - datetime.timedelta(days=window_days)).timestamp()
    reports = [r for r in reports if r.get("end", 0) >= cutoff]
    senders, days, latest_policy, reporters = {}, set(), {}, set()
    for r in sorted(reports, key=lambda r: r.get("end", 0)):
        latest_policy = r.get("policy") or latest_policy
        reporters.add(r.get("org", ""))
        begin, end = int(r.get("begin", 0)), int(r.get("end", 0))
        if begin <= 0 or end < begin or end - begin > 31 * 86400:
            begin = end  # missing / implausible range: count only the end day
        for ts in range(begin, end + 1, 86400):
            days.add(datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).date())
        for rec in r.get("records", []):
            s = senders.setdefault(rec["source_ip"], {"ip": rec["source_ip"], "count": 0, "dmarc_pass": 0,
                                                      "dkim_pass": 0, "spf_pass": 0, "dkim_domains": set(),
                                                      "dispositions": {}})
            n = rec["count"]
            s["count"] += n
            s["dkim_pass"] += n if rec["dkim_aligned"] else 0
            s["spf_pass"] += n if rec["spf_aligned"] else 0
            s["dmarc_pass"] += n if (rec["dkim_aligned"] or rec["spf_aligned"]) else 0
            s["dispositions"][rec["disposition"]] = s["dispositions"].get(rec["disposition"], 0) + n
            s["dkim_domains"].update(d for d, res in rec.get("dkim_domains", []) if d)
    total = sum(s["count"] for s in senders.values())
    ordered = sorted(senders.values(), key=lambda s: -s["count"])
    names = rdns if rdns is not None else _rdns_map([s["ip"] for s in ordered])

    findings, table, real_fail_volume, unknown_fail_volume = [], [], 0, 0
    domain = (latest_policy or {}).get("domain") or "your domain"
    for s in ordered:
        pass_rate = s["dmarc_pass"] / s["count"] if s["count"] else 0
        pass_pct = _pct(s["dmarc_pass"], s["count"])
        fail = s["count"] - s["dmarc_pass"]
        host = names.get(s["ip"], "")
        known = _is_known(s["ip"], host, s["dkim_domains"], known_senders)
        known_text = "listed as a known sender" if known else f"{pass_pct}% passing"
        label = host or ", ".join(sorted(s["dkim_domains"])) or "unidentified"
        if pass_rate >= 1 - FAIL_TOLERANCE:
            status = "passing"
        elif known or pass_rate > FAIL_TOLERANCE:
            status = "real sender failing"
            real_fail_volume += fail
            if len([f for f in findings if f["category"] == "dmarc_agg_sender_alignment_failing"]) < MAX_SENDER_FINDINGS:
                cause = ("DKIM passes but SPF does not -- typical of forwarding or a missing SPF include"
                         if s["dkim_pass"] > s["spf_pass"] else
                         "SPF passes but DKIM does not -- DKIM is probably not set up (or not aligned) for this service"
                         if s["spf_pass"] > s["dkim_pass"] else "neither aligned DKIM nor aligned SPF passes")
                findings.append({
                    "title": f"{label} ({s['ip']}) sends real mail as {domain} that fails DMARC ({_pct(fail, s['count'])}%)",
                    "category": "dmarc_agg_sender_alignment_failing",
                    "severity_hint": "HIGH" if total and fail / total >= 0.01 else "MEDIUM",
                    "affected_asset": s["ip"], "endpoint": label,
                    "deterministic_reasoning": (
                        f"Aggregate reports over the last {window_days} day(s): {s['count']} message(s) from {s['ip']} "
                        f"({label}), {known_text}"
                        f"; {fail} failed DMARC. Aligned DKIM pass {_pct(s['dkim_pass'], s['count'])}%, aligned SPF "
                        f"pass {_pct(s['spf_pass'], s['count'])}%. Likely cause: {cause}. Under p=quarantine/reject "
                        f"this mail would be quarantined or rejected."),
                    "remediation_recommendation": (
                        "Before tightening the policy: enable DKIM signing with your domain for this service (best), "
                        "and/or add it to your SPF record; then confirm in the next reports that it passes."),
                })
        else:
            status = "unknown sender"
            unknown_fail_volume += fail
            if len([f for f in findings if f["category"] == "dmarc_agg_unknown_sender"]) < MAX_SENDER_FINDINGS:
                findings.append({
                    "title": f"Unknown server {s['ip']} ({label}) sent {s['count']} message(s) as {domain}, all failing DMARC",
                    "category": "dmarc_agg_unknown_sender", "severity_hint": "MEDIUM" if s["count"] >= 5 else "LOW",
                    "affected_asset": s["ip"], "endpoint": label,
                    "deterministic_reasoning": (
                        f"{s['count']} message(s) from {s['ip']} ({label}) claimed to be from {domain} and failed both "
                        f"aligned DKIM and aligned SPF; it is not in your known senders. Either spoofing (exactly what "
                        f"p=reject stops) or a service of yours nobody listed."),
                    "remediation_recommendation": (
                        "If it is yours, set up DKIM/SPF for it and add it to known senders; if not, it is a reason to "
                        "enforce DMARC."),
                })
        table.append({"ip": s["ip"], "name": label, "messages": s["count"], "share_pct": _pct(s["count"], total),
                      "dmarc_pass_pct": _pct(s["dmarc_pass"], s["count"]), "dkim_aligned_pct": _pct(s["dkim_pass"], s["count"]),
                      "spf_aligned_pct": _pct(s["spf_pass"], s["count"]), "known": known, "status": status,
                      "dispositions": s["dispositions"]})

    p = ((latest_policy or {}).get("p") or "").lower()
    if len(days) < MIN_DAYS or total < MIN_MESSAGES:
        verdict = "INSUFFICIENT_DATA"
    elif total and real_fail_volume / total > FAIL_TOLERANCE:
        verdict = "NOT_READY"
    elif unknown_fail_volume:
        verdict = "READY_AFTER_REVIEW"
    else:
        verdict = "READY"
    next_step = {"none": "p=quarantine (start with pct=25, then 50, then 100)",
                 "quarantine": "p=reject", "reject": "nothing -- already at p=reject"}.get(p, "p=quarantine")
    if verdict in ("READY", "READY_AFTER_REVIEW") and p != "reject":
        findings.append({
            "title": f"DMARC reports support moving {domain} to {next_step.split(' (')[0]}",
            "category": "dmarc_agg_policy_upgrade_ready", "severity_hint": "INFO",
            "affected_asset": domain, "endpoint": f"_dmarc.{domain}",
            "deterministic_reasoning": (
                f"Over {len(days)} day(s) of reports ({total} messages from {len(reporters)} reporter(s)), every "
                f"sender that sends real mail as {domain} passes DMARC at least {int((1 - FAIL_TOLERANCE) * 100)}% "
                f"of the time" + (" -- after confirming the unknown senders listed separately are not yours."
                                  if verdict == "READY_AFTER_REVIEW" else ".")),
            "remediation_recommendation": f"Move the published policy from p={p or 'none'} to {next_step}, keep rua= "
                                          f"reporting on, and re-run this analysis after a week.",
        })
    summary = {"verdict": verdict, "published_policy": latest_policy, "next_step": next_step, "window_days": window_days,
               "days_covered": len(days), "reports": len(reports), "reporters": sorted(reporters),
               "messages": total, "dmarc_pass_pct": _pct(sum(s["dmarc_pass"] for s in ordered), total),
               "real_sender_fail_messages": real_fail_volume, "unknown_sender_fail_messages": unknown_fail_volume,
               "senders": table[:100]}
    return findings, summary


def scan_findings(user_id):
    """Collect (if Gmail is configured) then analyze stored reports.
    Returns (raw_findings, summary)."""
    s = get_settings(user_id)
    collected = None
    if s["app_password_configured"]:
        collected = collect_from_gmail(user_id)
        _mark_collected(user_id, datetime.datetime.now(datetime.timezone.utc))
    reports = _coll(user_id, _REPORTS).list_all()
    if not reports:
        raise DmarcReportError("no DMARC aggregate reports stored yet -- configure Gmail or upload a report file")
    findings, summary = analyze(reports, s["known_senders"], s["window_days"])
    summary["collected"] = collected
    return findings, summary
