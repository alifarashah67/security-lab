# -*- coding: utf-8 -*-
"""tests/test_dmarc_report_analyzer.py — v36's DMARC aggregate-report
analyzer (orchestra_security/dmarc_report_analyzer.py). Everything runs on
SAMPLE report XML built below and a fake IMAP server -- never a real Gmail
connection. The fake server fails the test if the code ever tries to change
the mailbox (mark read, copy, move, delete)."""

import datetime
import gzip
import io
import json
import zipfile
from email.message import EmailMessage

import pytest

from orchestra_security import compliance, dmarc_report_analyzer as dra, scheduler, storage

NOW = datetime.datetime.now(datetime.timezone.utc)
DAY = 86400


def report_xml(records, org="google.com", report_id="r1", day_offset=1, p="none", domain="mycs.app",
               namespaced=False):
    """A realistic RFC 7489 aggregate report. records: (ip, count, dkim, spf, dkim_domain, spf_domain)."""
    end = int((NOW - datetime.timedelta(days=day_offset)).timestamp())
    rows = "".join(f"""
  <record>
    <row><source_ip>{ip}</source_ip><count>{n}</count>
      <policy_evaluated><disposition>none</disposition><dkim>{dk}</dkim><spf>{sp}</spf></policy_evaluated></row>
    <identifiers><header_from>{domain}</header_from></identifiers>
    <auth_results>
      <dkim><domain>{dd}</domain><selector>s1</selector><result>{'pass' if dd else 'none'}</result></dkim>
      <spf><domain>{sd}</domain><scope>mfrom</scope><result>{'pass' if sp == 'pass' else 'fail'}</result></spf>
    </auth_results>
  </record>""" for ip, n, dk, sp, dd, sd in records)
    ns = ' xmlns="urn:ietf:params:xml:ns:dmarc-2.0"' if namespaced else ""
    return f"""<?xml version="1.0" encoding="UTF-8" ?>
<feedback{ns}>
  <report_metadata><org_name>{org}</org_name><email>noreply-dmarc@{org}</email><report_id>{report_id}</report_id>
    <date_range><begin>{end - DAY + 1}</begin><end>{end}</end></date_range></report_metadata>
  <policy_published><domain>{domain}</domain><adkim>r</adkim><aspf>r</aspf><p>{p}</p><sp>{p}</sp><pct>100</pct></policy_published>{rows}
</feedback>""".encode()


GOOGLE = ("209.85.220.41", 120, "pass", "pass", "mycs.app", "mycs.app")
SENDGRID_DKIM_ONLY = ("167.89.1.1", 40, "pass", "fail", "mycs.app", "sendgrid.net")
NEWSLETTER_BROKEN = ("198.51.100.7", 30, "fail", "fail", "mailer.example", "mailer.example")
SPOOFER = ("203.0.113.66", 12, "fail", "fail", "", "evil.example")


def _zip(name, data):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(name, data)
    return buf.getvalue()


# ── parsing ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("namespaced", [False, True])
def test_parse_report(namespaced):
    r = dra.parse_report(report_xml([GOOGLE, SPOOFER], namespaced=namespaced))
    assert r["org"] == "google.com" and r["report_id"] == "r1" and r["policy"]["p"] == "none"
    assert r["policy"]["domain"] == "mycs.app"
    g = r["records"][0]
    assert (g["source_ip"], g["count"], g["dkim_aligned"], g["spf_aligned"]) == ("209.85.220.41", 120, True, True)
    assert g["dkim_domains"] == [["mycs.app", "pass"]] or g["dkim_domains"] == [("mycs.app", "pass")]
    assert r["records"][1]["dkim_aligned"] is False and r["records"][1]["spf_aligned"] is False


@pytest.mark.parametrize("xml, match", [
    (b"<html><body>nope</body></html>", "not a DMARC aggregate report"),
    (b"not xml at all", "not parseable"),
    (b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><feedback>&b;</feedback>', "not parseable"),
])
def test_parse_rejects_non_reports_and_entity_tricks(xml, match):
    with pytest.raises(dra.DmarcReportError, match=match):
        dra.parse_report(xml)


def test_extract_zip_gz_and_plain_xml():
    x = report_xml([GOOGLE])
    assert dra.extract_xml("google.com!mycs.app!1!2.zip", _zip("report.xml", x)) == [x]
    assert dra.extract_xml("report.xml.gz", gzip.compress(x)) == [x]
    assert dra.extract_xml("report.xml", x) == [x]
    assert dra.extract_xml("noext", gzip.compress(x)) == [x]          # sniffed by magic bytes
    assert dra.extract_xml("logo.png", b"\x89PNG....") == []


def test_extract_refuses_decompression_bombs(monkeypatch):
    monkeypatch.setattr(dra, "MAX_XML_BYTES", 1000)
    bomb = b"<feedback>" + b" " * 50000 + b"</feedback>"
    with pytest.raises(dra.DmarcReportError, match="limit"):
        dra.extract_xml("r.gz", gzip.compress(bomb))
    with pytest.raises(dra.DmarcReportError, match="too large|limit"):
        dra.extract_xml("r.zip", _zip("r.xml", bomb))
    with pytest.raises(dra.DmarcReportError, match="not a valid zip"):
        dra.extract_xml("r.zip", b"PK\x03\x04garbage")


def test_store_dedupes_and_expires():
    u = "dra-store"
    r = dra.parse_report(report_xml([GOOGLE], report_id="a"))
    old = dra.parse_report(report_xml([GOOGLE], report_id="old", day_offset=dra.RETENTION_DAYS + 5))
    assert dra.store_reports(u, [r, old]) == (2, 0)
    assert dra.store_reports(u, [r]) == (0, 1)
    ids = storage.Collection(u, "dmarc_agg_reports").list_ids()
    assert len(ids) == 1 and "old" not in ids[0]


def test_import_upload():
    assert dra.import_upload("dra-up", "r.zip", _zip("r.xml", report_xml([GOOGLE], report_id="u1"))) == (1, 0)
    with pytest.raises(dra.DmarcReportError, match="expected"):
        dra.import_upload("dra-up", "notes.txt", b"hello")


# ── analysis ─────────────────────────────────────────────────────────────

def _reports(records_per_day, days=10, p="none"):
    return [dra.parse_report(report_xml(records_per_day, report_id=f"d{i}", day_offset=i + 1, p=p)) for i in range(days)]


def _by_cat(findings):
    out = {}
    for f in findings:
        out.setdefault(f["category"], []).append(f)
    return out


def test_ready_when_every_real_sender_passes():
    findings, s = dra.analyze(_reports([GOOGLE]), [], 30, rdns={})
    assert s["verdict"] == "READY" and s["messages"] == 1200 and s["dmarc_pass_pct"] == 100.0
    assert s["next_step"].startswith("p=quarantine")
    ready = _by_cat(findings)["dmarc_agg_policy_upgrade_ready"][0]
    assert ready["severity_hint"] == "INFO" and "p=quarantine" in ready["title"]


def test_ready_after_review_when_only_unknown_senders_fail():
    findings, s = dra.analyze(_reports([GOOGLE, SPOOFER]), ["*.google.com"], 30,
                              rdns={"209.85.220.41": "mail-sor-f41.google.com"})
    assert s["verdict"] == "READY_AFTER_REVIEW"
    unk = _by_cat(findings)["dmarc_agg_unknown_sender"]
    assert [f["affected_asset"] for f in unk] == ["203.0.113.66"] and unk[0]["severity_hint"] == "MEDIUM"
    row = next(r for r in s["senders"] if r["ip"] == "209.85.220.41")
    assert row["known"] is True and row["name"] == "mail-sor-f41.google.com"


def test_not_ready_when_a_known_sender_fails():
    # the newsletter service is ours (known), but neither DKIM nor SPF is aligned for it
    findings, s = dra.analyze(_reports([GOOGLE, NEWSLETTER_BROKEN]), ["198.51.100.0/24"], 30, rdns={})
    assert s["verdict"] == "NOT_READY"
    f = _by_cat(findings)["dmarc_agg_sender_alignment_failing"][0]
    assert f["affected_asset"] == "198.51.100.7" and f["severity_hint"] == "HIGH"
    assert "dmarc_agg_policy_upgrade_ready" not in _by_cat(findings)


def test_dkim_only_sender_passes_dmarc_and_partial_unknown_is_treated_as_real():
    partial = ("192.0.2.9", 50, "pass", "fail", "mycs.app", "x")
    partial_fail = ("192.0.2.9", 50, "fail", "fail", "", "x")
    reports = _reports([GOOGLE, SENDGRID_DKIM_ONLY]) + [
        dra.parse_report(report_xml([partial, partial_fail], report_id="p1", day_offset=2))]
    findings, s = dra.analyze(reports, [], 30, rdns={})
    sg = next(r for r in s["senders"] if r["ip"] == "167.89.1.1")
    assert sg["dmarc_pass_pct"] == 100.0 and sg["spf_aligned_pct"] == 0.0  # aligned DKIM alone passes DMARC
    f = _by_cat(findings)["dmarc_agg_sender_alignment_failing"][0]
    assert f["affected_asset"] == "192.0.2.9" and "50.0% passing" in f["deterministic_reasoning"]


def test_known_sender_matched_by_dkim_domain():
    third_party = ("198.18.0.5", 20, "fail", "fail", "mailchimp.com", "mailchimp.com")
    findings, _ = dra.analyze(_reports([GOOGLE, third_party]), ["mailchimp.com"], 30, rdns={})
    assert [f["category"] for f in findings if f["affected_asset"] == "198.18.0.5"] == ["dmarc_agg_sender_alignment_failing"]


def test_insufficient_data_and_window():
    _, s = dra.analyze(_reports([GOOGLE], days=3), [], 30, rdns={})
    assert s["verdict"] == "INSUFFICIENT_DATA" and s["days_covered"] < dra.MIN_DAYS
    _, s = dra.analyze(_reports([GOOGLE], days=10), [], 5, rdns={})
    assert s["reports"] == 5 or s["reports"] == 4


def test_next_step_follows_published_policy():
    _, s = dra.analyze(_reports([GOOGLE], p="quarantine"), [], 30, rdns={})
    assert s["next_step"] == "p=reject"
    findings, s = dra.analyze(_reports([GOOGLE], p="reject"), [], 30, rdns={})
    assert "dmarc_agg_policy_upgrade_ready" not in _by_cat(findings)


@pytest.mark.parametrize("category", ["dmarc_agg_sender_alignment_failing", "dmarc_agg_unknown_sender",
                                      "dmarc_agg_policy_upgrade_ready"])
def test_categories_mapped_by_prefix(category):
    assert compliance.map_finding_category(category) == ("A05", "CIS-4", "CM-6", "A.8.9", "prefix_fallback")


# ── Gmail over IMAP (fake server, read-only enforced) ─────────────────────

def _mail(uid_n, attachments):
    m = EmailMessage()
    m["From"] = "noreply-dmarc-support@google.com"
    m["To"] = "dmarc-reports@mycs.app"
    m["Subject"] = f"Report domain: mycs.app Submitter: google.com Report-ID: {uid_n}"
    m.set_content("DMARC aggregate report attached.")
    for name, data, ctype in attachments:
        maintype, subtype = ctype.split("/")
        m.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    return m.as_bytes()


class FakeIMAP:
    """Answers just enough of IMAP4rev1 + Gmail's X-GM-RAW. Any mutating command fails the test."""
    instances = []

    def __init__(self, host, port, timeout=None, mails=None, uidvalidity=b"7", gm_raw=True, login_ok=True):
        assert host == "imap.gmail.com" and port == 993
        self.mails, self.uidvalidity, self.gm_raw, self.login_ok = mails or {}, uidvalidity, gm_raw, login_ok
        self.readonly = None
        self.selected = None
        self.searches = []
        self.fetched = []
        FakeIMAP.instances.append(self)

    def login(self, user, pw):
        if not self.login_ok:
            raise dra.imaplib.IMAP4.error("[AUTHENTICATIONFAILED] Invalid credentials")
        return "OK", [b"LOGIN completed"]

    def list(self):
        return "OK", [b'(\\HasNoChildren) "/" "INBOX"', b'(\\HasNoChildren \\All) "/" "[Gmail]/All Mail"']

    def select(self, mailbox, readonly=False):
        self.selected, self.readonly = mailbox, readonly
        return "OK", [str(len(self.mails)).encode()]

    def response(self, code):
        return code, [self.uidvalidity]

    def uid(self, command, *args):
        command = command.upper()
        if command == "SEARCH":
            self.searches.append(args)
            if "X-GM-RAW" in args and not self.gm_raw:
                raise dra.imaplib.IMAP4.error("SEARCH command error: BAD")
            low = int(args[1].split(":")[0])
            hits = [u for u in sorted(self.mails) if u >= low] or ([max(self.mails)] if self.mails else [])
            return "OK", [" ".join(str(u) for u in hits).encode()]
        if command == "FETCH":
            assert args[1] == "(BODY.PEEK[])", "must fetch with BODY.PEEK so nothing is marked read"
            uid = int(args[0])
            self.fetched.append(uid)
            return "OK", [(f"{uid} (UID {uid} BODY[] {{1}}".encode(), self.mails[uid]), b")"]
        raise AssertionError(f"mutating IMAP command attempted: UID {command}")

    def store(self, *a):
        raise AssertionError("STORE attempted -- the mailbox must stay untouched")

    def copy(self, *a):
        raise AssertionError("COPY attempted")

    def expunge(self, *a):
        raise AssertionError("EXPUNGE attempted")

    def logout(self):
        return "BYE", []


def _factory(**kw):
    return lambda host, port, timeout=None: FakeIMAP(host, port, timeout, **kw)


def _configure(user, **kw):
    return dra.set_settings(user, gmail_address="ali@gmail.com", app_password="abcd efgh ijkl mnop",
                            report_address="dmarc-reports@mycs.app", **kw)


def test_collect_reads_new_mails_only_and_never_modifies_the_mailbox():
    user = "dra-imap1"
    _configure(user)
    mails = {101: _mail(101, [("google.com!mycs.app!1.zip", _zip("r.xml", report_xml([GOOGLE], report_id="g101")),
                               "application/zip")]),
             102: _mail(102, [("outlook.com!mycs.app!2.xml.gz", gzip.compress(report_xml([SPOOFER], org="outlook.com",
                                                                                      report_id="o102")),
                               "application/gzip")])}
    stats = dra.collect_from_gmail(user, imap_factory=_factory(mails=mails))
    imap = FakeIMAP.instances[-1]
    assert imap.readonly is True and imap.selected == '"[Gmail]/All Mail"'
    assert imap.searches[0] == ("UID", "1:*", "X-GM-RAW", '"to:dmarc-reports@mycs.app has:attachment"')
    assert stats["reports_new"] == 2 and stats["messages_checked"] == 2 and stats["folder"] == "[Gmail]/All Mail"
    # second run: nothing new (IMAP "N:*" still returns the last UID -- it must be filtered out)
    stats2 = dra.collect_from_gmail(user, imap_factory=_factory(mails=mails))
    assert stats2["messages_checked"] == 0 and FakeIMAP.instances[-1].searches[0][1] == "103:*"
    # a new mail arrives
    mails[103] = _mail(103, [("yahoo.xml", report_xml([GOOGLE], org="yahoo.com", report_id="y103"), "text/xml")])
    stats3 = dra.collect_from_gmail(user, imap_factory=_factory(mails=mails))
    assert stats3["reports_new"] == 1 and FakeIMAP.instances[-1].fetched == [103]


def test_uidvalidity_change_rescans_from_the_start_without_double_counting():
    user = "dra-imap2"
    _configure(user)
    mails = {5: _mail(5, [("r.xml", report_xml([GOOGLE], report_id="v1"), "text/xml")])}
    dra.collect_from_gmail(user, imap_factory=_factory(mails=mails))
    stats = dra.collect_from_gmail(user, imap_factory=_factory(mails=mails, uidvalidity=b"8"))
    assert FakeIMAP.instances[-1].searches[0][1] == "1:*"
    assert stats["reports_new"] == 0 and stats["reports_duplicate"] == 1


def test_falls_back_to_plain_to_search_without_gmail_extension():
    user = "dra-imap3"
    _configure(user, mailbox="INBOX")
    mails = {1: _mail(1, [("r.xml", report_xml([GOOGLE], report_id="f1"), "text/xml")])}
    stats = dra.collect_from_gmail(user, imap_factory=_factory(mails=mails, gm_raw=False))
    imap = FakeIMAP.instances[-1]
    assert imap.selected == '"INBOX"' and imap.searches[-1] == ("UID", "1:*", "TO", '"dmarc-reports@mycs.app"')
    assert stats["reports_new"] == 1


def test_bad_attachment_is_reported_not_fatal():
    user = "dra-imap4"
    _configure(user)
    mails = {1: _mail(1, [("broken.zip", b"PK\x03\x04garbage", "application/zip"),
                          ("good.xml", report_xml([GOOGLE], report_id="ok1"), "text/xml")])}
    stats = dra.collect_from_gmail(user, imap_factory=_factory(mails=mails))
    assert stats["reports_new"] == 1 and len(stats["errors"]) == 1 and "broken.zip" in stats["errors"][0]


def test_login_failure_explains_app_password():
    _configure("dra-imap5")
    with pytest.raises(dra.DmarcReportError, match="App Password"):
        dra.collect_from_gmail("dra-imap5", imap_factory=_factory(login_ok=False))


def test_collect_requires_configuration():
    with pytest.raises(dra.DmarcReportError, match="not configured"):
        dra.collect_from_gmail("dra-imap6", imap_factory=_factory())


# ── settings, scheduler, scan_findings ────────────────────────────────────

def test_settings_never_echo_password_and_validate():
    s = _configure("dra-s1", known_senders="*.google.com, 203.0.113.0/24", window_days=14)
    assert "abcd" not in json.dumps(s) and s["app_password_configured"] is True
    stored = storage.Collection("dra-s1", "settings").load("dmarc_report_analyzer")
    assert stored["app_password"] == "abcdefghijklmnop"  # Google's display spaces removed
    for kw, match in [({"report_address": "nope"}, "not an email"), ({"known_senders": "300.1.1.1"}, "IP/CIDR"),
                      ({"window_days": 0}, "between"), ({"interval_s": 60}, "at least")]:
        with pytest.raises(dra.DmarcReportError, match=match):
            dra.set_settings("dra-s1", **kw)


def test_scheduler_collects_only_when_enabled_and_due(monkeypatch):
    user = "dra-sched"
    calls = []
    monkeypatch.setattr(dra, "collect_from_gmail", lambda uid, imap_factory=None: calls.append(uid) or {"ok": 1})
    _configure(user)
    assert dra.check_if_due(user, now=NOW) is None and calls == []        # not enabled
    dra.set_settings(user, enabled=True)
    assert dra.check_if_due(user, now=NOW) == {"ok": 1}
    assert dra.check_if_due(user, now=NOW + datetime.timedelta(hours=1)) is None   # not due yet
    assert dra.check_if_due(user, now=NOW + datetime.timedelta(days=1, seconds=1)) == {"ok": 1}
    assert calls == [user, user]
    assert "dmarc_report_analyzer.check_if_due" in [name for name, _ in scheduler._default_tick_funcs()]


def test_scan_findings_works_from_uploads_alone(monkeypatch):
    user = "dra-scan"
    with pytest.raises(dra.DmarcReportError, match="no DMARC aggregate reports"):
        dra.scan_findings(user)
    for i in range(8):
        dra.import_upload(user, f"r{i}.xml", report_xml([GOOGLE], report_id=f"s{i}", day_offset=i + 1))
    monkeypatch.setattr(dra, "_rdns_map", lambda ips: {})
    findings, summary = dra.scan_findings(user)
    assert summary["verdict"] == "READY" and summary["collected"] is None
    assert [f["category"] for f in findings] == ["dmarc_agg_policy_upgrade_ready"]


# ── routes ───────────────────────────────────────────────────────────────

def test_routes_settings_upload_and_run(client, monkeypatch):
    from tests.conftest import login
    login(client, "dra-route")
    r = client.post("/security/api/settings/dmarc-reports",
                    json={"report_address": "dmarc-reports@mycs.app", "known_senders": "*.google.com"})
    assert r.status_code == 200 and r.get_json()["settings"]["known_senders"] == ["*.google.com"]
    assert client.post("/security/api/settings/dmarc-reports", json={"window_days": 999}).status_code == 400
    for i in range(8):
        data = _zip("r.xml", report_xml([GOOGLE, SPOOFER], report_id=f"rt{i}", day_offset=i + 1))
        r = client.post("/security/api/dmarc-reports/upload", data={"file": (io.BytesIO(data), f"r{i}.zip")},
                        content_type="multipart/form-data")
        assert r.status_code == 200 and r.get_json()["new_reports"] == 1
    r = client.post("/security/api/dmarc-reports/upload", data={"file": (io.BytesIO(b"x"), "a.txt")},
                    content_type="multipart/form-data")
    assert r.status_code == 400
    aid = client.post("/security/api/assessments", json={"name": "DMARC"}).get_json()["assessment"]["id"]
    coll = storage.Collection("dra-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    monkeypatch.setattr(dra, "_rdns_map", lambda ips: {"209.85.220.41": "mail-sor-f41.google.com"})
    r = client.post(f"/security/api/assessments/{aid}/dmarc-reports/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    j = r.get_json()
    assert j["summary"]["verdict"] == "READY_AFTER_REVIEW"
    assert sorted(f["category"] for f in j["findings"]) == ["dmarc_agg_policy_upgrade_ready", "dmarc_agg_unknown_sender"]
