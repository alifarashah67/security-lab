# -*- coding: utf-8 -*-
"""tests/test_ct_monitor.py — v35's Certificate Transparency monitoring
(orchestra_security/ct_monitor.py). crt.sh is faked -- never a real call."""

import datetime
import json

import pytest

from orchestra_security import compliance, ct_monitor as ctm, storage

NOW = datetime.datetime.now(datetime.timezone.utc)  # real "now": scan_findings() compares against it
LE = "C=US, O=Let's Encrypt, CN=R11"
ODD = "C=XX, O=Totally Unknown CA, CN=Odd CA 1"


def _row(rid, names, days_ago, issuer=LE):
    ts = (NOW - datetime.timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S.%f")
    return {"id": rid, "name_value": "\n".join(names), "entry_timestamp": ts, "issuer_name": issuer}


def test_unexpected_subdomain_and_issuer_flagged_expected_ones_not():
    rows = [_row(1, ["www.example.com", "example.com"], 2), _row(2, ["jenkins-old.example.com"], 3),
            _row(3, ["api.example.com"], 1, ODD), _row(4, ["*.staging.example.com"], 5)]
    findings, new_ids, stats = ctm.evaluate("example.com", rows, [], ["www", "api", "*.staging", "staging"],
                                            ["Let's Encrypt"], 30, now=NOW)
    by = {(f["category"], f["affected_asset"]) for f in findings}
    assert by == {("ct_monitor_unexpected_subdomain", "jenkins-old.example.com"),
                  ("ct_monitor_unexpected_issuer", "example.com")}
    issuer = next(f for f in findings if f["category"] == "ct_monitor_unexpected_issuer")
    assert issuer["severity_hint"] == "HIGH" and "Totally Unknown CA" in issuer["title"]
    assert sorted(new_ids) == [1, 2, 3, 4] and stats["first_run"] is True and stats["new_in_window"] == 4


def test_already_seen_and_out_of_window_entries_are_not_findings():
    rows = [_row(1, ["shadow.example.com"], 2), _row(2, ["legacy.example.com"], 200)]
    findings, new_ids, stats = ctm.evaluate("example.com", rows, [1], [], [], 30, now=NOW)
    assert findings == []          # 1 already seen, 2 outside the 30-day window
    assert new_ids == [2]          # but 2 still joins the baseline
    assert stats["new_in_window"] == 0


def test_issuer_check_off_when_no_expected_issuers():
    findings, _, _ = ctm.evaluate("example.com", [_row(1, ["www.example.com"], 1, ODD)], [], ["www"], [], 30, now=NOW)
    assert findings == []


def test_names_outside_the_domain_are_ignored():
    rows = [_row(1, ["example.com.evil.net", "notexample.com", "www.example.com"], 1)]
    findings, _, _ = ctm.evaluate("example.com", rows, [], [], [], 30, now=NOW)
    assert [f["affected_asset"] for f in findings] == ["www.example.com"]


def test_one_finding_per_unexpected_name_listing_all_certs():
    rows = [_row(i, ["dev-tools.example.com"], i) for i in range(1, 4)]
    findings, _, _ = ctm.evaluate("example.com", rows, [], [], [], 30, now=NOW)
    assert len(findings) == 1 and "3 new certificate(s)" in findings[0]["deterministic_reasoning"]


def _fake_crtsh(monkeypatch, rows_by_domain, status=200):
    class FakeResp:
        def __init__(self, st, body):
            self.status, self._b = st, body
        def read(self):
            return self._b
    class FakeConn:
        def __init__(self, host, *a, **k):
            assert host == "crt.sh"
        def request(self, method, path, headers=None):
            assert method == "GET" and "output=json" in path and "exclude=expired" in path
            self.domain = path.split("%25.")[1].split("&")[0]
        def getresponse(self):
            return FakeResp(status, json.dumps(rows_by_domain.get(self.domain, [])).encode())
        def close(self):
            pass
    monkeypatch.setattr(ctm.http.client, "HTTPSConnection", FakeConn)


def test_second_run_reports_only_new_issuances(monkeypatch):
    user = "ctm-u1"
    ctm.set_settings(user, domains="example.com", expected_subdomains="www", lookback_days=365)
    rows = [_row(1, ["shadow.example.com"], 2)]
    _fake_crtsh(monkeypatch, {"example.com": rows})
    f1, s1 = ctm.scan_findings(user)
    assert [f["affected_asset"] for f in f1] == ["shadow.example.com"] and s1["domains"][0]["first_run"]
    f2, s2 = ctm.scan_findings(user)
    assert f2 == [] and s2["domains"][0]["new_entries"] == 0
    rows.insert(0, _row(2, ["shadow2.example.com"], 0))
    f3, _ = ctm.scan_findings(user)
    assert [f["affected_asset"] for f in f3] == ["shadow2.example.com"]


def test_crtsh_failure_is_reported_not_silent(monkeypatch):
    ctm.set_settings("ctm-u2", domains="example.com")
    monkeypatch.setattr(ctm, "RETRY_DELAYS_S", (0, 0))
    _fake_crtsh(monkeypatch, {}, status=503)
    with pytest.raises(ctm.CtMonitorError, match="HTTP 503 for example.com after 3 attempts"):
        ctm.scan_findings("ctm-u2")


def test_crtsh_transient_404_is_retried(monkeypatch):
    """Seen live 2026-10-03: crt.sh answered 404, then 200 seconds later for the same query."""
    monkeypatch.setattr(ctm, "RETRY_DELAYS_S", (0, 0))
    answers = [(404, b"<html>404 Not Found</html>"), (404, b"<html>404</html>"),
               (200, json.dumps([_row(5, ["www.example.com"], 1)]).encode())]
    calls = []
    class FakeResp:
        def __init__(self, st, body):
            self.status, self._b = st, body
        def read(self):
            return self._b
    class FakeConn:
        def __init__(self, host, *a, **k):
            pass
        def request(self, method, path, headers=None):
            calls.append(path)
        def getresponse(self):
            return FakeResp(*answers[len(calls) - 1])
        def close(self):
            pass
    monkeypatch.setattr(ctm.http.client, "HTTPSConnection", FakeConn)
    rows = ctm.fetch_entries("example.com")
    assert len(calls) == 3 and [r["id"] for r in rows] == [5]


def test_non_retryable_status_fails_fast(monkeypatch):
    monkeypatch.setattr(ctm, "RETRY_DELAYS_S", (0, 0))
    _fake_crtsh(monkeypatch, {}, status=400)
    with pytest.raises(ctm.CtMonitorError, match="HTTP 400"):
        ctm.fetch_entries("example.com")


def test_settings_validation():
    s = ctm.set_settings("ctm-s", domains="Example.com", expected_subdomains="WWW, api", expected_issuers="Let's Encrypt",
                         lookback_days=14)
    assert s == {"domains": ["example.com"], "expected_subdomains": ["www", "api"],
                 "expected_issuers": ["Let's Encrypt"], "lookback_days": 14}
    for kw, match in [({"domains": "bad domain"}, "not a valid"), ({"lookback_days": 0}, "between"),
                      ({"domains": [f"d{i}.com" for i in range(6)]}, "at most")]:
        with pytest.raises(ctm.CtMonitorError, match=match):
            ctm.set_settings("ctm-s", **kw)


@pytest.mark.parametrize("category", ["ct_monitor_unexpected_subdomain", "ct_monitor_unexpected_issuer"])
def test_categories_mapped(category):
    assert compliance.map_finding_category(category) == ("A05", "CIS-4", "CM-6", "A.8.9", "prefix_fallback")


def test_route(client, monkeypatch):
    from tests.conftest import login
    login(client, "ctm-route")
    assert client.post("/security/api/settings/ct-monitor",
                       json={"domains": "example.com", "expected_subdomains": "www", "lookback_days": 365}).status_code == 200
    aid = client.post("/security/api/assessments", json={"name": "CT"}).get_json()["assessment"]["id"]
    coll = storage.Collection("ctm-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    _fake_crtsh(monkeypatch, {"example.com": [_row(9, ["grafana.example.com"], 1)]})
    r = client.post(f"/security/api/assessments/{aid}/ct-monitor/run", json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert [f["category"] for f in r.get_json()["findings"]] == ["ct_monitor_unexpected_subdomain"]
