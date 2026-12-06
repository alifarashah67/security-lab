# -*- coding: utf-8 -*-
"""tests/test_git_history_secrets_scan.py — v39's secrets-in-git-history scan.
The GitHub REST API is faked at the module's _gh() -- never a real call.
The fake secrets below are synthetic test strings."""

import base64
import json

import pytest

from orchestra_security import compliance, git_history_secrets_scan as ghs, github_code_scanning, storage

AWS_KEY = "AKIA" + "Q" * 16
GH_TOKEN = "ghp_" + "a1" * 18
OLD_KEY = "AKIA" + "Z" * 16


def test_settings_validation():
    assert ghs.get_settings("ghs-s") == {"max_commits": 300, "repo": "", "branch": ""}
    assert ghs.set_settings("ghs-s", max_commits="50", repo="org/app", branch="release/1.x") == \
        {"max_commits": 50, "repo": "org/app", "branch": "release/1.x"}
    for kw in ({"max_commits": 5}, {"max_commits": "x"}, {"repo": "no-slash"}, {"repo": "a/b; rm"}, {"branch": "a b"}):
        with pytest.raises(ghs.GitHistorySecretsScanError):
            ghs.set_settings("ghs-s", **kw)


def test_added_lines_tracks_new_file_line_numbers():
    patch = "@@ -1,3 +1,4 @@\n context\n-old\n+new1\n+new2\n context2\n@@ -20,2 +30,3 @@\n c\n+late"
    assert ghs.added_lines(patch) == [(2, "new1"), (3, "new2"), (31, "late")]
    assert ghs.added_lines(None) == []


def _patch(*lines):
    return "@@ -0,0 +1,%d @@\n" % len(lines) + "\n".join("+" + x for x in lines)


def _fake(monkeypatch, commits, head, *, pages=None, calls=None):
    monkeypatch.setattr(github_code_scanning, "get_repo_and_token", lambda u: ("org/app", "tok"))
    order = [c["sha"] for c in commits]  # newest first, as GitHub returns them

    def gh(path, token):
        if calls is not None:
            calls.append(path)
        assert token == "tok"
        if path == "/repos/org/app":
            return {"default_branch": "main"}
        if path.startswith("/repos/org/app/commits?"):
            page = int(path.rsplit("page=", 1)[1])
            per = pages or 100
            return [{"sha": s} for s in order[(page - 1) * per: page * per]]
        if path.startswith("/repos/org/app/commits/"):
            return next(c for c in commits if c["sha"] == path.rsplit("/", 1)[1])
        if path.startswith("/repos/org/app/contents/"):
            name = path.split("/contents/")[1].split("?")[0]
            if name not in head:
                return None
            return {"encoding": "base64", "content": base64.b64encode(head[name].encode()).decode()}
        raise AssertionError(path)
    monkeypatch.setattr(ghs, "_gh", gh)


def test_scan_in_head_vs_removed_and_redaction(monkeypatch):
    commits = [  # newest first
        {"sha": "c3" * 20, "commit": {"author": {"date": "2026-09-01T00:00:00Z"}},
         "files": [{"filename": "config.py", "patch": "@@ -1,1 +1,1 @@\n-KEY = '" + OLD_KEY + "'\n+KEY = os.environ['KEY']"}]},
        {"sha": "c2" * 20, "commit": {"author": {"date": "2026-08-01T00:00:00Z"}},
         "files": [{"filename": "deploy.sh", "patch": _patch("export TOKEN=" + GH_TOKEN)},
                   {"filename": "big.bin"}]},
        {"sha": "c1" * 20, "commit": {"author": {"date": "2026-07-01T00:00:00Z"}},
         "files": [{"filename": "config.py", "patch": _patch("import os", "KEY = '" + OLD_KEY + "'")},
                   {"filename": "copy.py", "patch": _patch("K = '" + OLD_KEY + "'")}]},
    ]
    _fake(monkeypatch, commits, {"config.py": "import os\nKEY = os.environ['KEY']\n", "deploy.sh": "export TOKEN=" + GH_TOKEN})
    f, s = ghs.scan_findings("ghs-1")
    by = {x["category"]: x for x in f}
    assert set(by) == {"secret_git_history_in_head", "secret_git_history_removed"}
    head = by["secret_git_history_in_head"]
    assert head["severity_hint"] == "CRITICAL" and "deploy.sh" in head["title"] and head["endpoint"].endswith("c2" * 20)
    removed = by["secret_git_history_removed"]
    assert removed["endpoint"].endswith("c1" * 20) and "config.py:2" in removed["deterministic_reasoning"]
    assert "also in 1 other file" in removed["deterministic_reasoning"]
    dump = json.dumps([f, s])
    assert OLD_KEY not in dump and GH_TOKEN not in dump and "AKIA...REDACTED...ZZZZ" in dump
    assert s == {"repo": "org/app", "branch": "main", "commits_scanned": 3, "distinct_secrets": 2,
                 "files_without_diff_skipped": 1, "head_files_checked": 3}


def test_pagination_and_max_commits(monkeypatch):
    commits = [{"sha": f"{i:040d}", "files": []} for i in range(250)]
    calls = []
    _fake(monkeypatch, commits, {}, calls=calls)
    ghs.set_settings("ghs-2", max_commits=120, repo="", branch="dev")
    _, s = ghs.scan_findings("ghs-2")
    lists = [c for c in calls if "/commits?" in c]
    assert s["branch"] == "dev" and s["commits_scanned"] == 120 and len(lists) == 2 and "sha=dev" in lists[0]
    assert sum(1 for c in calls if "/commits/" in c) == 120  # newest 120 only
    assert f"/commits/{0:040d}" in " ".join(calls) and f"/commits/{120:040d}" not in " ".join(calls)


def test_head_unknown_when_file_limit_reached(monkeypatch):
    monkeypatch.setattr(ghs, "MAX_HEAD_FILES", 0)
    _fake(monkeypatch, [{"sha": "a" * 40, "files": [{"filename": "x.env", "patch": _patch("AWS=" + AWS_KEY)}]}], {"x.env": AWS_KEY})
    f, _ = ghs.scan_findings("ghs-3")
    assert f[0]["category"] == "secret_git_history_removed" and "was not checked" in f[0]["deterministic_reasoning"]


def test_errors(monkeypatch):
    monkeypatch.setattr(github_code_scanning, "get_repo_and_token", lambda u: ("org/app", "tok"))
    monkeypatch.setattr(ghs, "_gh", lambda p, t: None)
    with pytest.raises(ghs.GitHistorySecretsScanError, match="not found"):
        ghs.scan_findings("ghs-4")
    monkeypatch.setattr(github_code_scanning, "get_repo_and_token", lambda u: ("", ""))
    with pytest.raises(ghs.GitHistorySecretsScanError, match="no GitHub repository"):
        ghs.scan_findings("ghs-4")


@pytest.mark.parametrize("cat", ["secret_git_history_in_head", "secret_git_history_removed"])
def test_categories_map_to_secrets_bucket(cat):
    assert compliance.map_finding_category(cat) == ("A02", "CIS-3", "SC-28", "A.8.12", "prefix_fallback")


def test_route(client, monkeypatch):
    from tests.conftest import login
    login(client, "ghs-route")
    assert client.post("/security/api/settings/git-history-secrets", json={"repo": "bad"}).status_code == 400
    assert client.post("/security/api/settings/git-history-secrets", json={"max_commits": 100}).get_json()["settings"]["max_commits"] == 100
    aid = client.post("/security/api/assessments", json={"name": "Git"}).get_json()["assessment"]["id"]
    coll = storage.Collection("ghs-route", "assessments"); a = coll.load(aid); a["state"] = "EVIDENCE_READY"; coll.save(aid, a)
    assert client.post(f"/security/api/assessments/{aid}/git-history-secrets/run", json={}).status_code == 400  # no GitHub config
    _fake(monkeypatch, [{"sha": "b" * 40, "files": [{"filename": "k.pem", "patch": _patch("-----BEGIN RSA PRIVATE KEY-----")}]}],
          {"k.pem": "-----BEGIN RSA PRIVATE KEY-----"})
    r = client.post(f"/security/api/assessments/{aid}/git-history-secrets/run", json={})
    assert r.status_code == 200 and [f["category"] for f in r.get_json()["findings"]] == ["secret_git_history_in_head"]
