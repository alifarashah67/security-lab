# -*- coding: utf-8 -*-
"""tests/test_comments.py — v12's per-finding discussion thread
(orchestra_security/comments.py, the owner-side comment routes, and
the v9-shared-reviewer comment route)."""

import pytest

from orchestra_security import comments, findings as findings_mod, storage


def _make_assessment(user_id, aid, name="Comment Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })
    return storage.Collection(user_id, "assessments").load(aid)


def _make(user_id, aid, title="Some finding"):
    return findings_mod.create_finding(
        user_id, aid, title=title, category="http_misconfiguration", severity="MEDIUM",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="reason",
    )


# ── add_comment() ─────────────────────────────────────────────────────

def test_new_finding_has_no_comments():
    _make_assessment("cmt-user1", "a1")
    f = _make("cmt-user1", "a1")
    assert f["comments"] == []


def test_add_comment_appends_entry():
    _make_assessment("cmt-user2", "a1")
    f = _make("cmt-user2", "a1")
    updated = comments.add_comment("cmt-user2", f["id"], author_user_id="cmt-user2", text="Looks urgent.")
    assert len(updated["comments"]) == 1
    entry = updated["comments"][0]
    assert entry["text"] == "Looks urgent."
    assert entry["author_user_id"] == "cmt-user2"
    assert entry["deleted"] is False
    assert entry["id"].startswith("cmt_")


def test_add_comment_is_append_only():
    _make_assessment("cmt-user3", "a1")
    f = _make("cmt-user3", "a1")
    comments.add_comment("cmt-user3", f["id"], author_user_id="cmt-user3", text="First.")
    updated = comments.add_comment("cmt-user3", f["id"], author_user_id="cmt-user3", text="Second.")
    assert [c["text"] for c in updated["comments"]] == ["First.", "Second."]


def test_add_comment_rejects_empty_text():
    _make_assessment("cmt-user4", "a1")
    f = _make("cmt-user4", "a1")
    with pytest.raises(comments.CommentError):
        comments.add_comment("cmt-user4", f["id"], author_user_id="cmt-user4", text="   ")


def test_add_comment_rejects_over_length_text():
    _make_assessment("cmt-user5", "a1")
    f = _make("cmt-user5", "a1")
    with pytest.raises(comments.CommentError):
        comments.add_comment("cmt-user5", f["id"], author_user_id="cmt-user5",
                              text="x" * (comments.MAX_COMMENT_LENGTH + 1))


def test_add_comment_raises_for_unknown_finding():
    with pytest.raises(KeyError):
        comments.add_comment("cmt-user6", "does-not-exist", author_user_id="cmt-user6", text="hi")


def test_add_comment_never_touches_status_or_severity():
    _make_assessment("cmt-user7", "a1")
    f = _make("cmt-user7", "a1")
    updated = comments.add_comment("cmt-user7", f["id"], author_user_id="cmt-user7", text="note")
    assert updated["status"] == f["status"]
    assert updated["severity"] == f["severity"]


def test_add_comment_supports_different_author_than_storage_owner():
    """The owner_user_id (whose storage this writes into) and the
    author_user_id (who actually wrote it) can differ -- this is what
    makes shared-reviewer comments honestly attributed."""
    _make_assessment("cmt-user8", "a1")
    f = _make("cmt-user8", "a1")
    updated = comments.add_comment("cmt-user8", f["id"], author_user_id="a-different-shared-user", text="hi")
    assert updated["comments"][0]["author_user_id"] == "a-different-shared-user"


# ── list_comments() ───────────────────────────────────────────────────

def test_list_comments_returns_thread():
    _make_assessment("cmt-user9", "a1")
    f = _make("cmt-user9", "a1")
    comments.add_comment("cmt-user9", f["id"], author_user_id="cmt-user9", text="one")
    comments.add_comment("cmt-user9", f["id"], author_user_id="cmt-user9", text="two")
    assert len(comments.list_comments("cmt-user9", f["id"])) == 2


def test_list_comments_raises_for_unknown_finding():
    with pytest.raises(KeyError):
        comments.list_comments("cmt-user10", "does-not-exist")


# ── delete_comment() ──────────────────────────────────────────────────

def test_delete_comment_by_author_soft_deletes():
    _make_assessment("cmt-user11", "a1")
    f = _make("cmt-user11", "a1")
    updated = comments.add_comment("cmt-user11", f["id"], author_user_id="cmt-user11", text="oops")
    cid = updated["comments"][0]["id"]
    deleted = comments.delete_comment("cmt-user11", f["id"], cid, requesting_user_id="cmt-user11")
    entry = deleted["comments"][0]
    assert entry["deleted"] is True
    assert entry["text"] == "(comment deleted)"
    # count stays the same -- soft delete, not removal
    assert len(deleted["comments"]) == 1


def test_delete_comment_by_non_author_raises():
    _make_assessment("cmt-user12", "a1")
    f = _make("cmt-user12", "a1")
    updated = comments.add_comment("cmt-user12", f["id"], author_user_id="cmt-user12", text="mine")
    cid = updated["comments"][0]["id"]
    with pytest.raises(comments.CommentError):
        comments.delete_comment("cmt-user12", f["id"], cid, requesting_user_id="someone-else")


def test_delete_comment_raises_for_unknown_comment_id():
    _make_assessment("cmt-user13", "a1")
    f = _make("cmt-user13", "a1")
    with pytest.raises(KeyError):
        comments.delete_comment("cmt-user13", f["id"], "does-not-exist", requesting_user_id="cmt-user13")


# ── owner-side route tests ─────────────────────────────────────────────

def test_add_comment_route_round_trip(client):
    from tests.conftest import login
    login(client, "route-cmt-user1")
    r = client.post("/security/api/assessments", json={"name": "Comment Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("route-cmt-user1", aid)

    r = client.post(f"/security/api/findings/{f['id']}/comments", json={"text": "hello"})
    assert r.status_code == 200
    body = r.get_json()["finding"]
    assert body["comments"][0]["text"] == "hello"
    assert body["comments"][0]["author_user_id"] == "route-cmt-user1"


def test_add_comment_route_rejects_empty_text(client):
    from tests.conftest import login
    login(client, "route-cmt-user2")
    r = client.post("/security/api/assessments", json={"name": "Comment Route Test 2"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("route-cmt-user2", aid)
    r = client.post(f"/security/api/findings/{f['id']}/comments", json={"text": ""})
    assert r.status_code == 400


def test_add_comment_route_404_for_unknown_finding(client):
    from tests.conftest import login
    login(client, "route-cmt-user3")
    r = client.post("/security/api/findings/does-not-exist/comments", json={"text": "hi"})
    assert r.status_code == 404


def test_add_comment_route_requires_csrf(raw_client):
    from tests.conftest import login
    login(raw_client, "route-cmt-user4")
    r = raw_client.post("/security/api/findings/anything/comments", json={"text": "hi"})
    assert r.status_code == 403


def test_delete_comment_route_round_trip(client):
    from tests.conftest import login
    login(client, "route-cmt-user5")
    r = client.post("/security/api/assessments", json={"name": "Comment Delete Route Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("route-cmt-user5", aid)
    r = client.post(f"/security/api/findings/{f['id']}/comments", json={"text": "delete me"})
    cid = r.get_json()["finding"]["comments"][0]["id"]

    # NOTE: conftest's CSRF auto-header patch only wraps .post(), not
    # .delete() -- this is this codebase's first DELETE route, so the
    # token is attached manually here rather than widening the shared
    # test fixture for one route.
    r = client.delete(f"/security/api/findings/{f['id']}/comments/{cid}",
                       headers={"X-CSRF-Token": client.csrf_token})
    assert r.status_code == 200
    assert r.get_json()["finding"]["comments"][0]["deleted"] is True


# ── shared-side route tests ─────────────────────────────────────────────

def test_shared_reviewer_can_comment(client):
    from tests.conftest import login
    login(client, "route-cmt-owner1")
    r = client.post("/security/api/assessments", json={"name": "Shared Comment Test"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("route-cmt-owner1", aid)
    client.post(f"/security/api/assessments/{aid}/shares",
                json={"user_id": "route-cmt-reviewer1", "role": "reviewer"})

    login(client, "route-cmt-reviewer1")
    r = client.post(f"/security/api/shared/route-cmt-owner1/{aid}/findings/{f['id']}/comments",
                     json={"text": "reviewer note"})
    assert r.status_code == 200
    entry = r.get_json()["finding"]["comments"][0]
    assert entry["author_user_id"] == "route-cmt-reviewer1"  # honestly attributed, not the owner


def test_shared_viewer_cannot_comment(client):
    from tests.conftest import login
    login(client, "route-cmt-owner2")
    r = client.post("/security/api/assessments", json={"name": "Shared Comment Test 2"})
    aid = r.get_json()["assessment"]["id"]
    f = _make("route-cmt-owner2", aid)
    client.post(f"/security/api/assessments/{aid}/shares",
                json={"user_id": "route-cmt-viewer2", "role": "viewer"})

    login(client, "route-cmt-viewer2")
    r = client.post(f"/security/api/shared/route-cmt-owner2/{aid}/findings/{f['id']}/comments",
                     json={"text": "should not work"})
    assert r.status_code == 404  # viewer grant does not meet the reviewer minimum
