# -*- coding: utf-8 -*-
"""tests/test_team_sharing.py — v9's per-assessment team sharing
(orchestra_security/shares.py and the /security/api/assessments/<id>/shares
and /security/api/shared/... routes in security_lab.py)."""

import pytest

from orchestra_security import findings as findings_mod, permissions, shares, storage
from orchestra_security.models import FindingStatus as FS


def _make_assessment(user_id, aid, name="Shared Test"):
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": name, "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True, "created_at": 1000,
    })


def _add_finding(user_id, aid):
    return findings_mod.create_finding(
        user_id, aid, title="Missing CSP header", category="missing_security_headers",
        severity="MEDIUM", affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=["ev_1"],
        generated_by_tool="http_inspector", deterministic_reasoning="reason",
    )


# ── shares.py unit tests ─────────────────────────────────────────────

def test_create_share_stores_grant_on_both_sides():
    _make_assessment("sh-owner1", "a1")
    record = shares.create_share("sh-owner1", "a1", "sh-teammate1", permissions.VIEWER)
    assert record["role"] == permissions.VIEWER
    assert shares.get_grant("sh-owner1", "a1", "sh-teammate1") is not None
    assert any(s["shared_with_user_id"] == "sh-teammate1" for s in shares.list_shares("sh-owner1", "a1"))


def test_create_share_rejects_invalid_role():
    with pytest.raises(shares.InvalidShare):
        shares.create_share("sh-owner2", "a1", "sh-teammate2", "admin")


def test_create_share_rejects_empty_user_id():
    with pytest.raises(shares.InvalidShare):
        shares.create_share("sh-owner3", "a1", "", permissions.VIEWER)


def test_create_share_rejects_sharing_with_self():
    with pytest.raises(shares.InvalidShare):
        shares.create_share("sh-owner4", "a1", "sh-owner4", permissions.VIEWER)


def test_revoke_share_removes_grant_from_both_sides():
    shares.create_share("sh-owner5", "a1", "sh-teammate5", permissions.VIEWER)
    shares.revoke_share("sh-owner5", "a1", "sh-teammate5")
    assert shares.get_grant("sh-owner5", "a1", "sh-teammate5") is None
    assert shares.list_shares("sh-owner5", "a1") == []


def test_get_grant_mismatched_owner_returns_none():
    shares.create_share("sh-owner6", "a1", "sh-teammate6", permissions.VIEWER)
    assert shares.get_grant("sh-someone-else", "a1", "sh-teammate6") is None


def test_list_shared_with_me_across_multiple_owners():
    shares.create_share("sh-ownerA", "aX", "sh-teammate7", permissions.VIEWER)
    shares.create_share("sh-ownerB", "aY", "sh-teammate7", permissions.REVIEWER)
    grants = shares.list_shared_with_me("sh-teammate7")
    owners = {g["owner_user_id"] for g in grants}
    assert owners == {"sh-ownerA", "sh-ownerB"}


# ── owner-side route tests ───────────────────────────────────────────

def test_owner_can_create_list_and_revoke_a_share(client):
    from tests.conftest import login
    login(client, "route-sh-owner1")
    r = client.post("/security/api/assessments", json={"name": "Route Share Test"})
    aid = r.get_json()["assessment"]["id"]

    r = client.post(f"/security/api/assessments/{aid}/shares",
                     json={"user_id": "route-sh-teammate1", "role": "viewer"})
    assert r.status_code == 200

    r = client.get(f"/security/api/assessments/{aid}/shares")
    assert r.status_code == 200
    assert len(r.get_json()["shares"]) == 1

    r = client.post(f"/security/api/assessments/{aid}/shares/route-sh-teammate1/revoke", json={})
    assert r.status_code == 200
    r = client.get(f"/security/api/assessments/{aid}/shares")
    assert r.get_json()["shares"] == []


def test_create_share_route_rejects_bad_role(client):
    from tests.conftest import login
    login(client, "route-sh-owner2")
    r = client.post("/security/api/assessments", json={"name": "Route Share Test 2"})
    aid = r.get_json()["assessment"]["id"]
    r = client.post(f"/security/api/assessments/{aid}/shares", json={"user_id": "x", "role": "admin"})
    assert r.status_code == 400


def test_create_share_route_404_for_unknown_assessment(client):
    from tests.conftest import login
    login(client, "route-sh-owner3")
    r = client.post("/security/api/assessments/does-not-exist/shares", json={"user_id": "x", "role": "viewer"})
    assert r.status_code == 404


# ── shared-access route tests ────────────────────────────────────────

def test_viewer_can_read_but_not_review(client):
    from tests.conftest import login
    login(client, "route-sh-owner4")
    r = client.post("/security/api/assessments", json={"name": "Route Share Test 3"})
    aid = r.get_json()["assessment"]["id"]
    f = _add_finding("route-sh-owner4", aid)
    client.post(f"/security/api/assessments/{aid}/shares", json={"user_id": "route-sh-viewer4", "role": "viewer"})

    login(client, "route-sh-viewer4")
    r = client.get(f"/security/api/shared/route-sh-owner4/{aid}")
    assert r.status_code == 200
    assert r.get_json()["your_role"] == "viewer"

    r = client.get(f"/security/api/shared/route-sh-owner4/{aid}/findings")
    assert r.status_code == 200
    assert len(r.get_json()["findings"]) == 1

    r = client.post(f"/security/api/shared/route-sh-owner4/{aid}/findings/{f['id']}/review",
                     json={"status": "VERIFIED", "actor": "human"})
    assert r.status_code == 404  # viewer grant does not meet the reviewer minimum


def test_reviewer_can_review_and_retest(client):
    from tests.conftest import login
    login(client, "route-sh-owner5")
    r = client.post("/security/api/assessments", json={"name": "Route Share Test 4"})
    aid = r.get_json()["assessment"]["id"]
    f = _add_finding("route-sh-owner5", aid)
    client.post(f"/security/api/assessments/{aid}/shares",
                json={"user_id": "route-sh-reviewer5", "role": "reviewer"})

    login(client, "route-sh-reviewer5")
    r = client.post(f"/security/api/shared/route-sh-owner5/{aid}/findings/{f['id']}/review",
                     json={"status": "VERIFIED", "actor": "human"})
    assert r.status_code == 200
    body = r.get_json()["finding"]
    assert body["status"] == "VERIFIED"
    # The actor recorded in status_history must be the SHARED reviewer,
    # not the owner -- see shares.py's module docstring.
    assert body["status_history"][-1]["by"] == "route-sh-reviewer5"

    r = client.post(f"/security/api/shared/route-sh-owner5/{aid}/findings/{f['id']}/retest",
                     json={"outcome": "still_present"})
    assert r.status_code == 400 or r.status_code == 409  # not REMEDIATED yet -- illegal transition


def test_no_grant_means_404_not_leaked_existence(client):
    from tests.conftest import login
    login(client, "route-sh-owner6")
    r = client.post("/security/api/assessments", json={"name": "Route Share Test 5"})
    aid = r.get_json()["assessment"]["id"]

    login(client, "route-sh-stranger6")
    r = client.get(f"/security/api/shared/route-sh-owner6/{aid}")
    assert r.status_code == 404


def test_shared_with_me_route_lists_grants(client):
    from tests.conftest import login
    login(client, "route-sh-owner7")
    r = client.post("/security/api/assessments", json={"name": "Route Share Test 6"})
    aid = r.get_json()["assessment"]["id"]
    client.post(f"/security/api/assessments/{aid}/shares", json={"user_id": "route-sh-viewer7", "role": "viewer"})

    login(client, "route-sh-viewer7")
    r = client.get("/security/api/shared-with-me")
    assert r.status_code == 200
    shared = r.get_json()["shared"]
    assert len(shared) == 1
    assert shared[0]["assessment_name"] == "Route Share Test 6"


def test_a_finding_from_another_assessment_cannot_be_reviewed_via_a_narrower_grant(client):
    """A reviewer grant scoped to assessment A must not let its holder
    touch a finding that actually belongs to the owner's assessment B,
    even if they guess/know its finding_id."""
    from tests.conftest import login
    login(client, "route-sh-owner8")
    r1 = client.post("/security/api/assessments", json={"name": "Assessment A"})
    aid_a = r1.get_json()["assessment"]["id"]
    r2 = client.post("/security/api/assessments", json={"name": "Assessment B"})
    aid_b = r2.get_json()["assessment"]["id"]
    finding_b = _add_finding("route-sh-owner8", aid_b)
    client.post(f"/security/api/assessments/{aid_a}/shares",
                json={"user_id": "route-sh-reviewer8", "role": "reviewer"})

    login(client, "route-sh-reviewer8")
    r = client.post(f"/security/api/shared/route-sh-owner8/{aid_a}/findings/{finding_b['id']}/review",
                     json={"status": "VERIFIED", "actor": "human"})
    assert r.status_code == 404
