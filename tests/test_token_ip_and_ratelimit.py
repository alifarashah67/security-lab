# -*- coding: utf-8 -*-
"""tests/test_token_ip_and_ratelimit.py — v8's per-token IP allowlist
and the separate, stricter API-token rate limit
(api_tokens.py's ip_allowed/_normalize_ip_allowlist, and
security_lab.py's @bp.before_request admission hook)."""

import pytest

from orchestra_security import api_tokens, policy, ratelimit


# ── api_tokens._normalize_ip_allowlist() / create_token() ──────────

def test_create_token_with_no_allowlist_is_unrestricted():
    result = api_tokens.create_token("ip-user1", "t1")
    assert result["ip_allowlist"] == []


def test_create_token_normalizes_ip_and_cidr_entries():
    result = api_tokens.create_token("ip-user2", "t1", ip_allowlist=["203.0.113.7", "10.0.0.0/24"])
    assert result["ip_allowlist"] == ["203.0.113.7", "10.0.0.0/24"]


def test_create_token_rejects_invalid_ip_entry():
    with pytest.raises(api_tokens.InvalidIPAllowlist):
        api_tokens.create_token("ip-user3", "t1", ip_allowlist=["not-an-ip"])


def test_create_token_empty_strings_ignored():
    result = api_tokens.create_token("ip-user4", "t1", ip_allowlist=["", "  ", "203.0.113.7"])
    assert result["ip_allowlist"] == ["203.0.113.7"]


# ── api_tokens.ip_allowed() ──────────────────────────────────────────

def test_ip_allowed_true_when_no_allowlist():
    record = {"ip_allowlist": []}
    assert api_tokens.ip_allowed(record, "1.2.3.4") is True
    assert api_tokens.ip_allowed(record, None) is True


def test_ip_allowed_exact_match():
    record = {"ip_allowlist": ["203.0.113.7"]}
    assert api_tokens.ip_allowed(record, "203.0.113.7") is True
    assert api_tokens.ip_allowed(record, "203.0.113.8") is False


def test_ip_allowed_cidr_match():
    record = {"ip_allowlist": ["10.0.0.0/24"]}
    assert api_tokens.ip_allowed(record, "10.0.0.55") is True
    assert api_tokens.ip_allowed(record, "10.0.1.55") is False


def test_ip_allowed_fails_closed_on_missing_caller_ip_with_nonempty_allowlist():
    record = {"ip_allowlist": ["203.0.113.7"]}
    assert api_tokens.ip_allowed(record, None) is False
    assert api_tokens.ip_allowed(record, "") is False


def test_ip_allowed_fails_closed_on_unparseable_caller_ip():
    record = {"ip_allowlist": ["203.0.113.7"]}
    assert api_tokens.ip_allowed(record, "not-an-ip-either") is False


# ── authenticate()/get_role() honor the allowlist ───────────────────

def test_authenticate_rejects_disallowed_ip():
    result = api_tokens.create_token("ip-user5", "t1", ip_allowlist=["203.0.113.7"])
    raw = result["token"]
    assert api_tokens.authenticate(raw, caller_ip="1.2.3.4") is None
    assert api_tokens.authenticate(raw, caller_ip="203.0.113.7") == "ip-user5"


def test_authenticate_with_no_caller_ip_and_no_allowlist_still_works():
    result = api_tokens.create_token("ip-user6", "t1")
    raw = result["token"]
    assert api_tokens.authenticate(raw) == "ip-user6"


def test_get_role_rejects_disallowed_ip():
    result = api_tokens.create_token("ip-user7", "t1", role="reviewer", ip_allowlist=["203.0.113.7"])
    raw = result["token"]
    assert api_tokens.get_role(raw, caller_ip="1.2.3.4") is None
    assert api_tokens.get_role(raw, caller_ip="203.0.113.7") == "reviewer"


def test_get_active_record_ignores_ip_by_design():
    """get_active_record() is deliberately NOT IP-checked -- the
    before_request hook needs the record regardless of IP so it can
    distinguish 'no such token' from 'right token, wrong IP'."""
    result = api_tokens.create_token("ip-user8", "t1", ip_allowlist=["203.0.113.7"])
    record = api_tokens.get_active_record(result["token"])
    assert record is not None
    assert record["id"] == result["id"]


# ── route-level: IP allowlist enforcement ───────────────────────────

def test_route_blocks_disallowed_ip(client):
    from tests.conftest import login
    login(client, "route-ip-user1")
    r = client.post("/security/api/tokens", json={"name": "restricted", "ip_allowlist": ["203.0.113.7"]})
    raw = r.get_json()["token"]["token"]

    fresh = client.application.test_client()
    r = fresh.get("/security/api/defaults", headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 403
    assert "IP" in r.get_json()["error"]


def test_route_allows_matching_ip(client):
    from tests.conftest import login
    login(client, "route-ip-user2")
    r = client.post("/security/api/tokens", json={"name": "restricted", "ip_allowlist": ["203.0.113.7"]})
    raw = r.get_json()["token"]["token"]

    fresh = client.application.test_client()
    r = fresh.get("/security/api/defaults", headers={"Authorization": f"Bearer {raw}"},
                   environ_overrides={"REMOTE_ADDR": "203.0.113.7"})
    assert r.status_code == 200


def test_route_accepts_dashboard_style_textarea_ip_input(client):
    from tests.conftest import login
    login(client, "route-ip-user3")
    r = client.post("/security/api/tokens", json={"name": "t", "ip_allowlist": "203.0.113.7\n10.0.0.0/24"})
    assert r.status_code == 200
    assert r.get_json()["token"]["ip_allowlist"] == ["203.0.113.7", "10.0.0.0/24"]


def test_create_token_route_rejects_invalid_ip_entry(client):
    from tests.conftest import login
    login(client, "route-ip-user4")
    r = client.post("/security/api/tokens", json={"name": "t", "ip_allowlist": ["garbage"]})
    assert r.status_code == 400


def test_unrestricted_token_unaffected_by_ip_check(client):
    from tests.conftest import login
    login(client, "route-ip-user5")
    r = client.post("/security/api/tokens", json={"name": "unrestricted"})
    raw = r.get_json()["token"]["token"]

    fresh = client.application.test_client()
    r = fresh.get("/security/api/defaults", headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 200  # test client's default REMOTE_ADDR, but no allowlist means it doesn't matter


# ── route-level: separate, stricter token rate limit ────────────────

def test_token_rate_limit_kicks_in_independently_of_session(client):
    from tests.conftest import login
    login(client, "route-ip-user6")
    r = client.post("/security/api/tokens", json={"name": "hammered"})
    raw = r.get_json()["token"]["token"]

    fresh = client.application.test_client()
    statuses = []
    for _ in range(policy.API_TOKEN_DEFAULT_RATE_LIMIT_PER_MIN + 5):
        rr = fresh.get("/security/api/defaults", headers={"Authorization": f"Bearer {raw}"})
        statuses.append(rr.status_code)
    assert 429 in statuses
    assert statuses.count(200) <= policy.API_TOKEN_DEFAULT_RATE_LIMIT_PER_MIN

    # the SESSION itself must be completely unaffected by the token's
    # own rate limit being exhausted -- independent buckets.
    r = client.get("/security/api/defaults")
    assert r.status_code == 200


def test_two_different_tokens_for_same_user_have_independent_rate_limits(client):
    from tests.conftest import login
    login(client, "route-ip-user7")
    r1 = client.post("/security/api/tokens", json={"name": "t1"})
    r2 = client.post("/security/api/tokens", json={"name": "t2"})
    raw1, raw2 = r1.get_json()["token"]["token"], r2.get_json()["token"]["token"]

    fresh = client.application.test_client()
    for _ in range(policy.API_TOKEN_DEFAULT_RATE_LIMIT_PER_MIN):
        rr = fresh.get("/security/api/defaults", headers={"Authorization": f"Bearer {raw1}"})
        assert rr.status_code == 200

    # token 1 should now be exhausted...
    rr = fresh.get("/security/api/defaults", headers={"Authorization": f"Bearer {raw1}"})
    assert rr.status_code == 429

    # ...but token 2 (same owning user) has its own independent bucket
    rr = fresh.get("/security/api/defaults", headers={"Authorization": f"Bearer {raw2}"})
    assert rr.status_code == 200


def test_invalid_token_does_not_trigger_rate_limit_check(client):
    fresh = client.application.test_client()
    r = fresh.get("/security/api/defaults", headers={"Authorization": "Bearer sl_totally_invalid"})
    # falls through the admission hook entirely (unknown token), lands
    # on the ordinary unauthenticated/shared-bucket path -- still 200
    # for a read-only route with no login requirement in this test app.
    assert r.status_code == 200
