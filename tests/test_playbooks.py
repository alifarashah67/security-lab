# -*- coding: utf-8 -*-
"""tests/test_playbooks.py — v16's remediation playbook library
(orchestra_security/playbooks.py), its wiring into
findings.create_finding(), and the GET /security/api/playbooks route."""

import pytest

from orchestra_security import findings as findings_mod, playbooks, storage


# ── get_playbook() ────────────────────────────────────────────────────

def test_get_playbook_exact_match():
    text = playbooks.get_playbook("http_misconfiguration")
    assert text and "header" in text.lower()


def test_get_playbook_prefix_match():
    text = playbooks.get_playbook("k8s_cis_1.1.1")
    assert text and "cis" in text.lower()


def test_get_playbook_prefix_match_sbom():
    text = playbooks.get_playbook("sbom_CVE-2021-23337")
    assert text and "upgrade" in text.lower()


def test_get_playbook_no_match_returns_none():
    assert playbooks.get_playbook("totally_unknown_category_xyz") is None


def test_get_playbook_empty_category_returns_none():
    assert playbooks.get_playbook("") is None
    assert playbooks.get_playbook(None) is None


def test_get_playbook_case_insensitive():
    assert playbooks.get_playbook("HTTP_MISCONFIGURATION") is not None


def test_list_playbooks_returns_all_entries():
    items = playbooks.list_playbooks()
    assert len(items) > 5
    assert all("category" in i and "guidance" in i and "match" in i for i in items)


# ── findings.create_finding() integration ───────────────────────────

def test_create_finding_fills_remediation_from_playbook_when_empty():
    user_id = "pb-user1"
    aid = "a-pb-1"
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": "Playbook Test", "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True,
    })
    f = findings_mod.create_finding(
        user_id, aid, title="Missing security headers", category="http_misconfiguration", severity="MEDIUM",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
        # no remediation_recommendation supplied
    )
    assert f["remediation_recommendation"]
    assert "header" in f["remediation_recommendation"].lower()


def test_create_finding_never_overrides_adapter_supplied_remediation():
    user_id = "pb-user2"
    aid = "a-pb-2"
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": "Playbook Override Test", "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True,
    })
    custom_text = "Do this very specific thing the adapter already knows about."
    f = findings_mod.create_finding(
        user_id, aid, title="f1", category="http_misconfiguration", severity="MEDIUM",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
        remediation_recommendation=custom_text,
    )
    assert f["remediation_recommendation"] == custom_text


def test_create_finding_leaves_remediation_empty_for_unknown_category():
    user_id = "pb-user3"
    aid = "a-pb-3"
    storage.Collection(user_id, "assessments").save(aid, {
        "id": aid, "owner_user_id": user_id, "name": "Playbook Unknown Test", "state": "REPORT_READY",
        "scope_snapshot": {}, "demo_mode": True,
    })
    f = findings_mod.create_finding(
        user_id, aid, title="f1", category="totally_unknown_category_xyz", severity="MEDIUM",
        affected_asset="10.0.0.1", endpoint="10.0.0.1:80", evidence_ids=[],
        generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    assert f["remediation_recommendation"] == ""


# ── route-level test ─────────────────────────────────────────────────

def test_playbooks_route(client):
    from tests.conftest import login
    login(client, "route-pb-user1")
    r = client.get("/security/api/playbooks")
    assert r.status_code == 200
    body = r.get_json()
    assert len(body["playbooks"]) > 5
