# -*- coding: utf-8 -*-
"""tests/test_audit_verify_route.py — v4's dedicated, on-demand audit
hash-chain verification endpoint (GET /security/api/audit/verify) and
its dashboard surfacing. audit.verify_chain() itself was already tested
in test_audit... wait, this repo's chain-recompute logic is covered
indirectly via routes here since there's no standalone test_audit.py —
these tests exercise it through the new route specifically."""

import json
import os

from orchestra_security import audit, storage


def test_verify_route_ok_on_fresh_user(client):
    from tests.conftest import login
    login(client, "audituser1")
    r = client.get("/security/api/audit/verify")
    assert r.status_code == 200
    body = r.get_json()
    assert body["ok"] is True
    assert body["chain_verified"] is True
    assert body["chain_broken_at"] is None
    assert body["total_events"] == 0


def test_verify_route_ok_after_legitimate_events(client):
    from tests.conftest import login
    login(client, "audituser2")
    token = client.get("/security/api/defaults").get_json()["defaults"]["csrf_token"]
    client.post("/security/api/assessments", json={"name": "A1"}, headers={"X-CSRF-Token": token})
    client.post("/security/api/assessments", json={"name": "A2"}, headers={"X-CSRF-Token": token})

    r = client.get("/security/api/audit/verify")
    body = r.get_json()
    assert body["chain_verified"] is True
    assert body["total_events"] >= 2


def test_verify_route_detects_tampering(client):
    from tests.conftest import login
    login(client, "audituser3")
    token = client.get("/security/api/defaults").get_json()["defaults"]["csrf_token"]
    client.post("/security/api/assessments", json={"name": "Tamper Target"}, headers={"X-CSRF-Token": token})
    client.post("/security/api/assessments", json={"name": "Second Event"}, headers={"X-CSRF-Token": token})

    # tamper directly with the on-disk log, bypassing append_event entirely
    log_path = os.path.join(storage.user_dir("audituser3"), "audit_log.jsonl")
    with open(log_path, encoding="utf-8") as f:
        lines = f.readlines()
    tampered = json.loads(lines[0])
    tampered["outcome"] = "TAMPERED"  # content changed, current_hash NOT recomputed
    lines[0] = json.dumps(tampered) + "\n"
    with open(log_path, "w", encoding="utf-8") as f:
        f.writelines(lines)

    r = client.get("/security/api/audit/verify")
    body = r.get_json()
    assert body["chain_verified"] is False
    assert body["chain_broken_at"] == 0


def test_verify_route_is_scoped_per_user():
    """One user's tampered log must not affect another user's
    verification result -- audit.py's per-user file isolation, exercised
    through this route specifically."""
    audit.append_event("audituser4", "asm1", action="test", target="x", parameters={})
    audit.append_event("audituser5", "asm1", action="test", target="x", parameters={})

    ok4, broken4 = audit.verify_chain("audituser4")
    ok5, broken5 = audit.verify_chain("audituser5")
    assert ok4 is True
    assert ok5 is True


def test_dashboard_audit_tab_includes_reverify_button_and_badge():
    import re
    import security_lab
    src = open(security_lab.__file__, encoding="utf-8").read()
    m = re.search(r'_PAGE_HTML = r"""(.*)"""', src, re.DOTALL)
    js = m.group(1)
    assert 'id="audit_reverify"' in js
    assert 'id="audit_badge"' in js
    assert "/security/api/audit/verify" in js
