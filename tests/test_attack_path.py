# -*- coding: utf-8 -*-
"""tests/test_attack_path.py — v20's deterministic attack-path /
kill-chain graph (orchestra_security/attack_path.py) and its route."""

from orchestra_security import attack_path, findings as findings_mod, storage


def _f(id_, category, severity, asset, status="OBSERVED"):
    return {"id": id_, "title": f"finding {id_}", "category": category,
            "severity": severity, "affected_asset": asset, "status": status}


# ── classify_stage() ─────────────────────────────────────────────────

def test_classify_stage_recon():
    assert attack_path.classify_stage(_f("f1", "ct_recon_subdomain", "LOW", "a")) == "recon"
    assert attack_path.classify_stage(_f("f2", "dns_missing_spf", "MEDIUM", "a")) == "recon"


def test_classify_stage_exposure():
    assert attack_path.classify_stage(_f("f3", "missing_security_headers", "MEDIUM", "a")) == "exposure"
    assert attack_path.classify_stage(_f("f4", "iac_s3_public_acl", "HIGH", "a")) == "exposure"


def test_classify_stage_vulnerability():
    assert attack_path.classify_stage(_f("f5", "sqli_injection", "HIGH", "a")) == "vulnerability"
    assert attack_path.classify_stage(_f("f6", "container_vuln", "HIGH", "a")) == "vulnerability"


def test_classify_stage_credential_exposure():
    assert attack_path.classify_stage(_f("f7", "secret_aws_access_key_id", "CRITICAL", "a")) == "credential_exposure"
    assert attack_path.classify_stage(_f("f8", "iac_iam_wildcard_policy", "HIGH", "a")) == "credential_exposure"


def test_classify_stage_unknown_category_falls_back_to_exposure():
    assert attack_path.classify_stage(_f("f9", "totally_unrecognized_category", "MEDIUM", "a")) == "exposure"


def test_classify_stage_unknown_category_critical_falls_back_to_impact():
    assert attack_path.classify_stage(_f("f10", "totally_unrecognized_category", "CRITICAL", "a")) == "impact"


# ── build_attack_path() ─────────────────────────────────────────────

def test_build_graph_every_finding_becomes_a_node():
    findings = [
        _f("f1", "ct_recon_subdomain", "LOW", "host1"),
        _f("f2", "missing_security_headers", "MEDIUM", "host1"),
    ]
    graph = attack_path.build_attack_path(findings)
    assert len(graph["nodes"]) == 2
    assert graph["stage_counts"]["recon"] == 1
    assert graph["stage_counts"]["exposure"] == 1


def test_build_graph_links_adjacent_stages_sharing_asset():
    findings = [
        _f("f1", "ct_recon_subdomain", "LOW", "host1"),
        _f("f2", "missing_security_headers", "MEDIUM", "host1"),
    ]
    graph = attack_path.build_attack_path(findings)
    assert len(graph["edges"]) == 1
    assert graph["edges"][0]["from"] == "f1"
    assert graph["edges"][0]["to"] == "f2"


def test_build_graph_no_link_when_assets_differ():
    findings = [
        _f("f1", "ct_recon_subdomain", "LOW", "host1"),
        _f("f2", "missing_security_headers", "MEDIUM", "host2"),
    ]
    graph = attack_path.build_attack_path(findings)
    assert graph["edges"] == []


def test_build_graph_no_link_across_non_adjacent_stages():
    """recon (stage 0) and vulnerability (stage 2) are NOT adjacent --
    no direct edge should be drawn even if they share an asset."""
    findings = [
        _f("f1", "ct_recon_subdomain", "LOW", "host1"),
        _f("f2", "sqli_injection", "HIGH", "host1"),
    ]
    graph = attack_path.build_attack_path(findings)
    assert graph["edges"] == []


def test_build_graph_full_chain_across_all_five_stages():
    findings = [
        _f("f1", "ct_recon_subdomain", "LOW", "host1"),
        _f("f2", "missing_security_headers", "MEDIUM", "host1"),
        _f("f3", "sqli_injection", "HIGH", "host1"),
        _f("f4", "secret_aws_access_key_id", "CRITICAL", "host1"),
        _f("f5", "totally_unrecognized", "CRITICAL", "host1"),
    ]
    graph = attack_path.build_attack_path(findings)
    # 4 adjacent-stage transitions among 5 findings on the same asset
    assert len(graph["edges"]) == 4
    chain = [(e["from"], e["to"]) for e in graph["edges"]]
    assert ("f1", "f2") in chain
    assert ("f2", "f3") in chain
    assert ("f3", "f4") in chain
    assert ("f4", "f5") in chain


def test_build_graph_empty_asset_never_links():
    findings = [
        _f("f1", "ct_recon_subdomain", "LOW", ""),
        _f("f2", "missing_security_headers", "MEDIUM", ""),
    ]
    graph = attack_path.build_attack_path(findings)
    assert graph["edges"] == []


def test_build_graph_empty_findings_list():
    graph = attack_path.build_attack_path([])
    assert graph["nodes"] == []
    assert graph["edges"] == []
    assert all(v == 0 for v in graph["stage_counts"].values())


def test_build_graph_note_present():
    graph = attack_path.build_attack_path([])
    assert "note" in graph and graph["note"]


# ── route-level test ──────────────────────────────────────────────────

def test_attack_path_route(client):
    from tests.conftest import login
    login(client, "attackpath-route-user1")
    r = client.post("/security/api/assessments", json={"name": "Attack Path Route Test"})
    aid = r.get_json()["assessment"]["id"]

    findings_mod.create_finding(
        "attackpath-route-user1", aid, title="SQL injection", category="sqli_injection",
        severity="HIGH", affected_asset="bucket1", endpoint="bucket1",
        evidence_ids=[], generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    findings_mod.create_finding(
        "attackpath-route-user1", aid, title="Hardcoded key", category="secret_aws_access_key_id",
        severity="CRITICAL", affected_asset="bucket1", endpoint="bucket1",
        evidence_ids=[], generated_by_tool="secrets_scan", deterministic_reasoning="r",
    )

    r = client.get(f"/security/api/assessments/{aid}/attack-path")
    assert r.status_code == 200
    graph = r.get_json()["graph"]
    assert len(graph["nodes"]) == 2
    assert len(graph["edges"]) == 1


# ── build_mermaid_diagram() (v21) ─────────────────────────────────────

def test_mermaid_diagram_starts_with_flowchart_directive():
    graph = attack_path.build_attack_path([])
    diagram = attack_path.build_mermaid_diagram(graph)
    assert diagram.startswith("flowchart LR")


def test_mermaid_diagram_includes_subgraph_per_nonempty_stage():
    findings = [
        _f("f1", "ct_recon_subdomain", "LOW", "host1"),
        _f("f2", "missing_security_headers", "MEDIUM", "host1"),
    ]
    graph = attack_path.build_attack_path(findings)
    diagram = attack_path.build_mermaid_diagram(graph)
    assert "subgraph recon" in diagram
    assert "subgraph exposure" in diagram
    assert "subgraph vulnerability" not in diagram  # empty stage -- no subgraph emitted


def test_mermaid_diagram_includes_node_ids_and_edge():
    findings = [
        _f("f1", "ct_recon_subdomain", "LOW", "host1"),
        _f("f2", "missing_security_headers", "MEDIUM", "host1"),
    ]
    graph = attack_path.build_attack_path(findings)
    diagram = attack_path.build_mermaid_diagram(graph)
    assert "f1[" in diagram
    assert "f2[" in diagram
    assert "f1 --> f2" in diagram


def test_mermaid_diagram_escapes_dangerous_characters_in_title():
    findings = [_f("f1", "ct_recon_subdomain", "LOW", 'host"1', status="OBSERVED")]
    findings[0]["title"] = 'finding with "quotes" and [brackets] and | pipe'
    graph = attack_path.build_attack_path(findings)
    diagram = attack_path.build_mermaid_diagram(graph)
    assert '"quotes"' not in diagram
    assert "[brackets]" not in diagram
    assert "| pipe" not in diagram


def test_mermaid_diagram_empty_graph_has_no_subgraphs_or_edges():
    graph = attack_path.build_attack_path([])
    diagram = attack_path.build_mermaid_diagram(graph)
    assert "subgraph" not in diagram
    assert "-->" not in diagram


def test_attack_path_route_includes_mermaid_key(client):
    from tests.conftest import login
    login(client, "attackpath-route-user3")
    r = client.post("/security/api/assessments", json={"name": "Mermaid Route Test"})
    aid = r.get_json()["assessment"]["id"]
    findings_mod.create_finding(
        "attackpath-route-user3", aid, title="Recon finding", category="ct_recon_subdomain",
        severity="LOW", affected_asset="host1", endpoint="host1",
        evidence_ids=[], generated_by_tool="ct_recon", deterministic_reasoning="r",
    )
    r = client.get(f"/security/api/assessments/{aid}/attack-path")
    assert r.status_code == 200
    graph = r.get_json()["graph"]
    assert "mermaid" in graph
    assert graph["mermaid"].startswith("flowchart LR")


def test_attack_path_route_404_for_unknown_assessment(client):
    from tests.conftest import login
    login(client, "attackpath-route-user2")
    r = client.get("/security/api/assessments/asm_doesnotexist/attack-path")
    assert r.status_code == 404
