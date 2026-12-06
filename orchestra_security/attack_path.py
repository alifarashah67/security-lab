# -*- coding: utf-8 -*-
"""
orchestra_security/attack_path.py — deterministic attack-path / kill-
chain graph over an assessment's existing findings (v20).

WHAT THIS IS: a purely static, deterministic analysis over data
already in this codebase (finding category, severity, affected_asset)
— NO new evidence collection, NO network access, NO AI/LLM call. It
groups every finding into one of five coarse kill-chain STAGES (recon
→ exposure → vulnerability → credential_exposure → impact, see
`STAGE_ORDER`) using the same keyword-substring classification style
`compliance.py` already uses for framework mapping, then draws an edge
between two findings in ADJACENT stages that share the same
`affected_asset` string — the plausible reading being "this recon
finding revealed asset X, and a later-stage finding also touches asset
X, so a real attacker chaining through X could plausibly move from one
to the other."

**HONEST SCOPE NOTE, read before treating this as a real attack-path
analysis tool** (this is not exploitation, does not validate that any
chain is actually exploitable, and does not simulate an attacker):

1. **Asset matching is exact-string, not semantic.** `affected_asset`
   values like `"10.0.0.1:80"` and `"10.0.0.1"` are treated as
   DIFFERENT assets and will not be linked, even though a human
   analyst would immediately recognize them as the same host. This
   module does no normalization/parsing of the asset string beyond
   equality — a genuinely more sophisticated version would need a real
   asset-identity model (see v11's asset_inventory.py, which this
   module deliberately does NOT integrate with in this version, to
   keep the graph's linking rule simple enough to audit by inspection).
2. **Stage classification is a curated keyword table, not a real
   attacker-behavior model.** A finding's category substring decides
   its stage (see `_STAGE_KEYWORD_RULES`); a category this table
   doesn't recognize falls back to "exposure" (or "impact" if
   severity is CRITICAL) rather than being dropped, so every finding
   always appears in the graph, but an unrecognized category's stage
   placement is a guess, not a verified classification.
3. **Only ADJACENT stages are linked** (recon→exposure,
   exposure→vulnerability, vulnerability→credential_exposure,
   credential_exposure→impact) — deliberately, to keep the graph's
   edge count roughly linear in finding count rather than drawing
   every possible cross-stage pair, which would produce a dense,
   unreadable graph for any assessment with more than a handful of
   findings. This means a real attacker path that skips a stage (e.g.
   straight from recon to impact) is not represented as a direct edge
   here.
4. **An edge existing does NOT mean the chain is confirmed exploitable.**
   It means two findings share an asset and sit in adjacent stages —
   a human reviewer still has to judge whether the specific
   misconfiguration/vulnerability pair is actually chainable in
   practice. Treat this graph as a prioritization aid ("these findings
   on this asset deserve a closer look together"), not a proof of a
   working attack chain.
"""

STAGE_ORDER = ["recon", "exposure", "vulnerability", "credential_exposure", "impact"]

# Checked as a substring against the lowercased category, most-specific
# first (first match wins) -- same style as compliance.py's
# _KEYWORD_RULES, for the same reason (simple enough to audit by eye).
_STAGE_KEYWORD_RULES = [
    ("secret", "credential_exposure"),
    ("credential", "credential_exposure"),
    ("iam_wildcard", "credential_exposure"),
    ("injection", "vulnerability"),
    ("sqli", "vulnerability"),
    ("xss", "vulnerability"),
    ("rce", "vulnerability"),
    ("container_vuln", "vulnerability"),
    ("ct_recon", "recon"),
    ("dns_", "recon"),
    ("information_disclosure", "recon"),
    ("missing_security_headers", "exposure"),
    ("weak_tls", "exposure"),
    ("expired_certificate", "exposure"),
    ("open_port", "exposure"),
    ("sg_open_to_world", "exposure"),
    ("db_publicly_accessible", "exposure"),
    ("misconfig", "exposure"),
    ("iac_", "exposure"),
    ("k8s_cis", "exposure"),
    ("license_", "exposure"),
]


def classify_stage(finding):
    """Returns one of STAGE_ORDER's five values -- never None, so
    every finding always gets placed somewhere in the graph (see
    module docstring, limitation #2)."""
    category = (finding.get("category") or "").lower()
    for keyword, stage in _STAGE_KEYWORD_RULES:
        if keyword in category:
            return stage
    if (finding.get("severity") or "") == "CRITICAL":
        return "impact"
    return "exposure"


def _stage_index(stage):
    try:
        return STAGE_ORDER.index(stage)
    except ValueError:
        return -1


def build_attack_path(findings):
    """`findings` is a list of finding dicts (as returned by
    findings.list_findings()) already scoped to one assessment by the
    caller -- this module does no storage access of its own, staying a
    pure function over data the caller already fetched (same
    separation `reporting.py`'s report builders use).

    Returns {"nodes": [...], "edges": [...], "stage_counts": {...},
    "note": "..."}. Every node carries the finding's id/title/category/
    severity/affected_asset/status plus its computed `stage`. Every
    edge is {"from": finding_id, "to": finding_id, "reason": str}."""
    nodes = []
    by_stage = {stage: [] for stage in STAGE_ORDER}
    for f in findings:
        stage = classify_stage(f)
        node = {
            "id": f.get("id"),
            "title": f.get("title", ""),
            "category": f.get("category", ""),
            "severity": f.get("severity", ""),
            "affected_asset": f.get("affected_asset", ""),
            "status": f.get("status", ""),
            "stage": stage,
        }
        nodes.append(node)
        by_stage[stage].append(node)

    edges = []
    for i in range(len(STAGE_ORDER) - 1):
        stage_a, stage_b = STAGE_ORDER[i], STAGE_ORDER[i + 1]
        for na in by_stage[stage_a]:
            asset = na["affected_asset"]
            if not asset:
                continue
            for nb in by_stage[stage_b]:
                if nb["affected_asset"] == asset:
                    edges.append({
                        "from": na["id"],
                        "to": nb["id"],
                        "reason": f"shared asset {asset!r}: {stage_a} → {stage_b}",
                    })

    stage_counts = {stage: len(by_stage[stage]) for stage in STAGE_ORDER}
    return {
        "nodes": nodes,
        "edges": edges,
        "stage_counts": stage_counts,
        "note": (
            "Deterministic, asset-matched, adjacent-stage-only graph -- a prioritization aid, "
            "not a confirmed/validated attack chain. See attack_path.py's module docstring for "
            "the full honest scope of what this does and does not represent."
        ),
    }


# ── (v21) Mermaid flowchart rendering ──────────────────────────────────

_STAGE_LABELS = {
    "recon": "Recon", "exposure": "Exposure", "vulnerability": "Vulnerability",
    "credential_exposure": "Credential exposure", "impact": "Impact",
}
_MAX_MERMAID_TITLE_LEN = 60


def _mermaid_escape(text):
    """Mermaid node labels are double-quoted strings -- strip anything
    that would break out of that quoting or the flowchart syntax more
    broadly (quotes, brackets, pipes, newlines), rather than attempting
    a full escaping scheme for a diagramming DSL this codebase doesn't
    otherwise depend on."""
    text = (text or "").replace('"', "'").replace("[", "(").replace("]", ")")
    text = text.replace("|", "/").replace("\n", " ").replace("\r", " ")
    if len(text) > _MAX_MERMAID_TITLE_LEN:
        text = text[:_MAX_MERMAID_TITLE_LEN - 1] + "…"
    return text


def build_mermaid_diagram(graph):
    """Renders a build_attack_path() result as Mermaid flowchart
    source text (`flowchart LR`, one subgraph per stage that has at
    least one node, one edge per graph edge). Deliberately a SEPARATE,
    additive rendering of the exact same graph data
    build_attack_path() already returns -- this function performs no
    new analysis, it only formats. A caller with no Mermaid renderer
    available can ignore this and use the plain nodes/edges lists
    instead; nothing about the underlying graph analysis depends on
    Mermaid being renderable."""
    lines = ["flowchart LR"]
    by_stage = {stage: [] for stage in STAGE_ORDER}
    for n in graph.get("nodes", []):
        by_stage.setdefault(n.get("stage", "exposure"), []).append(n)

    for stage in STAGE_ORDER:
        nodes_in_stage = by_stage.get(stage, [])
        if not nodes_in_stage:
            continue
        lines.append(f'  subgraph {stage}["{_STAGE_LABELS.get(stage, stage)}"]')
        for n in nodes_in_stage:
            label = _mermaid_escape(f"{n.get('severity', '')}: {n.get('title', '')}")
            lines.append(f'    {n["id"]}["{label}"]')
        lines.append("  end")

    for e in graph.get("edges", []):
        lines.append(f'  {e["from"]} --> {e["to"]}')

    return "\n".join(lines)
