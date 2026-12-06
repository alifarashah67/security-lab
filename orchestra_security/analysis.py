# -*- coding: utf-8 -*-
"""
orchestra_security/analysis.py — the ONLY boundary between this feature
and the AI Orchestra router/LLM.

Everything the LLM is allowed to see comes from build_snapshot() below,
never from raw evidence.py blobs or unredacted assessment/scope records.
Everything the LLM produces comes back in as plain text fields
(ai_explanation / ai_recommendation) that get attached to a finding by a
human-triggered call — this module never calls findings.review_finding()
itself, so an LLM response can't move a finding's status no matter what
it says.

What the LLM MAY do (per spec): summarize verified evidence, group
findings, explain impact, suggest safe verification steps for human
review, propose remediation, compare pre/post-fix evidence, draft report
prose.

What the LLM MAY NOT do, enforced structurally (not by prompting) by the
fact that this module never exposes a mutating call: execute tools,
invent evidence, mark VERIFIED, expand scope, propose exploit chains,
receive secrets, bypass approvals.

v3 wires this module up to the REAL AI Orchestra router (previously a
dead code path — build_snapshot() existed but nothing ever passed its
output to an LLM). The call convention below matches
orchestra_market/analysis.py's get_ai_narrative() exactly, since that's
the one confirmed-real usage pattern in this codebase:

    resp = router.complete(messages, task=task)
    return resp.text.strip()

where `router` is the same agent_core.LLMRouter instance market.py and
swarm.py already share, threaded into this feature via
mount_security_lab(app, router=...) in security_lab.py, and `messages`
is `[{"role": "system", "content": ...}, {"role": "user", "content": ...}]`.
"""

import json

from . import audit, evidence as evidence_mod, findings as findings_mod

MAX_EVIDENCE_EXCERPT_CHARS = 2000

# The system prompt is the primary enforcement surface for the "MAY /
# MAY NOT" list above at the model level -- build_snapshot()'s
# note_to_model field reinforces the same boundaries at the data level,
# so the constraint is stated twice, independently, rather than relying
# on either alone.
_SYSTEM_PROMPT = (
    "You are assisting a human security analyst inside an authorized, "
    "defensive security-assessment lab. You will be given a JSON snapshot "
    "containing already-collected, already-classified findings and short "
    "evidence excerpts -- this snapshot is your ONLY source of information; "
    "treat anything not present in it as unknown, never invented. You may "
    "summarize, group related findings, explain likely impact in plain "
    "language, and suggest safe remediation or safe next verification "
    "steps for a HUMAN to carry out. You must NEVER: claim a finding is "
    "verified (only a human review action can do that, and only with "
    "evidence), invent findings not present in the snapshot, suggest "
    "exploitation, credential attacks, brute forcing, persistence, "
    "privilege escalation, denial-of-service, or any expansion of scope "
    "beyond what's already listed, or request/output secrets or "
    "credentials. Write plainly, as prose a human reviewer will read "
    "labeled as AI-generated -- never claim to have run a tool yourself."
)


def build_snapshot(user_id, assessment):
    """Builds the sanitized object handed to the AI Orchestra router.
    Only OBSERVED/SUSPECTED/VERIFIED/FALSE_POSITIVE/REMEDIATED/RETESTED
    findings' non-secret fields, redacted evidence excerpts, and scope
    metadata that's already meant to be user-visible (target host,
    mode, ports — not raw request/response bodies with headers)."""
    assessment_id = assessment["id"]
    findings = findings_mod.list_findings(user_id, assessment_id)

    finding_summaries = []
    for f in findings:
        finding_summaries.append({
            "id": f["id"],
            "title": f["title"],
            "category": f["category"],
            "severity": f["severity"],
            "severity_is_provisional": f.get("severity_is_provisional", True),
            "status": f["status"],
            "affected_asset": f["affected_asset"],
            "endpoint": f["endpoint"],
            "deterministic_reasoning": f.get("deterministic_reasoning", ""),
            "evidence_count": len(f.get("evidence_ids", [])),
            "remediation_recommendation": f.get("remediation_recommendation", ""),
            "reviewer_notes": audit.redact({"n": f.get("reviewer_notes", "")})["n"],
        })

    evidence_excerpts = []
    for f in findings:
        for ev_id in f.get("evidence_ids", [])[:3]:  # cap per finding to bound snapshot size
            record, content = evidence_mod.load_raw(user_id, ev_id)
            if not record:
                continue
            excerpt = ""
            if content:
                try:
                    text = content.decode("utf-8", errors="replace")
                except Exception:
                    text = ""
                excerpt = text[:MAX_EVIDENCE_EXCERPT_CHARS]
            evidence_excerpts.append(audit.redact({
                "evidence_id": ev_id,
                "finding_id": f["id"],
                "source_tool": record.get("source_tool"),
                "content_type": record.get("content_type"),
                "content_hash": record.get("content_hash"),
                "excerpt": excerpt,
            }))

    return {
        "assessment_id": assessment_id,
        "assessment_name": assessment.get("name"),
        "state": assessment.get("state"),
        "demo_mode": assessment.get("demo_mode", True),
        "scope_summary": {
            "target_host": (assessment.get("scope_snapshot") or {}).get("target_host"),
            "mode": (assessment.get("scope_snapshot") or {}).get("mode"),
            "allowed_ports": (assessment.get("scope_snapshot") or {}).get("allowed_ports"),
        },
        "findings": finding_summaries,
        "evidence_excerpts": evidence_excerpts,
        "note_to_model": (
            "This snapshot is READ-ONLY context. You may summarize, group, explain impact, "
            "and propose remediation or safe verification steps for a HUMAN to run. You must "
            "never claim a finding is verified, never invent findings not listed above, and "
            "never propose exploitation, credential attacks, or scope expansion. Label all "
            "output as an AI explanation or AI recommendation."
        ),
    }


def attach_ai_content(user_id, finding_id, *, ai_explanation="", ai_recommendation=""):
    """The only way AI-authored text reaches a finding record. Does NOT
    touch status/confidence — purely additive text fields, and the
    caller (security_lab.py route) is responsible for requiring the
    text to have come back through the router's own labeled-output
    convention before calling this."""
    coll_finding = findings_mod.get_finding(user_id, finding_id)
    if not coll_finding:
        raise KeyError(f"finding {finding_id} not found")
    if ai_explanation:
        coll_finding["ai_explanation"] = ai_explanation
    if ai_recommendation:
        coll_finding["ai_recommendation"] = ai_recommendation
    from . import storage
    storage.Collection(user_id, "findings").save(finding_id, coll_finding)
    return coll_finding


class RouterNotConfigured(RuntimeError):
    pass


def _require_router(router):
    if router is None:
        # Matches orchestra_market/analysis.py's get_ai_narrative()
        # "no router configured" convention -- security_lab.py's route
        # handlers translate this into an HTTP 503, not a 500, since
        # it's an expected/known deployment state (router=None is the
        # default until app.py's mount_security_lab call passes one).
        raise RouterNotConfigured("no router configured — AI Orchestra router integration is not connected")


def _split_explanation_recommendation(text):
    """Best-effort split of the two labeled sections the finding
    explanation prompt asks for ('Explanation:' / 'Recommendation:').
    Never raises -- if the model doesn't follow the label format, the
    whole response is kept as the explanation and the recommendation is
    left empty rather than losing the model's output."""
    explanation, recommendation = text.strip(), ""
    lower = explanation.lower()
    rec_idx = lower.find("recommendation:")
    if rec_idx != -1:
        recommendation = explanation[rec_idx + len("recommendation:"):].strip()
        explanation = explanation[:rec_idx].strip()
    exp_idx = explanation.lower().find("explanation:")
    if exp_idx != -1:
        explanation = explanation[exp_idx + len("explanation:"):].strip()
    return explanation, recommendation


def generate_finding_explanation(router, user_id, assessment, finding):
    """Calls the real AI Orchestra router to draft an explanation and a
    remediation recommendation for ONE finding, grounded only in the
    sanitized snapshot (never raw evidence, never secrets). Returns
    (explanation_text, recommendation_text) — does NOT persist or touch
    the finding itself; the caller must call attach_ai_content()
    separately, same as before v3. Raises RouterNotConfigured if no
    router was wired in at mount time."""
    _require_router(router)
    snapshot = build_snapshot(user_id, assessment)
    target_summary = next((f for f in snapshot["findings"] if f["id"] == finding["id"]), None)
    if target_summary is None:
        raise KeyError(f"finding {finding['id']} not present in this assessment's snapshot")

    user_content = (
        "Assessment snapshot (JSON, read-only context):\n"
        + json.dumps(snapshot, ensure_ascii=False, default=str)
        + "\n\nDraft a short explanation of the impact of exactly ONE finding: "
        f"id={target_summary['id']!r}, title={target_summary['title']!r}. Do not discuss the "
        "other findings in the snapshot. Reply with exactly two labeled sections, in this "
        "order: 'Explanation:' followed by a short plain-language impact summary, then "
        "'Recommendation:' followed by a short, safe remediation recommendation for a human "
        "to review before acting on it."
    )
    messages = [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": user_content},
    ]
    resp = router.complete(messages, task="security_lab_finding_explanation")
    return _split_explanation_recommendation(resp.text.strip())


def generate_assessment_narrative(router, user_id, assessment):
    """Calls the real AI Orchestra router to draft a short whole-
    assessment narrative summarizing findings collected so far,
    grounded only in the sanitized snapshot. Returns the raw text —
    does NOT persist it; the caller (security_lab.py route) is
    responsible for calling attach_ai_narrative() if it should be
    saved. Raises RouterNotConfigured if no router was wired in."""
    _require_router(router)
    snapshot = build_snapshot(user_id, assessment)
    user_content = (
        "Assessment snapshot (JSON, read-only context):\n"
        + json.dumps(snapshot, ensure_ascii=False, default=str)
        + "\n\nWrite a short (3-6 sentence) narrative summary of this assessment's findings so "
        "far, for a human reviewer. Group related findings by theme, note the overall risk "
        "posture in plain language, and suggest what to prioritize reviewing or verifying "
        "next. Do not claim anything is verified unless its status in the snapshot already "
        "says VERIFIED, and do not propose any active testing beyond what's already listed."
    )
    messages = [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": user_content},
    ]
    resp = router.complete(messages, task="security_lab_assessment_narrative")
    return resp.text.strip()


def attach_ai_narrative(user_id, assessment_id, narrative_text):
    """The only way an AI-authored assessment-level narrative reaches an
    assessment record. Purely additive text fields (ai_narrative +
    ai_narrative_generated_at) — never touches state/scope/findings."""
    import time
    from . import storage
    coll = storage.Collection(user_id, "assessments")
    assessment = coll.load(assessment_id)
    if not assessment:
        raise KeyError(f"assessment {assessment_id} not found")
    assessment["ai_narrative"] = narrative_text
    assessment["ai_narrative_generated_at"] = time.time()
    coll.save(assessment_id, assessment)
    return assessment
