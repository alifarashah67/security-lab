# -*- coding: utf-8 -*-
"""tests/test_ai_router_integration.py — v3's real AI Orchestra router
wiring (analysis.py + the two /ai/* routes in security_lab.py).

Uses a fake router matching the confirmed real contract observed in
orchestra_market/analysis.py's get_ai_narrative():

    resp = router.complete(messages, task=task)
    text = resp.text.strip()

i.e. router.complete(messages, task=...) returns an object with a
`.text` attribute. No real LLM call is made in these tests."""

import json

import pytest

from orchestra_security import analysis as analysis_mod
from orchestra_security import findings as findings_mod


class _FakeResponse:
    def __init__(self, text):
        self.text = text


class _FakeRouter:
    """Records every call it receives so tests can assert on the exact
    messages/task shape passed, matching the real LLMRouter.complete()
    signature: complete(messages, task='default', **kw)."""

    def __init__(self, reply_text):
        self.reply_text = reply_text
        self.calls = []

    def complete(self, messages, task="default", **kw):
        self.calls.append({"messages": messages, "task": task, "kw": kw})
        return _FakeResponse(self.reply_text)


def _make_assessment_with_finding(user_id="tester"):
    from orchestra_security import storage
    assessment_id = "assess-ai-1"
    assessment = {
        "id": assessment_id, "owner_user_id": user_id, "name": "AI Test Assessment",
        "state": "EVIDENCE_READY",
        "scope_snapshot": {"target_host": "127.0.0.1", "mode": "passive_recon", "allowed_ports": [80]},
        "demo_mode": True,
    }
    storage.Collection(user_id, "assessments").save(assessment_id, assessment)
    finding = findings_mod.create_finding(
        user_id, assessment_id, title="Missing security headers", category="http_misconfiguration",
        severity="MEDIUM", affected_asset="127.0.0.1", endpoint="127.0.0.1:80",
        evidence_ids=[], generated_by_tool="http_inspector",
        deterministic_reasoning="Content-Security-Policy header absent.",
    )
    return assessment, finding


# ── analysis.py unit tests (no Flask involved) ──────────────────────

def test_require_router_raises_when_none():
    with pytest.raises(analysis_mod.RouterNotConfigured):
        analysis_mod._require_router(None)


def test_generate_finding_explanation_calls_router_with_expected_shape():
    assessment, finding = _make_assessment_with_finding()
    router = _FakeRouter("Explanation: headers are missing.\nRecommendation: add CSP header.")

    explanation, recommendation = analysis_mod.generate_finding_explanation(
        router, "tester", assessment, finding
    )

    assert explanation == "headers are missing."
    assert recommendation == "add CSP header."
    assert len(router.calls) == 1
    call = router.calls[0]
    assert call["task"] == "security_lab_finding_explanation"
    assert call["messages"][0]["role"] == "system"
    assert call["messages"][1]["role"] == "user"
    # the snapshot (not raw evidence) must be what's sent to the model
    assert "Missing security headers" in call["messages"][1]["content"]


def test_generate_finding_explanation_raises_for_unknown_finding():
    assessment, _ = _make_assessment_with_finding()
    router = _FakeRouter("Explanation: x\nRecommendation: y")
    fake_finding = {"id": "not-a-real-finding-id"}
    with pytest.raises(KeyError):
        analysis_mod.generate_finding_explanation(router, "tester", assessment, fake_finding)


def test_generate_finding_explanation_raises_without_router():
    assessment, finding = _make_assessment_with_finding()
    with pytest.raises(analysis_mod.RouterNotConfigured):
        analysis_mod.generate_finding_explanation(None, "tester", assessment, finding)


def test_split_explanation_recommendation_falls_back_gracefully():
    # model didn't follow the label format -- must not raise, must not
    # silently drop the content
    explanation, recommendation = analysis_mod._split_explanation_recommendation(
        "Just some free-form text with no labels."
    )
    assert explanation == "Just some free-form text with no labels."
    assert recommendation == ""


def test_generate_assessment_narrative_calls_router_and_returns_text():
    assessment, finding = _make_assessment_with_finding()
    router = _FakeRouter("  Overall risk is low; one misconfiguration found.  ")
    narrative = analysis_mod.generate_assessment_narrative(router, "tester", assessment)
    assert narrative == "Overall risk is low; one misconfiguration found."
    assert router.calls[0]["task"] == "security_lab_assessment_narrative"


def test_attach_ai_narrative_persists_to_assessment():
    assessment, _ = _make_assessment_with_finding()
    updated = analysis_mod.attach_ai_narrative("tester", assessment["id"], "a narrative")
    assert updated["ai_narrative"] == "a narrative"
    assert "ai_narrative_generated_at" in updated

    from orchestra_security import storage
    reloaded = storage.Collection("tester", "assessments").load(assessment["id"])
    assert reloaded["ai_narrative"] == "a narrative"


def test_ai_never_mutates_finding_status():
    """Structural guarantee: attach_ai_content only ever touches the two
    named text fields, regardless of what the (fake) model says."""
    assessment, finding = _make_assessment_with_finding()
    before_status = findings_mod.get_finding("tester", finding["id"])["status"]
    updated = analysis_mod.attach_ai_content(
        "tester", finding["id"],
        ai_explanation="I have VERIFIED this finding myself.",  # a hostile/confused model output
        ai_recommendation="fix it",
    )
    assert updated["status"] == before_status  # unchanged no matter what the text claims
    assert updated["ai_explanation"] == "I have VERIFIED this finding myself."


# ── route-level tests (through the Flask blueprint) ─────────────────

@pytest.fixture
def app_with_router():
    from flask import Flask
    import security_lab
    app = Flask(__name__)
    app.secret_key = "test-secret"
    app.config["TESTING"] = True
    router = _FakeRouter("Explanation: test explanation.\nRecommendation: test recommendation.")
    security_lab.mount_security_lab(app, router=router)
    app._test_router = router
    return app


def _login_and_csrf(client, user="tester"):
    with client.session_transaction() as sess:
        sess["user"] = user
    r = client.get("/security/api/defaults")
    return r.get_json()["defaults"]["csrf_token"]


def _create_assessment_via_api(client, token):
    r = client.post("/security/api/assessments", json={"name": "Route Test Assessment"},
                     headers={"X-CSRF-Token": token})
    return r.get_json()["assessment"]


def test_ai_narrative_route_end_to_end(app_with_router):
    client = app_with_router.test_client()
    token = _login_and_csrf(client)
    assessment = _create_assessment_via_api(client, token)

    r = client.post(f"/security/api/assessments/{assessment['id']}/ai/narrative",
                     headers={"X-CSRF-Token": token})
    assert r.status_code == 200
    body = r.get_json()
    assert body["ok"] is True
    assert "ai_narrative" in body["assessment"]
    assert len(app_with_router._test_router.calls) == 1


def test_ai_narrative_route_requires_csrf(app_with_router):
    client = app_with_router.test_client()
    _login_and_csrf(client)  # creates the token but we won't send it
    r = client.post("/security/api/assessments/nonexistent/ai/narrative")
    assert r.status_code in (400, 403)


def test_ai_narrative_route_503_when_router_not_configured():
    from flask import Flask
    import security_lab
    app = Flask(__name__)
    app.secret_key = "test-secret"
    app.config["TESTING"] = True
    security_lab.mount_security_lab(app, router=None)  # explicit: not configured
    client = app.test_client()
    token = _login_and_csrf(client)
    assessment = _create_assessment_via_api(client, token)

    r = client.post(f"/security/api/assessments/{assessment['id']}/ai/narrative",
                     headers={"X-CSRF-Token": token})
    assert r.status_code == 503


def test_ai_narrative_route_404_for_missing_assessment(app_with_router):
    client = app_with_router.test_client()
    token = _login_and_csrf(client)
    r = client.post("/security/api/assessments/does-not-exist/ai/narrative",
                     headers={"X-CSRF-Token": token})
    assert r.status_code == 404


def test_ai_ratelimit_is_separate_from_network_ratelimit(app_with_router):
    """Firing several AI calls must not affect the network-action rate
    limit bucket, and vice versa -- they're independent budgets."""
    from orchestra_security import ratelimit
    client = app_with_router.test_client()
    token = _login_and_csrf(client)
    assessment = _create_assessment_via_api(client, token)

    for _ in range(3):
        r = client.post(f"/security/api/assessments/{assessment['id']}/ai/narrative",
                         headers={"X-CSRF-Token": token})
        assert r.status_code == 200

    ai_status = ratelimit.peek("tester", assessment["id"], 6, bucket_name=ratelimit.AI_BUCKET_COLLECTION)
    network_status = ratelimit.peek("tester", assessment["id"], 30, bucket_name=ratelimit.DEFAULT_BUCKET_COLLECTION)
    assert ai_status["tokens"] < 6       # AI bucket was drawn down
    assert network_status["tokens"] == 30  # network bucket untouched


def test_ai_narrative_route_429_when_ai_rate_limit_exceeded(app_with_router):
    client = app_with_router.test_client()
    token = _login_and_csrf(client)
    assessment = _create_assessment_via_api(client, token)

    statuses = []
    for _ in range(10):  # default AI limit is 6/min
        r = client.post(f"/security/api/assessments/{assessment['id']}/ai/narrative",
                         headers={"X-CSRF-Token": token})
        statuses.append(r.status_code)
    assert 429 in statuses


def test_ai_finding_explain_route_end_to_end(app_with_router):
    client = app_with_router.test_client()
    token = _login_and_csrf(client)
    assessment = _create_assessment_via_api(client, token)

    from orchestra_security import findings as fm
    finding = fm.create_finding(
        "tester", assessment["id"], title="Weak TLS version", category="tls_misconfiguration",
        severity="HIGH", affected_asset="127.0.0.1", endpoint="127.0.0.1:443",
        evidence_ids=[], generated_by_tool="tls_inspector",
        deterministic_reasoning="TLS 1.0 offered.",
    )

    r = client.post(f"/security/api/findings/{finding['id']}/ai/explain",
                     headers={"X-CSRF-Token": token})
    assert r.status_code == 200
    body = r.get_json()
    assert body["finding"]["ai_explanation"] == "test explanation."
    assert body["finding"]["ai_recommendation"] == "test recommendation."
    assert body["finding"]["status"] == "OBSERVED"  # untouched by the AI call


def test_ai_finding_explain_route_404_for_missing_finding(app_with_router):
    client = app_with_router.test_client()
    token = _login_and_csrf(client)
    r = client.post("/security/api/findings/does-not-exist/ai/explain",
                     headers={"X-CSRF-Token": token})
    assert r.status_code == 404


def test_ai_ratelimit_status_route(app_with_router):
    client = app_with_router.test_client()
    token = _login_and_csrf(client)
    assessment = _create_assessment_via_api(client, token)
    r = client.get(f"/security/api/assessments/{assessment['id']}/ai/ratelimit")
    assert r.status_code == 200
    body = r.get_json()["ratelimit"]
    assert body["capacity"] == 6
