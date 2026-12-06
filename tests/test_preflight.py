"""
AI Orchestra — preflight
=========================
تست‌های check_router_providers / check_compute_backends با آبجکت‌های
فِیک — بدون نیاز به کلید واقعی یا شبکه.

هدف اصلی: تضمین اینکه preflight دقیقاً همان چیزی را جدا می‌کند که شبِ
۷ اوت نبود — «اعتبار تمام شده» به‌جای یک خطای عمومیِ گنگ که فقط بعد از
سوختنِ ۳۰+ Mission کشف شد.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from orchestra_core.capability import ComputeTask  # noqa: E402
from orchestra_core.preflight import (  # noqa: E402
    ProviderHealth, _classify, check_compute_backends,
    check_router_providers, preflight_summary,
)


# ─────────────────────────────────────────────────────────────
# دسته‌بندیِ متنِ خطا
# ─────────────────────────────────────────────────────────────

def test_classifies_the_actual_anthropic_credit_error_seen_in_production():
    text = ("Your credit balance is too low to access the Anthropic API. "
            "Please go to Plans & Billing to upgrade or purchase credits.")
    assert _classify(text) == "insufficient_credit"


def test_classifies_auth_errors():
    assert _classify("Incorrect API key provided") == "auth_error"


def test_classifies_param_errors():
    assert _classify(
        "generate_content() got an unexpected keyword argument 'max_tokens'"
    ) == "param_error"


def test_unrecognized_error_is_unknown_not_a_guess():
    assert _classify("connection reset by peer") == "unknown_error"


# ─────────────────────────────────────────────────────────────
# check_router_providers — حالتِ agent_core.LLMRouter
# ─────────────────────────────────────────────────────────────

class _Stats:
    def __init__(self):
        self.last_error = ""


class FakeProvider:
    def __init__(self, available=True, healthy=True, error_text="boom"):
        self._available = available
        self._healthy = healthy
        self._error_text = error_text
        self.stats = _Stats()

    def is_available(self):
        return self._available

    def health_check(self, model):
        if self._healthy:
            return True
        self.stats.last_error = f"health: {self._error_text}"
        return False


class FakeRouter:
    def __init__(self, providers, routes):
        self.providers = providers
        self.routes = routes


def test_check_router_providers_reports_each_provider_separately():
    """Anthropic خراب و OpenAI سالم باید جدا دیده شوند — نه پنهان‌شده
    پشتِ fallback مثل چیزی که router.complete() انجام می‌دهد."""
    router = FakeRouter(
        providers={
            "anthropic": FakeProvider(healthy=False, error_text=(
                "Your credit balance is too low to access the Anthropic API.")),
            "openai": FakeProvider(healthy=True),
        },
        routes={"fast": [("anthropic", "claude-3-5-haiku-latest"),
                         ("openai", "gpt-4.1-nano")]},
    )
    results = {r.name: r for r in check_router_providers(router)}

    assert results["anthropic"].ok is False
    assert results["anthropic"].reason == "insufficient_credit"
    assert results["openai"].ok is True


def test_check_router_providers_flags_unconfigured_without_calling_health_check():
    calls = []

    class TrackedProvider(FakeProvider):
        def health_check(self, model):
            calls.append(model)
            return super().health_check(model)

    router = FakeRouter(
        providers={"together": TrackedProvider(available=False)},
        routes={"fast": [("together", "some-model")]},
    )
    results = check_router_providers(router)
    assert results[0].ok is False
    assert results[0].reason == "not_configured"
    assert calls == [], "یک provider بدون کلید نباید اصلاً تماسِ آزمایشی بگیرد"


def test_check_router_providers_picks_a_model_from_routes():
    router = FakeRouter(
        providers={"gemini": FakeProvider(healthy=True)},
        routes={"reasoning": [("openai", "o3")],
                "fast": [("gemini", "gemini-2.5-flash")]},
    )
    results = check_router_providers(router)
    assert results[0].model == "gemini-2.5-flash"


# ─────────────────────────────────────────────────────────────
# check_compute_backends — حالتِ standalone orchestra_core/app.py
# ─────────────────────────────────────────────────────────────

class FakeBackend:
    def __init__(self, ok=True, error_text="boom"):
        self.ok = ok
        self.error_text = error_text

    def run(self, task: ComputeTask):
        if not self.ok:
            raise RuntimeError(self.error_text)
        return object()


def test_check_compute_backends_skips_echo():
    backends = {"echo": FakeBackend(ok=True), "openai": FakeBackend(ok=True)}
    names = {r.name for r in check_compute_backends(backends)}
    assert names == {"openai"}


def test_check_compute_backends_classifies_failures():
    backends = {"openai": FakeBackend(ok=False, error_text="insufficient_quota")}
    results = check_compute_backends(backends)
    assert results[0].ok is False
    assert results[0].reason == "insufficient_credit"


# ─────────────────────────────────────────────────────────────
# preflight_summary
# ─────────────────────────────────────────────────────────────

def test_summary_separates_not_configured_from_unhealthy():
    results = [
        ProviderHealth(name="a", ok=True),
        ProviderHealth(name="b", ok=False, reason="not_configured"),
        ProviderHealth(name="c", ok=False, reason="insufficient_credit"),
    ]
    s = preflight_summary(results)
    assert s["healthy_count"] == 1
    assert s["not_configured_count"] == 1
    assert s["unhealthy_count"] == 1


def test_summary_all_healthy_ignores_not_configured():
    """provider ای که عمداً کلید ندارد نباید badge سبز را قرمز کند —
    فقط provider ای که کلید دارد ولی جواب نمی‌دهد باید."""
    results = [
        ProviderHealth(name="a", ok=True),
        ProviderHealth(name="b", ok=False, reason="not_configured"),
    ]
    assert preflight_summary(results)["all_healthy"] is True


def test_summary_a_real_failure_breaks_all_healthy():
    results = [ProviderHealth(name="a", ok=False, reason="insufficient_credit")]
    assert preflight_summary(results)["all_healthy"] is False
