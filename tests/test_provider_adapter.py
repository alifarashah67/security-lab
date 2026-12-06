"""
AI Orchestra — provider_adapter
================================
این تست‌ها agent_core.py واقعی را import نمی‌کنند (آن فایل بیرون این
پروژه است، اصلاً روی این ماشین نیست، و قرار نیست هم باشد). به‌جایش
کلاس‌های فِیک با دقیقاً همان شکلِ متدی می‌سازند که در agent_core.py
دیده شد: GeminiProvider.chat(messages, model, **kw) که kw را مستقیم
به یک تابعِ SDK-مانند فوروارد می‌کند، و OpenAIProvider.chat که همین
کار را برای Chat Completions می‌کند.

هدف: تضمین اینکه بعد از apply_to_router، دقیقاً همان دو باگِ واقعی
(TypeError روی Gemini، خطای پارامتر روی o3/o4-mini — که پشتِ الگوی
"external ceiling" برای analysis.balance/sim.model دیده شد) دیگر رخ
نمی‌دهد — بدون نیاز به SDK واقعی یا کلید واقعی.

هر تست کلاسِ فِیکِ خودش را تازه می‌سازد (نه یک کلاسِ ماژول‌سطحِ
مشترک) چون apply_to_router خودِ کلاس را mutate می‌کند؛ یک کلاسِ
مشترک بین تست‌ها یعنی ترتیبِ اجرای تست‌ها روی نتیجه اثر بگذارد.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from orchestra_core.provider_adapter import (  # noqa: E402
    apply_to_router, normalize_gemini_kwargs, normalize_openai_kwargs,
)


# ─────────────────────────────────────────────────────────────
# نرمال‌سازیِ خالص — بدون هیچ کلاس فِیکی، فقط تابع روی dict
# ─────────────────────────────────────────────────────────────

def test_gemini_max_tokens_moves_into_generation_config():
    kw = normalize_gemini_kwargs({"max_tokens": 500, "temperature": 0.7})
    assert "max_tokens" not in kw
    assert "temperature" not in kw
    assert kw["generation_config"]["max_output_tokens"] == 500
    assert kw["generation_config"]["temperature"] == 0.7


def test_gemini_kwargs_with_nothing_to_translate_are_untouched():
    assert normalize_gemini_kwargs({}) == {}


def test_gemini_existing_generation_config_is_respected_not_overwritten():
    kw = normalize_gemini_kwargs({
        "max_tokens": 500,
        "generation_config": {"max_output_tokens": 999},
    })
    assert kw["generation_config"]["max_output_tokens"] == 999


def test_openai_o3_gets_max_completion_tokens_and_loses_temperature():
    kw = normalize_openai_kwargs("o3", {"max_tokens": 400, "temperature": 0.5})
    assert "max_tokens" not in kw
    assert "temperature" not in kw
    assert kw["max_completion_tokens"] == 400


def test_openai_o4_mini_is_also_covered():
    assert normalize_openai_kwargs("o4-mini", {"max_tokens": 300}) == \
        {"max_completion_tokens": 300}


def test_openai_regular_gpt_model_is_untouched():
    kw = normalize_openai_kwargs("gpt-4.1-mini", {"max_tokens": 400, "temperature": 0.5})
    assert kw == {"max_tokens": 400, "temperature": 0.5}


# ─────────────────────────────────────────────────────────────
# apply_to_router — روی کلاس‌های فِیکِ هم‌شکل با agent_core.py
# ─────────────────────────────────────────────────────────────

def _fake_gemini_cls():
    # نامِ کلاس عمداً دقیقاً GeminiProvider است — apply_to_router روی
    # نامِ واقعیِ کلاسِ agent_core.py تطبیق می‌دهد، نه duck-typing، تا
    # اشتباهی چیز نامرتبطی که فقط .chat() دارد patch نشود.
    class GeminiProvider:
        def is_available(self):
            return True

        def chat(self, messages, model, **kw):
            # دقیقاً رفتار واقعی: gmodel.generate_content تخت را رد می‌کند
            if "max_tokens" in kw or "temperature" in kw:
                raise TypeError(
                    "generate_content() got an unexpected keyword argument")
            return {"received": kw}
    return GeminiProvider


def _fake_openai_cls():
    class OpenAIProvider:
        def is_available(self):
            return True

        def chat(self, messages, model, **kw):
            if model.startswith(("o1", "o3", "o4")) and "max_tokens" in kw:
                raise TypeError(
                    "Unsupported parameter: 'max_tokens' is not supported with "
                    "this model. Use 'max_completion_tokens' instead.")
            return {"received": kw}
    return OpenAIProvider


class FakeRouter:
    def __init__(self, providers):
        self.providers = providers


def test_apply_to_router_fixes_gemini_call():
    Gemini = _fake_gemini_cls()
    router = FakeRouter({"gemini": Gemini()})

    with pytest.raises(TypeError):
        router.providers["gemini"].chat([], "gemini-2.5-flash", max_tokens=10)

    patched = apply_to_router(router)
    assert patched

    result = router.providers["gemini"].chat(
        [], "gemini-2.5-flash", max_tokens=10, temperature=0.6)
    assert result["received"]["generation_config"]["max_output_tokens"] == 32
    assert result["received"]["generation_config"]["temperature"] == 0.6


def test_apply_to_router_fixes_openai_o_series_call():
    OpenAI_ = _fake_openai_cls()
    router = FakeRouter({"openai": OpenAI_()})

    with pytest.raises(TypeError):
        router.providers["openai"].chat([], "o3", max_tokens=10)

    apply_to_router(router)
    result = router.providers["openai"].chat([], "o3", max_tokens=10)
    assert result["received"] == {"max_completion_tokens": 10}


def test_apply_to_router_does_not_touch_regular_openai_models():
    OpenAI_ = _fake_openai_cls()
    router = FakeRouter({"openai": OpenAI_()})
    apply_to_router(router)

    result = router.providers["openai"].chat(
        [], "gpt-4.1-mini", max_tokens=10, temperature=0.4)
    assert result["received"] == {"max_tokens": 10, "temperature": 0.4}


def test_apply_to_router_patches_subclass_via_base_class():
    """TogetherProvider از OpenAIProvider ارث می‌برد ولی chat خودش را
    ندارد — patch باید از طریق کلاسِ پایه اثر کند، و به مدل‌های Together
    (که هرگز o3/o4 نیستند) دست نزند."""
    Base = _fake_openai_cls()

    class FakeTogetherProvider(Base):
        pass

    router = FakeRouter({"together": FakeTogetherProvider()})
    apply_to_router(router)

    result = router.providers["together"].chat(
        [], "deepseek-ai/DeepSeek-V3", max_tokens=10)
    assert result["received"] == {"max_tokens": 10}


def test_apply_to_router_is_idempotent():
    Gemini = _fake_gemini_cls()
    router = FakeRouter({"gemini": Gemini()})

    first = apply_to_router(router)
    second = apply_to_router(router)
    assert first, "اولین بار باید چیزی patch شود"
    assert not second, "دومین بار هیچ‌چیزِ جدیدی نیست"

    # و double-wrap هم نشده — هنوز فقط یک‌بار normalize می‌شود
    result = router.providers["gemini"].chat([], "gemini-2.5-flash", max_tokens=10)
    assert result["received"]["generation_config"]["max_output_tokens"] == 32


def test_apply_to_router_handles_missing_providers_gracefully():
    assert apply_to_router(FakeRouter({})) == []

    class NoProvidersAttr:
        pass
    assert apply_to_router(NoProvidersAttr()) == []
