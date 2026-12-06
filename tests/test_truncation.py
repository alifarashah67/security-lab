"""
AI Orchestra — Truncation Detection
===================================
درسی که از داده‌ی واقعی گرفتیم: وقتی خروجی به سقف توکن می‌خورد،
هیچ قاعده‌ای در prompt جبرانش نمی‌کند. سیستم باید این را به‌عنوان
مشکل تنظیمات علامت بزند، نه به‌عنوان دانش قابل یادگیری.
"""

from __future__ import annotations

import sys
from decimal import Decimal
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from orchestra_core import (  # noqa: E402
    ArtifactStore, Capability, CapabilityRegistry, CheckpointStore,
    ComputeResult, EventLog, FeedbackStore, config_issues,
    Mission, MissionStore, Orchestrator, Planner, ProviderBinding,
    ProviderGateway, TextWorker,
)
from orchestra_core.library import CAPABILITIES as LIB_CAPS  # noqa: E402
from orchestra_core.workers import looks_truncated  # noqa: E402


# ─────────────────────────────────────────────────────────────
# تشخیص بریدگی از روی متن
# ─────────────────────────────────────────────────────────────

def test_detects_hitting_the_cap():
    assert looks_truncated("The stamina drain rate should be set to 4.5 per",
                           tokens_used=1000, tokens_cap=1000)


def test_ignores_complete_output_at_cap():
    assert not looks_truncated("Everything above is complete and correct.",
                               tokens_used=1000, tokens_cap=1000)


def test_ignores_short_output_well_under_cap():
    assert not looks_truncated("A short unfinished thought",
                               tokens_used=100, tokens_cap=4000)


def test_detects_dangling_table_row():
    assert looks_truncated("| param | min | max |\n| stamina | 10 |",
                           tokens_used=1900, tokens_cap=2000)


def test_detects_dangling_heading():
    assert looks_truncated("## Edge cases:", tokens_used=990, tokens_cap=1000)


def test_empty_output_is_not_truncation():
    assert not looks_truncated("", tokens_used=1000, tokens_cap=1000)


# ─────────────────────────────────────────────────────────────
# رفتار سیستم هنگام بریدگی
# ─────────────────────────────────────────────────────────────

class CappedBackend:
    """
    مدلی که همیشه می‌خواهد ۱۰۰۰ توکن بنویسد و وسط جمله تمام می‌کند.

    با سقف ۱۰۰۰ به دیوار می‌خورد؛ با سقف ۸۰۰۰ نه — دقیقاً مثل رفتار واقعی.
    """
    kind = "llm"
    WANTS = 1000

    def run(self, task):
        cap = int(task.payload.get("max_tokens", 1000))
        return ComputeResult(
            content="The recommended starting value for stamina drain is 4.5 per",
            cost=Decimal("0.001"), duration_ms=10, confidence=0.9,
            meta={"completion_tokens": min(self.WANTS, cap), "model": "capped-1"},
        )


@pytest.fixture
def rig(tmp_path):
    registry = CapabilityRegistry()
    for name, (out, _t) in LIB_CAPS.items():
        registry.register(Capability(
            name=name, output_type=out,
            providers=[ProviderBinding("capped", "capped-1",
                                       Decimal("0.001"), 10, 0.99)],
        ))
    gateway = ProviderGateway(registry)
    gateway.bind("capped", CappedBackend())

    store = ArtifactStore(tmp_path / "artifacts")
    log = EventLog(tmp_path / "events")
    fb = FeedbackStore(tmp_path / "feedback.jsonl")
    missions = MissionStore(tmp_path / "missions")

    orch = Orchestrator(gateway, store, log, Planner(),
                        CheckpointStore(tmp_path / "cp"))
    for name, (out, _t) in LIB_CAPS.items():
        orch.register_worker(TextWorker(capability=name, out_type=out,
                                        max_tokens=1000))

    return {"orch": orch, "store": store, "log": log, "missions": missions,
            "fb": fb}


def test_truncation_is_logged_and_lowers_confidence(rig):
    m = Mission("Create a stamina mechanic for a survival game", domain="gamedev")
    rig["orch"].run(m)
    rig["missions"].save(m)

    events = rig["log"].read(m.id)
    trunc = [e for e in events if e["type"] == "output.truncated"]
    assert trunc, "بریدگی باید ثبت شود"
    assert "max_tokens" in trunc[0]["rationale"]
    assert "prompt rule cannot fix" in trunc[0]["rationale"]

    metas = [rig["store"].get_meta(a) for a in m.artifact_ids]
    assert all(x["needs_human_review"] for x in metas)
    assert all(x["confidence"] <= 0.4 for x in metas)


def _caps_of(rig) -> dict:
    """سقفی که این rig واقعاً استفاده می‌کند — نه عددِ library."""
    return {c: w.max_tokens for c, w in rig["orch"].workers.items()}


def test_reported_as_config_issue(rig):
    for _ in range(2):
        m = Mission("Create a stamina mechanic for a survival game",
                    domain="gamedev")
        rig["orch"].run(m)
        rig["missions"].save(m)

    issues = config_issues(rig["log"], _caps_of(rig))
    assert issues, "بریدگی تکراری باید به‌عنوان مشکل تنظیمات گزارش شود"

    top = issues[0]
    assert top["kind"] == "max_tokens_too_low"
    assert top["current_max_tokens"] == 1000
    assert top["suggested_max_tokens"] > top["current_max_tokens"]
    assert "configuration limit" in top["why"]


def test_an_already_raised_cap_is_no_longer_reported(rig):
    """
    کارت مشکلات باید سقفِ **امروز** را ببیند، نه سقفِ لحظه‌ی رویداد.
    وگرنه می‌گوید «۳۰۰۰ را به ۶۰۰۰ ببر» در حالی که خودت برده‌ای —
    و توصیه‌ی کهنه از نبودِ توصیه بدتر است.
    """
    for _ in range(2):
        m = Mission("Create a stamina mechanic for a survival game",
                    domain="gamedev")
        rig["orch"].run(m)
        rig["missions"].save(m)

    assert config_issues(rig["log"], _caps_of(rig))

    raised = {c: 8000 for c in rig["orch"].workers}
    assert not config_issues(rig["log"], raised), \
        "وقتی سقف بالا رفته، دیگر نباید همان پیشنهاد تکرار شود"


def test_raising_the_cap_clears_the_problem(rig):
    """با سقف بالاتر، همان مدل دیگر بریده نمی‌شود."""
    m = Mission("Create a stamina mechanic for a survival game", domain="gamedev")
    rig["orch"].run(m)
    assert [e for e in rig["log"].read(m.id) if e["type"] == "output.truncated"]

    # سقف را بالا می‌بریم — خروجی همان است ولی دیگر به سقف نمی‌خورد
    for cap in LIB_CAPS:
        rig["orch"].register_worker(
            TextWorker(capability=cap, out_type="doc", max_tokens=8000))

    m2 = Mission("Create a stealth mechanic for a survival game", domain="gamedev")
    rig["orch"].run(m2)
    assert not [e for e in rig["log"].read(m2.id)
                if e["type"] == "output.truncated"], \
        "با سقف کافی، بریدگی نباید گزارش شود"


# ─────────────────────────────────────────────────────────────
# سقف‌های کتابخانه باید واقع‌بینانه باشند
# ─────────────────────────────────────────────────────────────

def test_library_caps_match_observed_output_sizes():
    """
    اندازه‌های واقعی از داده‌ی تولید: spec ~6300 کاراکتر ≈ 1600 توکن،
    balance ~5400 ≈ 1400. سقف باید حاشیه داشته باشد.
    """
    from orchestra_core.library import WORKERS
    caps = {w.capability: w.max_tokens for w in WORKERS}

    assert caps["design.spec"] >= 3000, "spec در تولید به سقف ۱۸۰۰ می‌خورد"
    assert caps["analysis.balance"] >= 2000
    assert caps["analysis.risk"] >= 1500
    assert caps["doc.character_sheet"] >= 3000
