"""
AI Orchestra — Phase 3 Tests
============================
Causal Memory · Template stats

فاز ۳ اصلی «Knowledge Crystallization» بود — یک لایه‌ی داینامیک که
تجربه را به قاعده تبدیل می‌کرد و به prompt تزریق می‌کرد. آزمایش
مستقیم نشان داد یک خط دستی در prompt رفتار خروجی را عوض می‌کند، ولی
سی‌ودو گزاره‌ی استخراج‌شده‌ی خودکار این کار را نکردند — پس آن لایه
(knowledge.py، effect.py، پنل Knowledge، ۱۲۰۰ خط) حذف شد و جایش یک
ویرایشگر مستقیم prompt نشست (`library.py`: `save_prompt_override`).
تست‌های آن لایه با خودش رفتند. آنچه اینجا می‌ماند مستقل از آن بود.
"""

from __future__ import annotations

import sys
from decimal import Decimal
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from orchestra_core import (  # noqa: E402
    ArtifactStore, Capability, CapabilityRegistry, CheckpointStore, EchoBackend,
    EventLog, FeedbackStore, Mission, MissionState, MissionStore,
    Orchestrator, Planner, ProviderBinding, ProviderGateway, TemplateStats,
    Telemetry, TextWorker,
)
from orchestra_core.library import CAPABILITIES as LIB_CAPS  # noqa: E402


@pytest.fixture
def rig(tmp_path):
    registry = CapabilityRegistry()
    for name, (out, _task) in LIB_CAPS.items():
        registry.register(Capability(
            name=name, output_type=out,
            providers=[ProviderBinding("echo", "echo-1", Decimal("0.001"), 10, 0.99)],
        ))
    gateway = ProviderGateway(registry)
    gateway.bind("echo", EchoBackend(cost=Decimal("0.001")))

    store = ArtifactStore(tmp_path / "artifacts")
    log = EventLog(tmp_path / "events")
    fb = FeedbackStore(tmp_path / "feedback.jsonl")
    missions = MissionStore(tmp_path / "missions")
    stats = TemplateStats(tmp_path / "template_stats.json")

    orch = Orchestrator(gateway, store, log, Planner(stats=stats),
                        CheckpointStore(tmp_path / "cp"))
    for name, (out, _t) in LIB_CAPS.items():
        orch.register_worker(TextWorker(capability=name, out_type=out))

    return {"orch": orch, "store": store, "log": log, "fb": fb,
            "missions": missions, "stats": stats, "tmp": tmp_path,
            "telemetry": Telemetry(log, store, fb)}


def _run(rig, goal, domain="gamedev"):
    m = Mission(goal, domain=domain)
    rig["orch"].run(m)
    rig["missions"].save(m)
    return m


# ─────────────────────────────────────────────────────────────
# Causal Memory بین Missionها
# ─────────────────────────────────────────────────────────────

def test_recall_across_missions(rig):
    _run(rig, "Create a grappling hook mechanic for a survival game")
    _run(rig, "Create a feature for offline sync", domain="software")

    hits = rig["log"].recall("game_mechanic")
    assert hits, "باید بتوان تصمیم‌های Missionهای قبلی را بازیابی کرد"
    assert hits[0]["rationale"]
    assert hits[0]["assumption"]


def test_recall_returns_nothing_for_unknown(rig):
    _run(rig, "Create a grappling hook mechanic for a survival game")
    assert rig["log"].recall("quantum blockchain") == []


def test_assumption_shifts_detected(rig):
    _run(rig, "Create a grappling hook mechanic", domain="gamedev")
    _run(rig, "Create a grappling hook mechanic", domain="software")

    shifts = rig["log"].assumption_shifts()
    assert any(s["decision"].startswith("template=game_mechanic")
               for s in shifts), \
        "یک تصمیم زیر دو فرض متفاوت باید علامت بخورد"


# ─────────────────────────────────────────────────────────────
# آمار template
# ─────────────────────────────────────────────────────────────

def test_template_stats_recorded_and_persisted(rig, tmp_path):
    _run(rig, "Create a grappling hook mechanic for a survival game")
    _run(rig, "Create a stamina mechanic for a survival game")

    tpl = rig["orch"].planner.by_name("game_mechanic")
    assert tpl.runs == 2 and tpl.failures == 0
    assert tpl.success_rate == 1.0

    reloaded = Planner(stats=TemplateStats(tmp_path / "template_stats.json"))
    assert reloaded.by_name("game_mechanic").runs == 2, \
        "آمار باید بین restartها بماند — وگرنه A/B غیرممکن است"


def test_failed_run_lowers_success_rate(rig):
    class Boom:
        capability = "analysis.balance"
        def execute(self, inputs, ctx):
            raise RuntimeError("boom")
    rig["orch"].register_worker(Boom())

    _run(rig, "Create a grappling hook mechanic for a survival game")
    tpl = rig["orch"].planner.by_name("game_mechanic")
    assert tpl.runs == 1 and tpl.failures == 1
    assert tpl.success_rate == 0.0


def test_budget_pause_is_not_a_template_failure(rig):
    m = Mission("Create a grappling hook mechanic for a survival game",
                domain="gamedev")
    m.budget.limit = Decimal("0.0015")
    rig["orch"].run(m)

    assert m.state is MissionState.PAUSED
    tpl = rig["orch"].planner.by_name("game_mechanic")
    assert tpl.failures == 0, "توقف بودجه تقصیر template نیست"
