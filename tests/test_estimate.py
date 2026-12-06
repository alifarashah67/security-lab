"""
AI Orchestra — Cost Estimation & Workflow Shape
===============================================
برآورد باید از داده‌ی واقعی بیاید و وقتی داده ندارد صادق باشد.
عدد اشتباه بدتر از نبود عدد است.
"""

from __future__ import annotations

import sys
from decimal import Decimal
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from orchestra_core import (  # noqa: E402
    ArtifactStore, Capability, CapabilityRegistry, CheckpointStore, EchoBackend,
    Estimator, EventLog, Mission, Orchestrator, Planner, ProviderBinding,
    ProviderGateway, TextWorker, parse_intent,
)
from orchestra_core.library import CAPABILITIES as LIB_CAPS  # noqa: E402


@pytest.fixture
def rig(tmp_path):
    registry = CapabilityRegistry()
    for name, (out, _t) in LIB_CAPS.items():
        registry.register(Capability(
            name=name, output_type=out,
            providers=[ProviderBinding("echo", "echo-1",
                                       Decimal("0.001"), 10, 0.99)],
        ))
    gateway = ProviderGateway(registry)
    gateway.bind("echo", EchoBackend(cost=Decimal("0.002")))

    store = ArtifactStore(tmp_path / "artifacts")
    log = EventLog(tmp_path / "events")
    planner = Planner()
    orch = Orchestrator(gateway, store, log, planner,
                        CheckpointStore(tmp_path / "cp"))
    for name, (out, _t) in LIB_CAPS.items():
        orch.register_worker(TextWorker(capability=name, out_type=out))

    return {"orch": orch, "store": store,
            "est": Estimator(store, planner)}


# ─────────────────────────────────────────────────────────────
# صداقت: بدون داده، ادعا نکن
# ─────────────────────────────────────────────────────────────

def test_says_it_does_not_know_without_history(rig):
    e = rig["est"].for_capability("design.concept")
    assert e["known"] is False
    assert e["samples"] == 0
    assert "not enough" in e["why"]


def test_single_run_is_still_not_enough(rig):
    rig["orch"].run(Mission("Create a stealth mechanic", domain="gamedev"))
    assert rig["est"].for_capability("design.concept")["known"] is False, \
        "یک نمونه برای برآورد کافی نیست"


def test_estimates_after_enough_runs(rig):
    for _ in range(3):
        rig["orch"].run(Mission("Create a stealth mechanic", domain="gamedev"))

    e = rig["est"].for_capability("design.concept")
    assert e["known"] is True
    assert e["samples"] == 3
    assert Decimal(e["cost"]) > 0
    assert e["seconds"] >= 0


def test_median_ignores_one_huge_outlier(rig, tmp_path):
    """یک اجرای غول‌آسا نباید برآورد را خراب کند."""
    from orchestra_core import Artifact
    for cost in ("0.001", "0.001", "0.001", "9.999"):
        rig["store"].put(Artifact(
            type="doc", uri="", mission_id="m", capability="text.write",
            provider="echo", cost=Decimal(cost), duration_ms=100,
        ), content="x")

    e = rig["est"].for_capability("text.write")
    assert Decimal(e["cost"]) < Decimal("0.01"), "میانه باید مقاوم باشد"
    assert Decimal(e["cost_max"]) > Decimal("9"), "بیشینه هم باید گزارش شود"


# ─────────────────────────────────────────────────────────────
# برآورد rebuild — شامل وابسته‌ها
# ─────────────────────────────────────────────────────────────

def test_rebuild_estimate_counts_dependents(rig):
    for _ in range(3):
        m = rig["orch"].run(Mission("Create a stealth mechanic", domain="gamedev"))

    concept = m.artifact_ids[0]
    e = rig["est"].for_rebuild(concept)

    assert e["steps_to_rebuild"] == len(rig["store"].invalidation_set(concept))
    assert e["steps_to_rebuild"] > 1, "rebuild ریشه باید وابسته‌ها را هم بشمارد"
    assert Decimal(e["cost"]) > 0
    assert e["confident"] is True


def test_rebuild_estimate_flags_unknown_steps(rig):
    from orchestra_core import Artifact
    a = rig["store"].put(Artifact(
        type="doc", uri="", mission_id="m", capability="sim.model",
        provider="echo", cost=Decimal("0.01"), duration_ms=500,
    ), content="x")

    e = rig["est"].for_rebuild(a.id)
    assert e["confident"] is False
    assert e["unknown_steps"] == 1


# ─────────────────────────────────────────────────────────────
# برآورد Mission کامل
# ─────────────────────────────────────────────────────────────

def test_mission_estimate_lists_every_step(rig):
    for _ in range(3):
        rig["orch"].run(Mission("Create a stealth mechanic", domain="gamedev"))

    e = rig["est"].for_mission(
        parse_intent("Create a climbing mechanic", "gamedev"))
    assert e["known"] is True
    assert e["template"].startswith("game_mechanic")
    assert e["steps"] == 4
    assert Decimal(e["cost"]) > 0
    assert all("step" in d for d in e["detail"])


def test_mission_estimate_is_honest_about_new_workflows(rig):
    e = rig["est"].for_mission(
        parse_intent("Analyze the bug where sessions expire", "software"))
    assert e["confident"] is False, "workflow بدون سابقه باید علامت بخورد"
    assert e["unknown_steps"] > 0


# ─────────────────────────────────────────────────────────────
# شکل workflowها — هر نوع کار مراحل خودش را دارد
# ─────────────────────────────────────────────────────────────

def _steps(goal: str, domain: str) -> list[str]:
    graph, _r, _a = Planner().plan(parse_intent(goal, domain))
    return [s.id for s in graph.topological_order()]


def test_bug_workflow_reproduces_before_diagnosing():
    steps = _steps("Analyze the bug where sessions expire early", "software")
    assert steps == ["reproduce", "diagnose", "fix", "verify"]
    assert "balance" not in steps, "تحلیل تعادل به عیب‌یابی ربطی ندارد"


def test_feature_workflow_starts_from_requirements():
    steps = _steps("Create a feature for offline sync", "software")
    assert steps[0] == "requirements"
    assert "acceptance" in steps
    assert "concept" not in steps, "قابلیت نرم‌افزاری concept هنری نمی‌خواهد"


def test_research_workflow_maps_sources_before_synthesis():
    steps = _steps("Create research on player retention", "research")
    assert steps.index("sources") < steps.index("synthesis")


def test_gamedev_workflow_unchanged():
    steps = _steps("Create a stealth mechanic for a survival game", "gamedev")
    assert steps == ["concept", "balance", "risks", "spec"]


def test_every_workflow_step_has_a_worker():
    """هیچ template نباید به capabilityای اشاره کند که worker ندارد."""
    from orchestra_core.library import TEMPLATES, WORKERS
    have = {w.capability for w in WORKERS}
    # SimulationWorker (sim.run) بیرون از library.py، مستقیم در
    # BridgeRuntime/Runtime.__init__ ثبت می‌شود — TextWorker نیست، پس
    # اینجا هم نباید باشد.
    non_text_workers = {"sim.run"}
    for t in TEMPLATES:
        for s in t.steps:
            assert s.capability in have or s.capability in non_text_workers, \
                f"{t.name}: worker برای {s.capability} وجود ندارد"
