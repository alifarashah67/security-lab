"""
AI Orchestra — Mission Test Suite
=================================
این تست‌ها پیش‌نیاز امنیت فاز ۷ (خودتغییری) هستند.
سیستمی که کد خودش را عوض می‌کند، بدون regression test یک بمب ساعتی است.

اجرا:  pytest tests/ -v
"""

from __future__ import annotations

import sys
import time
from decimal import Decimal
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from orchestra_core import (  # noqa: E402
    Artifact,
    ArtifactStore,
    Capability,
    CapabilityRegistry,
    CheckpointStore,
    ComputeResult,
    ComputeTask,
    EventLog,
    Mission,
    MissionState,
    Orchestrator,
    Planner,
    ProviderBinding,
    ProviderGateway,
    SCHEMA_VERSION,
    parse_intent,
)


# ─────────────────────────────────────────────────────────────
# Fixtures — backend و workerهای mock
# ─────────────────────────────────────────────────────────────

class MockBackend:
    kind = "llm"

    def __init__(self, cost: str = "0.01", fail: bool = False) -> None:
        self.cost = Decimal(cost)
        self.fail = fail
        self.calls = 0

    def run(self, task: ComputeTask) -> ComputeResult:
        self.calls += 1
        if self.fail:
            raise RuntimeError(f"mock failure in {task.capability}")
        return ComputeResult(
            content=f"[{task.capability}] output for {task.payload.get('goal', '')}",
            cost=self.cost,
            duration_ms=5,
            confidence=0.92,
        )


class MockWorker:
    def __init__(self, capability: str, out_type: str, fail: bool = False) -> None:
        self.capability = capability
        self.out_type = out_type
        self.fail = fail

    def execute(self, inputs, ctx) -> Artifact:
        if self.fail:
            raise RuntimeError(f"worker {self.capability} failed")
        result, binding = ctx.gateway.execute(
            self.capability, {"goal": ctx.goal, "inputs": [i.id for i in inputs]}
        )
        art = Artifact(
            type=self.out_type,
            uri="",
            mission_id=ctx.mission_id,
            parents=[i.id for i in inputs],
            worker=self.capability,
            capability=self.capability,
            provider=binding.provider,
            model=binding.model,
            prompt=ctx.goal,
            cost=result.cost,
            duration_ms=result.duration_ms,
            confidence=result.confidence,
            needs_human_review=result.confidence < 0.7,
        )
        return ctx.store.put(art, content=str(result.content))


@pytest.fixture
def rig(tmp_path):
    """محیط کامل و ایزوله برای هر تست."""
    registry = CapabilityRegistry()
    for name, out in [
        ("brief.concept_art", "image"),
        ("spec.mesh", "mesh"),
        ("brief.voice", "audio"),
        ("doc.character_sheet", "doc"),
        ("text.write", "doc"),
    ]:
        registry.register(
            Capability(
                name=name,
                output_type=out,
                providers=[
                    ProviderBinding("mockprovider", "mock-1",
                                    cost_per_call=Decimal("0.01"),
                                    avg_latency_ms=50, success_rate=0.99)
                ],
            )
        )

    gateway = ProviderGateway(registry)
    backend = MockBackend()
    gateway.bind("mockprovider", backend)

    store = ArtifactStore(tmp_path / "artifacts")
    log = EventLog(tmp_path / "events")
    cps = CheckpointStore(tmp_path / "checkpoints")

    orch = Orchestrator(gateway, store, log, Planner(), cps)
    for cap, out in [
        ("brief.concept_art", "image"),
        ("spec.mesh", "mesh"),
        ("brief.voice", "audio"),
        ("doc.character_sheet", "doc"),
        ("text.write", "doc"),
    ]:
        orch.register_worker(MockWorker(cap, out))

    return {"orch": orch, "store": store, "log": log,
            "backend": backend, "cps": cps, "registry": registry,
            "gateway": gateway}


# ─────────────────────────────────────────────────────────────
# ۱. Mission end-to-end  (Definition of Done فاز ۱)
# ─────────────────────────────────────────────────────────────

def test_mission_character_creation(rig):
    mission = Mission("Create a realistic sci-fi character", domain="gamedev")
    result = rig["orch"].run(mission)

    assert result.state is MissionState.DONE
    assert len(result.artifact_ids) == 4
    assert result.cost < Decimal("1.00")

    first = rig["store"].get_meta(result.artifact_ids[0])
    assert first["type"] == "image"
    assert first["parents"] == []


def test_intent_parsing():
    intent = parse_intent("Create a realistic sci-fi character", "gamedev")
    assert intent.action == "create"
    assert intent.subject == "character"
    assert intent.domain == "gamedev"
    assert "sci-fi" in intent.constraints.get("style", [])


# ─────────────────────────────────────────────────────────────
# ۲. Provenance — دلیل وجود Artifact Store
# ─────────────────────────────────────────────────────────────

def test_provenance_is_mandatory(rig):
    bad = Artifact(type="image", uri="", mission_id="m1")  # بدون capability
    with pytest.raises(ValueError):
        rig["store"].put(bad, content="x")


def test_lineage_and_descendants(rig):
    mission = Mission("Create a sci-fi character", domain="gamedev")
    rig["orch"].run(mission)

    concept_id = mission.artifact_ids[0]
    desc = rig["store"].descendants(concept_id)
    assert len(desc) >= 2, "mesh و sheet باید فرزند concept باشند"

    sheet_id = mission.artifact_ids[-1]
    chain = rig["store"].lineage(sheet_id)
    assert chain[0]["id"] == concept_id, "ریشه‌ی زنجیره باید concept باشد"

    inval = rig["store"].invalidation_set(concept_id)
    assert concept_id in inval and len(inval) == len(desc) + 1


# ─────────────────────────────────────────────────────────────
# ۳. Causal Event Log
# ─────────────────────────────────────────────────────────────

def test_events_are_versioned(rig):
    mission = Mission("Create a sci-fi character", domain="gamedev")
    rig["orch"].run(mission)
    events = rig["log"].read(mission.id)
    assert events, "هیچ رویدادی ثبت نشد"
    assert all(e["v"] == SCHEMA_VERSION for e in events)


def test_causal_why_query(rig):
    mission = Mission("Create a sci-fi character", domain="gamedev")
    rig["orch"].run(mission)

    why = rig["log"].why(mission.id, "template=character_creation")
    assert why and "success rate" in why

    decisions = rig["log"].decisions(mission.id)
    assert all(d.get("rationale") for d in decisions), \
        "هر تصمیم باید دلیل داشته باشد — بدون این Cognitive Continuity ممکن نیست"


def test_event_log_is_append_only(rig):
    log = rig["log"]
    assert not hasattr(log, "delete")
    assert not hasattr(log, "update")


# ─────────────────────────────────────────────────────────────
# ۴. Budget & Failure
# ─────────────────────────────────────────────────────────────

def test_budget_stops_execution(rig):
    mission = Mission("Create a sci-fi character", domain="gamedev")
    mission.budget.limit = Decimal("0.015")   # فقط یک step
    result = rig["orch"].run(mission)

    assert result.state is MissionState.PAUSED
    assert result.cost <= mission.budget.limit
    assert any(e["type"] == "budget.exceeded" for e in rig["log"].read(mission.id))


def test_failure_is_recorded_with_cause(rig):
    rig["orch"].register_worker(MockWorker("spec.mesh", "mesh", fail=True))
    mission = Mission("Create a sci-fi character", domain="gamedev")
    result = rig["orch"].run(mission)

    assert result.state is MissionState.FAILED
    fails = rig["log"].failures(mission.id)
    assert fails and fails[0]["rationale"]


def test_failure_counts_feed_meta_planner(rig):
    rig["orch"].register_worker(MockWorker("spec.mesh", "mesh", fail=True))
    for _ in range(3):
        rig["orch"].run(Mission("Create a sci-fi character", domain="gamedev"))

    counts = rig["log"].failure_counts()
    assert counts.get("mesh") == 3, "الگوی شکست باید قابل شمارش باشد"


# ─────────────────────────────────────────────────────────────
# ۵. Checkpoint / Resume
# ─────────────────────────────────────────────────────────────

def test_resume_skips_completed_steps(rig):
    rig["orch"].register_worker(MockWorker("spec.mesh", "mesh", fail=True))
    mission = Mission("Create a sci-fi character", domain="gamedev")
    rig["orch"].run(mission)
    assert mission.state is MissionState.FAILED

    calls_before = rig["backend"].calls
    rig["orch"].register_worker(MockWorker("spec.mesh", "mesh"))  # تعمیر
    resumed = rig["orch"].run(mission)

    assert resumed.state is MissionState.DONE
    # concept دوباره اجرا نشد — فقط مراحل باقی‌مانده
    assert rig["backend"].calls - calls_before < 4


# ─────────────────────────────────────────────────────────────
# ۶. Provider Intelligence
# ─────────────────────────────────────────────────────────────

def test_gateway_picks_best_provider(rig):
    cap = rig["registry"].require("brief.concept_art")
    cap.providers = [
        ProviderBinding("cheap_bad", "m", Decimal("0.001"), 100, success_rate=0.40),
        ProviderBinding("solid", "m", Decimal("0.010"), 200, success_rate=0.98),
    ]
    assert rig["gateway"].select("brief.concept_art").provider == "solid"


# ─────────────────────────────────────────────────────────────
# ۷. Intent Evolution
# ─────────────────────────────────────────────────────────────

def test_abandon_is_a_valid_outcome(rig):
    mission = Mission("Build an MMO in one week", domain="gamedev")
    result = rig["orch"].abandon(mission, "دامنه‌ی کار با منابع موجود شدنی نیست")

    assert result.state is MissionState.ABANDONED
    assert result.verdict
    assert any(e["type"] == "mission.abandoned" for e in rig["log"].read(mission.id))


# ─────────────────────────────────────────────────────────────
# ۹. Calibrated Uncertainty
# ─────────────────────────────────────────────────────────────

def test_low_confidence_flags_human_review(rig, tmp_path):
    class LowConfBackend(MockBackend):
        def run(self, task):
            r = super().run(task)
            r.confidence = 0.35
            return r

    rig["gateway"].bind("mockprovider", LowConfBackend())
    mission = Mission("Create a sci-fi character", domain="gamedev")
    rig["orch"].run(mission)

    metas = [rig["store"].get_meta(a) for a in mission.artifact_ids]
    assert any(m["needs_human_review"] for m in metas)
    assert any(e["type"] == "review.requested" for e in rig["log"].read(mission.id))


def test_confidence_bounds():
    with pytest.raises(ValueError):
        Artifact(type="image", uri="", mission_id="m1", confidence=1.5)


# ─────────────────────────────────────────────────────────────
# ۱۰. DAG safety
# ─────────────────────────────────────────────────────────────

def test_cycle_detection():
    from orchestra_core.planner import ExecutionGraph, Step
    g = ExecutionGraph("bad", 1, [
        Step("a", "x", depends_on=["b"]),
        Step("b", "y", depends_on=["a"]),
    ])
    with pytest.raises(ValueError, match="cycle"):
        g.topological_order()
