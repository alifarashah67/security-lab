"""
AI Orchestra — «آیا مرحله واقعاً ورودی‌اش را گرفت؟»
==================================================
باگی که این فایل قفلش می‌کند، با ۱۶۵ تستِ قبلی گرفته نمی‌شد — چون
همه‌شان مکانیزم را می‌سنجیدند، نه نتیجه را.

هنگام rerun و resume، مرحله‌ای که از checkpoint برمی‌گشت وارد
`produced` نمی‌شد. پس مرحله‌ی بعدی `inputs=[]` می‌گرفت و «آنچه بالا
توصیف شده» می‌شد بلوکِ قواعد. در تولید واقعی، مرحله‌ی critique
**قواعد تزریق‌شده را نقد کرد**، نه پژوهش را.

`test_rerun_only_rebuilds_descendants` پاس می‌شد چون فقط idها را
می‌شمرد. تست درست این است: artifactِ بازساخته‌شده والد دارد یا نه.
"""

from __future__ import annotations

import sys
from decimal import Decimal
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from orchestra_core import (  # noqa: E402
    Artifact, ArtifactStore, Capability, CapabilityRegistry, CheckpointStore,
    ComputeResult, EventLog, EchoBackend, Mission,
    MissionContext, MissionState, Orchestrator, Planner, ProviderBinding,
    ProviderGateway, TextWorker,
)
from orchestra_core.library import CAPABILITIES as LIB_CAPS, WORKERS  # noqa: E402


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
    gateway.bind("echo", EchoBackend(cost=Decimal("0.001")))

    store = ArtifactStore(tmp_path / "artifacts")
    orch = Orchestrator(gateway, store, EventLog(tmp_path / "events"),
                        Planner(), CheckpointStore(tmp_path / "cp"))
    for name, (out, _t) in LIB_CAPS.items():
        orch.register_worker(TextWorker(capability=name, out_type=out))
    return {"orch": orch, "store": store, "gateway": gateway,
            "log": orch.log, "tmp": tmp_path}


# ─────────────────────────────────────────────────────────────
# زنجیره باید بعد از rebuild هم برقرار بماند
# ─────────────────────────────────────────────────────────────

def test_a_rebuilt_step_still_receives_its_input(rig):
    m = Mission("Create a stealth mechanic for a survival game", domain="gamedev")
    rig["orch"].run(m)

    # آخرین مرحله را دوباره بساز — بقیه از checkpoint برمی‌گردند
    last = m.artifact_ids[-1]
    rig["orch"].rerun_from(m, last)
    assert m.state is MissionState.DONE

    rebuilt = rig["store"].get_meta(m.artifact_ids[-1])
    assert rebuilt["parents"], \
        "مرحله‌ی بازساخته‌شده باید همچنان والد داشته باشد"


def test_the_rebuilt_prompt_contains_the_earlier_output(rig):
    """شاهد قطعی: متن مرحله‌ی قبل واقعاً داخل prompt رفته."""
    m = Mission("Create a stealth mechanic for a survival game", domain="gamedev")
    rig["orch"].run(m)
    rig["orch"].rerun_from(m, m.artifact_ids[-1])

    rebuilt = rig["store"].get_meta(m.artifact_ids[-1])
    assert "--- input (" in rebuilt["prompt"], \
        "بدون این، مرحله در خلأ اجرا شده"


def test_a_resumed_mission_does_not_lose_the_chain(rig):
    """نیمه‌کاره ماندن و ادامه‌دادن هم نباید زنجیره را ببرد."""
    m = Mission("Create a stealth mechanic for a survival game", domain="gamedev")

    boom = {"fire": True}

    class Flaky:
        capability = "analysis.risk"
        max_tokens = 1000
        requires_input = False
        def execute(self, inputs, ctx):
            if boom["fire"]:
                boom["fire"] = False
                raise RuntimeError("transient")
            return TextWorker(capability="analysis.risk").execute(inputs, ctx)

    rig["orch"].register_worker(Flaky())
    rig["orch"].run(m)
    assert m.state is MissionState.FAILED

    m.state = MissionState.PENDING
    rig["orch"].run(m)                      # resume از checkpoint
    assert m.state is MissionState.DONE

    final = rig["store"].get_meta(m.artifact_ids[-1])
    assert final["parents"], "مرحله‌ی نهایی بعد از resume باید والد داشته باشد"
    assert "--- input (" in final["prompt"]


def test_the_store_can_rebuild_an_artifact_object(rig):
    m = Mission("Create a stealth mechanic for a survival game", domain="gamedev")
    rig["orch"].run(m)

    aid = m.artifact_ids[0]
    got = rig["store"].get(aid)
    assert got is not None
    assert got.id == aid
    assert got.capability and got.provider
    assert got.cost == Decimal(str(rig["store"].get_meta(aid)["cost"]))


# ─────────────────────────────────────────────────────────────
# بدون ورودیِ مرحله‌ی قبل، goal خودش ماده‌ی نقد است
# ─────────────────────────────────────────────────────────────
# نسخه‌ی اول این گِیت («بدون ورودی یعنی خطا») هم مسیر واقعیِ باگ
# (زنجیره‌ی شکسته) را می‌گرفت و هم مرحله‌ی اولِ template هایی مثل
# «analysis» و «code_review» را — که عمداً depends_on ندارند و قرار
# است روی خودِ goal کار کنند. نتیجه: در تولید واقعی، «Analyze this
# design document» و «Analyze the code in auth middleware» با صفر
# artifact شکست خوردند. تفکیک درست این است: engine.py (که
# step.depends_on را می‌بیند) زنجیره‌ی شکسته را می‌گیرد؛ TextWorker
# فقط وقتی نه ورودی هست نه goal، شکست می‌خورد.

def _ctx(rig, knowledge=None, goal="Review the architecture"):
    return MissionContext(
        mission_id="m1", domain="research", goal=goal,
        gateway=rig["gateway"], store=rig["store"], log=rig["log"],
        knowledge=knowledge or [],
    )


def test_an_entry_step_reviews_the_goal_not_nothing(rig):
    """
    باگ واقعی تولید: «analysis» و «code_review» مرحله‌ی اولشان
    depends_on ندارد — قرار است goal را نقد کند، نه یک artifact قبلی.
    """
    worker = TextWorker(capability="analysis.critique",
                        template="Critique what is described above.")
    assert worker.requires_input is True
    art = worker.execute([], _ctx(rig, goal="The retry logic has no backoff."))
    assert art.id
    meta = rig["store"].get_meta(art.id)
    assert "--- input (goal) ---" in meta["prompt"]
    assert "The retry logic has no backoff." in meta["prompt"]


def test_a_step_with_neither_input_nor_goal_still_refuses(rig):
    """تنها حالتی که واقعاً چیزی برای نقد نیست: نه ورودی، نه goal."""
    worker = TextWorker(capability="analysis.critique",
                        template="Critique what is described above.")
    with pytest.raises(ValueError, match="nothing to review"):
        worker.execute([], _ctx(rig, goal="   "))


def test_a_step_that_works_from_the_goal_is_not_blocked(rig):
    worker = TextWorker(capability="text.write", template="{goal}")
    assert worker.requires_input is False
    art = worker.execute([], _ctx(rig))
    assert art.id


def test_every_library_step_that_says_above_demands_input():
    for w in WORKERS:
        expected = "{goal}" not in w.template
        assert w.requires_input is expected, \
            f"{w.capability}: template و requires_input نمی‌خوانند"


def test_the_real_critique_worker_demands_material():
    critique = next(w for w in WORKERS if w.capability == "analysis.critique")
    assert critique.requires_input is True


def test_entry_point_templates_never_leave_the_model_with_nothing():
    """
    ایستای دقیق‌تر از تست بالا: هر step ای که در کتابخانه واقعی
    depends_on ندارد ولی worker اش requires_input است، باید بتواند
    فقط از goal اجرا شود — یعنی build_prompt هرگز خالی نمی‌ماند.
    """
    from orchestra_core.library import TEMPLATES
    # build_prompt با inputs=[] هرگز به store/gateway/log دست نمی‌زند —
    # پس یک MissionContext سبک بدون rig کافی است.
    ctx = MissionContext(mission_id="m", domain="general", goal="x",
                         gateway=None, store=None, log=None)
    by_cap = {w.capability: w for w in WORKERS}
    checked = 0
    for t in TEMPLATES:
        for s in t.steps:
            if s.depends_on:
                continue
            w = by_cap.get(s.capability)
            if w is None or not w.requires_input:
                continue
            checked += 1
            assert w.build_prompt(ctx, []).strip(), \
                f"{t.name}/{s.id} ({s.capability}) has nothing to work from"
    assert checked >= 2, "این تست باید حداقل analysis.critique و code.review را ببیند"


# ─────────────────────────────────────────────────────────────
# زنجیره‌ی شکسته باید Mission را متوقف کند، نه worker را
# ─────────────────────────────────────────────────────────────

def test_a_missing_dependency_fails_the_mission_before_the_worker_runs(rig):
    """
    اصلِ باگ اصلی این فایل، حالا در لایه‌ی درست تست می‌شود: اگر یک
    step به مرحله‌ای وابسته است که هرگز در produced ننشست — اینجا چون
    آن مرحله optional بود و workerاش ثبت نشده — engine باید قبل از
    رسیدن به worker شکست بخورد، نه اینکه محتوای اشتباه (یا هیچ) را
    بی‌سروصدا به مرحله‌ی بعد بدهد.
    """
    from orchestra_core import ExecutionGraph
    from orchestra_core.planner import Step

    class StubPlanner:
        def plan(self, intent, mission_id=None):
            graph = ExecutionGraph(
                template_name="stub", template_version=1,
                steps=[
                    Step("first", "text.write"),
                    Step("upstream", "nobody.registered.this", optional=True),
                    Step("second", "design.spec", depends_on=["upstream"]),
                ],
            )
            return graph, "stub", []

        def record_outcome(self, *a, **kw):
            pass

    rig["orch"].planner = StubPlanner()
    m = Mission("test broken chain", domain="general")
    rig["orch"].run(m)

    assert m.state is MissionState.FAILED
    events = rig["log"].read(m.id)
    fail = [e for e in events if e["type"] == "worker.failed"]
    assert fail, "شکستِ زنجیره باید ثبت شود"
    assert "upstream" in fail[-1]["payload"]["error"]
    assert len(m.artifact_ids) == 1, "فقط مرحله‌ی سالم اول باید artifact ساخته باشد"


# ─────────────────────────────────────────────────────────────
# قواعد، محتوا نیستند
# ─────────────────────────────────────────────────────────────

def test_injected_rules_are_labelled_as_instructions(rig):
    """
    در تولید واقعی، مرحله‌ی critique سرتیتر زد:
        «# Critique of "Domain Rules from Previous Missions"»
    یعنی بلوک قواعد را به‌عنوان موضوعِ نقد گرفته بود.
    """
    worker = TextWorker(capability="design.spec", template="Use everything above.")
    prompt = worker.build_prompt(
        _ctx(rig, ["Always give exact numbers."]),
        [])
    assert "RULES TO FOLLOW" in prompt
    assert "not material to review" in prompt
    assert "Domain rules learned" not in prompt, \
        "عنوان قدیمی شبیه محتوا بود، نه دستور"


def test_rules_and_material_are_visibly_separate(rig):
    m = Mission("Create a stealth mechanic for a survival game", domain="gamedev")
    rig["orch"].run(m)
    upstream = rig["store"].get(m.artifact_ids[0])

    worker = TextWorker(capability="design.spec", template="Use everything above.")
    prompt = worker.build_prompt(_ctx(rig, ["Always give exact numbers."]),
                                 [upstream])
    assert prompt.index("=== END RULES ===") < prompt.index("--- input ("), \
        "قواعد باید قبل از محتوا و با مرز مشخص بیایند"
