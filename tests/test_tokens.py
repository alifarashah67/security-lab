"""
AI Orchestra — Continuation & Learned Token Caps
================================================
تشخیص بریدگی کافی نیست. سیستمی که می‌فهمد سند نصفه است ولی همان نصفه را
تحویل می‌دهد، فقط مؤدبانه شکست خورده.

و مهم‌تر: باید بین سقفی که می‌توانیم بازش کنیم و سقفی که نمی‌توانیم فرق
بگذارد. بالا بردن عددی که اصلاً اعمال نمی‌شود، همان اشتباهِ «قاعده‌ی
غیرقابل‌اجرا» است در لباس تنظیمات.
"""

from __future__ import annotations

import sys
from decimal import Decimal
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from orchestra_core import (  # noqa: E402
    ArtifactStore, Capability, CapabilityRegistry, CheckpointStore,
    ComputeResult, EventLog, Mission, MissionContext, MissionStore,
    Orchestrator, Planner, ProviderBinding, ProviderGateway, TextWorker,
    TokenBudget, stitch, truncation_check,
)
from orchestra_core.library import CAPABILITIES as LIB_CAPS  # noqa: E402
from orchestra_core.workers import split_incomplete_tail  # noqa: E402


CONTINUATION_MARKER = "length limit cut you off"

CUT_BODY = (
    "# Implementation Spec\n\n"
    + "The stamina drain rate is 4.5 units per second while sprinting. " * 24
    + "The recovery curve begins after a delay of"
)

FINISHED_TAIL = (
    "The recovery curve begins after a delay of 2.0 seconds and ramps to the "
    "full rate over 3.0 seconds. Definition of done: every value above is "
    "implemented and covered by a unit test."
)


def _res(text: str, tokens: int, **meta) -> ComputeResult:
    base = {"completion_tokens": tokens, "model": "test-1"}
    base.update(meta)
    return ComputeResult(content=text, cost=Decimal("0.001"), duration_ms=10,
                         confidence=0.9, meta=base)


class CutOnceBackend:
    """مدلی که بار اول به سقفِ ما می‌خورد و با ادامه‌دادن تمامش می‌کند."""

    kind = "llm"

    def __init__(self) -> None:
        self.calls = 0
        self.caps_seen: list[int] = []

    def run(self, task):
        self.calls += 1
        cap = int(task.payload.get("max_tokens") or 0)
        self.caps_seen.append(cap)
        if CONTINUATION_MARKER in str(task.payload.get("prompt", "")):
            return _res(FINISHED_TAIL, 60)
        return _res(CUT_BODY, cap or 1000)


class WalledBackend:
    """
    روتری که سقفِ خودش را دارد و سقفِ ما را نادیده می‌گیرد.

    هرچه بفرستیم، حوالی ۹۰۰ توکن می‌ایستد. بالا بردن اعداد library
    اینجا هیچ کاری نمی‌کند — و سیستم باید همین را بگوید.
    """

    kind = "llm"
    STOPS_AT = 900

    def __init__(self) -> None:
        self.calls = 0

    def run(self, task):
        self.calls += 1
        body = (f"## Part {self.calls}\n\n"
                + "Every parameter below is tuned for the mobile build. " * 40
                + "The next value to consider is the maximum concurrent")
        return _res(body, self.STOPS_AT)


class CleanBackend:
    kind = "llm"

    def __init__(self) -> None:
        self.calls = 0

    def run(self, task):
        self.calls += 1
        return _res("The spec is complete and every value is set.", 120)


def _ctx(tmp_path, backend, budget=None, capability="design.spec"):
    registry = CapabilityRegistry()
    registry.register(Capability(
        name=capability, output_type="doc",
        providers=[ProviderBinding("t", "test-1", Decimal("0.001"), 10, 0.99)],
    ))
    gateway = ProviderGateway(registry)
    gateway.bind("t", backend)
    return MissionContext(
        mission_id="m1", domain="gamedev", goal="Create a stamina mechanic",
        gateway=gateway, store=ArtifactStore(tmp_path / "artifacts"),
        log=EventLog(tmp_path / "events"), token_budget=budget,
    )


# ─────────────────────────────────────────────────────────────
# تشخیص: کدام سقف بسته بود؟
# ─────────────────────────────────────────────────────────────

def test_our_own_cap_is_identified():
    kind, why = truncation_check("the value should be set to 4.5 per", 1000, 1000)
    assert kind == "our_cap"
    assert "1000-token cap" in why


def test_a_ceiling_we_do_not_control_is_identified():
    text = "Every parameter is tuned. " * 40 + "the next value to consider is"
    kind, why = truncation_check(text, 900, 4000)
    assert kind == "foreign_cap", "ایستادن خیلی زودتر از سقف، سقفِ ما نیست"
    assert "outside this library" in why


def test_a_cap_that_never_reached_the_provider_is_not_blamed_on_us():
    text = "Every parameter is tuned. " * 40 + "the next value to consider is"
    kind, why = truncation_check(text, 900, 4000, cap_enforced=False)
    assert kind == "foreign_cap"
    assert "never reached the provider" in why


def test_complete_document_is_never_flagged():
    text = "Every parameter is tuned for the mobile build. " * 40 + "Done."
    assert truncation_check(text, 900, 4000)[0] == ""
    assert truncation_check(text, 3900, 4000)[0] == ""


def test_short_unfinished_answer_far_from_the_cap_is_left_alone():
    """خروجی کوتاه و بی‌نقطه، شاهد کافی برای ادعای بریدگی نیست."""
    assert truncation_check("A short unfinished thought", 40, 4000)[0] == ""


def test_unclosed_code_fence_counts_as_cut():
    text = "Here is the patch:\n\n```python\n" + "stamina_drain = 4.5\n" * 40
    assert truncation_check(text, 900, 4000)[0] == "foreign_cap"


def test_closed_code_fence_is_fine():
    text = ("Here is the patch:\n\n```python\n"
            + "stamina_drain = 4.5\n" * 40 + "```\n\nThat is the whole change.")
    assert truncation_check(text, 900, 4000)[0] == ""


# ─────────────────────────────────────────────────────────────
# دوختن
# ─────────────────────────────────────────────────────────────

def test_stitch_drops_text_the_model_repeated():
    head = "The rate is 4.5 per second. The recovery delay is two seconds."
    add = "The recovery delay is two seconds. Full rate resumes after three."
    out = stitch(head, add)
    assert out.count("The recovery delay is two seconds.") == 1
    assert out.endswith("Full rate resumes after three.")


def test_stitch_handles_an_empty_continuation():
    assert stitch("All done.", "") == "All done."


def test_incomplete_final_sentence_is_split_off():
    head, partial = split_incomplete_tail(
        "Rates are final. Values are locked. The recovery curve begins after")
    assert head.endswith("locked.")
    assert partial == "The recovery curve begins after"


def test_nothing_is_discarded_when_no_safe_boundary_exists():
    text = "| a | b |\n| 1 | 2 |\n| 3 | 4"
    head, partial = split_incomplete_tail(text)
    assert head == text and partial == "", "بدون مرز امن، چیزی دور ریخته نمی‌شود"


# ─────────────────────────────────────────────────────────────
# جبران: کاربر نباید جمله‌ی نصفه ببیند
# ─────────────────────────────────────────────────────────────

def test_a_cut_document_is_finished_not_delivered_broken(tmp_path):
    backend = CutOnceBackend()
    ctx = _ctx(tmp_path, backend)
    art = TextWorker(capability="design.spec", max_tokens=1000).execute([], ctx)

    body = ctx.store.read_text(art.id)
    assert backend.calls == 2, "بریدگی باید یک بار ادامه داده شود"
    assert body.rstrip().endswith("unit test."), "سند باید تمام شده باشد"
    assert body.count("The recovery curve begins after a delay of") == 1, \
        "جمله‌ی ناتمام نباید دو بار بیاید"
    assert truncation_check(body, 60, 1000)[0] == ""


def test_a_recovered_document_does_not_demand_human_review(tmp_path):
    ctx = _ctx(tmp_path, CutOnceBackend())
    art = TextWorker(capability="design.spec", max_tokens=1000).execute([], ctx)

    assert not art.needs_human_review, "سندِ کامل‌شده نیازی به بازبینی ندارد"
    assert 0.7 <= art.confidence < 0.9, "ولی دست‌کاری شده — اطمینان کامل نیست"
    assert art.meta["continuations"] == 1


def test_a_clean_answer_is_never_continued(tmp_path):
    backend = CleanBackend()
    ctx = _ctx(tmp_path, backend)
    art = TextWorker(capability="design.spec", max_tokens=4000).execute([], ctx)

    assert backend.calls == 1, "خروجی سالم نباید هزینه‌ی اضافه بدهد"
    assert art.confidence == 0.9
    assert art.meta["continuations"] == 0


def test_continuation_costs_are_added_to_the_artifact(tmp_path):
    ctx = _ctx(tmp_path, CutOnceBackend())
    art = TextWorker(capability="design.spec", max_tokens=1000).execute([], ctx)
    assert art.cost == Decimal("0.002"), "هزینه‌ی هر دو فراخوانی باید شمرده شود"


# ─────────────────────────────────────────────────────────────
# یادگیری: سقف خودش را بالا می‌برد
# ─────────────────────────────────────────────────────────────

def test_cap_rises_after_a_real_truncation(tmp_path):
    budget = TokenBudget(tmp_path / "tb.json")
    ctx = _ctx(tmp_path, CutOnceBackend(), budget)
    TextWorker(capability="design.spec", max_tokens=1000).execute([], ctx)

    assert budget.cap_for("design.spec", 1000) > 1000
    assert budget.report()[0]["raised"], "بالا بردن سقف باید ثبت شود"


def test_the_raised_cap_survives_a_restart(tmp_path):
    budget = TokenBudget(tmp_path / "tb.json")
    budget.observe("design.spec", 1000, 1000, "our_cap")
    raised = budget.cap_for("design.spec", 1000)

    assert TokenBudget(tmp_path / "tb.json").cap_for("design.spec", 1000) == raised


def test_a_higher_library_cap_always_wins(tmp_path):
    """اگر کسی دستی عدد کتابخانه را بالا برد، یادگیری قدیمی خنثی‌اش نکند."""
    budget = TokenBudget(tmp_path / "tb.json")
    budget.observe("design.spec", 1000, 1000, "our_cap")
    assert budget.cap_for("design.spec", 9000) == 9000


def test_the_raised_cap_is_actually_used_on_the_next_run(tmp_path):
    budget = TokenBudget(tmp_path / "tb.json")
    budget.observe("design.spec", 1000, 1000, "our_cap")
    learned = budget.cap_for("design.spec", 1000)

    backend = CutOnceBackend()
    ctx = _ctx(tmp_path, backend, budget)
    TextWorker(capability="design.spec", max_tokens=1000).execute([], ctx)
    assert backend.caps_seen[0] == learned, "سقف یادگرفته‌شده باید ارسال شود"


def test_raising_is_reversible(tmp_path):
    budget = TokenBudget(tmp_path / "tb.json")
    budget.observe("design.spec", 1000, 1000, "our_cap")
    assert budget.reset("design.spec")
    assert budget.cap_for("design.spec", 1000) == 1000


def test_the_cap_never_grows_without_limit(tmp_path):
    budget = TokenBudget(tmp_path / "tb.json")
    for _ in range(40):
        budget.observe("design.spec", budget.cap_for("design.spec", 1000),
                       99_999, "our_cap")
    from orchestra_core.tokens import HARD_CEILING
    assert budget.cap_for("design.spec", 1000) == HARD_CEILING


# ─────────────────────────────────────────────────────────────
# صداقت: سقفی که نمی‌توانیم بازش کنیم
# ─────────────────────────────────────────────────────────────

def test_an_external_ceiling_is_named_not_papered_over(tmp_path):
    budget = TokenBudget(tmp_path / "tb.json")
    ctx = _ctx(tmp_path, WalledBackend(), budget)
    TextWorker(capability="design.spec", max_tokens=4000).execute([], ctx)

    entry = budget.report()[0]
    assert entry["external_ceiling"] == WalledBackend.STOPS_AT
    assert entry["fixable_here"] is False
    assert not entry["raised"], "سقفی که اعمال نمی‌شود را بالا نمی‌بریم"
    assert "outside this library" in entry["verdict"]
    assert budget.unfixable(), "باید در فهرست «باید در کد درست شود» باشد"


def test_an_unfixable_ceiling_still_asks_for_review(tmp_path):
    ctx = _ctx(tmp_path, WalledBackend(), TokenBudget(tmp_path / "tb.json"))
    art = TextWorker(capability="design.spec", max_tokens=4000).execute([], ctx)

    assert art.needs_human_review, "اگر نتوانستیم تمامش کنیم، باید بگوییم"
    assert art.confidence <= 0.4


def test_continuation_gives_up_instead_of_looping(tmp_path):
    backend = WalledBackend()
    ctx = _ctx(tmp_path, backend, TokenBudget(tmp_path / "tb.json"))
    TextWorker(capability="design.spec", max_tokens=4000).execute([], ctx)

    from orchestra_core.workers import MAX_CONTINUATIONS
    assert backend.calls == MAX_CONTINUATIONS + 1


def test_one_stop_is_not_enough_to_accuse_the_router(tmp_path):
    budget = TokenBudget(tmp_path / "tb.json")
    budget.observe("design.spec", 4000, 900, "foreign_cap")
    assert budget.report()[0]["external_ceiling"] is None, \
        "یک نمونه شاهد نیست"


# ─────────────────────────────────────────────────────────────
# سیم‌کشی: Orchestrator باید بودجه را به Worker برساند
# ─────────────────────────────────────────────────────────────

def test_the_engine_hands_the_budget_to_every_worker(tmp_path):
    registry = CapabilityRegistry()
    for name, (out, _t) in LIB_CAPS.items():
        registry.register(Capability(
            name=name, output_type=out,
            providers=[ProviderBinding("t", "test-1", Decimal("0.001"), 10, 0.99)],
        ))
    gateway = ProviderGateway(registry)
    gateway.bind("t", CutOnceBackend())

    budget = TokenBudget(tmp_path / "tb.json")
    orch = Orchestrator(gateway, ArtifactStore(tmp_path / "a"),
                        EventLog(tmp_path / "e"), Planner(),
                        CheckpointStore(tmp_path / "cp"), token_budget=budget)
    for name, (out, _t) in LIB_CAPS.items():
        orch.register_worker(TextWorker(capability=name, out_type=out,
                                        max_tokens=1000))

    m = Mission("Create a stamina mechanic for a survival game", domain="gamedev")
    orch.run(m)
    MissionStore(tmp_path / "m").save(m)

    assert budget.report(), "بریدگی‌ها باید از داخل Mission هم ثبت شوند"
    events = orch.log.read(m.id)
    assert [e for e in events if e["type"] == "output.continued"], \
        "ادامه‌دادن باید در event log دیده شود"


# ─────────────────────────────────────────────────────────────
# سقف‌های کتابخانه
# ─────────────────────────────────────────────────────────────

def test_every_capability_has_headroom():
    """
    سقف یک حد است نه یک تخصیص — بابت توکنِ تولیدنشده پولی داده نمی‌شود.
    پس هیچ دلیلی برای سقف‌های تنگ وجود ندارد، مگر برای capabilityهایی که
    طراحی‌شان عمداً کوتاه است (JSON خالص یا یک خط verdict) — آنجا کوتاهی
    خودش سیگنالِ درستی است، نه یک سقفِ بی‌دلیل.
    """
    from orchestra_core.library import WORKERS
    intentionally_short = {"sim.model", "meta.validate_gate"}
    tight = {w.capability: w.max_tokens for w in WORKERS
             if w.max_tokens < 900 and w.capability not in intentionally_short}
    assert not tight, f"این سقف‌ها بی‌دلیل تنگ‌اند: {tight}"


def test_long_form_steps_have_room_for_a_full_document():
    from orchestra_core.library import WORKERS
    caps = {w.capability: w.max_tokens for w in WORKERS}
    for name in ("design.spec", "doc.character_sheet", "research.synthesis",
                 "test.plan", "bug.fix", "feature.acceptance"):
        assert caps[name] >= 3000, f"{name} برای یک سند کامل جا ندارد"
