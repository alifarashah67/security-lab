"""
AI Orchestra — Phase 2 Tests
============================
provider adapters · feedback · telemetry · re-run · persistence · API
"""

from __future__ import annotations

import json
import sys
import threading
import time
import urllib.request
from decimal import Decimal
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from orchestra_core import (  # noqa: E402
    Artifact, ArtifactStore, Capability, CapabilityRegistry, CheckpointStore,
    ComputeTask, EchoBackend, EventLog, Feedback, FeedbackStore, Mission,
    MissionState, MissionStore, Orchestrator, Planner, ProviderBinding,
    ProviderGateway, Telemetry, TextWorker, cost_from_usage,
)
from orchestra_core.providers import OpenAICompatibleBackend, ProviderError  # noqa: E402


CAPS = [
    ("brief.concept_art", "doc"), ("spec.mesh", "doc"),
    ("brief.voice", "doc"), ("doc.character_sheet", "doc"),
    ("text.write", "doc"),
]


@pytest.fixture
def rig(tmp_path):
    registry = CapabilityRegistry()
    for name, out in CAPS:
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

    orch = Orchestrator(gateway, store, log, Planner(),
                        CheckpointStore(tmp_path / "cp"))
    for name, out in CAPS:
        orch.register_worker(TextWorker(capability=name, out_type=out))

    return {"orch": orch, "store": store, "log": log, "fb": fb,
            "missions": missions, "gateway": gateway, "registry": registry,
            "telemetry": Telemetry(log, store, fb)}


# ─────────────────────────────────────────────────────────────
# قیمت‌گذاری از usage واقعی
# ─────────────────────────────────────────────────────────────

def test_cost_from_real_usage():
    c = cost_from_usage("gpt-4o-mini", 1_000_000, 0)
    assert c == Decimal("0.15"), "هزینه باید از usage واقعی بیاید، نه تخمین کاراکتری"

    both = cost_from_usage("gpt-4o-mini", 1_000_000, 1_000_000)
    assert both == Decimal("0.75")


def test_unknown_model_uses_default_price():
    assert cost_from_usage("some-new-model", 1_000_000, 0) == Decimal("0.50")


def test_missing_api_key_is_explicit():
    b = OpenAICompatibleBackend(name="test", api_key_env="DEFINITELY_NOT_SET_XYZ")
    with pytest.raises(ProviderError, match="missing env"):
        b.run(ComputeTask(capability="text.write", payload={"prompt": "hi"},
                          model="gpt-4o-mini"))


# ─────────────────────────────────────────────────────────────
# Workers واقعی
# ─────────────────────────────────────────────────────────────

def test_worker_chains_previous_output_into_prompt(rig):
    mission = Mission("Create a sci-fi character", domain="gamedev")
    rig["orch"].run(mission)
    assert mission.state is MissionState.DONE

    sheet_meta = rig["store"].get_meta(mission.artifact_ids[-1])
    assert "--- input" in sheet_meta["prompt"], \
        "خروجی مراحل قبل باید وارد prompt مرحله‌ی بعد شود"


def test_domain_knowledge_enters_prompt(rig):
    from orchestra_core import MissionContext
    w = TextWorker(capability="text.write")
    ctx = MissionContext(
        mission_id="m", domain="gamedev", goal="write a spec",
        gateway=rig["gateway"], store=rig["store"], log=rig["log"],
        knowledge=["برای موبایل polygon زیر ۸۰k"],
    )
    prompt = w.build_prompt(ctx, [])
    assert "polygon" in prompt, "قواعد دامنه باید به prompt تزریق شوند"


# ─────────────────────────────────────────────────────────────
# Feedback
# ─────────────────────────────────────────────────────────────

def test_feedback_roundtrip(rig):
    rig["fb"].add(Feedback(mission_id="m1", rating=-1, correction="voice باید robotic‌تر باشد"))
    rig["fb"].add(Feedback(mission_id="m1", rating=1))

    all_fb = rig["fb"].for_mission("m1")
    assert len(all_fb) == 2
    assert len(rig["fb"].corrections()) == 1


def test_calibration_detects_overconfidence(rig):
    mission = Mission("Create a sci-fi character", domain="gamedev")
    rig["orch"].run(mission)

    # همه‌ی artifactها confidence بالا دارند ولی کاربر همه را رد می‌کند
    for aid in mission.artifact_ids:
        rig["fb"].add(Feedback(mission_id=mission.id, artifact_id=aid, rating=-1))
    rig["fb"].add(Feedback(mission_id=mission.id,
                           artifact_id=mission.artifact_ids[0], rating=-1))

    cal = rig["telemetry"].confidence_calibration()
    assert cal["available"]
    assert "overconfident" in cal["verdict"], \
        "اگر artifactهای پراطمینان مرتب رد شوند، سیستم باید بفهمد خوش‌بین است"


# ─────────────────────────────────────────────────────────────
# Telemetry
# ─────────────────────────────────────────────────────────────

def test_telemetry_aggregates_real_numbers(rig):
    rig["orch"].run(Mission("Create a sci-fi character", domain="gamedev"))
    s = rig["telemetry"].summary()

    assert s["artifacts"] == 4
    assert Decimal(s["total_cost"]) > 0
    assert "brief.concept_art" in s["by_capability"]
    assert s["by_capability"]["brief.concept_art"]["runs"] == 1
    assert s["by_provider"]["echo"]["runs"] == 4


def test_failure_hotspots_rank_by_frequency(rig, tmp_path):
    class Boom:
        capability = "spec.mesh"
        def execute(self, inputs, ctx):
            raise RuntimeError("boom")

    rig["orch"].register_worker(Boom())
    for _ in range(3):
        rig["orch"].run(Mission("Create a sci-fi character", domain="gamedev"))

    hot = rig["telemetry"].failure_hotspots()
    assert hot and hot[0][1] == 3


# ─────────────────────────────────────────────────────────────
# Re-run from node — دلیل وجود provenance
# ─────────────────────────────────────────────────────────────

def test_rerun_only_rebuilds_descendants(rig):
    mission = Mission("Create a sci-fi character", domain="gamedev")
    rig["orch"].run(mission)
    original = list(mission.artifact_ids)
    assert len(original) == 4

    # mesh را rebuild کن — sheet وابسته است، concept و voice نه
    mesh_id = original[1]
    expected_invalid = set(rig["store"].invalidation_set(mesh_id))

    rig["orch"].rerun_from(mission, mesh_id)

    assert mission.state is MissionState.DONE
    survivors = set(original) - expected_invalid
    assert survivors.issubset(set(mission.artifact_ids)), \
        "artifactهای مستقل نباید دوباره ساخته شوند"
    assert not (set(mission.artifact_ids) & expected_invalid), \
        "artifactهای باطل‌شده باید جایگزین شده باشند"


def test_rerun_with_new_goal_records_revision(rig):
    mission = Mission("Create a sci-fi character", domain="gamedev")
    rig["orch"].run(mission)
    root = mission.artifact_ids[0]

    rig["orch"].rerun_from(mission, root, new_goal="Create a fantasy character")

    assert mission.goal == "Create a fantasy character"
    assert len(mission.goal_revisions) == 1
    assert mission.goal_revisions[0].old_goal.startswith("Create a sci-fi")

    events = rig["log"].read(mission.id)
    assert any(e["type"] == "mission.rerun" for e in events)


# ─────────────────────────────────────────────────────────────
# Persistence
# ─────────────────────────────────────────────────────────────

def test_mission_survives_restart(rig):
    mission = Mission("Create a sci-fi character", domain="gamedev")
    mission.budget.limit = Decimal("3.50")
    rig["orch"].run(mission)
    rig["missions"].save(mission)

    reloaded = rig["missions"].get(mission.id)
    assert reloaded is not None
    assert reloaded.goal == mission.goal
    assert reloaded.state is MissionState.DONE
    assert reloaded.budget.limit == Decimal("3.50")
    assert reloaded.artifact_ids == mission.artifact_ids


def test_missions_filtered_by_domain(rig):
    for d in ("gamedev", "gamedev", "research"):
        rig["missions"].save(Mission(f"goal in {d}", domain=d))
    assert len(rig["missions"].by_domain("gamedev")) == 2


# ─────────────────────────────────────────────────────────────
# HTTP API
# ─────────────────────────────────────────────────────────────

@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setenv("ORCHESTRA_DATA", str(tmp_path))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)

    from http.server import ThreadingHTTPServer
    from orchestra_core import app as appmod

    appmod.RUNTIME = appmod.Runtime(tmp_path)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), appmod.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _get(base, path):
    with urllib.request.urlopen(base + path, timeout=10) as r:
        return json.loads(r.read())


def _post(base, path, body):
    req = urllib.request.Request(
        base + path, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def test_api_full_flow(server):
    assert _get(server, "/api/missions") == []

    created = _post(server, "/api/missions",
                    {"goal": "Create a sci-fi character",
                     "domain": "gamedev", "budget": "1.00"})
    mid = created["id"]

    for _ in range(60):
        view = _get(server, f"/api/missions/{mid}")
        if view["state"] in ("done", "failed") and not view["running"]:
            break
        time.sleep(0.1)

    assert view["state"] == "done"
    assert len(view["artifacts"]) == 4
    assert view["decisions"], "تصمیم‌ها باید در API دیده شوند"
    assert all(a["provider"] for a in view["artifacts"])

    aid = view["artifacts"][0]["id"]
    art = _get(server, f"/api/artifact?id={aid}")
    assert art["meta"]["capability"] == "brief.concept_art"
    assert len(art["descendants"]) >= 2

    _post(server, "/api/feedback",
          {"mission_id": mid, "artifact_id": aid, "rating": -1,
           "correction": "خیلی کلی است"})
    assert len(_get(server, f"/api/missions/{mid}")["feedback"]) == 1

    tel = _get(server, "/api/telemetry")
    assert tel["artifacts"] == 4


def test_api_rejects_empty_goal(server):
    import urllib.error
    with pytest.raises(urllib.error.HTTPError) as e:
        _post(server, "/api/missions", {"goal": "   "})
    assert e.value.code == 400


def test_api_abandon(server):
    mid = _post(server, "/api/missions",
                {"goal": "Build an MMO in a week", "start": False})["id"]
    _post(server, f"/api/missions/{mid}/abandon",
          {"verdict": "با منابع موجود شدنی نیست"})
    view = _get(server, f"/api/missions/{mid}")
    assert view["state"] == "abandoned"
    assert view["verdict"]


def test_api_exposes_only_configured_providers(server):
    p = _get(server, "/api/providers")
    assert p["backends"] == ["echo"], \
        "providerهای بدون کلید نباید نمایش داده شوند"
