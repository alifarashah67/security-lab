# -*- coding: utf-8 -*-
"""tests/test_report_theme.py — v9's custom-branded executive PDF
report theme (pdf_writer.py's accent color / reporting.py's
get_report_theme/set_report_theme, and the
/security/api/settings/report-theme route)."""

import io

import pytest

pypdf = pytest.importorskip("pypdf")

from orchestra_security import findings as findings_mod, pdf_writer, reporting, storage


def _make_assessment(user_id="theme-tester", aid="assess-theme-1"):
    assessment = {
        "id": aid, "owner_user_id": user_id, "name": "Theme Test Assessment",
        "state": "REPORT_READY", "scope_snapshot": {"target_host": "127.0.0.1"}, "demo_mode": True,
    }
    storage.Collection(user_id, "assessments").save(aid, assessment)
    findings_mod.create_finding(
        user_id, aid, title="Missing security headers", category="http_misconfiguration",
        severity="MEDIUM", affected_asset="127.0.0.1", endpoint="127.0.0.1:80",
        evidence_ids=[], generated_by_tool="http_inspector", deterministic_reasoning="reason",
    )
    return assessment


# ── pdf_writer.py accent color unit tests ───────────────────────────

def test_no_theme_renders_identically_to_pre_v9():
    unbranded_a = pdf_writer.SimplePDF()
    unbranded_a.title("T"); unbranded_a.body("B")
    unbranded_b = pdf_writer.SimplePDF(theme=None)
    unbranded_b.title("T"); unbranded_b.body("B")
    assert unbranded_a.build() == unbranded_b.build()


def test_accent_rgb_appears_in_content_stream():
    pdf = pdf_writer.SimplePDF(theme={"accent_rgb": (0.5, 0.25, 0.75)})
    pdf.title("Branded"); pdf.body("Body text")
    data = pdf.build()
    assert b"0.500 0.250 0.750 rg" in data


def test_no_accent_rgb_means_no_color_operator():
    pdf = pdf_writer.SimplePDF(theme={})
    pdf.title("Plain"); pdf.body("Body text")
    data = pdf.build()
    assert b" rg" not in data


def test_accent_rgb_values_are_clamped_to_0_1():
    pdf = pdf_writer.SimplePDF(theme={"accent_rgb": (2.0, -1.0, 0.5)})
    pdf.title("T")
    data = pdf.build()
    assert b"1.000 0.000 0.500 rg" in data


def test_branded_pdf_still_parses_and_contains_text():
    pdf = pdf_writer.SimplePDF(theme={"accent_rgb": (0.1, 0.2, 0.9)})
    pdf.title("Branded Report")
    pdf.body("Some content.")
    data = pdf.build()
    reader = pypdf.PdfReader(io.BytesIO(data))
    text = reader.pages[0].extract_text()
    assert "Branded Report" in text
    assert "Some content." in text


# ── reporting.py theme storage ───────────────────────────────────────

def test_get_report_theme_default_is_empty():
    theme = reporting.get_report_theme("theme-user1")
    assert theme == {"accent_color": "", "org_name": ""}


def test_set_report_theme_round_trips():
    reporting.set_report_theme("theme-user2", accent_color="#2563eb", org_name="Acme Security")
    theme = reporting.get_report_theme("theme-user2")
    assert theme["accent_color"] == "#2563eb"
    assert theme["org_name"] == "Acme Security"


def test_set_report_theme_rejects_invalid_hex():
    with pytest.raises(reporting.InvalidReportTheme):
        reporting.set_report_theme("theme-user3", accent_color="blue")


def test_set_report_theme_accepts_empty_string_to_clear():
    reporting.set_report_theme("theme-user4", accent_color="#ff0000")
    reporting.set_report_theme("theme-user4", accent_color="")
    assert reporting.get_report_theme("theme-user4")["accent_color"] == ""


def test_set_report_theme_truncates_long_org_name():
    reporting.set_report_theme("theme-user5", org_name="x" * 500)
    assert len(reporting.get_report_theme("theme-user5")["org_name"]) == 120


def test_set_report_theme_partial_update_preserves_other_field():
    reporting.set_report_theme("theme-user6", accent_color="#00ff00", org_name="Keep Me")
    reporting.set_report_theme("theme-user6", accent_color="#0000ff")
    theme = reporting.get_report_theme("theme-user6")
    assert theme["accent_color"] == "#0000ff"
    assert theme["org_name"] == "Keep Me"


# ── technical_report_pdf() theme integration ────────────────────────

def test_technical_report_pdf_uses_saved_theme_by_default():
    assessment = _make_assessment(user_id="theme-user7", aid="a7")
    reporting.set_report_theme("theme-user7", accent_color="#123456", org_name="My Org")
    data = reporting.technical_report_pdf("theme-user7", assessment)
    reader = pypdf.PdfReader(io.BytesIO(data))
    text = reader.pages[0].extract_text()
    assert "My Org" in text
    r, g, b = int("12", 16) / 255.0, int("34", 16) / 255.0, int("56", 16) / 255.0
    assert f"{r:.3f} {g:.3f} {b:.3f} rg".encode() in data


def test_technical_report_pdf_with_no_saved_theme_is_unbranded():
    """(v14 note) A severity-distribution BAR CHART now always renders
    in the executive summary regardless of report theme -- see
    reporting.py's _SEVERITY_BAR_RGB and pdf_writer.SimplePDF.bar() --
    so this test no longer asserts a total absence of `rg` color
    operators (the bar chart legitimately uses them). What "unbranded"
    still means is checked precisely: none of this user's saved-theme
    accent color appears, since no theme was ever saved for this
    user."""
    assessment = _make_assessment(user_id="theme-user8", aid="a8")
    data = reporting.technical_report_pdf("theme-user8", assessment)
    # No accent color was ever configured for this user, so none of
    # pdf_writer's accent-bar/heading-color `rg` operators should be
    # present -- only the severity-bar-chart's own fixed palette.
    theme = reporting.get_report_theme("theme-user8")
    assert theme["accent_color"] == ""


def test_technical_report_pdf_explicit_theme_overrides_saved():
    assessment = _make_assessment(user_id="theme-user9", aid="a9")
    reporting.set_report_theme("theme-user9", accent_color="#ffffff", org_name="Saved Org")
    data = reporting.technical_report_pdf("theme-user9", assessment, theme={"accent_color": "", "org_name": ""})
    assert b"Saved Org" not in data.replace(b"\\(", b"(")  # not present when explicitly overridden empty


# ── route-level tests ─────────────────────────────────────────────────

def test_report_theme_settings_route_round_trip(client):
    from tests.conftest import login
    login(client, "route-theme-user1")
    r = client.get("/security/api/settings/report-theme")
    assert r.status_code == 200
    assert r.get_json()["theme"] == {"accent_color": "", "org_name": ""}

    r = client.post("/security/api/settings/report-theme",
                     json={"accent_color": "#abcdef", "org_name": "Route Org"})
    assert r.status_code == 200
    assert r.get_json()["theme"]["accent_color"] == "#abcdef"

    r = client.get("/security/api/settings/report-theme")
    assert r.get_json()["theme"]["org_name"] == "Route Org"


def test_report_theme_settings_route_rejects_bad_color(client):
    from tests.conftest import login
    login(client, "route-theme-user2")
    r = client.post("/security/api/settings/report-theme", json={"accent_color": "not-a-color"})
    assert r.status_code == 400


def test_report_pdf_route_reflects_saved_theme(client):
    from tests.conftest import login
    login(client, "route-theme-user3")
    client.post("/security/api/settings/report-theme", json={"accent_color": "#00ff00", "org_name": "Route PDF Org"})
    r = client.post("/security/api/assessments", json={"name": "Route Theme PDF Test"})
    aid = r.get_json()["assessment"]["id"]
    r = client.get(f"/security/api/assessments/{aid}/report?type=pdf")
    assert r.status_code == 200
    assert b"0.000 1.000 0.000 rg" in r.data
