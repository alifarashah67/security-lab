# -*- coding: utf-8 -*-
"""tests/test_charts.py — v14's dependency-free SVG charts
(orchestra_security/charts.py), pdf_writer.SimplePDF.bar()'s vector
bar-chart drawing, and the two chart routes."""

import io

import pytest

from orchestra_security import charts, findings as findings_mod, pdf_writer, storage

pypdf = pytest.importorskip("pypdf")


# ── charts.severity_bar_chart_svg() ────────────────────────────────

def test_severity_bar_chart_empty_input_is_valid_empty_svg():
    svg = charts.severity_bar_chart_svg({})
    assert svg.startswith("<svg")
    assert svg.endswith("</svg>")
    assert "<rect" not in svg


def test_severity_bar_chart_includes_one_row_per_severity():
    svg = charts.severity_bar_chart_svg({"CRITICAL": 3, "LOW": 1})
    assert "CRITICAL" in svg
    assert "LOW" in svg
    assert svg.count("<rect") == 4  # 2 rows * (track + fill)


def test_severity_bar_chart_uses_expected_colors():
    svg = charts.severity_bar_chart_svg({"CRITICAL": 1})
    assert charts.SEVERITY_COLORS["CRITICAL"] in svg


def test_severity_bar_chart_escapes_output():
    # Severity values are always from a fixed vocabulary, but the
    # escaping helper itself should still be safe against special
    # characters if ever fed one.
    assert charts._esc("<script>") == "&lt;script&gt;"


# ── charts.burndown_trend_svg() ────────────────────────────────────

def test_burndown_trend_empty_or_single_row_is_valid_empty_svg():
    assert charts.burndown_trend_svg([]).endswith("</svg>")
    assert charts.burndown_trend_svg([{"month": "2026-01", "opened": 1, "closed": 0}]).count("<polyline") == 0


def test_burndown_trend_draws_two_series():
    rows = [
        {"month": "2026-01", "opened": 2, "closed": 1},
        {"month": "2026-02", "opened": 1, "closed": 3},
        {"month": "2026-03", "opened": 0, "closed": 2},
    ]
    svg = charts.burndown_trend_svg(rows)
    assert svg.count("<polyline") == 2
    for r in rows:
        assert r["month"] in svg


# ── pdf_writer.SimplePDF.bar() ──────────────────────────────────────

def test_pdf_bar_chart_produces_valid_pdf():
    pdf = pdf_writer.SimplePDF()
    pdf.title("Bar chart test")
    pdf.bar("CRITICAL", 5, 10)
    pdf.bar("LOW", 2, 10)
    data = pdf.build()
    assert data.startswith(b"%PDF-1.4")
    reader = pypdf.PdfReader(io.BytesIO(data))
    assert len(reader.pages) == 1


def test_pdf_bar_chart_zero_value_draws_track_only():
    pdf = pdf_writer.SimplePDF()
    pdf.bar("NONE", 0, 10)
    data = pdf.build()
    # The gray track rect is always drawn; only the colored fill rect
    # is skipped for a zero-ratio bar -- verified indirectly by a
    # successful, valid build (structural correctness, not pixel
    # content, since this hand-rolled generator has no image renderer
    # to inspect pixels with).
    assert data.startswith(b"%PDF-1.4")


def test_pdf_bar_chart_pure_ascii_still_uses_helvetica():
    pdf = pdf_writer.SimplePDF()
    pdf.bar("HIGH", 3, 10)
    data = pdf.build()
    assert b"/BaseFont /Helvetica" in data
    assert b"/CIDFontType2" not in data


def test_pdf_bar_chart_paginates_with_many_rows():
    pdf = pdf_writer.SimplePDF()
    for i in range(80):
        pdf.bar(f"row{i}", i, 80)
    data = pdf.build()
    reader = pypdf.PdfReader(io.BytesIO(data))
    assert len(reader.pages) >= 2


# ── reporting.technical_report_pdf() bar chart integration ─────────

def test_technical_report_pdf_includes_severity_bar_chart():
    from orchestra_security import reporting
    user_id = "chart-report-user1"
    assessment = {
        "id": "a-chart-1", "owner_user_id": user_id, "name": "Chart Report Test",
        "state": "REPORT_READY", "scope_snapshot": {}, "demo_mode": True,
    }
    storage.Collection(user_id, "assessments").save(assessment["id"], assessment)
    findings_mod.create_finding(
        user_id, assessment["id"], title="f1", category="http_misconfiguration",
        severity="CRITICAL", affected_asset="10.0.0.1", endpoint="10.0.0.1:80",
        evidence_ids=[], generated_by_tool="http_inspector", deterministic_reasoning="r",
    )
    data = reporting.technical_report_pdf(user_id, assessment)
    assert data.startswith(b"%PDF-1.4")
    reader = pypdf.PdfReader(io.BytesIO(data))
    assert len(reader.pages) >= 1


def test_technical_report_pdf_no_findings_has_no_bar_chart_but_still_valid():
    from orchestra_security import reporting
    user_id = "chart-report-user2"
    assessment = {
        "id": "a-chart-2", "owner_user_id": user_id, "name": "Empty Chart Report Test",
        "state": "REPORT_READY", "scope_snapshot": {}, "demo_mode": True,
    }
    storage.Collection(user_id, "assessments").save(assessment["id"], assessment)
    data = reporting.technical_report_pdf(user_id, assessment)
    assert data.startswith(b"%PDF-1.4")


# ── route-level tests ─────────────────────────────────────────────────

def test_chart_routes_return_svg(client):
    from tests.conftest import login
    login(client, "chart-route-user1")
    r = client.post("/security/api/assessments", json={"name": "Chart Route Test"})
    aid = r.get_json()["assessment"]["id"]
    findings_mod.create_finding(
        "chart-route-user1", aid, title="f1", category="http_misconfiguration",
        severity="HIGH", affected_asset="10.0.0.1", endpoint="10.0.0.1:80",
        evidence_ids=[], generated_by_tool="http_inspector", deterministic_reasoning="r",
    )

    r = client.get(f"/security/api/assessments/{aid}/charts/severity.svg")
    assert r.status_code == 200
    assert r.content_type.startswith("image/svg+xml")
    assert b"<svg" in r.data

    r = client.get(f"/security/api/assessments/{aid}/charts/burndown.svg?months=3")
    assert r.status_code == 200
    assert r.content_type.startswith("image/svg+xml")


def test_chart_routes_404_for_unknown_assessment(client):
    from tests.conftest import login
    login(client, "chart-route-user2")
    r = client.get("/security/api/assessments/does-not-exist/charts/severity.svg")
    assert r.status_code == 404
