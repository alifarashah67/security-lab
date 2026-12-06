# -*- coding: utf-8 -*-
"""
orchestra_security/charts.py — dependency-free SVG chart generation
(v14).

Pure string-building functions, no I/O, no external charting library
(no Chart.js/D3/matplotlib) -- matches this package's existing
"nothing new installed on the production server" delivery model (see
pdf_writer.py's own module docstring for the identical reasoning
applied to PDF generation). Output is a plain `<svg>...</svg>` string,
directly embeddable in the dashboard's HTML (or servable standalone
with an `image/svg+xml` content type -- see security_lab.py's chart
routes).

These are deliberately simple, readable charts (a horizontal bar chart
and a two-series line/point chart) -- not a general-purpose charting
engine. If a future version needs more chart types, a real charting
library becomes a more reasonable tradeoff than hand-rolling
increasingly complex SVG path math here.
"""

import html

# Matches reporting.py's _SEVERITY_BAR_RGB (kept in sync manually --
# one is a PDF content-stream RGB triple, this one is a CSS hex color).
SEVERITY_COLORS = {
    "CRITICAL": "#cc2626",
    "HIGH": "#e6730f",
    "MEDIUM": "#d9b312",
    "LOW": "#3380cc",
    "INFO": "#8c8c8c",
    "PROVISIONAL": "#7359a6",
}
_DEFAULT_COLOR = "#6b7280"

_SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "PROVISIONAL")


def _esc(s):
    return html.escape(str(s), quote=True)


def severity_bar_chart_svg(by_severity, width=420, height=None):
    """Horizontal bar chart, one row per severity present in
    `by_severity` (a {severity: count} dict), ordered CRITICAL first.
    Bar widths are relative to the largest count present, so the chart
    is always scaled to this assessment's own data. Returns an empty
    (but valid, zero-content) SVG if `by_severity` is empty rather than
    raising -- a fresh assessment with no findings yet is a normal,
    non-exceptional input."""
    rows = [(sev, by_severity[sev]) for sev in _SEVERITY_ORDER if by_severity.get(sev)]
    row_h = 28
    height = height or (max(1, len(rows)) * row_h + 20)
    if not rows:
        return f'<svg viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg"></svg>'

    max_count = max(count for _, count in rows)
    label_w = 90
    bar_area_w = width - label_w - 50
    parts = [f'<svg viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg" font-family="sans-serif" font-size="12">']
    y = 10
    for sev, count in rows:
        color = SEVERITY_COLORS.get(sev, _DEFAULT_COLOR)
        bar_w = 0 if not max_count else (count / max_count) * bar_area_w
        parts.append(f'<text x="0" y="{y + 14}" fill="#333">{_esc(sev)}</text>')
        parts.append(f'<rect x="{label_w}" y="{y}" width="{bar_area_w}" height="18" fill="#eee" />')
        parts.append(f'<rect x="{label_w}" y="{y}" width="{bar_w:.1f}" height="18" fill="{color}" />')
        parts.append(f'<text x="{label_w + bar_area_w + 8}" y="{y + 14}" fill="#333">{count}</text>')
        y += row_h
    parts.append("</svg>")
    return "\n".join(parts)


def burndown_trend_svg(rows, width=520, height=220):
    """A two-series (opened vs closed) line-and-point chart over
    `rows` (metrics.monthly_burndown()'s own output shape: a list of
    {"month","opened","closed"} dicts, oldest first). Returns an empty
    (but valid) SVG for zero/one-row input, since a meaningful trend
    line needs at least two points."""
    if len(rows) < 2:
        return f'<svg viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg"></svg>'

    margin = 40
    plot_w = width - 2 * margin
    plot_h = height - 2 * margin
    max_val = max([1] + [r["opened"] for r in rows] + [r["closed"] for r in rows])
    n = len(rows)
    step_x = plot_w / (n - 1)

    def _points(key):
        pts = []
        for i, r in enumerate(rows):
            x = margin + i * step_x
            y = margin + plot_h - (r[key] / max_val) * plot_h
            pts.append((x, y))
        return pts

    opened_pts = _points("opened")
    closed_pts = _points("closed")

    def _polyline(pts, color):
        path = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
        dots = "".join(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3" fill="{color}" />' for x, y in pts)
        return f'<polyline points="{path}" fill="none" stroke="{color}" stroke-width="2" />' + dots

    parts = [f'<svg viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg" font-family="sans-serif" font-size="10">']
    # Axis lines.
    parts.append(f'<line x1="{margin}" y1="{margin}" x2="{margin}" y2="{margin + plot_h}" stroke="#ccc" />')
    parts.append(f'<line x1="{margin}" y1="{margin + plot_h}" x2="{margin + plot_w}" y2="{margin + plot_h}" stroke="#ccc" />')
    # Month labels along the bottom.
    for i, r in enumerate(rows):
        x = margin + i * step_x
        parts.append(f'<text x="{x:.1f}" y="{height - 8}" fill="#666" text-anchor="middle">{_esc(r["month"])}</text>')
    parts.append(_polyline(opened_pts, "#cc2626"))
    parts.append(_polyline(closed_pts, "#2e9e44"))
    # Legend.
    parts.append(f'<rect x="{width - 130}" y="6" width="10" height="10" fill="#cc2626" />')
    parts.append(f'<text x="{width - 116}" y="15" fill="#333">opened</text>')
    parts.append(f'<rect x="{width - 60}" y="6" width="10" height="10" fill="#2e9e44" />')
    parts.append(f'<text x="{width - 46}" y="15" fill="#333">closed</text>')
    parts.append("</svg>")
    return "\n".join(parts)
