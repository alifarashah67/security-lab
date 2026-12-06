# -*- coding: utf-8 -*-
"""tests/test_english_coach_card.py — v32's discoverability card for
AI Orchestra Live English Coach on the main dashboard. The card is
static, informational markup only (no route, no JS, no link, no action
button), so what's testable is: the served `/security` page contains
it, it carries the install instructions, it sits in the static left
column (not inside `detailPane`, which JS re-renders on every view
switch), and it contains nothing clickable."""

import re


def _card_html(client):
    from tests.conftest import login
    login(client)
    r = client.get("/security")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    m = re.search(r'<div class="panel" id="englishCoachCard">(.*?)</ol>\s*</div>', html, re.DOTALL)
    assert m, "English Coach card missing from the served dashboard"
    return html, m.group(0)


def test_card_is_served_on_main_dashboard(client):
    _, card = _card_html(client)
    assert "AI Orchestra Live English Coach" in card
    assert "Chrome extension" in card
    assert "Google Meet" in card
    assert "not part of Security Lab" in card


def test_card_has_install_instructions(client):
    _, card = _card_html(client)
    assert "chrome://extensions" in card
    assert "Developer mode" in card
    assert "Load unpacked" in card
    assert "ai-orchestra-live-english-coach/chrome_extension" in card


def test_card_is_informational_only(client):
    _, card = _card_html(client)
    assert "<a " not in card
    assert "<button" not in card
    assert "href=" not in card
    assert "onclick" not in card


def test_card_is_in_static_left_column_not_detail_pane(client):
    html, _ = _card_html(client)
    assert html.index('id="englishCoachCard"') < html.index('id="detailPane"')
    assert html.index('id="wsAssetsBtn"') < html.index('id="englishCoachCard"')
