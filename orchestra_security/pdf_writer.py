# -*- coding: utf-8 -*-
"""
orchestra_security/pdf_writer.py — minimal, dependency-free PDF text
report generator (v4).

Deliberately hand-rolled rather than pulling in reportlab/fpdf2/weasyprint:
this package's whole delivery model (see DEPLOYMENT.md) is "no new
packages installed on the production server," and every existing adapter
already follows a stdlib-first, nothing-assumed-installed philosophy
(port_scanner.py's pure-Python connect scan is the clearest precedent).
A PDF report is simple enough — left-aligned text, page breaks, one
built-in font — that hand-writing the small subset of the PDF spec this
needs avoids a new dependency entirely.

Known, documented limitation (through v11): PDF's built-in Helvetica
font (one of the 14 standard fonts every PDF reader supports without
embedding) only covers Latin-1 (WinAnsi) characters. Non-Latin-1 text
was replaced with `?` per character rather than corrupting the export.

(v12) Full Unicode text support: when a document contains ANY character
outside Latin-1, this module switches the WHOLE document (not just the
offending characters) to an embedded Unicode font — see
ttf_font.py's module docstring for the minimal TTF table reader this
relies on, and orchestra_security/fonts/DejaVuSans.ttf (bundled,
Bitstream Vera license — see fonts/LICENSE.txt — permits embedding) for
the actual font program. This is a real, spec-valid CIDFontType2
composite font embedding (Identity-H encoding, a ToUnicode CMap for
text extraction/search, per-glyph widths from the font's own hmtx
table), not a workaround. HONEST LIMITATION: this module does not
implement Arabic/Hebrew contextual shaping (selecting a letter's
correct isolated/initial/medial/final joined form, the way HarfBuzz
does) or the full Unicode Bidi Algorithm — that is a materially larger
undertaking than a dependency-free, hand-rolled PDF generator can
reasonably take on. Instead, each contiguous run of right-to-left-script
characters (Arabic, Persian/Farsi, and the Arabic Presentation Forms
blocks) is character-reversed so RTL text reads in the correct visual
order, but glyphs render in their ISOLATED forms rather than
cursively joined — Persian/Arabic text is fully legible but looks
visually different from a shaping-aware renderer's output (each letter
separate, as if hand-printed rather than in running script). A pure
Latin-1 document is entirely unaffected and still renders with the
original Helvetica-only, byte-for-byte-identical-to-pre-v12 path — the
embedded font is never loaded or used unless the content actually needs
it. See SECURITY_MODEL.md.

(v9) Optional branding theme: an `accent_rgb` (0..1 float triple) colors
the title/heading text and a thin bar across the top of the first page,
using the PDF content stream's plain `rg` (non-stroking fill color)
operator and a filled rectangle (`re f`) — no new PDF object types, no
image embedding, so this stays exactly as dependency-free as the rest of
this module. Fully backward compatible: SimplePDF() with no theme (or a
theme with no accent_rgb) renders byte-for-byte the same
all-black-text output as before v9.
"""

import os
import textwrap

from . import ttf_font

_PAGE_WIDTH = 612   # US Letter, points
_PAGE_HEIGHT = 792
_MARGIN = 50
_FONT_SIZE_BODY = 9
_FONT_SIZE_HEADING = 13
_FONT_SIZE_TITLE = 17
_LINE_HEIGHT = 12
_WRAP_CHARS = 95   # rough character budget for _FONT_SIZE_BODY at page width, monospace-ish estimate

_UNICODE_FONT_PATH = os.path.join(os.path.dirname(__file__), "fonts", "DejaVuSans.ttf")
_unicode_font_cache = {"attempted": False, "font": None}


def _get_unicode_font():
    """Lazily loads and caches the bundled Unicode font, same
    "detected, never assumed to have worked" posture as every optional
    adapter in this package (nmap/nuclei/zap) -- if the font file is
    ever missing or unparsable for any reason, this returns None and
    the caller falls back to the Helvetica-only path rather than
    crashing a report export."""
    if not _unicode_font_cache["attempted"]:
        _unicode_font_cache["attempted"] = True
        try:
            _unicode_font_cache["font"] = ttf_font.load(_UNICODE_FONT_PATH)
        except (OSError, ttf_font.UnsupportedFont):
            _unicode_font_cache["font"] = None
    return _unicode_font_cache["font"]


# Right-to-left Unicode script blocks this module knows to
# character-reverse (Hebrew, Arabic, Arabic Supplement, Arabic
# Presentation Forms A/B) -- see the module docstring's honest
# "no contextual shaping" caveat.
_RTL_RANGES = ((0x0590, 0x05FF), (0x0600, 0x06FF), (0x0750, 0x077F),
               (0x08A0, 0x08FF), (0xFB1D, 0xFDFF), (0xFE70, 0xFEFF))


def _is_rtl_char(ch):
    cp = ord(ch)
    return any(lo <= cp <= hi for lo, hi in _RTL_RANGES)


def _reorder_rtl_runs(text):
    """Character-reverses each contiguous run of RTL-script characters
    (treating embedded spaces within a run as part of it, so a
    multi-word Persian/Arabic phrase reverses as a whole rather than
    word-by-word) so the run reads in correct right-to-left visual
    order. Non-RTL characters (Latin text, digits, punctuation outside
    a run) are left exactly where they are -- this is a simple
    per-run reversal, not the full Unicode Bidi Algorithm; see the
    module docstring."""
    out = []
    i, n = 0, len(text)
    while i < n:
        if _is_rtl_char(text[i]):
            j = i
            while j < n and (_is_rtl_char(text[j]) or text[j] == " "):
                j += 1
            run = text[i:j].rstrip(" ")
            trailing_spaces = text[i:j][len(run):]
            # The reversed word(s) come first, then any trailing
            # space(s) stay AFTER them, in their original position
            # relative to whatever follows (e.g. "سلام Error" must keep
            # its separating space between the reversed word and
            # "Error", not have the space jump to the front).
            out.append(run[::-1] + trailing_spaces)
            i = j
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _needs_unicode(text):
    return any(ord(ch) > 255 for ch in text)


def _escape_pdf_text(s):
    """Encodes to Latin-1 (replacing anything outside it with '?', see
    module docstring) and escapes the three characters PDF string
    literals require backslash-escaped: backslash, and both parens.
    Only used on the Helvetica (non-Unicode) path."""
    s = s.encode("latin-1", errors="replace").decode("latin-1")
    return s.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")


def _hex_pdf_string(gids):
    """Encodes a list of glyph indices as a PDF hex string literal
    (`<hhhh...>`), the operand form Tj expects for a Type0/Identity-H
    font -- each glyph index is exactly 2 bytes, big-endian, matching
    Identity-H's own definition (the 2-byte input code IS the CID, and
    with /CIDToGIDMap /Identity the CID IS the glyph index)."""
    return "<" + "".join(f"{gid:04x}" for gid in gids) + ">"


class SimplePDF:
    """Accumulates (text, style) lines, paginating automatically, then
    builds valid minimal PDF bytes. style is one of 'title', 'heading',
    'body' (controls font size / vertical spacing only — always the
    same Helvetica base font, no bold variant to keep this to one font
    resource)."""

    def __init__(self, theme=None):
        self._lines = []  # list of (text, style, extra) -- extra is None except for style="bar"
        self.theme = theme or {}

    def _accent_rgb(self):
        rgb = self.theme.get("accent_rgb")
        if not rgb or len(rgb) != 3:
            return None
        try:
            return tuple(max(0.0, min(1.0, float(c))) for c in rgb)
        except (TypeError, ValueError):
            return None

    def title(self, text):
        self._lines.append((text, "title", None))

    def heading(self, text):
        self._lines.append((text, "heading", None))

    def body(self, text):
        if not text:
            self._lines.append(("", "body", None))
            return
        for wrapped in textwrap.wrap(text, _WRAP_CHARS) or [""]:
            self._lines.append((wrapped, "body", None))

    def blank(self):
        self._lines.append(("", "body", None))

    def bar(self, label, value, max_value, rgb=(0.23, 0.51, 0.85)):
        """(v14) A single horizontal bar-chart row: `label` renders as
        body text, followed by a filled rectangle whose width is
        proportional to `value / max_value` (clamped to [0, 1]) --
        real vector drawing via the same `re`/`f` fill-rectangle
        operators the v9 accent bar already uses, not an image or an
        external charting library. Call this several times in a row
        (once per category/severity) to build a simple bar chart;
        nothing about this method assumes a specific unit -- it's
        purely "this bar's width relative to that one" visualization."""
        ratio = 0.0 if not max_value else max(0.0, min(1.0, value / max_value))
        self._lines.append((f"{label}: {value}", "bar", {"ratio": ratio, "rgb": rgb}))

    def _paginate(self):
        usable_height = _PAGE_HEIGHT - 2 * _MARGIN
        pages = []
        current = []
        y_used = 0
        for text, style, extra in self._lines:
            line_h = {"title": _FONT_SIZE_TITLE + 6, "heading": _FONT_SIZE_HEADING + 6,
                      "body": _LINE_HEIGHT, "bar": _LINE_HEIGHT + 8}[style]
            if y_used + line_h > usable_height and current:
                pages.append(current)
                current = []
                y_used = 0
            current.append((text, style, extra))
            y_used += line_h
        if current:
            pages.append(current)
        return pages or [[]]

    def _page_content_stream(self, page_lines, page_index, unicode_font, used_glyphs):
        """`unicode_font` is None for the Helvetica-only path (exactly
        pre-v12 behavior, byte-for-byte); a ttf_font.TTFFont instance
        switches every Tj operand on this page to a hex-string
        Identity-H glyph sequence instead of an escaped literal string.
        `used_glyphs`, only touched in Unicode mode, accumulates
        {gid: codepoint} across every page so build() can construct one
        /W width array and one ToUnicode CMap covering the whole
        document rather than duplicating per page."""
        accent = self._accent_rgb()
        parts = []
        if accent and page_index == 0:
            # A thin colored bar across the top of the first page only —
            # drawn OUTSIDE the BT/ET text object, since `re`/`f` are
            # path construction/paint operators, not text operators.
            r, g, b = accent
            parts.append(f"{r:.3f} {g:.3f} {b:.3f} rg")
            parts.append(f"0 {_PAGE_HEIGHT - 10} {_PAGE_WIDTH} 10 re f")
        parts.append("BT")
        y = _PAGE_HEIGHT - _MARGIN
        accent_active = False
        bar_rects = []  # (y, ratio, rgb) queued up to draw AFTER "ET" -- see below
        _MAX_BAR_WIDTH = _PAGE_WIDTH - 2 * _MARGIN
        _BAR_HEIGHT = 6
        for text, style, extra in page_lines:
            if style == "bar":
                size, line_h = _FONT_SIZE_BODY, _LINE_HEIGHT + 8
            else:
                size = {"title": _FONT_SIZE_TITLE, "heading": _FONT_SIZE_HEADING, "body": _FONT_SIZE_BODY}[style]
                line_h = {"title": _FONT_SIZE_TITLE + 6, "heading": _FONT_SIZE_HEADING + 6,
                          "body": _LINE_HEIGHT}[style]
            y -= line_h
            if accent and style in ("title", "heading"):
                if not accent_active:
                    parts.append(f"{accent[0]:.3f} {accent[1]:.3f} {accent[2]:.3f} rg")
                    accent_active = True
            elif accent_active:
                parts.append("0 0 0 rg")
                accent_active = False

            if unicode_font is None:
                operand = f"({_escape_pdf_text(text)})"
                font_ref = "/F1"
            else:
                display_text = _reorder_rtl_runs(text)
                gids = []
                fallback_gid = unicode_font.char_to_gid(ord("?"))
                for ch in display_text:
                    gid = unicode_font.char_to_gid(ord(ch))
                    if gid is None:
                        gid = fallback_gid or 0
                        used_glyphs[gid] = ord("?")
                    else:
                        used_glyphs[gid] = ord(ch)
                    gids.append(gid)
                operand = _hex_pdf_string(gids)
                font_ref = "/F2"
            parts.append(f"{font_ref} {size} Tf 1 0 0 1 {_MARGIN} {y} Tm {operand} Tj")

            if style == "bar":
                # The bar rectangle itself is drawn a few points below
                # this row's text baseline -- queued here and emitted
                # AFTER "ET" below, since `re`/`f` (path construction/
                # paint) are not valid inside a BT/ET text object, same
                # constraint the v9 accent bar already works around.
                bar_rects.append((y - 4, extra["ratio"], extra["rgb"]))
        parts.append("ET")
        for bar_y, ratio, (r, g, b) in bar_rects:
            # A light-gray full-width track, then the proportional
            # colored fill on top -- two filled rects per bar row.
            parts.append("0.85 0.85 0.85 rg")
            parts.append(f"{_MARGIN} {bar_y} {_MAX_BAR_WIDTH} {_BAR_HEIGHT} re f")
            if ratio > 0:
                parts.append(f"{r:.3f} {g:.3f} {b:.3f} rg")
                parts.append(f"{_MARGIN} {bar_y} {_MAX_BAR_WIDTH * ratio:.2f} {_BAR_HEIGHT} re f")
        return "\n".join(parts).encode("latin-1")

    def _build_unicode_font_objects(self, unicode_font, used_glyphs, next_obj):
        """Constructs the Type0/CIDFontType2/FontDescriptor/FontFile2/
        ToUnicode object chain for the embedded font, covering only the
        glyphs actually used in this document (a sparse /W array and a
        sparse ToUnicode CMap, not the whole font's few thousand
        glyphs). Returns (objects_dict, type0_font_obj_num, next_obj)."""
        objects = {}
        type0_num, cidfont_num, descriptor_num, fontfile_num, tounicode_num = (
            next_obj, next_obj + 1, next_obj + 2, next_obj + 3, next_obj + 4)
        next_obj += 5

        sorted_gids = sorted(used_glyphs)
        w_parts = []
        for gid in sorted_gids:
            width = unicode_font.advance_width_1000(gid)
            w_parts.append(f"{gid} [{width}]")
        w_array = "[" + " ".join(w_parts) + "]" if w_parts else "[]"

        cmap_lines = [
            "/CIDInit /ProcSet findresource begin", "12 dict begin", "begincmap",
            "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def",
            "/CMapName /Adobe-Identity-UCS def", "/CMapType 2 def",
            "1 begincodespacerange", "<0000> <FFFF>", "endcodespacerange",
            f"{len(sorted_gids)} beginbfchar",
        ]
        for gid in sorted_gids:
            cp = used_glyphs[gid]
            cmap_lines.append(f"<{gid:04x}> <{cp:04x}>")
        cmap_lines += ["endbfchar", "endcmap", "CMapName currentdict /CMap defineresource pop",
                       "end", "end"]
        cmap_bytes = "\n".join(cmap_lines).encode("latin-1")

        font_bytes = unicode_font.raw_bytes
        objects[fontfile_num] = (
            f"<< /Length {len(font_bytes)} /Length1 {len(font_bytes)} >>\nstream\n".encode("latin-1")
            + font_bytes + b"\nendstream"
        )
        x_min, y_min, x_max, y_max = unicode_font.bbox_1000
        objects[descriptor_num] = (
            f"<< /Type /FontDescriptor /FontName /DejaVuSans /Flags 32 "
            f"/FontBBox [{x_min} {y_min} {x_max} {y_max}] /ItalicAngle 0 "
            f"/Ascent {unicode_font.ascent} /Descent {unicode_font.descent} "
            f"/CapHeight {unicode_font.ascent} /StemV 80 /FontFile2 {fontfile_num} 0 R >>"
        ).encode("latin-1")
        objects[cidfont_num] = (
            f"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /DejaVuSans "
            f"/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> "
            f"/FontDescriptor {descriptor_num} 0 R /CIDToGIDMap /Identity /DW 600 /W {w_array} >>"
        ).encode("latin-1")
        objects[tounicode_num] = (
            f"<< /Length {len(cmap_bytes)} >>\nstream\n".encode("latin-1") + cmap_bytes + b"\nendstream"
        )
        objects[type0_num] = (
            f"<< /Type /Font /Subtype /Type0 /BaseFont /DejaVuSans /Encoding /Identity-H "
            f"/DescendantFonts [{cidfont_num} 0 R] /ToUnicode {tounicode_num} 0 R >>"
        ).encode("latin-1")
        return objects, type0_num, next_obj

    def build(self):
        """Returns the complete PDF file as bytes. Automatically
        switches the whole document to the embedded Unicode font (v12)
        if ANY line contains a character outside Latin-1; otherwise
        uses the original Helvetica-only path unchanged since v4."""
        pages = self._paginate()
        n_pages = len(pages)

        needs_unicode = any(_needs_unicode(text) for text, _, _ in self._lines)
        unicode_font = _get_unicode_font() if needs_unicode else None
        used_glyphs = {}  # gid -> codepoint, accumulated across every page

        objects = {}  # obj_num -> bytes (object body, without "N 0 obj"/"endobj" wrapper)
        objects[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
        objects[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"

        # Reserve the Unicode font's object numbers UP FRONT (object 4
        # is always the first one), before any page/content object, so
        # every page's /F2 resource reference can be written correctly
        # regardless of how many pages this document ends up with --
        # generating pages first and only then discovering the font's
        # object numbers would make the page objects' font references
        # depend on page count, which is unnecessary complexity to
        # avoid entirely.
        type0_num = 4 if unicode_font is not None else None
        next_obj = 9 if unicode_font is not None else 4

        kids = []
        page_obj_nums = []
        content_obj_nums = []
        for page_lines in pages:
            page_obj_num = next_obj
            content_obj_num = next_obj + 1
            next_obj += 2
            page_obj_nums.append(page_obj_num)
            content_obj_nums.append(content_obj_num)
            kids.append(f"{page_obj_num} 0 R")

            stream_bytes = self._page_content_stream(
                page_lines, len(page_obj_nums) - 1, unicode_font, used_glyphs)
            objects[content_obj_num] = (
                f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("latin-1")
                + stream_bytes + b"\nendstream"
            )
            font_resources = "/F1 3 0 R"
            if unicode_font is not None:
                font_resources += f" /F2 {type0_num} 0 R"
            objects[page_obj_num] = (
                f"<< /Type /Page /Parent 2 0 R /Resources << /Font << {font_resources} >> >> "
                f"/MediaBox [0 0 {_PAGE_WIDTH} {_PAGE_HEIGHT}] /Contents {content_obj_num} 0 R >>"
            ).encode("latin-1")

        if unicode_font is not None:
            font_objects, _, _ = self._build_unicode_font_objects(unicode_font, used_glyphs, type0_num)
            objects.update(font_objects)

        objects[2] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {n_pages} >>".encode("latin-1")

        # Serialize in object-number order with an accurate xref table —
        # required for a spec-valid PDF (readers vary in how forgiving
        # they are of an inaccurate one, so build it correctly).
        buf = bytearray()
        buf += b"%PDF-1.4\n"
        offsets = {}
        for obj_num in sorted(objects):
            offsets[obj_num] = len(buf)
            buf += f"{obj_num} 0 obj\n".encode("latin-1")
            buf += objects[obj_num]
            buf += b"\nendobj\n"

        xref_offset = len(buf)
        max_obj = max(objects) + 1
        buf += f"xref\n0 {max_obj}\n".encode("latin-1")
        buf += b"0000000000 65535 f \n"
        for obj_num in range(1, max_obj):
            off = offsets.get(obj_num, 0)
            buf += f"{off:010d} 00000 n \n".encode("latin-1")
        buf += f"trailer\n<< /Size {max_obj} /Root 1 0 R >>\n".encode("latin-1")
        buf += f"startxref\n{xref_offset}\n%%EOF".encode("latin-1")
        return bytes(buf)
