# -*- coding: utf-8 -*-
"""
orchestra_security/ttf_font.py — minimal, dependency-free TrueType
font table reader (v12), just enough to embed a Unicode font into
pdf_writer.py's hand-rolled PDF generator as a CIDFontType2 composite
font.

This is NOT a general-purpose font library. It reads exactly the four
tables a PDF embedding needs (`cmap` for Unicode-codepoint-to-glyph-
index lookup, `hmtx`/`hhea` for glyph advance widths, `head` for
unitsPerEm/glyph-space scaling) and keeps the original file's raw bytes
untouched for embedding via `/FontFile2` — no subsetting, no table
rewriting, no glyph outline parsing. Same "hand-roll the small subset
of a spec actually needed, stay dependency-free" philosophy as
pdf_writer.py itself and xlsx_writer.py.

`cmap` support is limited to subtable formats 4 (the standard
Windows/BMP-only Unicode subtable every mainstream TTF ships) and 12
(segmented coverage, used for characters outside the Basic Multilingual
Plane, e.g. some emoji and rarer CJK extension blocks). A font whose
only cmap subtable uses some other, rarer format is treated as having
no usable cmap (raises UnsupportedFont) rather than guessing.
"""

import struct


class UnsupportedFont(ValueError):
    pass


class TTFFont:
    def __init__(self, raw_bytes):
        self.raw_bytes = raw_bytes
        self._tables = {}
        self._parse_table_directory()
        self.units_per_em = self._parse_head()
        self._cmap = self._parse_cmap()
        self._advance_widths = self._parse_hmtx()
        self.ascent, self.descent = self._parse_hhea()

    def _parse_table_directory(self):
        data = self.raw_bytes
        if len(data) < 12:
            raise UnsupportedFont("file too small to be a TTF")
        num_tables = struct.unpack(">H", data[4:6])[0]
        offset = 12
        for _ in range(num_tables):
            entry = data[offset:offset + 16]
            if len(entry) < 16:
                break
            tag = entry[0:4].decode("latin-1")
            table_offset, table_length = struct.unpack(">II", entry[8:16])
            self._tables[tag] = (table_offset, table_length)
            offset += 16

    def _table_bytes(self, tag):
        if tag not in self._tables:
            return None
        off, length = self._tables[tag]
        return self.raw_bytes[off:off + length]

    def _parse_head(self):
        head = self._table_bytes("head")
        if not head or len(head) < 54:
            raise UnsupportedFont("missing or truncated 'head' table")
        units_per_em = struct.unpack(">H", head[18:20])[0] or 1000
        x_min, y_min, x_max, y_max = struct.unpack(">4h", head[36:44])
        scale = 1000 / units_per_em
        self.bbox_1000 = (round(x_min * scale), round(y_min * scale),
                           round(x_max * scale), round(y_max * scale))
        return units_per_em

    def _parse_hhea(self):
        hhea = self._table_bytes("hhea")
        if not hhea or len(hhea) < 8:
            return 800, -200  # reasonable generic fallback, never crash
        ascender, descender = struct.unpack(">2h", hhea[4:8])
        scale = 1000 / self.units_per_em
        return round(ascender * scale), round(descender * scale)

    def _parse_cmap(self):
        """Returns {unicode_codepoint: glyph_index}, preferring a
        format-4 (BMP) subtable and layering a format-12 (full Unicode)
        subtable on top if present, so supplementary-plane characters
        resolve too when the font provides them."""
        cmap = self._table_bytes("cmap")
        if not cmap:
            raise UnsupportedFont("font has no 'cmap' table")
        num_subtables = struct.unpack(">H", cmap[2:4])[0]
        best_offset = None
        format12_offset = None
        for i in range(num_subtables):
            rec_off = 4 + i * 8
            platform_id, encoding_id, subtable_offset = struct.unpack(">HHI", cmap[rec_off:rec_off + 8])
            fmt = struct.unpack(">H", cmap[subtable_offset:subtable_offset + 2])[0]
            # (3,1) Windows/Unicode BMP and (0,3)/(0,4) Unicode platform
            # are the subtables that actually matter for text rendering.
            if fmt == 4 and (platform_id, encoding_id) in ((3, 1), (0, 3)):
                best_offset = subtable_offset
            elif fmt == 12 and (platform_id, encoding_id) in ((3, 10), (0, 4), (0, 6)):
                format12_offset = subtable_offset

        result = {}
        if best_offset is not None:
            result.update(self._parse_cmap_format4(cmap, best_offset))
        if format12_offset is not None:
            result.update(self._parse_cmap_format12(cmap, format12_offset))
        if not result:
            raise UnsupportedFont("no supported cmap subtable (format 4 or 12) found")
        return result

    @staticmethod
    def _parse_cmap_format4(cmap, offset):
        seg_count_x2 = struct.unpack(">H", cmap[offset + 6:offset + 8])[0]
        seg_count = seg_count_x2 // 2
        end_codes_off = offset + 14
        start_codes_off = end_codes_off + seg_count_x2 + 2  # +2 skips reservedPad
        id_delta_off = start_codes_off + seg_count_x2
        id_range_off = id_delta_off + seg_count_x2

        end_codes = struct.unpack(f">{seg_count}H", cmap[end_codes_off:end_codes_off + seg_count_x2])
        start_codes = struct.unpack(f">{seg_count}H", cmap[start_codes_off:start_codes_off + seg_count_x2])
        id_deltas = struct.unpack(f">{seg_count}h", cmap[id_delta_off:id_delta_off + seg_count_x2])
        id_range_offsets = struct.unpack(f">{seg_count}H", cmap[id_range_off:id_range_off + seg_count_x2])

        out = {}
        for seg in range(seg_count):
            start, end, delta, range_off = start_codes[seg], end_codes[seg], id_deltas[seg], id_range_offsets[seg]
            if start == 0xFFFF and end == 0xFFFF:
                continue
            for cp in range(start, end + 1):
                if range_off == 0:
                    gid = (cp + delta) & 0xFFFF
                else:
                    glyph_index_addr = id_range_off + seg * 2 + range_off + (cp - start) * 2
                    if glyph_index_addr + 2 > len(cmap):
                        continue
                    gid = struct.unpack(">H", cmap[glyph_index_addr:glyph_index_addr + 2])[0]
                    if gid != 0:
                        gid = (gid + delta) & 0xFFFF
                if gid:
                    out[cp] = gid
        return out

    @staticmethod
    def _parse_cmap_format12(cmap, offset):
        num_groups = struct.unpack(">I", cmap[offset + 12:offset + 16])[0]
        out = {}
        group_off = offset + 16
        for _ in range(num_groups):
            start_char, end_char, start_gid = struct.unpack(">III", cmap[group_off:group_off + 12])
            group_off += 12
            # Defensive cap: a corrupt or hostile group spanning an
            # absurd range must never turn this into an unbounded loop.
            span = min(end_char - start_char, 0xFFFF)
            for i in range(span + 1):
                out[start_char + i] = start_gid + i
        return out

    def _parse_hmtx(self):
        hhea = self._table_bytes("hhea")
        hmtx = self._table_bytes("hmtx")
        if not hhea or not hmtx or len(hhea) < 36:
            return {}
        num_h_metrics = struct.unpack(">H", hhea[34:36])[0]
        widths = {}
        last_width = 0
        for i in range(num_h_metrics):
            entry_off = i * 4
            if entry_off + 4 > len(hmtx):
                break
            advance = struct.unpack(">H", hmtx[entry_off:entry_off + 2])[0]
            widths[i] = advance
            last_width = advance
        return {"_by_gid": widths, "_default": last_width}

    def char_to_gid(self, codepoint):
        """Returns the glyph index for a Unicode codepoint, or None if
        this font has no glyph for it (caller decides the fallback --
        pdf_writer.py substitutes '?' the same way the Latin-1-only
        path always has)."""
        return self._cmap.get(codepoint)

    def advance_width_1000(self, gid):
        """Glyph advance width scaled to 1000 units/em, the fixed unit
        PDF's /W array always uses regardless of the font's own
        unitsPerEm (see the PDF 1.7 spec, 9.7.4.3)."""
        by_gid = self._advance_widths.get("_by_gid", {})
        raw = by_gid.get(gid, self._advance_widths.get("_default", self.units_per_em // 2))
        return round(raw * 1000 / self.units_per_em)


def load(path):
    with open(path, "rb") as fh:
        return TTFFont(fh.read())
