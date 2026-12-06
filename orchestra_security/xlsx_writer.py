# -*- coding: utf-8 -*-
"""
orchestra_security/xlsx_writer.py — a small, dependency-free .xlsx
(Excel Open XML) generator (v8).

Same rationale as pdf_writer.py (v4): rather than adding openpyxl (or
similar) as a new dependency, this hand-rolls the minimal valid OOXML
structure a real xlsx file needs -- a zip archive containing
`[Content_Types].xml`, the package/workbook relationship files, and one
worksheet XML part. Cell TEXT values are written as inline strings
(`t="inlineStr"`) rather than via a separate shared-strings table --
that table exists in the OOXML spec purely as a size optimization for
files with many repeated strings, and skipping it keeps this generator
much simpler at the cost of a (for this tool's finding-count scale,
irrelevant) slightly larger file. Numbers are written as plain numeric
cells. No styling, no formulas, no multiple sheets -- one flat table
per file, which is exactly what a combined findings export needs.

Verified against a real spreadsheet library in
tests/test_xlsx_export.py (test-only dependency, same convention as
pdf_writer.py's pypdf-based tests -- NOT required by the running app).
"""

import io
import time
import xml.sax.saxutils as saxutils
import zipfile

_CONTENT_TYPES = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"""

_ROOT_RELS = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"""

_WORKBOOK_RELS = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"""


def _workbook_xml(sheet_name):
    safe_name = saxutils.escape(sheet_name)[:31]  # Excel's own 31-char sheet-name limit
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets><sheet name="{safe_name}" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    ).encode("utf-8")


def _col_letter(col_index):
    """0-based column index -> spreadsheet column letter(s) (A, B, ..., Z, AA, ...)."""
    letters = ""
    n = col_index + 1
    while n > 0:
        n, rem = divmod(n - 1, 26)
        letters = chr(65 + rem) + letters
    return letters


def _cell_xml(col_index, row_index, value):
    ref = f"{_col_letter(col_index)}{row_index}"
    if value is None:
        return f'<c r="{ref}"/>'
    if isinstance(value, bool):
        # bool before int/float check -- bool is an int subclass in Python
        text = "1" if value else "0"
        return f'<c r="{ref}" t="b"><v>{text}</v></c>'
    if isinstance(value, (int, float)):
        return f'<c r="{ref}"><v>{value}</v></c>'
    text = saxutils.escape(str(value))
    return f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">{text}</t></is></c>'


class SimpleXLSX:
    """Single-sheet writer. Usage:
        wb = SimpleXLSX("Findings")
        wb.write_row(["title", "severity"])   # header row
        wb.write_row(["SQLi", "CRITICAL"])
        data = wb.build()
    """

    def __init__(self, sheet_name="Sheet1"):
        self.sheet_name = sheet_name
        self._rows = []  # list of lists

    def write_row(self, values):
        self._rows.append(list(values))

    def build(self):
        row_xml_parts = []
        for row_index, row in enumerate(self._rows, start=1):
            cells = "".join(_cell_xml(col_index, row_index, value) for col_index, value in enumerate(row))
            row_xml_parts.append(f'<row r="{row_index}">{cells}</row>')
        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f"<sheetData>{''.join(row_xml_parts)}</sheetData>"
            "</worksheet>"
        ).encode("utf-8")

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("[Content_Types].xml", _CONTENT_TYPES)
            zf.writestr("_rels/.rels", _ROOT_RELS)
            zf.writestr("xl/workbook.xml", _workbook_xml(self.sheet_name))
            zf.writestr("xl/_rels/workbook.xml.rels", _WORKBOOK_RELS)
            zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
        return buf.getvalue()
