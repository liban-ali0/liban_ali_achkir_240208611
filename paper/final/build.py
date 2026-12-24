#!/usr/bin/env python3
"""Builds the IEEE-style paper (DOCX, then PDF through LibreOffice) from paper.md.

Usage: python3 build.py            (writes paper.docx and paper.pdf next to this file)
Author details come from author.json. Citations [@key] are numbered in order of
first appearance; the reference texts are in refs.py.
"""
import json, os, re, subprocess, sys
from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt
from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from refs import REFS  # noqa: E402

SERIF, MONO = "Times New Roman", "Liberation Mono"
COL_W, PAGE_W = 3.45, 7.1

src = open(os.path.join(HERE, "paper.md"), encoding="utf-8").read().split("\n")
author = json.load(open(os.path.join(HERE, "author.json"), encoding="utf-8"))

# ---------- citations ----------
order = []
for m in re.finditer(r"\[@([^\]]+)\]", "\n".join(src)):
    for k in re.split(r";\s*@?", m.group(1)):
        k = k.strip().lstrip("@")
        if k not in REFS:
            sys.exit("unknown citation key: " + k)
        if k not in order:
            order.append(k)


def cite(m):
    keys = [k.strip().lstrip("@") for k in re.split(r";\s*@?", m.group(1))]
    return ", ".join("[%d]" % (order.index(k) + 1) for k in keys)


doc = Document()
st = doc.styles["Normal"]
st.font.name = SERIF
st.font.size = Pt(10)
st.element.rPr.rFonts.set(qn("w:eastAsia"), SERIF)
st.paragraph_format.space_after = Pt(0)
st.paragraph_format.space_before = Pt(0)

sec = doc.sections[0]
sec.page_width, sec.page_height = Inches(8.5), Inches(11)
sec.top_margin, sec.bottom_margin = Inches(0.75), Inches(1.0)
sec.left_margin = sec.right_margin = Inches(0.67)


def set_cols(section, n):
    sp = section._sectPr
    for c in sp.findall(qn("w:cols")):
        sp.remove(c)
    cols = OxmlElement("w:cols")
    cols.set(qn("w:num"), str(n))
    cols.set(qn("w:space"), str(int(0.16 * 1440)))
    sp.append(cols)


state = {"cols": 1}


def want_cols(n):
    if state["cols"] != n:
        s = doc.add_section(WD_SECTION.CONTINUOUS)
        set_cols(s, n)
        state["cols"] = n


set_cols(sec, 1)


def runs(p, text, size=None, bold=False, italic=False):
    """Adds text with **bold**, *italic* and `code` markup to paragraph p."""
    text = re.sub(r"\[@([^\]]+)\]", cite, text)
    for part in re.split(r"(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`)", text):
        if not part:
            continue
        b, i, mono = bold, italic, False
        if part.startswith("**"):
            part, b = part[2:-2], True
        elif part.startswith("*"):
            part, i = part[1:-1], True
        elif part.startswith("`"):
            part, mono = part[1:-1], True
        r = p.add_run(part)
        r.bold, r.italic = b, i
        if size:
            r.font.size = Pt(size)
        if mono:
            r.font.name = MONO
            r._element.rPr.rFonts.set(qn("w:eastAsia"), MONO)
            r.font.size = Pt((size or 10) - 1.2)
    return p


def para(text, align=WD_ALIGN_PARAGRAPH.JUSTIFY, indent=True, size=None, after=0, before=0,
         left=0, hanging=0, italic=False, bold=False, keep=False):
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.alignment = align
    pf.space_after, pf.space_before = Pt(after), Pt(before)
    pf.line_spacing = 1.0
    if hanging:
        pf.left_indent = Inches(left + hanging)
        pf.first_line_indent = Inches(-hanging)
    else:
        pf.left_indent = Inches(left)
        if indent:
            pf.first_line_indent = Inches(0.14)
    pf.keep_with_next = keep
    runs(p, text, size=size, italic=italic, bold=bold)
    return p


def small_caps(run):
    sc = OxmlElement("w:smallCaps")
    run._element.get_or_add_rPr().append(sc)


def heading1(text):
    p = doc.add_paragraph()
    p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before, p.paragraph_format.space_after = Pt(9), Pt(4)
    p.paragraph_format.keep_with_next = True
    m = re.match(r"([IVX]+\.|APPENDIX [A-Z]\.)\s+(.*)", text)
    label, rest = (m.group(1), m.group(2)) if m else ("", text)
    r = p.add_run((label + " " if label else "") + rest.title().replace(" And ", " and ")
                  .replace(" Of ", " of ").replace(" The ", " the ").replace("It/Ot", "IT/OT")
                  .replace(" To ", " to ").replace(" A ", " a "))
    small_caps(r)


def heading2(text):
    p = doc.add_paragraph()
    p.paragraph_format.space_before, p.paragraph_format.space_after = Pt(6), Pt(3)
    p.paragraph_format.keep_with_next = True
    p.add_run(text).italic = True


def cell_borders(cell, **kw):
    tcPr = cell._element.get_or_add_tcPr()
    b = OxmlElement("w:tcBorders")
    for edge in ("top", "bottom", "left", "right"):
        e = OxmlElement("w:" + edge)
        if edge in kw:
            e.set(qn("w:val"), "single")
            e.set(qn("w:sz"), str(kw[edge]))
            e.set(qn("w:color"), "000000")
        else:
            e.set(qn("w:val"), "nil")
        b.append(e)
    tcPr.append(b)


def table(caption, wide, widths, rows):
    total = PAGE_W if wide else COL_W
    if wide:
        want_cols(1)
    m = re.match(r"(TABLE [IVXL]+)\.\s*(.*)", caption)
    p = doc.add_paragraph()
    p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before, p.paragraph_format.space_after = Pt(8), Pt(0)
    p.paragraph_format.keep_with_next = True
    p.add_run(m.group(1)).font.size = Pt(8)
    p = doc.add_paragraph()
    p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_after = Pt(3)
    p.paragraph_format.keep_with_next = True
    r = p.add_run(m.group(2).title().replace(" And ", " and ").replace(" Of ", " of ")
                  .replace(" The ", " the ").replace(" In ", " in ").replace(" By ", " by ")
                  .replace("Syn ", "SYN ").replace("Http", "HTTP").replace(" At ", " at ")
                  .replace(" Per ", " per ").replace(" S Runs", " s Runs").replace("0B1Ab00", "0b1ab00"))
    r.font.size = Pt(8)
    small_caps(r)
    t = doc.add_table(rows=len(rows), cols=len(rows[0]))
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    tblPr = t._element.tblPr
    lay = OxmlElement("w:tblLayout")
    lay.set(qn("w:type"), "fixed")
    tblPr.append(lay)
    s = float(sum(widths))
    tw = OxmlElement("w:tblW")
    tw.set(qn("w:w"), str(int(total * 1440)))
    tw.set(qn("w:type"), "dxa")
    for old in tblPr.findall(qn("w:tblW")):
        tblPr.remove(old)
    tblPr.append(tw)
    grid = t._element.find(qn("w:tblGrid"))
    for gi, gc in enumerate(grid.findall(qn("w:gridCol"))):
        gc.set(qn("w:w"), str(int(total * 1440 * widths[gi] / s)))
    for ri, row in enumerate(rows):
        for ci, text in enumerate(row):
            c = t.cell(ri, ci)
            c.width = Inches(total * widths[ci] / s)
            tcPr = c._element.get_or_add_tcPr()
            mar = OxmlElement("w:tcMar")
            for edge in ("left", "right"):
                e = OxmlElement("w:" + edge)
                e.set(qn("w:w"), "50")
                e.set(qn("w:type"), "dxa")
                mar.append(e)
            tcPr.append(mar)
            kw = {}
            if ri == 0:
                kw = {"top": 8, "bottom": 4}
            if ri == len(rows) - 1:
                kw["bottom"] = 8
            cell_borders(c, **kw)
            cp = c.paragraphs[0]
            cp.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
            cp.paragraph_format.space_before = cp.paragraph_format.space_after = Pt(1)
            runs(cp, text, size=7.5, bold=(ri == 0))
    sp = doc.add_paragraph()
    sp.paragraph_format.space_after = Pt(4)
    sp.add_run("").font.size = Pt(4)
    if wide:
        want_cols(2)


def figure(path, caption, wide):
    full = os.path.join(ROOT, path)
    w, h = Image.open(full).size
    width = PAGE_W if wide else COL_W
    cap = 4.6 if wide else 7.6
    if width * h / w > cap:
        width = cap * w / h
    if wide:
        want_cols(1)
    p = doc.add_paragraph()
    p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.keep_with_next = True
    p.add_run().add_picture(full, width=Inches(width))
    para(caption, align=WD_ALIGN_PARAGRAPH.CENTER if len(caption) < 95 else WD_ALIGN_PARAGRAPH.JUSTIFY,
         indent=False, size=8, after=8, before=3)
    if wide:
        want_cols(2)


# ---------- walk the source ----------
i, n = 0, len(src)
title = src[0][2:].strip()
p = doc.add_paragraph()
p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.paragraph_format.space_after = Pt(10)
p.add_run(title).font.size = Pt(22)
for key, size, it in (("name", 11, False), ("department", 10, True), ("university", 10, True),
                      ("city", 10, False), ("student_id", 10, False), ("email", 10, False),
                      ("course", 9, True)):
    if author.get(key):
        p = doc.add_paragraph()
        p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p.add_run(author[key])
        r.font.size, r.italic = Pt(size), it
doc.add_paragraph().paragraph_format.space_after = Pt(6)
want_cols(2)

i = 1
while i < n:
    line = src[i]
    if not line.strip():
        i += 1
    elif line.startswith("!abstract") or line.startswith("!keywords"):
        label = "Abstract" if "abstract" in line else "Index Terms"
        i += 1
        p = doc.add_paragraph()
        p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p.paragraph_format.first_line_indent = Inches(0.14)
        p.paragraph_format.space_after = Pt(4)
        r = p.add_run(label + "\u2014")
        r.bold = r.italic = True
        r.font.size = Pt(9)
        runs(p, src[i].strip(), size=9, bold=True)
        i += 1
    elif line.startswith("!references"):
        heading1("REFERENCES")
        for k_i, k in enumerate(order, 1):
            para("[%d]\t%s" % (k_i, REFS[k]), indent=False, size=8, left=0, hanging=0.27, after=1,
                 align=WD_ALIGN_PARAGRAPH.LEFT)
        i += 1
    elif line.startswith("!table:"):
        cap, kind, wd = [x.strip() for x in line[7:].split("|")]
        rows = []
        i += 1
        while i < n and src[i].startswith("|"):
            cells = [c.strip() for c in src[i].strip().strip("|").split("|")]
            if not re.match(r"^-+$", cells[0]):
                rows.append(cells)
            i += 1
        table(cap, kind == "wide", [float(x) for x in wd.split(",")], rows)
    elif line.startswith("!figopt:"):
        path, cap, kind = [x.strip() for x in line[8:].split("|")]
        if os.path.exists(os.path.join(ROOT, path)):
            figure(path, cap, kind == "wide")
        else:
            print("optional figure not present, left out:", path)
        i += 1
    elif line.startswith("!fig:"):
        path, cap, kind = [x.strip() for x in line[5:].split("|")]
        figure(path, cap, kind == "wide")
        i += 1
    elif line.startswith("```"):
        i += 1
        first = True
        while not src[i].startswith("```"):
            p = doc.add_paragraph()
            p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.space_before = Pt(5 if first else 0)
            r = p.add_run(src[i] if src[i] else " ")
            if first:
                r.font.size = Pt(8)
                p.paragraph_format.space_after = Pt(2)
            else:
                r.font.name = MONO
                r._element.rPr.rFonts.set(qn("w:eastAsia"), MONO)
                r.font.size = Pt(6.3)
            first = False
            i += 1
        doc.paragraphs[-1].paragraph_format.space_after = Pt(5)
        i += 1
    elif line.startswith("## "):
        heading1(line[3:].strip())
        i += 1
    elif line.startswith("### "):
        heading2(line[4:].strip())
        i += 1
    elif re.match(r"^(- |\d+\. )", line):
        m = re.match(r"^(- |\d+\. )(.*)", line)
        mark = "\u2022" if m.group(1) == "- " else m.group(1).strip()
        para(mark + "\t" + m.group(2), indent=False, left=0.1, hanging=0.2, after=1)
        i += 1
    else:
        para(line.strip())
        i += 1

out = os.path.join(HERE, "paper.docx")
doc.save(out)
subprocess.run(["soffice", "--headless", "--convert-to", "pdf", "--outdir", HERE, out],
               check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print("references cited:", len(order), "| not cited:", sorted(set(REFS) - set(order)))
