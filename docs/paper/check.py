#!/usr/bin/env python3
"""Static checks for main.tex that need no TeX installation.

    python3 check.py            checks, exit code 1 on any error
    python3 check.py --todos    also prints every placeholder (id and text)

Checks: ASCII only; balanced braces; matching \\begin/\\end; every \\ref and
\\cite has a target; every label is unique; every \\includegraphics file exists
in ../../diagrams/export or figures/; placeholder ids are unique; and every
placeholder id is listed in ../report/README-report.md (and the other way
round). It does not replace a compile: it cannot see overfull boxes, float
placement or package errors.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TEX = os.path.join(HERE, "main.tex")
BIB = os.path.join(HERE, "refs.bib")
CHECKLIST = os.path.join(HERE, "..", "report", "README-report.md")
FIGDIRS = [os.path.join(HERE, "..", "..", "diagrams", "export"), os.path.join(HERE, "figures")]

errors = []


def err(msg):
    errors.append(msg)


def strip_comments(text):
    out = []
    for line in text.split("\n"):
        m = re.search(r"(?<!\\)%", line)
        out.append(line[: m.start()] if m else line)
    return "\n".join(out)


def blank_listings(text):
    """Replaces the body of every lstlisting by blank lines (keeps line numbers)."""
    def repl(m):
        return m.group(1) + "\n" * m.group(2).count("\n") + m.group(3)
    return re.sub(r"(\\begin\{lstlisting\}(?:\[.*?\])?)(.*?)(\\end\{lstlisting\})", repl, text, flags=re.S)


raw = open(TEX, encoding="utf-8").read()
for n, line in enumerate(raw.split("\n"), 1):
    if any(ord(c) > 126 or (ord(c) < 32 and c != "\t") for c in line):
        err(f"main.tex:{n}: non-ASCII or control character")
bibraw = open(BIB, encoding="utf-8").read()
for n, line in enumerate(bibraw.split("\n"), 1):
    if any(ord(c) > 126 for c in line):
        err(f"refs.bib:{n}: non-ASCII character")

tex = blank_listings(strip_comments(raw))

# braces
depth = 0
i = 0
line = 1
while i < len(tex):
    c = tex[i]
    if c == "\n":
        line += 1
    if c == "\\" and i + 1 < len(tex):
        i += 2
        continue
    if c == "{":
        depth += 1
    elif c == "}":
        depth -= 1
        if depth < 0:
            err(f"main.tex:{line}: closing brace without an opening one")
            depth = 0
    i += 1
if depth != 0:
    err(f"main.tex: {depth} unclosed brace(s)")

# environments
stack = []
for m in re.finditer(r"\\(begin|end)\{([^}]+)\}", tex):
    ln = tex.count("\n", 0, m.start()) + 1
    if m.group(1) == "begin":
        stack.append((m.group(2), ln))
    elif not stack:
        err(f"main.tex:{ln}: \\end{{{m.group(2)}}} without \\begin")
    else:
        name, bl = stack.pop()
        if name != m.group(2):
            err(f"main.tex:{ln}: \\end{{{m.group(2)}}} closes \\begin{{{name}}} of line {bl}")
for name, bl in stack:
    err(f"main.tex:{bl}: \\begin{{{name}}} never closed")

# dollars (inline math) per paragraph
for para in re.split(r"\n\s*\n", tex):
    if len(re.findall(r"(?<!\\)\$", para)) % 2:
        err("main.tex: odd number of $ in the paragraph starting: " + para.strip()[:60])

# labels, refs (labels inside listing options count as well)
labels = re.findall(r"\\label\{([^}]+)\}", tex) + re.findall(r"label=\{([^}]+)\}", raw)
for lab in set(labels):
    if labels.count(lab) > 1:
        err(f"label defined twice: {lab}")
for ref in re.findall(r"\\ref\{([^}]+)\}", tex):
    if ref not in labels:
        err(f"\\ref to an undefined label: {ref}")
unused = [lab for lab in set(labels) if lab not in re.findall(r"\\ref\{([^}]+)\}", tex)]

# cites
bibkeys = re.findall(r"^@\w+\{([^,\s]+),", bibraw, flags=re.M)
for k in set(bibkeys):
    if bibkeys.count(k) > 1:
        err(f"refs.bib: key defined twice: {k}")
cited = set()
for group in re.findall(r"\\cite\{([^}]+)\}", tex):
    for k in group.split(","):
        k = k.strip()
        cited.add(k)
        if k not in bibkeys:
            err(f"\\cite of a key that is not in refs.bib: {k}")
uncited = [k for k in bibkeys if k not in cited]

# graphics
for g in re.findall(r"\\includegraphics(?:\[[^\]]*\])?\{([^}#]+)\}", tex):
    if not any(os.path.isfile(os.path.join(d, g)) for d in FIGDIRS):
        err(f"\\includegraphics file not found: {g}")

# placeholders
todos = []
for m in re.finditer(r"\\todo\{(T\d\d)\b[:]?\s*", tex):
    start = m.end()
    d, j = 1, start
    while j < len(tex) and d:
        if tex[j] == "\\":
            j += 2
            continue
        d += {"{": 1, "}": -1}.get(tex[j], 0)
        j += 1
    todos.append((m.group(1), " ".join(tex[start:j - 1].split())))
shots = [(m.group(1), m.group(2)) for m in re.finditer(r"\\shot(?:\[[^\]]*\])?\{(S\d\d)\}\{([^}]+)\}", tex)]
ids = [t[0] for t in todos] + [s[0] for s in shots]
for x in set(ids):
    if ids.count(x) > 1:
        err(f"placeholder id used twice: {x}")
bare = len(re.findall(r"\\todo\{(?!T\d\d|#)", tex))
if bare:
    err(f"{bare} \\todo without a Tnn id")
if os.path.isfile(CHECKLIST):
    listed = set(re.findall(r"\b([TS]\d\d)\b", open(CHECKLIST, encoding="utf-8").read()))
    for x in sorted(set(ids) - listed):
        err(f"placeholder {x} is not in docs/report/README-report.md")
    for x in sorted(listed - set(ids)):
        err(f"README-report.md lists {x}, which is not in main.tex")
else:
    err("docs/report/README-report.md is missing")

words = len(re.sub(r"\\[a-zA-Z]+|[{}\\$&~]", " ", tex).split())
print(f"main.tex: about {words} words incl. tables and captions; {len(labels)} labels; "
      f"{len(cited)} of {len(bibkeys)} references cited; {len(todos)} \\todo and {len(shots)} \\shot placeholders")
if unused:
    print("labels never referenced (not an error): " + ", ".join(sorted(unused)))
if uncited:
    print("bib entries never cited (not printed by BibTeX): " + ", ".join(uncited))
if "--todos" in sys.argv:
    for t in todos:
        print(f"  {t[0]}  {t[1]}")
    for s in shots:
        print(f"  {s[0]}  shots/{s[1]}")
for e in errors:
    print("ERROR " + e)
sys.exit(1 if errors else 0)
