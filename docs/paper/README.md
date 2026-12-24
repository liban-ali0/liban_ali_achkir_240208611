# Report in IEEE conference format

`main.tex` is the full report of the term project (deliverables D.4 and D.5) in the IEEE
conference template (`IEEEtran`, conference mode), with `refs.bib`. Figures are the exported
diagrams in `../../diagrams/export/`; screenshots are read from `shots/`.

**State: written, statically checked, NOT compiled.** No TeX installation was available on the
machine where it was written. `check.py` verified balanced braces and environments, that every
`\ref` and `\cite` has a target, that every figure file exists and that the file is plain ASCII.
It cannot see package errors, overfull boxes or float placement, and the page count is unknown.
Expect to fix a few layout details on the first compile (a table slightly too wide, a float on
an unexpected page).

## Placeholders

Everything that has not been measured or done yet is red in the PDF:

- `\todo{Tnn: ...}`: a value, table cell or sentence. Replace the whole macro with the text.
- `\shot{Snn}{file}{...}`: a screenshot. Save the image as `shots/<file>` and the placeholder
  becomes the image; nothing in `main.tex` has to change.

`make todos` lists what is still open. `../report/README-report.md` says, for every id, who
fills it and which runbook step produces it. Do not fill a placeholder from an expectation.

## Compile locally (Arch / Manjaro)

```bash
sudo pacman -S --needed texlive-basic texlive-latex texlive-latexrecommended \
     texlive-fontsrecommended texlive-publishers texlive-binextra
cd docs/paper
make            # latexmk -pdf main.tex
# without latexmk:  make manual   (pdflatex, bibtex, pdflatex, pdflatex)
```

What each package is needed for: `texlive-publishers` has `IEEEtran.cls` and `IEEEtran.bst`;
`texlive-latexrecommended` has `cite`, `booktabs`, `xcolor` and `listings`;
`texlive-fontsrecommended` has the Times fonts the class uses; `texlive-binextra` has
`latexmk`. These are the package names of the split Arch `texlive` group; they were not
installed or tested here, so check with `pacman -Ss texlive` if one is not found, and confirm
the class with `kpsewhich IEEEtran.cls`.

## Compile on Overleaf

1. `cd docs/paper && make overleaf` writes `overleaf.zip` (needs only `zip` and `python3`).
   It contains `main.tex`, `refs.bib`, `figures/` (the eleven diagram PNGs) and `shots/`.
2. Overleaf: New Project, Upload Project, choose `overleaf.zip`.
3. Menu: Compiler `pdfLaTeX`, main document `main.tex`. Recompile.
4. Add screenshots by uploading them into the `shots` folder with the names the red boxes show.

Without `make`: upload `main.tex` and `refs.bib`, create a folder `figures` and upload these
files from `diagrams/export/` into it: `deployment.png`, `class-overview.png`, `usecase.png`,
`sequence-payment.png`, `sequence-emergency.png`, `pattern-singleton.png`,
`pattern-command.png`, `pattern-adapter.png`, `pattern-observer.png`,
`pattern-template-method.png`, `gui-mockup.png`; and create a folder `shots`.

## Final file

The brief asks for `studentID_fullName.pdf`, uploaded separately from the zip:

```bash
make final ID=<studentID> NAME=<Full_Name>     # copies main.pdf, warns if placeholders remain
```

The brief also says to keep the report small. The main body is written for about eight
two-column pages (an estimate from the word count, not a measured page count), with the
required diagrams and screenshots in the appendices. If it is too long after the first
compile, the candidates to shorten are the two paragraphs on changes that came out of the
measurements (Section VII-C) and the implementation detail of Section VI, both of which are
also in `../report/`.

## Files

| File | Purpose |
|---|---|
| `main.tex` | the report |
| `refs.bib` | 27 references; the header says how each was verified |
| `check.py` | static checks without TeX; `--todos` lists the placeholders |
| `Makefile` | `make`, `make manual`, `make check`, `make todos`, `make overleaf`, `make final` |
| `shots/` | screenshots (empty until the student takes them) |
