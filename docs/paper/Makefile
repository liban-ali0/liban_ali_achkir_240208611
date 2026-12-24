# Builds the report PDF. Needs a TeX installation (see README.md); none is
# required for "make check" and "make overleaf".
#
#   make            main.pdf with latexmk (pdflatex + bibtex, as often as needed)
#   make manual     the same without latexmk
#   make check      static checks that need no TeX (python3 check.py)
#   make todos      list every placeholder that is still open
#   make overleaf   overleaf.zip: main.tex, refs.bib, figures/, shots/ for upload
#   make final ID=<studentID> NAME=<Full_Name>   copies main.pdf to <ID>_<Name>.pdf
#   make clean      removes the files TeX and "make overleaf" generated
#
# latexmk note: no latexmkrc is needed; "latexmk -pdf" runs pdflatex, bibtex
# and pdflatex again until the references are stable.

FIGS := deployment class-overview usecase sequence-payment sequence-emergency \
        pattern-singleton pattern-command pattern-adapter pattern-observer \
        pattern-template-method gui-mockup
EXPORT := ../../diagrams/export
GENERATED := main.aux main.bbl main.blg main.log main.out main.fls \
             main.fdb_latexmk main.synctex.gz main.lol overleaf.zip

.PHONY: all manual check todos overleaf final clean

all: check
	latexmk -pdf -interaction=nonstopmode -halt-on-error main.tex

manual: check
	pdflatex -interaction=nonstopmode -halt-on-error main.tex
	bibtex main
	pdflatex -interaction=nonstopmode -halt-on-error main.tex
	pdflatex -interaction=nonstopmode -halt-on-error main.tex

check:
	python3 check.py

todos:
	python3 check.py --todos

# Overleaf has no ../../diagrams: the figures are copied into figures/, which
# main.tex also searches (\graphicspath). figures/ is a generated copy and is
# git-ignored; delete it by hand if you do not want it.
overleaf: check
	mkdir -p figures
	for f in $(FIGS); do cp $(EXPORT)/$$f.png figures/; done
	rm -f overleaf.zip
	zip -q -r overleaf.zip main.tex refs.bib figures shots -x 'shots/README.txt'
	@echo "overleaf.zip: $$(du -h overleaf.zip | cut -f1)"

final:
	@test -n "$(ID)" -a -n "$(NAME)" || { echo "usage: make final ID=<studentID> NAME=<Full_Name>"; exit 2; }
	@if python3 check.py --todos | grep -q '^  [TS][0-9][0-9]'; then \
	   echo "WARNING: placeholders are still open (make todos)"; fi
	cp main.pdf "$(ID)_$(NAME).pdf"
	@echo "wrote $(ID)_$(NAME).pdf"

clean:
	rm -f $(GENERATED)
