# Assignment deliverables tracker (CENG 501 brief)

Status as of 2026-12-24, commit 00bdd94. "Paper" = where it appears in the IEEE report.

**Open decision:** the build session wrote its own complete report, `docs/paper/main.tex` (other title and structure). Only one can be submitted.

| Deliverable (brief) | Status | Where | Owner |
|---|---|---|---|
| Threat profile, 1 to 2 paragraphs (Task 1.A) | Drafted | Section III-F | Paper session |
| UML class, use case, deployment, sequence diagrams | Done, exported to `diagrams/export/` (project renderer, not draw.io) | Figures; appendix | Build session; paper must reference them |
| Pseudocode | Done (`docs/report/pseudocode.md`); condensed as Listing 1 | Section V-D, appendix | Done |
| GUI mock-up (design) | Done (`diagrams/gui-mockup.drawio`, PNG) | Figure | Build session |
| Running dashboard screenshots | Pending (demo image must not be used) | Section VII | Student |
| Deploy DigiBank Alpha and observe risks (Task 1.B) | Static reading of `digibank.exe` done; program never run; cloud procedure written, not executed | Section VII-G, appendix | Student |
| Kali attacks incl. DDoS (Task 1.C) | Lab scripts and runbook written; unprivileged rehearsal only; no run | Section VII-F | Student |
| Packet Tracer topology (Task 1.D) | Build sheet written; model not built | Section VII-G | Student |
| Research abstract (Task 2.A) | Drafted (pre-results) | Abstract | Paper session |
| Funding proposal (Task 2.B) | Draft exists (`docs/report/11-proposal-tubitak1002.md`); eligibility: a master's student cannot lead a TÜBİTAK 1002-A project alone; not submitted | Separate document; screenshot | Student with instructor |
| IEEE paper (Task 2.C) | Sections I to VIII drafted; VII partial, VIII provisional, IX not written | - | Paper session |
| Java prototype | All services, tools and legacy watcher built; 45 suites, 469 tests pass at 00bdd94 | Section V | Build session |
| DoS test, before and after | Single-host HTTP flood measured (30 s windows); network-level runs pending | Section VII | Student |
| Wireshark traces and server logs of blocked exploits | 19 of 19 attack-client cases blocked (single host); captures pending | Section VII | Student |
| Static analysis with one patched flaw | Done: 182 findings before, 155 after, locale fix documented | Section VII-E | Build session |
| Two quantified trade-offs | Done on single-host data | Section VIII-A, B | Both |
| Screenshots of all Task 1 and 2 items | Pending (17 listed in `docs/report/README-report.md`) | Appendix | Student |
| Bonus: run DigiBank, export txt, e-mail via Observer | Code and tests done; program not run, no e-mail sent | Appendix | Student |
| Zip <= 5 MB, correct file names | `package.sh` exists; not run | - | Student |

# Consolidation plan (final IEEE paper, about 7,100 words)

The detailed drafts in `sections/` stay as the technical source of truth. For the final paper:

| Section | Draft words (raw Markdown, incl. tables and notes) | Target | What to cut or move |
|---|---|---|---|
| Abstract | 233 | 200 | Trim after results are in |
| I | 440 | 450 | - |
| II | 1,446 | 1,000 | Shorten D to G; keep the gap paragraph |
| III | 4,622 | 800 + tables | Keep NFRs, boundaries, adversaries in brief and a reduced threat table (one row per attack vector); move Table I, the full 22-row table, SR list and Table III to an appendix or the zip |
| IV | 3,842 | 1,000 | Keep overview, flow table, pattern table, workflow figure; move payment-state and audit-policy tables and profile details to the appendix |
| V | 3,000 | 900 | Keep Listing 1 and the status table; compress per-class detail |
| VI | 3,600 | 800 | Keep the profile table, workload, probe definition, attack table and threats to validity; move the address plan, case table and evidence list to the appendix |
| VII | 2,000 | 1,000 | Shorten Tables XVI and XVIII; partial until the testbed runs |
| VIII | 1,500 | 700 | Shorten C and E |
| IX | - | 250 | Written after the experiments |

## Update 2026-12-24, commit 33f14a6 (after checking with the build session)

- Build session confirms: code stable, no further `src` changes planned; it will not edit paper prose; the user has not told either session which paper is submitted.
- New evidence: `evidence/phase6/netns-results.md` (VM, root): isolation script 74/74 hardened; SYN flood 120 s, one run per profile; HTTP flood at network level failed (VM out of memory).
- Sections V-VIII updated to 0b1ab00/33f14a6: crypto hourly limit, audit torn tail, restart floor, static analysis 182 -> 156, Table XX (SYN flood), VII-G isolation, VIII-D rewritten.
- Not implemented, need the user's decision (reviewer-requested): per-stage timing CSV, TLS early-data refusal test, audit-to-checkpoint delay measurement, IN_DOUBT operator procedure.
- Still the student's: 24-run matrix (HTTP flood and combined at network level, 3 repetitions), baseline isolation run, Kali/Nmap/E1-E6 with Wireshark, Packet Tracer, cloud, legacy digibank.exe.

## Update 2026-12-24, commit 37d1631

- Relayed by the build session as the user's decisions: `paper/sections/` is the submission; no live Packet Tracer file (specification only, about 3% lost); proposal framed for 1002-A with the instructor as lead, draft screenshot only.
- Written: Section IX (draft 1), abstract (draft 2, measured values), Packet Tracer framing and layer 2-7 risk paragraph in VI-A, DMZ capture counts in VII-F.
- Open with the build session: how the WAN capture sample was made; telemetry probe counts; shot-02 is tshark output, not a Wireshark screenshot.
- Next: user's review of V-IX and abstract, then consolidation to about 7,100 words and assembly in IEEE format (needs LaTeX or Word), figures from `diagrams/export/` and `evidence/phase6/shots/`, appendices, proposal abstract and draft screenshot, author block (name, student ID, department, e-mail from the user).
- `notes/to-build-session.md` is superseded by direct messages.

- Proposal (2026-12-24, relayed): the instructor requires an actual upload. A master's student cannot lead 1002-A; the instructor is project lead and the student a scholarship holder (bursiyer). The paper states only what exists: a draft until the user submits. Telemetry in the namespace runs is monitor-reported only (not independent evidence).

## Update 2026-12-24: assembled paper

- `paper/final/paper.md` is the consolidated paper (about 7,270 words of prose, 10 body tables, 4 body figures, 28 references, 3 appendices). `python3 paper/final/build.py` writes `paper.docx` and `paper.pdf` (17 pages, 2.8 MB) with python-docx and LibreOffice; reference texts are in `refs.py`, author block in `author.json` (placeholders until the user gives name, ID, department, e-mail).
- The detailed drafts in `paper/sections/` stay the source of truth; change both when a figure changes.
- Fig. 4 (`evidence/phase4/dashboard-attack.png`) is rendered by `DashboardDemo` from a scripted feed, not from a run; the caption says so.
- Not in the paper: proposal abstract and draft screenshot (TÜBİTAK, later), Wireshark GUI screenshots, legacy program run.
- 2026-12-24, evidence 15ef6ee: network-level HTTP flood (one run per profile) written into paper/final/paper.md (abstract, VII-D Table IX, Table X, VIII-C, VIII-D, IX) and sections/07; PDF rebuilt (19 pages). Pending from the build session: legacy digibank.exe run under Wine in the VM. Not possible here: cloud deployment, proposal screenshot. Changes after a4fcefa are uncommitted.
