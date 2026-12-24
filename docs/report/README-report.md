# Report: what exists, what is still open, and who fills it

The final report is `docs/paper/main.tex` (IEEE conference format; compile instructions in
`docs/paper/README.md`). The markdown files in this directory are its sources, one per topic.
This file is the checklist of everything in the report that is still a placeholder.

**Rule.** A placeholder is filled only from the file or screenshot that the named step
produces. If a run fails or gives a result that contradicts the design, that result goes into
the report. No value, screenshot, submission or result may be invented or copied from an
expectation.

`cd docs/paper && make todos` prints the placeholders that are still in `main.tex`;
`make check` fails if this list and `main.tex` disagree.

## State of the sources

| File | Content | State |
|---|---|---|
| `00-outline.md` | Section map and grading coverage | done |
| `01-threat-model.md` | Threat profile, boundary and countermeasure table | done |
| `02-patterns.md` | The five patterns | done |
| `03-transaction-consistency.md` | Payment life cycle, reconciliation | done |
| `04-isolation.md` | Zones, sandbox, priority isolation | done; netns part unmeasured |
| `05-monitoring.md` | Metrics, dashboard, witness | done; screenshots open |
| `06-tradeoffs.md` | Two quantified trade-offs | done (dev profile) |
| `07-results-dev.md` | Dev-profile results | done |
| `08-static-analysis.md` | SpotBugs before and after, triage, documented fix | done; screenshot open |
| `09-network-verification.md` | Netns, Kali, Packet Tracer, cloud | method done; **every result table empty** |
| `10-abstract.md` | Research abstract | done; one sentence to update (T05) |
| `11-proposal-tubitak1002.md` | Funding proposal draft | draft done; not submitted |
| `12-legacy.md` | Legacy DigiBank bonus | code done; program never run, no mail sent |
| `13-limitations.md` | Limitations | done |
| `pseudocode.md` | Pseudocode, eight blocks | done |

## Placeholders in `main.tex`: values and text (`\todo`)

**Count: 51 placeholders** (34 `\todo` values, T01 to T27 and T29 to T35, and 17 screenshots,
S01 to S17).

"Runbook" is `network/kali-runbook.md`; "PT spec" is `network/packet-tracer-spec.md`.
Fill the matching table of `09-network-verification.md` first, then copy the medians into the
report.

### A. Student, no tools needed

| Id | Where in the report | What to write | Source |
|---|---|---|---|
| T01 | author block | Full name | student |
| T02 | author block | Department or programme | student |
| T03 | author block | E-mail address | student |
| T04 | title footnote | Student ID | student |
| T35 | Section IX-B | Whether `digibank.exe` is the whole "DigiBank Alpha hybrid-cloud package"; adjust the paragraph to the answer | ask the instructor or check OTU LMS |

### B. Student, root on the host and the Kali VM (netns profile)

| Id | Where | What to write | Step that produces it |
|---|---|---|---|
| T06 | VII-E, method | Kernel, nftables, iproute2, systemd, OpenJDK, Kali release, hping3, Nmap, Locust, sqlmap, Wireshark versions | Runbook 0 (step 1) and 0.1; `09` section 1 |
| T07 | VII-E, isolation | `verify-isolation.sh` passed / failed / skipped per check group, baseline and hardened, with date | Runbook 0, step 8; `evidence/phase6/verify-isolation-<profile>.txt`; `09` section 4 |
| T08 | VII-E, isolation | Nmap: open and filtered ports per zone, detected service, both profiles | Runbook 2.1; `09` section 4 |
| T09, T10 | Table VI | `normal`, baseline and hardened: fiat EV p95; legitimate refused; Emergency and telemetry availability; three runs and median | Runbook 1 and 2.0; `09` section 5 |
| T11, T12 | Table VI | `synflood`, baseline and hardened: same figures | Runbook 2.2 |
| T13, T14 | Table VI | `udpflood`, baseline and hardened | Runbook 2.3 |
| T15, T16 | Table VI | `httpflood`, baseline and hardened | Runbook 2.4 |
| T17, T18 | Table VI | `combined`, baseline and hardened | Runbook 2.5 |
| T19 | VII-E | Verdict on constraints 1 to 3 (and criterion 8), each with the median it rests on; "not met" if it was not met | after T07 to T18; `09` section 5, verdict table |
| T20 | VII-E | What the router did: SYN/s at WAN against DMZ, drop counters per rule, packets and drops per queuing band | Runbook 5; `<run>-counters-*.txt`, `<run>-tc.txt`; `09` section 6 |
| T21 | VII-E | E1 replay: observed answer, capture file, log line, audit index, first layer that blocked | Runbook 3, E1; `09` section 7 |
| T22 | VII-E | E2 forged or modified request and command | Runbook 3, E2 |
| T23 | VII-E | E3 privilege escalation | Runbook 3, E3 |
| T24 | VII-E | E4 SQL and command injection (including sqlmap) | Runbook 3, E4 |
| T25 | VII-E | E5 direct connection to OT ports from WAN and sandbox | Runbook 3, E5 |
| T26 | VII-E | E6 TLS 1.2 downgrade | Runbook 3, E6 |
| T05 | abstract | Replace the "pending" sentence with the netns medians (also in `10-abstract.md` and the proposal) | after T09 to T19 |

### C. Student, Packet Tracer

| Id | Where | What to write | Step |
|---|---|---|---|
| T27 | VII-E | Result of PDUs V1 to V21 (as expected or deviating), matches on the sandbox-to-OT deny, packets in the priority class, commands Packet Tracer rejected | PT spec 8 and 9; `09` section 9 |

### D. Student, cloud VM

| Id | Where | What to write | Step |
|---|---|---|---|
| T29 | IX-A | Provider, region, instance type, image, firewall rules | Runbook 8; `09` section 8 |
| T30 | IX-A | Ports reachable from outside, TLS versions, `verify-isolation.sh` on the VM, unsolicited connections and SSH attempts in 24 h | Runbook 8 |
| T31 | IX-A | One paragraph: risks observed and how the design answers them, written from T29 and T30 | after T30 |

### E. Static analysis

Nothing open in the text: the before and after runs are in `evidence/phase6/` and in Table VII
of the report (182 findings before, 156 after; the static-analysis placeholder of the first draft is filled). Only the
screenshot S12 remains.

### F. Legacy DigiBank bonus (student)

| Id | Where | What to write | Step |
|---|---|---|---|
| T32 | IX-B | Observations of the first real run: environment, exact file name, when the file is written, size after 1 to 3 records, encoding | `12-legacy.md` sections 4 and 8 |
| T33 | Appendix E | Times of file modification, sending and reception for two saves, and the delay | `12-legacy.md` sections 6 and 7 |

### G. Funding proposal (student, with the instructor)

**Eligibility constraint.** A TÜBİTAK 1002-A project leader must hold a doctorate (or be a
doctoral student past the qualification exam), so a master's student cannot submit alone. The
brief offers the instructor as advisor on some projects; the proposal can be drafted with the
instructor as project leader or advisor and the student as scholarship holder or researcher.
The student must confirm this with the instructor; nothing has been decided or submitted. The
brief also names COMCEC, which accepts proposals from public institutions through national
focal points, not from individuals (`11-proposal-tubitak1002.md` section 8).

| Id | Where | What to write | Step |
|---|---|---|---|
| T34 | Section X | State (draft or submitted), date, application number if any, and who the project leader is | `11-proposal-tubitak1002.md` section 7 |

## Placeholders in `main.tex`: screenshots (`\shot`)

Save each file under `docs/paper/shots/` with exactly this name; the placeholder then shows the
image. Keep the desktop clock visible. A copy of the same files under
`evidence/<phase>/screenshots/` is picked up by `package.sh` for the zip.

| Id | File | Content | Step |
|---|---|---|---|
| S01 | `s01-dashboard-load.png` | Dashboard of the running system under load | `./run.sh all`, then `LoadClient` (root `README.md`, quick start) |
| S02 | `s02-dashboard-idle.png` | Dashboard, idle | `./run.sh all` |
| S03 | `s03-dashboard-attack.png` | Dashboard during `AttackClient` or a flood, alerts visible | `AttackClient ... all`, or Runbook 2.2 / 2.4 |
| S14 | `s14-code-tests.png` | `./test.sh` summary and `AttackClient` output beside the source of `SecureCommandProcessor.process` | root `README.md` |
| S04 | `s04-verify-isolation.png` | `verify-isolation.sh` output, hardened | Runbook 0, step 8 |
| S05 | `s05-nmap.png` | Nmap from Kali | Runbook 2.1 |
| S06 | `s06-synflood-iograph.png` | Wireshark I/O graphs, SYN flood at WAN and at DMZ | Runbook 2.2 and 4 |
| S07 | `s07-exploit-capture.png` | Capture of one blocked exploit with the matching server log line | Runbook 3 |
| S08 | `s08-locust.png` | Locust summary with status codes | Runbook 2.4 |
| S09 | `s09-pt-topology.png` | Packet Tracer topology | PT spec 8 |
| S10 | `s10-pt-deny.png` | PDU V6 denied at the router, PDU information pane | PT spec 9 |
| S11 | `s11-cloud.png` | Provider firewall rules and Nmap from outside | Runbook 8 |
| S12 | `s12-spotbugs.png` | SpotBugs summaries before and after, `DM_CONVERT_CASE` entry | `evidence/phase6/spotbugs-after.html`; the before report is rebuilt by `scripts/spotbugs.sh` (see `08-static-analysis.md`) |
| S13 | `s13-proposal.png` | Proposal draft or submission in the application system, with date | `11-proposal-tubitak1002.md` section 7 |
| S15 | `s15-digibank-running.png` | Legacy program with saved users beside the watcher's output | `12-legacy.md` section 7 |
| S16 | `s16-txt-file.png` | `BANKA.TXT` and the time-stamped export with full time stamps | `12-legacy.md` section 7 |
| S17 | `s17-email.png` | Received e-mail with attachment and time | `12-legacy.md` section 7 |

`DashboardDemo --snapshot` produces an image with synthetic demonstration data. It may
illustrate the layout but must not be used for S01 to S03.

## Before submission

1. `make todos` in `docs/paper` prints nothing; no red text is left in the PDF.
2. Every number in the report still matches `evidence/` (the dev-profile runs are to be repeated
   at 120 s; if they are, update Table IV, the abstract and `07-results-dev.md` together).
3. `make final ID=<studentID> NAME=<Full_Name>` gives `studentID_fullName.pdf` (uploaded
   separately).
4. `./package.sh <studentID> "<Full Name>"` gives `studentID_fullName.zip` of at most 5 MB.
5. Diagrams: if exports from app.diagrams.net are expected, open each `diagrams/*.drawio`
   there and export it over the file in `diagrams/export/` (see `13-limitations.md` section 7).

## Known disagreements between these files, the code and the evidence

Resolved on main since the first draft: the baseline p99 in `07-results-dev.md` (now 20.0), the
lockout wording in `01-threat-model.md`, and the configuration keys nobody read (a test now
requires every key to be read). Still open:

- `07-results-dev.md` section 7.5 still lists the cold-start 502 of the first crypto payment as
  a residual limit; the sandbox link is now kept warm (`CryptoClient.keepWarm`), so the report
  and `13-limitations.md` no longer list it.
- `08-static-analysis.md` section 4 gives the suite as 43 suites and 457 tests after the fixes;
  the suite has grown since (47 suites, 503 tests, 0 failed on 2026-12-24). The report quotes the current run.
- `09-network-verification.md` says in its status line that no number in the file is a
  measurement; the unprivileged rehearsal results (39 of 39 network checks, 19 of 19 cases) are
  recorded only in `network/kali-runbook.md` section 9 and have no saved output file under
  `evidence/`.
- `01-threat-model.md` counts four trust boundaries (B1 to B4) between the five principals the
  brief names; the report follows it and adds the management plane.
