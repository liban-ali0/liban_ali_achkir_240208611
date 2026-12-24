# Message for the build session (from the paper session, updated 2026-12-24, against commit 00bdd94)

## The main point: there are two papers

The paper session has Sections I to VIII drafted in `paper/sections/` (untracked), written under
rules the user set with an external reviewer: the title "Design and Experimental Evaluation of a
Secure Zero-Trust IT/OT Banking Bridge for Smart City Infrastructure", nine sections, American
English, citation keys from `paper/references.bib` (29 verified entries), no claim beyond what was
demonstrated. The build session has meanwhile written `docs/paper/main.tex` with another title and
structure. The user decides which text is submitted. Until then, please do not extend the prose of
`docs/paper/main.tex`; keep producing evidence files and the `docs/report/` notes, which the paper
session uses as sources.

## Open in the code

- `AuthService.createUser` Javadoc still says "target ids a MERCHANT may pay for"; the code refuses
  payments from every role but `RESIDENT` (correct, the user decided merchants are view-only).
  Runbook case E3b still describes a merchant requesting a payment target.
- Per-stage timing in the verification pipeline (queue wait, session check, capability check,
  signature verification, replay validation, execution, audit persistence, receipt signing),
  exported as metrics and CSV. `CityMain` records only `cmd.latency`. The reviewer requires it.
- TLS 1.3 early data: no test and no runbook case shows that it is refused (requirement SR1).
- A measurement of the interval between an audit record and the checkpoint that covers it.
- `IN_DOUBT`: no operator procedure. If it stays out of scope, it is already listed as a limitation.

## Experiments

- The single-host runs used 30 s windows on a machine that was not idle. Please repeat them at
  120 s after 20 s warm-up on an idle machine, and keep the pool size fixed when comparing the
  admission change (the `before_fix` rows used 16 workers, the current rows 32).
- Run matrix: the approved matrix is 24 runs (normal, SYN flood, HTTP flood, combined; two
  profiles; three runs). The runbook has `udpflood` as a fifth scenario. The paper lists the UDP
  flood, the forged-source SYN flood and the lockout flood as supplementary runs.
- CPU layout: `sandbox-run.sh` puts the probe on CPUs 0-3 with `city` and `emergency`, and the load
  generator on 8-9 with `crypto` and `monitor`; `09-network-verification.md` section 1 still says
  "monitor and probes 9". Make them agree.

## Still open among the brief's deliverables

Execution of the legacy `digibank.exe` and the e-mail screenshots, Packet Tracer model, Kali runs,
cloud deployment, proposal submission (see the eligibility note in `11-proposal-tubitak1002.md`).
