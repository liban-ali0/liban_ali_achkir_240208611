# Final Report Outline (IEEE conference format)

Title (working): *A Compartmentalised IT/OT Bridge for Smart-City Payments: Design, Java Prototype
and Adversarial Evaluation of DigiBank / CityController*

The brief asks for one PDF in IEEE conference format (`studentID_fullName.pdf`) plus one zip of at
most 5 MB. Each section below is drafted as one markdown file under `docs/report/` and merged into
`paper/main.tex` in phase 7. The last column says which grading item the section is evidence for.

Grading items: **D.1** UML class/deployment diagrams, object interactions, pseudocode, mock-up GUI
(20%). **D.2** GUI with live security and performance metrics (20%). **D.3** secure Java
implementation with network/queue compartmentalisation, RBAC and signing (30%). **D.4** research
paper with Kali verification, Wireshark traces and Packet Tracer model (10%). **D.5** full
engineering report: cross-layer threat model, trade-offs, cloud/VM deployment, static analysis
(20%). **Bonus** legacy DigiBank export emailed through an Observer (10 points).

## Section map

| # | Report section | Content | Source file | Figures and evidence | Brief task | Grading item |
|---|---|---|---|---|---|---|
| - | Abstract and index terms | One paragraph: IT/OT threat vectors, defence method, measured results, research directions | `10-abstract.md` | none | 2.A | D.4, D.5 |
| I | Introduction | Problem statement, the four constraints (250 ms p95, 99.5% availability, zero-trust compartments, non-repudiation and replay resistance), contributions, what is and is not claimed | this outline, spec sections 1 and 2 | none | 1 | D.4, D.5 |
| II | Threat profile and attack surface | Two paragraphs over the trust boundaries with STRIDE/CIA and the seven Payer vectors; boundary, threat and countermeasure table | `01-threat-model.md` | `usecase.drawio` (misuse cases) | 1.A, Task 1 constraints | D.5 |
| III | Baseline risk observation | DigiBank Alpha / baseline profile deployed and probed from Kali before the defences: reconnaissance and flood results | `09-network-verification.md` (baseline part) | Nmap output, baseline run tables, screenshots | 1.B, 1.C | D.4, D.5 |
| IV | Architecture | Five processes in five zones, allowed-flow table, deployment profiles (dev, netns, cloud), OS-level sandboxing | `04-isolation.md` | `deployment.drawio` | 1.A, 1.D | D.1, D.3 |
| V | Design patterns and object interactions | Singleton, Command, Adapter, Observer, Template Method: role of each class and why the pattern serves the security goal | `02-patterns.md` | `class.drawio`, `sequence-payment.drawio` | 1.A | D.1 |
| VI | Security protocol | Command envelope, capability tokens, four-stage verification, anti-replay, receipts, audit chain and witness; pseudocode of the verification pipeline | `02-patterns.md` (pseudocode), spec sections 6 and 7 | pseudocode listing, sequence diagram | 1.A, 2 | D.1, D.3 |
| VII | Transaction consistency | Payment life cycle, reconciliation after lost responses, exactly-once actuation | `03-transaction-consistency.md` | `sequence-payment.drawio`, `ReconcileTest` output | 2 | D.3 |
| VIII | Implementation | Package structure, parameterised SQL, input sanitisation, RBAC, signing, priority queues and sockets, build without third-party libraries other than H2 | `04-isolation.md`, code | code screenshots, test output per phase | 2 (secure Java implementation) | D.3 |
| IX | Monitoring GUI | Dashboard layout and the metrics shown (p50/p95/p99, throughput, error rate, availability, intrusion alerts, audit status); mock-up versus the running GUI | `05-monitoring.md` | `gui-mockup.drawio`, dashboard screenshots idle, under load and under attack | 1.A, deliverable 2 | D.1 (mock-up), D.2 |
| X | Network model in Packet Tracer | VLANs, ACLs, firewall zones, QoS, wireless and WAN links; packet-level risks and countermeasures on layers 2 to 7 | `network/packet-tracer-spec.md`, `09-network-verification.md` | Packet Tracer screenshots of permitted and denied flows | 1.D | D.4 |
| XI | Design trade-offs | (1) HMAC-SHA256 versus Ed25519, ECDSA P-256 and RSA-2048 against the 250 ms budget; (2) token-bucket rate and burst versus legitimate requests dropped | `06-tradeoffs.md` | `sig-benchmark.csv`, limiter tuning table | Task 1 constraints | D.5 |
| XII | Evaluation: latency and availability | Method (section 8.1 of the design), dev-profile results, netns-profile results, baseline versus hardened, three runs and median per condition | `07-results-dev.md`, `09-network-verification.md` | run tables, dashboard screenshots during the flood | 2 (DoS stress test) | D.2, D.4 |
| XIII | Evaluation: trust-boundary exploitation | Forgery, replay, privilege escalation, SQL and command injection, crypto-to-OT attempt: capture, server log line and audit record for each | `09-network-verification.md` | Wireshark/tcpdump captures, `AttackClient` output, `verify-isolation.sh` output | 2 (Wireshark tracing) | D.4 |
| XIV | Static analysis and fuzzing | SpotBugs with FindSecBugs before and after, one finding with the patch, JSON codec fuzzing | `08-static-analysis.md` | SpotBugs reports, before and after code | 2 (static analysis) | D.5 |
| XV | Cloud / VM deployment | Single VM, only 8443 exposed; reachability shown, not flooded | `09-network-verification.md` (cloud part) | provider firewall and `curl` screenshots | 1.B | D.5 |
| XVI | Limitations | Keys in files; audit records after the last checkpoint; city and witness on one host; dev profile gives process isolation only; simulated actuators and payment rails | spec section 7 | none | - | D.5 |
| XVII | Research directions and funding proposal | Short TÜBİTAK 1002 proposal summary; screenshot of the draft or submission | `11-proposal-tubitak1002.md` | submission screenshot | 2.A, 2.B | D.4 |
| XVIII | Legacy DigiBank bonus | Legacy program run in an isolated VM, exported TXT, `LegacyFileWatcher` and `EmailObserver`, timestamps of file and email | `12-legacy.md` | screenshots of the program, the TXT file and the received email | Bonus | Bonus |
| XIX | Conclusion | Which constraints were met, with which evidence, and what remains open | - | none | - | D.4, D.5 |
| App. A | Pseudocode | Verification pipeline, replay guard, reconciliation, audit append | `02-patterns.md`, `03-transaction-consistency.md` | listings | 1.A | D.1 |
| App. B | Use case diagram | Actors, use cases and misuse cases | - | `usecase.drawio` | Important Notes | D.1 |

## Coverage check per grading item

| Grading item | Sections that carry it | Must be present before submission |
|---|---|---|
| D.1 (20%) | IV, V, VI, IX (mock-up), App. A, App. B | Class, use case, deployment and sequence diagrams exported; pseudocode; GUI mock-up |
| D.2 (20%) | IX, XII | Running dashboard with p95 latency, throughput and intrusion alerts; screenshots in three states |
| D.3 (30%) | IV, VI, VII, VIII | Source in the zip; tests green; code screenshots; isolation shown at process, queue and network level |
| D.4 (10%) | Abstract, I, III, X, XII, XIII, XVII, XIX | IEEE template; Kali runs; packet captures; Packet Tracer model and screenshots |
| D.5 (20%) | II, III, XI, XIV, XV, XVI | Threat model; two quantified trade-offs; cloud/VM deployment; static-analysis finding and fix |
| Bonus (10 points) | XVIII | Three time-stamped screenshots: running program, TXT file, received email |

## Rules for the text

- Only measured numbers are reported; each one names its profile (dev, netns or cloud) and run count.
- Criteria 1 to 3 and 8 of the design are claimed only from netns or cloud results.
- Every limitation in section XVI is stated in the paper, not only in this repository.
- Zip contents: source, configuration, scripts, diagrams (`.drawio` and PNG), pseudocode, selected
  screenshots and summary tables; no jars, class files, captures or databases.
