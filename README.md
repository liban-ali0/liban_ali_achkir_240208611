# DigiBank / SmartCity IT-OT Bridge

Term project for CENG 501 Advanced Computer Networks (OSTIM Technical University): a Java
prototype of a secure bridge between a public payment platform (DigiBank, IT) and a city
controller (CityController, OT). A settled EV-charging or transit fee makes the bank send a
signed command that unlocks a charger or a gate; emergency services use a separate priority
channel. The prototype is built to show four properties: actuation within 250 ms at p95,
99.5 % availability of Emergency Override and grid telemetry while the public portal is
flooded, zero-trust compartments, and authenticated, replay-resistant, audited commands.

**What has been measured and what has not.** The numbers in this repository come from the
*dev profile*: all processes on one host over loopback. The network-level evidence (namespace
test bed, Kali floods, Wireshark captures, Packet Tracer, cloud VM) has not been produced yet;
it needs the steps listed under "Steps only the student can do".

## The five processes and zones

| Process | Zone | Dev address | Listens on | Purpose |
|---|---|---|---|---|
| `banking` | DMZ / IT | 127.0.10.1 | 8443 HTTPS (public) | Resident login and payments, H2 database, issues actuation commands |
| `crypto` | Sandbox | 127.0.30.1 | 9100 TLS | Adapter around the untrusted cryptocurrency provider; holds no command key |
| `city` | OT | 127.0.40.1 | 9443 mTLS (normal), 9444 mTLS (priority) | CityController, SecurityGateway, actuators, telemetry, audit log |
| `emergency` | Safety | 127.0.20.1 | 9543 mTLS | Authenticates officers, issues Emergency Override |
| `monitor` | Management | 127.0.50.1 | 9700 UDP (metrics), 9701 mTLS (checkpoints) | Metrics collector, audit witness, Swing dashboard |

Design patterns (package `tr.smartcity.*` under `src/`): Singleton (`gateway.SecurityGateway`,
`city.CityController`), Command (`city.ActuationCommand` and five commands), Adapter
(`crypto.CryptoGatewayAdapter`), Observer (`monitoring.SecurityEventBus`,
`legacy.LegacyFileWatcher`), Template Method (`gateway.SecureCommandProcessor.process`).

## Quick start (dev profile, no root)

Needs a JDK 21 or newer (developed on OpenJDK 27), `bash` and `curl`. The only third-party
library, H2, is downloaded by `build.sh` and checked against a pinned SHA-256.

```bash
./build.sh                      # compiles src and tests with javac --release 21
./test.sh                       # all test suites; ./test.sh ReplayGuardTest runs one
./run.sh provision              # keys, certificates, capability tokens in ./run (add --force to replace)
./run.sh all                    # the five services in the background; logs in run/logs/
                                # the dashboard window opens if there is a display
./run.sh stop                   # stops what "all" started
```

`./run.sh <service> [profile]` runs one service in the foreground (`monitor`, `city`, `crypto`,
`emergency`, `banking`); the profile is `hardened` (default) or `baseline`
(`config/<profile>.properties`). `./run.sh monitor --headless` runs the monitor without its
window and writes `run/monitor/metrics.csv`.

With the services running (`CP=out/main:lib/h2-2.3.232.jar`):

```bash
# 19 scripted attacks; prints BLOCKED / NOT BLOCKED per case, exit code 1 if any got through
java -cp $CP tr.smartcity.tools.AttackClient --config config/hardened.properties all

# legitimate load for the dashboard (50 residents, 200 requests/s, open loop)
java -cp $CP tr.smartcity.tools.LoadClient --config config/hardened.properties \
     --rate 200 --users 50 --seconds 60 --warmup 10

# availability of Emergency Override and telemetry, 10 Hz, 250 ms deadline
./run.sh probe --seconds 30 --telemetry

# audit log against the witnessed checkpoints
java -cp $CP tr.smartcity.audit.AuditVerifier run/city/audit.log run/monitor/witness run/pub/city-audit.pub
```

Experiments that start and stop their own five services (stop yours first, or keep the port
offset). **The default evidence directory is `evidence/phase5`: give `--evidence` another
directory for a trial run, or the recorded results are replaced.**

```bash
# one condition, three runs, summary.md rebuilt: <hardened|baseline> <normal|http-flood>
java -cp $CP tr.smartcity.tools.RunExperiment hardened http-flood --repeats 3 --seconds 30 \
     --warmup 10 --port-offset 10000 --load-cpus 8-11 --evidence /tmp/trial --work /tmp/trial-work

# sign/verify cost of HMAC-SHA256, Ed25519, ECDSA P-256, RSA-2048 (trade-off 1)
java -cp $CP tr.smartcity.tools.SigBenchmark --quick /tmp/sig.csv

# dashboard with synthetic demonstration data (layout only, not a measurement)
java -cp $CP tr.smartcity.gui.DashboardDemo
```

Legacy watcher (bonus), rehearsal without credentials: it watches `LEGACY_DIR` for `*.txt`
and writes the e-mail it would send as an `.eml` file to `EXPORT_DIR`.

```bash
mkdir -p /tmp/legacy
LEGACY_DIR=/tmp/legacy EXPORT_DIR=/tmp/legacy-export ./run.sh legacy --dry-run
# in another terminal: printf 'test' > /tmp/legacy/BANKA.TXT ; stop the watcher with Ctrl+C
```

The real run with SMTP is described in `docs/report/12-legacy.md`. Never put the SMTP password
in a file of this repository.

## Where each deliverable lives

| Deliverable (brief) | Location |
|---|---|
| **D.1** UML class and deployment diagrams, object interactions, pseudocode, mock-up GUI | `diagrams/*.drawio`, `diagrams/export/*.png` (class, class-overview, deployment, usecase, sequence-payment, sequence-emergency, five pattern diagrams, gui-mockup); `docs/report/pseudocode.md`; `docs/report/02-patterns.md` |
| **D.2** GUI with live security and performance metrics | `src/tr/smartcity/gui/`, `src/tr/smartcity/monitoring/`; `docs/report/05-monitoring.md`; screenshots to take (S01 to S03) |
| **D.3** Secure Java implementation | `src/`, `tests/`, `config/`, `build.sh`, `run.sh`, `test.sh`; `docs/report/03-transaction-consistency.md`, `04-isolation.md`; `evidence/phase5/attack-client.txt` |
| **D.4** Research paper (IEEE format) with Kali verification, Wireshark traces, Packet Tracer model | `docs/paper/main.tex`; `network/kali-runbook.md`, `network/packet-tracer-spec.md`, `docs/report/09-network-verification.md` (results open) |
| **D.5** Full report: threat model, trade-offs, cloud/VM deployment, static analysis | `docs/paper/main.tex` (the same PDF); sources `docs/report/01-threat-model.md`, `06-tradeoffs.md`, `07-results-dev.md`, `08-static-analysis.md`, `13-limitations.md` |
| Research abstract and funding proposal (Task 2.A, 2.B) | `docs/report/10-abstract.md`, `docs/report/11-proposal-tubitak1002.md` |
| **Bonus** legacy DigiBank export e-mailed through an Observer | `src/tr/smartcity/legacy/`, `docs/report/12-legacy.md` |
| Evidence | `evidence/phase0`, `phase3`, `phase5` (`summary.md` is generated; do not edit), `phase6` (SpotBugs reports and summary, locale test output before and after the fix, output of the unprivileged namespace rehearsal) |

Report and archive:

```bash
cd docs/paper && make                      # PDF; needs TeX, see docs/paper/README.md (not compiled yet)
./package.sh --dry-run <studentID> "<Full Name>"   # lists what the zip would contain
./package.sh <studentID> "<Full Name>"             # studentID_fullName.zip, fails above 5 MB
```

## Steps only the student can do

`docs/report/README-report.md` lists every open placeholder of the report with the step that
fills it. In short:

1. **Root network runs.** `network/netns-up.sh`, `network/sandbox-run.sh`,
   `network/verify-isolation.sh` on the host (runbook section 0); needs root.
2. **Kali.** A Kali VM on the bridge `sc-wan`: reconnaissance, SYN, UDP and HTTP floods,
   trust-boundary cases E1 to E6, captures (`network/kali-runbook.md` sections 1 to 5). Attack
   only addresses inside 10.50.0.0/16; read the safety box of the runbook first.
3. **Packet Tracer.** Build the `.pkt` model from `network/packet-tracer-spec.md` and run its
   21 verification PDUs.
4. **Cloud VM.** Deploy and observe, never flood (runbook section 8).
5. **Static analysis.** Done (`evidence/phase6/`, 182 findings before and 156 after the fixes);
   only the screenshot of the two report summaries is left.
6. **Screenshots.** Seventeen, named in `docs/report/README-report.md`; save them in
   `docs/paper/shots/`.
7. **Legacy DigiBank.** Run `digibank.exe` in isolation, save a few users, receive the e-mail,
   take the three time-stamped screenshots (`docs/report/12-legacy.md`).
8. **Funding proposal.** Enter the draft in the application system and screenshot it
   (`docs/report/11-proposal-tubitak1002.md` section 7). The programme requires an eligible
   project leader; see the note there.
9. **Diagrams.** The PNGs in `diagrams/export/` were produced by the repository's own renderer
   (`diagrams/gen/`). If exports from app.diagrams.net are expected, open each
   `diagrams/*.drawio` there and export it.
10. **Report.** Fill the author block, compile, and submit `studentID_fullName.pdf` and
    `studentID_fullName.zip` on OTU LMS.

## Repository layout

```
src/ tests/          Java sources and tests (package tr.smartcity.*)
config/              hardened / baseline profiles (dev and netns)
network/             namespace test bed, nftables, tc, capture scripts, Locust file, runbooks
scripts/             static analysis (SpotBugs with FindSecBugs)
diagrams/            draw.io sources, exports, generator
docs/report/         report sections in markdown, pseudocode, checklist
docs/paper/          IEEE-format report (LaTeX)
evidence/            recorded results per phase
build.sh run.sh test.sh package.sh
```

Not in the repository (git-ignored, created locally): `out/` (classes), `lib/` (H2), `run/`
(keys and data), `tools/` (SpotBugs).
