# VII. Experimental Results

*Draft 1, **partial**. Every figure in this section was produced by the project's own tools on 2026-12-24 and is copied from the evidence files named in the notes at the end (commit `00bdd94`). Subsections B to E come from the single-host profile of Section VI-A. Subsections F and G report the first runs in the namespace testbed (commit `33f14a6`): one SYN-flood run per profile and the isolation script in the hardened profile, made as root in a virtual machine and not on the planned testbed host. The 24-run matrix, the HTTP flood at network level, the trust-boundary cases with capture, Packet Tracer, cloud, and the legacy program are still pending. Nothing in this section is an expected or estimated value.*

## A. Scope of the Available Evidence

The results below were obtained with all five services, the load generator, the flood, and the probes on one 12-core machine, communicating over loopback addresses. The measured window was 30 s after a 10 s warm-up, not the 120 s of the defined procedure. Other work was running on the machine: the one-minute load average before the runs was between 3 and 13. The load generator, which also produces the flood in this profile, was pinned to four CPUs; the services and probes were not pinned. These figures show that the measurement pipeline works and how the application-level defenses behave. They do not establish any of the network-level requirements.

## B. Latency and Throughput (Single-Host Profile)

Table XV gives the medians of three runs per condition for the primary payment type, fiat EV charging, under the workload of Section VI-C. The flood consisted of 256 attacker connections from one address sending unauthenticated requests as fast as the server answered.

**TABLE XV. SINGLE-HOST RESULTS, MEDIAN OF THREE RUNS (30 s WINDOW)**

| Condition | p50 / p95 / p99 latency (ms) | Successful requests | Legitimate requests refused (429 / 503) | Flood rate (requests/s) | Share of flood served |
|---|---|---|---|---|---|
| Hardened, normal | 13.4 / 16.2 / 19.6 | 100% | 0% / 0% | – | – |
| Baseline, normal | 13.4 / 16.3 / 20.0 | 100% | 0% / 0% | – | – |
| Hardened, HTTP flood | 81.0 / 212.5 / 521.0 | 100% | 0% / 0% | 4,400 | 0.49% |
| Baseline, HTTP flood | 78.1 / 155.5 / 509.6 | 94.8% | 0% / 5.15% | 4,899 | 79.9% |

The offered rate was 199.3 requests/s in every run. The individual 95th-percentile values were 16.2, 16.2, and 16.4 ms (hardened, normal); 16.3, 16.3, and 16.3 ms (baseline, normal); 412.5, 125.4, and 212.5 ms (hardened, flood); and 155.5, 200.4, and 141.1 ms (baseline, flood). Under normal load in the hardened profile, the median 95th-percentile latency of the other payment types was 16.4 ms for transit, 17.3 ms for cryptocurrency-paid charging, and 1.2 ms for utility payments, which actuate no device.

Four observations follow from these runs.

1. Without attack, the two profiles are indistinguishable. Rate limiting and the separate priority path add no measurable latency at this load.
2. Under the HTTP flood, the hardened profile served every legitimate request in all three runs, and the limiter turned away about 99.5% of the flood. In the baseline profile, about 80% of the attacker's requests were served and 5.0% to 5.3% of legitimate requests were refused with HTTP 503.
3. The hardened profile did not keep latency within 250 ms reliably under flood. The median 95th percentile was 212.5 ms, but one of three runs reached 412.5 ms, and the 99th percentile exceeded 500 ms in both profiles. In this profile the banking process still pays a TLS handshake for every new attacker connection, on CPUs it shares with the other services. Whether connection-level filtering in front of the process removes this effect is a question for the namespace testbed and is not answered here.
4. The latency under flood varied by a factor of three between runs on a machine that was not idle. These latency values are observations, not stable estimates.

## C. Availability of the Priority Functions (Single-Host Profile)

In all twelve runs of Table XV, every Emergency Override probe and every telemetry probe was answered correctly within 250 ms (290 of 290 per run). This held in the baseline profile as well. The single-host profile therefore does not separate the two profiles on NFR2: the bounded pools of the banking service limit what reaches the City Controller to far less than its shared pool can handle, and the flood does not compete for a network path. With 290 probes per run, the result supports only the statement that no probe was missed in these runs.

One tuning run shows that the priority functions are not independent of the public flood on a shared host. With 32 admission threads in the banking service instead of 8, the Emergency Override probe achieved 98.3% in a single run, below the requirement, because the handshakes of the flood consumed CPU time that the other services needed. Earlier runs in which the load generator was not pinned showed late probes at the moment the attack connections opened; their files were not kept and they are not counted as results.

## D. Adversarial Cases (Single-Host Profile)

The attack client was run against the five services as separate processes in the hardened profile. All 19 cases were blocked. Table XVI groups them by the mechanism that stopped them.

**TABLE XVI. ADVERSARIAL CASES, SINGLE-HOST PROFILE (19 OF 19 BLOCKED)**

| Case | Attacker position | Observed reply | Requirement |
|---|---|---|---|
| Altered command; command signed with the attacker's own key | DMZ, no command key | `REJECTED`, `BAD_SIGNATURE`, audited | SR2 |
| Replayed command | DMZ, recorded command | First executed; replay `REJECTED`, `REPLAY_NONCE`, audited | SR3 |
| Timestamp 60 s in the past; 60 s in the future | DMZ, with the bank's key | `REJECTED`, `STALE_TIMESTAMP`, audited | SR3 |
| Reused sequence number | DMZ, with the bank's key | `REJECTED`, `REPLAY_SEQUENCE`, audited | SR3 |
| Bank identity issues `EMERGENCY_OVERRIDE` and `THROTTLE_METER` | DMZ, with the payment key and token | `REJECTED`, `OUT_OF_SCOPE`, audited | SR2 |
| Token of another identity used with the payment key | DMZ | `REJECTED`, `BAD_TOKEN`, audited | SR2 |
| Resident requests an officer operation | Resident | HTTP 400 through the bank; TLS handshake refused at `emergency` | SR2, SR5 |
| Resident reads another resident's payment | Resident | HTTP 404; absent from own history | SR10 |
| SQL injection in login and in payment fields | External; resident | HTTP 401; HTTP 400 | SR4 |
| Shell metacharacters in the target, through the API and in a signed command | Resident; DMZ | HTTP 400; `REJECTED`, `BAD_INPUT`, audited | SR4 |
| Oversized body | Resident; DMZ | HTTP 413; connection closed without reply | SR4 |
| Foreign `Origin`; session token sent as a cookie | Hostile web page | HTTP 403; HTTP 401 | SR11 |
| Sandbox process connects to `city` | Sandbox | Connection closed after the handshake, no reply | SR5, SR7 |
| Sandbox process sends forged metrics | Sandbox | 3 of 3 datagrams rejected and counted | SR9 |
| Audit log edited, consistently rewritten, and truncated (on a copy) | City host | Verifier fails in each case; the consistent rewrite passes the chain check alone and fails against the witness checkpoint | SR8 |
| Six identical payment requests | Resident | One payment, charged once | SR12 |
| Reuse of a cryptocurrency transfer reference by another account | Resident | HTTP 409 | SR12 |

Two qualifications apply. First, in this profile the sandbox's connection to `city` is refused by the certificate check of the listener; that the attempt does not reach `city` at all is a network property that only the namespace testbed can show. Second, the result on the audit log confirms the limitation stated in Section IV-H: a consistent rewrite is detected only because of the witness checkpoint, and records after the last checkpoint have no such protection.

The complete regression suite of the evaluated commit passed: 47 suites, 503 tests passed, 0 failed on OpenJDK 27.0.1. The suite includes the fault-injection tests of payment consistency (lost request, lost reply, repeated losses, restart of either side, tampered receipt) required for SR12 and SR13.

## E. Supporting Measurements

**Signature algorithms.** Table XVII gives the result of the microbenchmark of Section VI-G on the development host.

**TABLE XVII. SIGNING AND VERIFICATION COST, 300-BYTE MESSAGE**

| Scheme | Signature size (bytes) | Sign, mean (µs) | Verify, mean (µs) | Per command (µs) | Share of 250 ms |
|---|---|---|---|---|---|
| HMAC-SHA256 | 32 | 0.85 | 0.85 | 3.4 | 0.001% |
| Ed25519 | 64 | 396.8 | 398.4 | 1,590 | 0.64% |
| ECDSA P-256 | 72 | 150.5 | 495.0 | 1,291 | 0.52% |
| RSA-2048 | 256 | 855.4 | 27.3 | 1,766 | 0.71% |

"Per command" counts two signatures and two verifications, for the command and its receipt. All three asymmetric schemes cost less than 1% of the latency budget with the JDK's providers.

**Cost of durable audit records.** In one run with the run directory on a memory-backed file system, where forcing data to disk costs nothing, the median latency of a fiat EV payment was 8.9 ms and the 95th percentile 10.4 ms, against 13.4 ms and 16.2 ms on disk. On this machine, durable audit records therefore account for about 4.5 ms of the median payment. This is a single run. *[pending]* Per-stage timing of the verification pipeline is not implemented, so the remaining latency is not broken down.

**Rate-limiter settings.** Table XVIII gives the tuning runs under the same flood, one 30 s run per setting. The load generator was not pinned in these runs, so only the shares are reported.

**TABLE XVIII. RATE-LIMITER SETTINGS UNDER HTTP FLOOD (SINGLE RUNS)**

| Setting (rate / burst per address; global rate) | Legitimate requests refused | Share of flood served |
|---|---|---|
| 2 / 4; 400 | 49.84% | 0.03% |
| 4 / 8; 400 | 5.77% | 0.08% |
| 5 / 10; 400 | 0.18% | 0.12% |
| 8 / 16; 400 | 0% | 0.20% |
| 20 / 40; 400 (chosen) | 0% | 0.49% |
| 100 / 200; 400 | 0% | 2.44% |
| 20 / 40; 400, 50 residents behind 5 addresses | 49.71% | 0.35% |
| 60 / 120; 400, 50 residents behind 5 addresses | 0% | 1.23% |
| 20 / 40; 400, flood from 64 addresses | 71.28% | 6.09% |
| 20 / 40; 2,000, flood from 64 addresses | 14.38% | 29.59% |

**A defect found by measurement.** In the first hardened flood runs, only 41.5% of legitimate requests succeeded (median of three runs), although the rate limits were the same 20 / 40. The limiter ran on a worker thread, after a request had been queued, so requests that were about to be refused kept the bounded queue full. The banking service now applies the limiter in a small admission pool before the worker queue. With the same flood, all legitimate requests succeeded (Table XV).

**Static analysis.** SpotBugs 4.10.5 with FindSecBugs 1.14.0 reported 182 findings before the fixes and 156 on the final code. Each finding was classified against the source. None was judged an exploitable vulnerability. Twenty-one were real defects of low severity, belonging to four distinct defects, and were fixed; six harmless findings were cleaned up; the remaining 155 were classified as false positives or deliberate choices, with the reason recorded for each. The 156 findings of the final run are these 155 and one further false positive in code added after the first run. The documented fix concerns a locale-dependent conversion: on a host with a Turkish default locale, a rejection message was built with the dotless "ı". A regression test written before the fix failed with that output and passes after it. A second defect of the same family was more serious in effect: under an Arabic default locale, device identifiers were generated with non-ASCII digits, so that every command would have been refused. The first fix of this defect was incomplete: the analyzer reports a formatting call only when the format string is not constant, and so reported 2 of 13 locale-dependent calls. The remaining 11 were found by running the City Controller under an Arabic locale, where telemetry and Emergency Override failed. The fix was completed by formatting every identifier independently of the locale, and two tests were added: one runs the services under Turkish, Arabic, and Persian locales, and one scans the source for formatting and case conversions without an explicit locale.

## F. Network-Level Results (Namespace Testbed)

*[partial — one run per profile, SYN flood only]* The namespace testbed was run as root inside a KVM guest (Debian 12, 12 virtual CPUs, 3 to 4 GiB of memory) on the development host. A SYN flood generated with `hping3` was directed at the public API for 120 s while 50 residents offered 202 requests/s, and Emergency Override was probed at 10 Hz from the Safety zone for 150 s. Each configuration was run once.

**TABLE XX. SYN FLOOD IN THE NAMESPACE TESTBED (ONE RUN PER PROFILE)**

| Metric | Hardened | Baseline |
|---|---|---|
| Legitimate requests sent / succeeded | 24,241 / 24,241 | 24,241 / 24,241 |
| All flows, 95th / 99th percentile | 18.0 / 51.9 ms | 19.7 / 65.3 ms |
| EV charging, 95th / 99th percentile | 18.1 / 53.0 ms | 20.2 / 68.6 ms |
| Emergency Override probes in time | 1,501 of 1,501 | 1,501 of 1,501 |
| SYN packets dropped by the per-source limit | 14,505,533 | 0 |

In the hardened profile the router's per-source limit on new connections discarded 14.5 million flood packets before they reached the DMZ, and no legitimate request failed. The baseline profile also served every legitimate request and every probe: the kernel's SYN cookies, which are active in both profiles, absorb a SYN flood without help from the filter. The only measured difference is a higher tail latency in the baseline (65.3 against 51.9 ms at the 99th percentile), which a single run cannot establish as significant. The capture on the DMZ side of the router, which covers the whole run (160 s), contains 1,389 SYN segments addressed to the public port, of which 1,219 carry the attacker's source address: about ten per second during the flood, which is the configured per-source rate. A SYN flood from one source address therefore does not separate the two configurations in this testbed. Grid telemetry was not probed independently in these runs, because the probe process cannot be placed in two zones at once. The monitor reported 100% telemetry availability over its own 120 s window in both runs; this is a figure reported by the system under test and is not counted as evidence for NFR2. The independent telemetry probes are those of the single-host profile (subsection C).

**HTTP flood at network level (added at evidence commit `15ef6ee`, one 120 s run per profile, 150 attacker connections).** Hardened: 24,241 of 24,241 legitimate requests succeeded; all flows 11.0 / 16.4 / 51.8 ms at the 50th, 95th, and 99th percentile; EV charging 16.5 / 52.9 ms at the 95th and 99th; flood 17,703 requests sent, 13.8% served (2,438 answered, 12,164 refused with 429, 3,101 I/O errors); 10,691 SYN packets dropped by the per-source limit; Emergency Override 1,501 of 1,501. Baseline: 24,185 of 24,241 succeeded (0.22% refused with 503); all flows 13.0 / 1,010.2 / 1,545.8 ms; EV charging 1,018.9 / 1,543.2 ms; flood 363,494 requests sent, 96.6% served; Emergency Override 1,501 of 1,501. The HTTP flood therefore separates the profiles on the latency of legitimate requests and not on the availability of Emergency Override, which was unaffected in both. Telemetry was again not probed independently. The combined scenario, the repetitions, the forged-source SYN flood, and the supplementary runs have not been made. The consolidated wording and table are in `paper/final/paper.md` (Section VII-D, Table IX).

## G. Isolation, Trust-Boundary Cases, Packet Tracer, and Cloud Deployment

*[partial — hardened profile only]* In the same virtual machine the isolation script passed all 74 of its checks in the hardened profile, with none skipped. The crypto sandbox could not open a TCP connection to the City Controller (ports 9443 and 9444), to the emergency service, or to the witness; the attempts timed out at the router, and the router's drop counters for these flows increased, which shows that the filter and not a closed port refused them. The sandbox user could read neither the bank's signing key nor the audit log. Every service ran under its own user and network namespace with an empty effective and bounding capability set, `NoNewPrivs`, a seccomp filter, and memory, CPU, and task limits. The City Controller's own user could neither truncate nor reopen its append-only audit log. One payment sent from the WAN namespace through the router was committed on a receipt signed by the City Controller.

The script has not been run in the baseline profile, so the contrast required by the methodology is missing. Not yet made: the Nmap reconnaissance, cases E1 to E6 with capture, server log line, and audit record, the cloud deployment, and the observation of the legacy DigiBank program. The Packet Tracer model is specified (Section VI-A) and was not built, so there is no Packet Tracer result. The captures of the hardened SYN-flood run were counted with `tshark`; they have not been examined in the Wireshark interface.

## H. Summary Against the Requirements

**TABLE XIX. STATUS OF THE EVALUATION CRITERIA**

| Requirement | Status | Basis |
|---|---|---|
| NFR1, latency | Met in the runs made; matrix incomplete | Namespace testbed, SYN flood, one hardened run: 18.0 ms at the 95th percentile. Single-host HTTP flood: one of three runs exceeded 250 ms |
| NFR2, availability under flood | Met in the runs made; matrix incomplete | Namespace testbed, SYN flood: 1,501 of 1,501 Emergency Override probes in both profiles; telemetry not probed independently there; HTTP flood and combined runs pending |
| NFR3, isolation | Demonstrated in the hardened profile | Isolation script, 74 of 74 checks; baseline contrast and capture pending |
| NFR4, SR2, SR3 | Demonstrated at application level | Table XVI; regression suite |
| SR4, SR9, SR10, SR11, SR12, SR13 | Demonstrated at application level | Table XVI; regression suite |
| SR8 | Demonstrated for checkpointed records | Table XVI; unprotected interval not yet measured |
| SR1 | Partly demonstrated | TLS 1.3 only and certificate refusal in the regression suite; early data not tested |
| SR5, SR7 | Demonstrated in the hardened profile | Isolation script and service status in the namespace testbed (subsection G) |
| SR6 | Partly demonstrated | Separate listener, pool and CPU limits observed; no probe missed under SYN flood; not yet tested under HTTP flood at network level |

---

Notes (not part of the paper text):
- Sources: `evidence/phase5/summary.md` (generated by `RunExperiment`; Tables XV, XVIII, and the tmpfs and admission-pool figures), `evidence/phase5/attack-client.txt` (Table XVI), `evidence/phase5/sig-benchmark.csv` (Table XVII), `docs/report/08-static-analysis.md` and `evidence/phase6/` (static analysis), `docs/report/07-results-dev.md` (the build session's reading of the runs). I copied the figures from these files; I did not rerun the experiments. Subsections F and G: `evidence/phase6/netns-results.md`, `netns-synflood/*`, `verify-isolation-hardened.txt`, `sandbox-status.txt`, `one-payment.txt` at `33f14a6`, runs made by the build session in a VM, not by the student and not with the Kali VM. The DMZ SYN counts (1,389 total, 1,219 from 10.50.0.254) are my own `tshark` recount of `evidence/phase6/raw/synflood-hardened-dmz.pcap` (git-ignored). The WAN capture is not used for any figure: the capture could not keep up with about 121,000 packets/s and the kept file is the first 25 s of a split (confirmed by the build session at `6d381ed`). Figure candidate: `evidence/phase6/shots/shot-02-tshark-synflood.png`, to be captioned as tshark output. Check Table XX's number against the final table numbering (Tables XVII-XIX precede it out of order).

- The "before fix" figure (41.5%) comes from tuning rows tagged `before_fix` (16 workers); the hardened rows of Table XV use 32 workers, so the comparison changes two things at once. The build session's text attributes the improvement to the admission change; a controlled comparison would hold the pool size fixed.
- The build session's rootless namespace rehearsal (services in unprivileged namespaces, 19 of 19 attack cases blocked, isolation script network checks passed) is functional evidence without OS users, cgroups, attacker VM, flood, or capture. It is deliberately not reported here as a result; decide whether to mention it in subsection G as a rehearsal.
- The dev runs are to be repeated at 120 s on an idle machine; Tables XV and XVIII and the text must be updated together when they are.
- Consolidation: Tables XVI and XVIII can be shortened to the rows that carry the argument; target for this section is about 1,000 words.
