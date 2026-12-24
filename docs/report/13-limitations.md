# 13. Limitations: what the prototype does not guarantee

Report section "Limitations". Collected from the design baseline (section 7), the report
sections 03 to 09 and 12, and the review of the code. Each item says what is not guaranteed,
why, and what would remove it. Nothing here is hidden in the paper: the same list, shortened,
is Section XI of `docs/paper/main.tex`.

## 1. Evidence

| Limit | Detail | What removes it |
|---|---|---|
| Every reported number is a dev-profile figure | One 12-core host, loopback addresses, five JVMs, load generator, flood and probes on the same machine, other work running (1-minute load average 3 to 13 before the runs) | The netns runs of `network/kali-runbook.md` with the flood from a Kali VM |
| Constraints 1 to 3 and criterion 8 are not yet shown | They are network properties; the netns, Kali, Wireshark, Packet Tracer and cloud results do not exist yet | Same; placeholders T05 to T31 of the report |
| The namespace rehearsal is functional evidence only | `network/rehearse-rootless.sh e2e` ran the five real services in unprivileged network namespaces (login and payment from the WAN side, probes in time, 19 of 19 attack cases blocked, permitted flows carrying traffic). No per-service OS users, no cgroup or CPU limits, no Kali VM, no flood, no capture; the outcome is recorded in `network/kali-runbook.md` section 9, not in a saved output file | The root runs of the runbook |
| Short runs | 30 s measured after 10 s warm-up, not the planned 120 s after 20 s. 290 probes per run: one late probe is 0.34 percentage points, so 99.5 % cannot be resolved finer than "no probe missed" | 120 s runs (1 200 probes) |
| The latency budget was not met reliably under flood | Hardened HTTP-flood runs, fiat EV p95: 412.5, 125.4 and 212.5 ms; the median is under 250 ms, one run is not | Connection-level filtering in front of the process (netns edge limits); repetition on an idle, pinned machine |
| The tuning table is from single runs | One 30 s run per setting, load generator not pinned; the refused and served shares repeat closely, the latencies do not | Three or more pinned runs per setting |
| The priority-isolation table is not a controlled comparison | One in-process run per row with different durations and thread counts; 100, 50 and 30 priority requests | `AvailabilityProbe` under an external flood |
| Three repetitions | They show the order of magnitude and gross instability, not a confidence interval | More runs |
| No coverage-guided fuzzing | The JSON codec is tested with 10 000 random byte strings in the regression suite; Jazzer has not been run | A Jazzer target for `Json.parse` and `Envelope.fromJson` |

## 2. Denial of service

- The bank's admission stage pays the TLS handshake of every new connection and reads each
  request head on its own threads. A flood that reconnects for every request, comes from very
  many addresses, or trickles its request head can exhaust it. SYN cookies and per-source
  connection limits at the edge are the defence for that layer; they exist only in the netns
  profile and are unmeasured.
- Per-address limiting does not separate honest from hostile addresses. With the flood spread
  over 64 addresses, the global limit of 400 requests/s refused 71 % of legitimate requests
  (single run); with 50 residents behind 5 addresses, the chosen 20/40 setting refused 50 %.
- Login throttling is a trade-off. Five consecutive failures lock a (user name, source) pair for
  60 s; a user name with 30 failures in five minutes over all sources is throttled for 60 s.
  The second rule caps distributed guessing and, by the same means, lets a distributed attacker
  delay or lock out a real user.
- The 50 Mbit/s bottleneck of the netns profile is imposed; with another rate the queuing
  results change.

## 3. Audit trail and witness

- Records after the last witnessed checkpoint (up to 50 records or 2 s) are protected by the
  hash chain only: an attacker who controls the city host can rewrite them consistently.
- City and witness run on one physical host. The storage is independent at process and OS-user
  level only; an attacker with root on the host defeats the scheme.
- Conflict records in the witness have persistence edge cases: a failed write of a conflict
  record to `conflicts.log` is not retried (the conflict is still refused, alerted and counted
  in memory), and conflicts can be acknowledged (`MonitorMain --ack-conflicts`) while a monitor
  is running, so the acknowledged state and the running process can disagree until restart.
- The log is "tamper-evident with independent checkpoint storage", not immutable storage.
  `chattr +a` applies only in the netns profile and is removable by root.

## 4. Keys, platform and simulation

- Keys are files protected by directory mode 0700 and OS users. No HSM, no key rotation, no
  revocation of capability tokens before expiry.
- Actuators, payment rails and the cryptocurrency provider are simulated. The simulated
  provider has no refund or settlement-query call, so `refund_state` `DUE` and `UNCONFIRMED`
  are records for an operator; nothing is paid out automatically.
- The database is embedded H2 inside the banking process: no replication, and a compromise of
  the banking process is a compromise of the database.
- An `IN_DOUBT` payment (the city stopped between the begin marker and the receipt) is never
  resolved automatically; it needs a manual, audited decision.
- No high availability: each service is a single process on a single host.

## 5. Isolation

- The dev profile gives process isolation and receiver-side checks only; it proves nothing
  about the network.
- The "software-based fault isolation" of the crypto adapter is a process, OS-user, namespace
  and cgroup boundary, not instruction-level SFI inside one address space.
- Metric datagrams (UDP 9700) are authenticated with HMAC-SHA256 and replay-protected but not
  encrypted: an observer on the path can read metric names and values.
- The officer station shares its Layer 2 segment with the emergency service; that flow does not
  cross the router.
- In the cloud profile clients behind one carrier-grade NAT share one budget, and beyond 65 536
  tracked sources only the global limit applies.

## 6. Legacy watcher (bonus)

- The legacy program has not been executed by the author; its file layout is an expectation
  from static reading until section 8 of `12-legacy.md` is filled.
- Two races remain against a hostile writer of the watched directory: a file swapped and
  restored while it is being read, and a link swapped in at start-up before the directory
  handle is opened. Running the legacy binary under a separate OS user or in a VM mitigates
  both, because it can then name no private file of the student's account.
- The e-mail is sent with an app password held in an environment variable.

## 7. Diagrams and report

- The PNG and SVG files in `diagrams/export/` are produced by a project-specific renderer
  (`diagrams/gen/`) from the same model as the `.drawio` files, not by the draw.io application.
  If the instructor expects exports from app.diagrams.net, the student opens each `.drawio`
  file there and exports it.
- The IEEE report has not been compiled (no TeX installation on the authoring machine); its
  page count and layout are unverified.
- Whether `digibank.exe` is the whole "DigiBank Alpha hybrid-cloud package" of the brief is
  unconfirmed.
