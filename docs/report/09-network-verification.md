# Network Verification: Isolation, QoS and Adversarial Runs

Report sections III (baseline risk observation) and the network part of the evaluation. Brief
Tasks 1.B, 1.C, 1.D and the three "Adversarial Verification" items of Task 2. Acceptance criteria
1, 2, 3 and 8 are claimed from this section only, with numbers from the netns profile.

Status: method and defence description are written. The tables below are the template for the
student's full matrix on dedicated hardware (root + the Kali VM, per `network/kali-runbook.md`);
cells marked _to fill_ must be filled from the files named beside them, never from an expectation.

**Already measured (local KVM VM, netns profile, as root) — see `evidence/phase6/netns-results.md`:**
the hardened isolation check passed 74/74 (parts A-F, with the router drop counters incrementing),
OS sandboxing and the append-only audit were confirmed, a real WAN payment completed, and a 120 s
SYN-flood run for both profiles showed the hardened profile meeting all four constraints
(all-flows p95 18.0 ms, Emergency Override and telemetry 100 %, 0 % legitimate errors) while its
nftables per-source limit dropped 14,505,533 flood packets; the baseline survived on kernel SYN
cookies (0 packets dropped by the per-source limit, p99 65 vs 52 ms). These are single runs, not
the three-repeat matrix. The HTTP-flood scenario at netns level is not yet measured (the attempt
exhausted host memory); its before/after is at single-host level in `evidence/phase5/summary.md`.

## 1. Test bed

| Item | Value |
|---|---|
| Host | 12 logical CPUs, 30 GB RAM, Manjaro Linux, kernel _to fill_ (`uname -r`) |
| Tool versions | nftables _to fill_, iproute2 _to fill_, systemd _to fill_, OpenJDK _to fill_, Kali release _to fill_, hping3 _to fill_, Nmap _to fill_, Locust _to fill_, sqlmap _to fill_, Wireshark _to fill_ |
| Topology | Six network namespaces joined by veth pairs to `sc-router`; WAN bridge `sc-wan` (`network/netns-up.sh`) |
| Address plan | WAN 10.50.0.0/24 (router .1, host .254, Locust residents .101 to .150, client namespace `sc-res` .100 with LoadClient residents .151 to .200, Kali .50); DMZ 10.50.10.0/24; Safety 10.50.20.0/24 (officer and probe station .9); Sandbox 10.50.30.0/24; OT 10.50.40.0/24; Mgmt 10.50.50.0/24; service at .2, router at .1 |
| Services | One systemd transient unit per service, own OS user, own namespace (`network/sandbox-run.sh`), configuration `config/netns.properties` or `config/netns-baseline.properties` |
| CPU layout | city, emergency and the availability probe CPUs 0-3, banking 4-7, crypto 8, monitor 9, legitimate load generator 8-9, Kali VM 10-11 (hardened; baseline has no pinning for the services, the load generator and the VM stay pinned) |
| Bottleneck | 50 Mbit/s egress on the router's OT and Safety interfaces in both profiles (`network/tc-qos.sh`); a veth link has no rate of its own, so without a shaper no queue forms and no scheduling policy can be observed |

The attacker and the legitimate clients are on the same WAN segment and reach the zones only
through the router. The router has no default route in the local lab and the host guard table
(`network/nftables-host-guard.nft`) keeps the VM away from the host: nothing in the experiment
can leave 10.50.0.0/16.

## 2. Method

### 2.1 Profiles

The two profiles differ in the DoS defences only. Zone isolation, TLS, signatures, capability
checks, anti-replay and SQL handling are identical in both.

| Defence | Layer | Baseline | Hardened | Where |
|---|---|---|---|---|
| Zone policy: default drop, flow table F1 to F8 | 3, 4 | on | on | both `.nft` files, chain `forward` |
| Anti-spoofing per interface, reverse-path filter | 3 | off (`rp_filter=0`) | on | `nftables-hardened.nft` chain `pre_raw`; `netns-up.sh` step 5 |
| Fragment drop | 3 | off | on | chain `pre_defrag` |
| Invalid states and impossible TCP flags dropped; strict connection tracking | 4 | off (`tcp_loose=1`) | on (`tcp_loose=0`) | chains `pre_raw`, `forward`; `netns-up.sh` step 7 |
| Per-source new-connection rate on 8443 | 4 | off | 10/s, burst 20 | chain `wan_8443`, set `wan_syn_meter` |
| Per-source tracked connections on 8443 | 4 | off | 20 | chain `wan_8443`, set `wan_conn_count` |
| Global new-connection rate on 8443 | 4 | off | 300/s, burst 300 | chain `wan_8443` |
| SYN cookies at the banking listener | 4 | off | on | `netns-up.sh` step 6 |
| Priority queuing for tcp 9444 and 9543 | 2 to 4 | one FIFO at 50 Mbit/s | three strict bands at 50 Mbit/s | `tc-qos.sh` |
| CPU pinning and quotas | host | off | on | `sandbox-run.sh` (`defence.cpuPinning`) |
| Token bucket on the public API | 7 | off | 20 req/s per source, burst 40; 400 req/s global | `defence.rateLimit` |
| Separate pool and queue for city:9444 | 7 | off | on | `defence.prioritySplit` |
| Memory, task and file-descriptor caps; message size; hard queue cap | host, 7 | on | on | safety caps, both profiles |

Values in the hardened column are the configured starting values. If tuning changes one, record
the old value, the new value and the run that motivated it in section 7.

### 2.2 Workload, repetitions, warm-up

- Legitimate workload: 50 residents, 200 requests/s offered in total, mix EV charging 70 %,
  transit 15 %, utility 10 %, crypto 5 %, each resident on its own source address
  and on a kept-alive connection. Primary tool: `tools.LoadClient` (open loop: Poisson arrivals
  fired by the clock, latency counted from the instant a request was due, a payment counted as
  successful only if it is `COMMITTED` with a receipt that verifies under the city's key), run
  with `network/wan-client.sh load` from the namespace `sc-res`, residents on 10.50.0.151 to
  .200. Second tool for one run per condition: Locust `LegitResident` (closed loop) from the
  host, residents on 10.50.0.101 to .150. Tool used for the tables: _to fill_.
- A run lasts 140 s of load: 20 s warm-up, discarded, then a 120 s measured window. The attack
  starts at the end of the warm-up and lasts the whole window.
- Every condition (scenario and profile) is run three times. Tables give each run and the median
  of the three. Baseline and hardened use the same seeded users and the same workload.
- Between runs the rule set is reloaded (counters and meters at zero) and the router's connection
  table is flushed.
- Latency is measured at the client, from sending the HTTPS request to receiving the signed
  receipt. The primary figure is fiat EV charging; the other flows are reported beside it and
  criterion 1 is claimed only for flows that meet it.

### 2.3 Availability probe and what counts as a failure

Emergency Override: `tools.AvailabilityProbe` (`network/sandbox-run.sh probe`), running as the
user `sc-probe` on the officer station 10.50.20.9 with the certificate `officer-01` and an
officer login, issues one override request through the emergency service every 100 ms on a fixed
timetable: 1200 attempts in the 120 s window. A request succeeds only if the reply carries a
fresh `EXECUTED` receipt of the city for the very command that was sent. The probe also reports
its running totals to the monitor (authenticated datagrams from 10.50.20.9 to 10.50.50.2:9700,
flow F7), which is where the dashboard's Emergency availability comes from.

Grid telemetry: the monitor itself issues one signed telemetry read to city:9444 every 100 ms
under the monitor identity and logs the availability over the last 120 s once a second
(`telemetry_avail_pct` in `run/monitor/metrics.csv`); the value at the end of the attack window
covers the same 1200 attempts. A per-probe file exists for Emergency Override only, because the
command-line probe cannot be in the Safety and the Mgmt zone at once; this is a limit of the
netns set-up, not of the measurement.

A probe is a **failure** if any of the following holds; availability is successes divided by
attempts:

1. no answer within 250 ms of the probe's scheduled time (late answers count as failures even if
   they arrive);
2. an answer that is not a success (rejected, error, bad signature on the reply);
3. a connection error;
4. the probe could not be sent in its slot because the prober itself was blocked.

The deadline is counted from the scheduled time, not from the actual send time, so a stalled
prober cannot hide an outage. 99.5 % allows at most 6 failures in 1200. Availability is never
taken from metrics the services report about themselves.

### 2.4 Attacks

| Scenario | Tool and command (from Kali, 10.50.0.50) | Layer |
|---|---|---|
| normal | none | |
| synflood | `hping3 -S --flood -p 8443 10.50.10.2` for 120 s; one extra run with `--rand-source` | 4 |
| udpflood | `hping3 --udp --flood -p 8443 10.50.10.2`, then `-p 9700 10.50.50.2` | 4 |
| httpflood | Locust `FloodUser`, 400 users, unauthenticated `/api/login` and `/api/pay` | 7 |
| combined | synflood and httpflood together | 4 and 7 |

Reconnaissance (`nmap -sS -sV -p-`), the 19 scripted cases of `tools.AttackClient`
(`network/attack-run.sh`, each case from the namespace and OS user of the attacker position it
models) and the manual cases E1 to E6 from Kali are run without load.

### 2.5 Evidence per run

`<run>-wan.pcap`, `<run>-dmz.pcap`, `<run>-ot.pcap` (tcpdump in the router namespace, before and
after the filter), `<run>-counters-before.txt` and `-after.txt` (rule and named counters, tc
statistics), `<run>-emergency.csv` (one row per probe), `<run>-metrics.csv` (the monitor's
one-second log), `<run>-load.csv` and `<run>-load.txt` (LoadClient's rows and summary), the
kernel log lines with prefix `sc-drop-`, and the service logs. The SYN rate at the WAN and at the DMZ is computed from the captures with
`tshark -z io,stat`, not from the attack tool's own output.

### 2.6 Threats to validity

- Attacker, router and services share one physical machine. CPU pinning separates them in the
  hardened profile; in baseline a loss of availability can come from CPU contention as well as
  from the network path, and the two are not separated by this experiment.
- Packet forwarding between the VM and the namespaces is done by the host kernel on the cores of
  the VM's I/O threads; a flood therefore loads CPUs 10-11, not a separate router device.
- The 50 Mbit/s bottleneck is imposed. With another rate the queuing results change.
- Residents are emulated from 50 addresses on one host; real residents arrive over independent
  paths.
- Locust is closed-loop: when the server slows down, it offers less. Where Locust is the load
  tool, the offered rate is reported as measured, not as configured.
- LoadClient reaches the lab through a one-to-one address translation inside `sc-res`
  (`network/nftables-resident-nat.nft`), because its per-resident source addresses are fixed
  loopback addresses. The translation is on the client side of the WAN and adds no hop.
- Every JVM in a namespace runs with `-Djdk.net.hosts.file=/dev/null`: the JDK's HTTPS server
  otherwise looks up the name of each client address, which stalls where no resolver is
  reachable. A deployment with a reachable resolver would pay that look-up per new connection.
- Three repetitions show the order of magnitude and gross instability, not a confidence interval.

## 3. Defence in depth, layer by layer

Each entry names the mechanism, the file and place that implements it, and the evidence that
shows it acting.

### Layer 2: segments

- One veth pair per zone, each in its own namespace: a zone shares a Layer 2 segment with the
  router only. There is no frame path from the sandbox to the OT zone (`netns-up.sh` step 2).
- The officer station shares the Safety segment with the emergency service (flow F6 is delivered
  without crossing the router). That is stated as a limit; the emergency service authenticates
  the peer by address, client certificate and login.
- The WAN bridge has no spanning tree and no other port than the router and the VM.
- Packet Tracer counterpart: VLANs 10 to 50, port security, BPDU guard, DTP off, unused native
  VLAN (`network/packet-tracer-spec.md` sections 5 and 6).
- Evidence: `ip -br link` and `bridge link` output; `verify-isolation.sh` checks P3.

### Layer 3: routing and address policy

- Only `sc-router` forwards (`ip_forward=1` there and nowhere else). It has no default route.
- `forward` chain, policy drop, and one rule per permitted flow that names the arrival interface,
  the departure interface, the source address and the destination address
  (`nftables-hardened.nft` and `nftables-baseline.nft`, section C, rules commented F1 to F8).
  F7 (metric datagrams to monitor:9700/udp) admits the four reporting services and the probe
  station 10.50.20.9, each only from its own zone interface; the monitor reports to itself
  locally. These are exactly the sources the collector is configured with (`<proc>.host`).
- Explicit, logged and counted drops: sandbox to OT (`log_drop_sandbox_ot`), anything else from
  the sandbox (`log_drop_sandbox`), anything from the WAN but banking:8443 (`log_drop_wan`).
- Hardened: source address must match the arrival interface (`pre_raw`), strict reverse-path
  filter, all fragments dropped before reassembly (`pre_defrag`).
- IPv6 is disabled in every namespace, and the table is of family `inet` with policy drop, so
  there is no unfiltered second protocol.
- Evidence: `verify-isolation.sh` parts A, B, C, F; counters `cnt_drop_sandbox_ot`,
  `cnt_drop_wan`, `cnt_drop_spoof`, `cnt_drop_fragment`; Nmap output from Kali.

### Layer 4: transport

- Flow rules match protocol and destination port and only the first packet of a connection
  (`ct state new`); the rest is accepted as established. Replies need no rule of their own.
- Hardened, on WAN to banking:8443 (`wan_8443` chain): new connections per source per second,
  tracked connections per source, new connections in total per second, in that order. A SYN
  refused here never becomes a connection-table entry.
- Hardened: packets in an invalid connection state, TCP flag combinations no stack sends, and new
  flows that do not start with a bare SYN are dropped; connection tracking does not pick up
  flows mid-stream.
- SYN cookies at the banking listener (hardened).
- Egress queuing on `rt-ot` and `rt-safety`: tcp 9444 and 9543 in the first strict-priority band,
  tcp 9443 in the second, the rest in the third, under a 50 Mbit/s HTB class (`tc-qos.sh`).
  Baseline: one FIFO at the same rate.
- Evidence: counters `cnt_drop_syn_source`, `cnt_drop_conn_limit`, `cnt_drop_syn_global`,
  `cnt_drop_invalid`, `cnt_drop_bogus_tcp`; SYN rate at WAN against DMZ from the captures;
  `tc-qos.sh show` (bytes and packets per band, backlog, drops).

### Layers 5 and 6: session and presentation

- TLS 1.3 only on every TCP link, certificates from the project CA with the zone addresses as
  subject alternative names; client certificates required on links into city and emergency.
- Each listener also checks the peer address against its allowlist
  (`*.allowedPeers` in `config/netns.properties`), which repeats the flow table inside the
  service.
- Evidence: `nmap --script ssl-enum-ciphers`; the TLS 1.2 attempt of case E6 with its plaintext
  `protocol_version` alert in the capture.

### Layer 7: application

- Public API: token bucket per source and global, bounded worker queue with immediate `429` or
  `503`, body limit, header timeout, lock-out, bearer tokens in the header only, `Origin` check.
- Command channel: Ed25519-signed envelope, capability token with scopes, anti-replay (time
  window, nonce cache, sequence window), signed receipts, hash-chained audit log with witnessed
  checkpoints. Not switchable.
- Priority path: own listener, worker pool and queue in the city for 9444.
- Evidence: Locust status tables, `AttackClient` and the Kali cases E1 to E4, audit records.

### Below the network: operating system

- Each service is a transient systemd unit with its own user, an empty capability bounding set,
  `NoNewPrivileges`, a read-only file system view in which only its own `run/<service>` exists
  and is writable, a system call filter, and cgroup limits; crypto has the tightest
  (256 MB, half a CPU, one core). `network/sandbox-run.sh`.
- The audit log is append-only at file-system level (`chattr +a`) for its own writer.
- Evidence: `verify-isolation.sh` parts D and E; `sandbox-run.sh status`.

## 4. Results: isolation (criterion 8)

Source: `evidence/phase6/verify-isolation-<profile>.txt`.

| Check group | Baseline: passed / failed / skipped | Hardened: passed / failed / skipped |
|---|---|---|
| P preconditions | _to fill_ | _to fill_ |
| A sandbox may not initiate (7 checks) | _to fill_ | _to fill_ |
| B from the WAN only 8443 answers (10 checks) | _to fill_ | _to fill_ |
| C permitted flows and their neighbours (12 checks) | _to fill_ | _to fill_ |
| D OS users, files, running units | _to fill_ | _to fill_ |
| E audit log append-only | _to fill_ | _to fill_ |
| F drop counters increased | _to fill_ | _to fill_ |
| Date and time of the run | _to fill_ | _to fill_ |

Reconnaissance from Kali (source: `nmap-banking-<profile>.nmap`, `nmap-zones-<profile>.nmap`):

| Target | Ports reported open | Ports reported filtered | Service and version detected | Scan duration |
|---|---|---|---|---|
| 10.50.10.2, baseline | _to fill_ | _to fill_ | _to fill_ | _to fill_ |
| 10.50.10.2, hardened | _to fill_ | _to fill_ | _to fill_ | _to fill_ |
| 10.50.20.2, 10.50.30.2, 10.50.40.2, 10.50.50.2, 10.50.0.1 (both profiles) | _to fill_ | _to fill_ | | _to fill_ |

## 5. Results: latency and availability (criteria 1, 2, 3)

Latency columns: fiat EV charging, milliseconds, measured window only. One row per run.

| Scenario | Profile | Run | Offered rate (req/s) | Successful throughput (req/s) | p50 | p95 | p99 | Error rate (%) | Legit rejections 429+503 (%) | Emergency availability (%) | Telemetry availability (%) | SYN/s at WAN | SYN/s at DMZ |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| normal | baseline | 1 | | | | | | | | | | | |
| normal | baseline | 2 | | | | | | | | | | | |
| normal | baseline | 3 | | | | | | | | | | | |
| normal | baseline | median | | | | | | | | | | | |
| normal | hardened | 1 | | | | | | | | | | | |
| normal | hardened | 2 | | | | | | | | | | | |
| normal | hardened | 3 | | | | | | | | | | | |
| normal | hardened | median | | | | | | | | | | | |
| synflood | baseline | 1 | | | | | | | | | | | |
| synflood | baseline | 2 | | | | | | | | | | | |
| synflood | baseline | 3 | | | | | | | | | | | |
| synflood | baseline | median | | | | | | | | | | | |
| synflood | hardened | 1 | | | | | | | | | | | |
| synflood | hardened | 2 | | | | | | | | | | | |
| synflood | hardened | 3 | | | | | | | | | | | |
| synflood | hardened | median | | | | | | | | | | | |
| udpflood | baseline | 1 | | | | | | | | | | | |
| udpflood | baseline | 2 | | | | | | | | | | | |
| udpflood | baseline | 3 | | | | | | | | | | | |
| udpflood | baseline | median | | | | | | | | | | | |
| udpflood | hardened | 1 | | | | | | | | | | | |
| udpflood | hardened | 2 | | | | | | | | | | | |
| udpflood | hardened | 3 | | | | | | | | | | | |
| udpflood | hardened | median | | | | | | | | | | | |
| httpflood | baseline | 1 | | | | | | | | | | | |
| httpflood | baseline | 2 | | | | | | | | | | | |
| httpflood | baseline | 3 | | | | | | | | | | | |
| httpflood | baseline | median | | | | | | | | | | | |
| httpflood | hardened | 1 | | | | | | | | | | | |
| httpflood | hardened | 2 | | | | | | | | | | | |
| httpflood | hardened | 3 | | | | | | | | | | | |
| httpflood | hardened | median | | | | | | | | | | | |
| combined | baseline | 1 | | | | | | | | | | | |
| combined | baseline | 2 | | | | | | | | | | | |
| combined | baseline | 3 | | | | | | | | | | | |
| combined | baseline | median | | | | | | | | | | | |
| combined | hardened | 1 | | | | | | | | | | | |
| combined | hardened | 2 | | | | | | | | | | | |
| combined | hardened | 3 | | | | | | | | | | | |
| combined | hardened | median | | | | | | | | | | | |

Probe detail (source: probe CSVs), one row per run:

| Run | Emergency Override: attempts | ok | late (over 250 ms) | failed | availability (%) | worst latency (ms) | Telemetry: `telemetry_avail_pct` at the end of the window | lowest value during the window |
|---|---|---|---|---|---|---|---|---|
| | | | | | | | | |

Latency of the other flows (median of three runs, `normal` and `combined`):

| Flow | Profile | Scenario | p50 | p95 | p99 | Meets 250 ms at p95 (yes / no) |
|---|---|---|---|---|---|---|
| EV charging, fiat | | | | | | |
| Transit pass | | | | | | |
| Utility | | | | | | |
| EV charging, crypto | | | | | | |

Verdict per criterion, to be written only after the tables are complete:

| # | Criterion | Condition it is judged on | Result (met / not met, with the median) |
|---|---|---|---|
| 1 | p95 of normal actuation at most 250 ms under load | `normal` hardened, fiat EV charging | _to fill_ |
| 2 | Emergency Override availability at least 99.5 % during the flood | `synflood`, `httpflood`, `combined`, hardened | _to fill_ |
| 3 | Telemetry availability at least 99.5 % during the flood | same | _to fill_ |
| 8 | Crypto adapter cannot reach OT actuators at network level | section 4, group A; counters | _to fill_ |

## 6. Results: what the router did

Per run, differences between the counter snapshots after and before
(`<run>-counters-after.txt`, `-before.txt`) and the tc statistics (`<run>-tc.txt`).

| Run | Attack rate measured (packets/s or req/s) | `cnt_drop_syn_source` | `cnt_drop_conn_limit` | `cnt_drop_syn_global` | `cnt_drop_spoof` | `cnt_drop_invalid` | `cnt_drop_wan` | F1 accepted | Conntrack entries at end |
|---|---|---|---|---|---|---|---|---|---|
| | | | | | | | | | |

| Run | Interface | Band 0 (9444, 9543): packets / dropped / max backlog | Band 1 (9443): packets / dropped / max backlog | Band 2 (rest): packets / dropped / max backlog | HTB overlimits |
|---|---|---|---|---|---|
| | `rt-ot` | | | | |
| | `rt-safety` | | | | |

Capture summary per scenario (one representative run each; source: Wireshark Conversations and
I/O graph):

| Scenario, profile | Capture file | Packets | Duration (s) | Distinct sources | SYN without answer (%) | Figure (screenshot id) |
|---|---|---|---|---|---|---|
| | | | | | | |

## 7. Results: trust-boundary cases

Scripted cases (source: `evidence/phase6/attack-<profile>.txt`):

| Profile | Cases blocked / total | Cases not blocked (name, reply) | Date and time |
|---|---|---|---|
| baseline | _to fill_ / 19 | _to fill_ | _to fill_ |
| hardened | _to fill_ / 19 | _to fill_ | _to fill_ |

Manual cases from Kali. One row per case of `network/kali-runbook.md` section 3. "Blocked at" is the first layer that
stopped the attempt.

| Case | Attempt | Observed answer | Capture file and what it shows | Server log line (time, service, text) | Audit record (index, reason) or unchanged index | Blocked at |
|---|---|---|---|---|---|---|
| E1a | tcpreplay of a recorded payment | | | | | |
| E1b | HTTP replay: same Idempotency-Key, after logout, reused txRef | | | | | |
| E1c | Replayed command envelope from the DMZ | | | | | |
| E2a | Modified request body | | | | | |
| E2b | Forged session token | | | | | |
| E2c | Forged command sent to the city from the WAN | | | | | |
| E2d | Forged signature from the DMZ | | | | | |
| E3a | Resident reads another resident's payment | | | | | |
| E3b | Merchant outside its targets | | | | | |
| E3c | Resident contacts the emergency service | | | | | |
| E3d | Bank key used for override or throttle | | | | | |
| E3e | Foreign origin; token in a cookie | | | | | |
| E4a | SQL injection strings at login | | | | | |
| E4b | sqlmap on login and pay | | | | | |
| E4c | Command injection in the target | | | | | |
| E4d | Oversized and deeply nested body | | | | | |
| E5 | Direct connection to OT ports from the WAN and from the sandbox | | | | | |
| E6 | TLS 1.2 downgrade | | | | | |

Tuning log (trade-off 2: limit against legitimate drops). One row per value tried:

| Parameter | Old value | New value | Run that motivated the change | Legit rejections before / after (%) | Flood admitted before / after |
|---|---|---|---|---|---|
| | | | | | |

## 8. Cloud / VM deployment (Task 1.B)

Procedure: `network/kali-runbook.md` section 8. The cloud VM runs the same namespaces, rule set
and sandbox units with tcp 8443 published; it is observed, not attacked.

| Item | Value |
|---|---|
| Provider, region, instance type, OS image | _to fill_ |
| Provider firewall rules | _to fill_ |
| Ports open from outside (Nmap from the student's machine against the student's own VM) | _to fill_ |
| TLS versions and cipher suites offered | _to fill_ |
| `verify-isolation.sh` on the VM: passed / failed / skipped | _to fill_ |
| Unsolicited connections to 8443 in 24 h, and how many were rejected | _to fill_ |
| SSH login attempts in 24 h (if port 22 was reachable) | _to fill_ |
| Observation period (UTC) | _to fill_ |

Design of the cloud profile: the host translates the destination only and keeps the client's
source address, so the router's per-source limits and banking's token bucket act per client as in
the lab. Stated limits: clients behind one carrier-grade NAT share one budget; beyond 65 536
concurrently tracked sources only the global limit applies; the router has a default route in
this mode, and the host guard table is what keeps the lab from opening connections outwards. Risks observed and how the design answers them:
_to fill, one paragraph, from the table above_.

## 9. Packet Tracer model (Task 1.D)

Build sheet: `network/packet-tracer-spec.md`. Results of its verification table (section 9
there) and the list of commands Packet Tracer did not accept:

| Item | Value |
|---|---|
| PDUs V1 to V21: as expected / deviating | _to fill_ |
| Matches on the explicit sandbox to OT deny | _to fill_ |
| Packets in the priority class after V14 and V17 | _to fill_ |
| Commands rejected by Packet Tracer | _to fill_ |
| Screenshots PT-1 to PT-12 | _to fill (file names)_ |

## 10. Screenshot index

| Id | Content | File |
|---|---|---|
| S-01 | `sandbox-run.sh status`: five units, users, namespaces, no capabilities | |
| S-02 | Kali VM CPU pinning | |
| S-03, S-04 | `verify-isolation.sh` output | |
| S-10, S-11 | Nmap output; SYN scan at WAN against DMZ in Wireshark | |
| S-20 to S-22 | SYN flood: I/O graphs WAN and DMZ, counters, dashboard | |
| S-30, S-31 | HTTP flood: Locust summary, dashboard | |
| S-40 to S-50 | Trust-boundary cases | |
| S-60 to S-63 | Cloud VM: firewall rules, Nmap from outside, counters after 24 h, instance deleted | |
| PT-1 to PT-12 | Packet Tracer | |
