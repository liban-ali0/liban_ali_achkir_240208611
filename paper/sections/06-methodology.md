# VI. Experimental Methodology

*Draft 2. Written from the experiment procedure and tooling at commit `00bdd94` (`network/`, `docs/report/07-results-dev.md`, `docs/report/09-network-verification.md`, `network/kali-runbook.md`, `tr.smartcity.tools`). This section describes how the measurements are made and reports no result. When it was written, the single-host runs of subsection A had been made and no run in the network-namespace testbed had been made. Items marked* [pending] *depend on code or decisions that are not yet in the repository.*

This section defines the testbed, the two compared configurations, the workload, the attack conditions, and the pass criteria for the requirements of Section III-H. Every criterion was fixed before the first run. Results are reported in Section VII.

## A. Test Environments

All experiments run on one physical host with 12 logical CPUs and 30 GB of memory, running Linux 6.12 and OpenJDK 27.0.1. Two environments are used, and every reported figure names the one it comes from.

*Single-host profile.* The five services run as separate JVM processes on loopback addresses, one address per zone, with the load generator, the flood, and the probes on the same machine. An orchestration tool (`RunExperiment`) provisions fresh keys and an empty database for each repetition, starts the services, runs the workload, stops the services, and verifies the audit log against the witness checkpoints. This profile has no router, no packet filter, and no operating-system confinement. It is used to validate the measurement pipeline, to compare the application-level defenses on equal terms, and to tune the rate limiter. Its results are not evidence for NFR1 to NFR3, which concern the network.

*Namespace testbed.* The five services run in five Linux network namespaces, one per zone, each joined by a virtual Ethernet pair to a sixth namespace that acts as the only router. A bridge attached to the router represents the public network (WAN). Legitimate clients and the attacker are both on this WAN segment and reach the zones only through the router. Table XI gives the address plan.

**TABLE XI. TESTBED ADDRESS PLAN AND CPU ALLOCATION**

| Element | Address | CPUs (hardened profile) |
|---|---|---|
| Router, WAN side | 10.50.0.1 | host kernel |
| Resident clients (50 source addresses, one load generator) | 10.50.0.101–150 | 8–9 |
| Attacker (Kali Linux virtual machine) | 10.50.0.50 | 10–11 |
| `banking`, DMZ | 10.50.10.2 | 4–7 |
| `emergency`, Safety zone; officer and probe station | 10.50.20.2; 10.50.20.9 | 0–3; 0–3 |
| `crypto`, Sandbox zone | 10.50.30.2 | 8 |
| `city`, OT zone | 10.50.40.2 | 0–3 |
| `monitor`, Management zone | 10.50.50.2 | 9 |

Each service runs as a transient `systemd` unit under its own operating-system user, with an empty capability bounding set, a read-only file-system view in which only its own run directory is writable, a system-call filter, and control-group limits on memory, CPU, and tasks. The router forwards only the flows of Table VI under a default-drop policy, and it has no default route, so that no experiment traffic can leave the 10.50.0.0/16 range. A separate host rule set prevents the attacker machine from reaching host services.

A virtual Ethernet link has no transmission rate of its own, so no queue forms on it and a scheduling policy would have no observable effect. The router's egress toward the OT and Safety zones is therefore shaped to 50 Mbit/s in both profiles. This bottleneck is imposed, and the queuing results depend on it (Section VI-I).

The topology is also specified as a Cisco Packet Tracer model: one router that holds the inter-zone access control lists and a low-latency queuing policy, a distribution switch and two access switches, one VLAN per zone (10 DMZ, 20 Safety, 30 Sandbox, 40 OT, 50 Mgmt), and a resident wireless network behind address translation on the WAN side. The access control lists restate the flow table of Table VI in IOS syntax, so that each rule of the running nftables policy has a counterpart in the model. The specification is a design artifact; the Packet Tracer file was not built, and no result in this paper comes from Packet Tracer.

The packet-level risks considered in this design, by layer, and their countermeasures are the following. At layer 2: MAC flooding, ARP spoofing, VLAN hopping, spanning-tree manipulation, and rogue DHCP servers, answered in the specified model by port security, BPDU guard, disabled trunk negotiation with an unused native VLAN, and DHCP snooping, and in the testbed by the absence of any shared layer-2 segment between zones. At layer 3: source-address spoofing, routed lateral movement, and fragmentation, answered by per-interface source checks, a default-deny forwarding policy, and the dropping of fragments. At layer 4: SYN and UDP floods, scans, and starvation of the priority channel, answered by per-source and global limits on new connections, SYN cookies, the dropping of invalid packets, and strict-priority queuing. At layers 5 to 7: protocol downgrade, replay, request floods, injection, and forged or out-of-scope commands, answered by TLS 1.3 with mutual authentication, the signed envelope with replay protection, admission control, strict input validation, and capability tokens. The residual risks, among them a flood from many addresses and a wireless network with a shared passphrase, are listed with the specification.

## B. Compared Configurations

Two configurations are compared. They differ only in the denial-of-service defenses of Table XII. TLS 1.3, command signatures, capability checks, replay protection, parameterized SQL, the zone-forwarding policy, and the absolute resource-safety limits are identical in both, because they have no switch. The comparison therefore measures the effect of the DoS defenses and does not measure the cost of command verification, which is obtained separately (Section VI-G).

**TABLE XII. DEFENSES THAT DIFFER BETWEEN THE PROFILES**

| Defense | Layer | Baseline | Hardened (configured starting value) |
|---|---|---|---|
| Anti-spoofing per interface, reverse-path filter | 3 | Off | On |
| Fragment drop | 3 | Off | On |
| Invalid connection states and impossible TCP flags dropped | 4 | Off | On |
| New connections per source on port 8443 | 4 | Unlimited | 10/s, burst 20 |
| Tracked connections per source on port 8443 | 4 | Unlimited | 20 |
| New connections in total on port 8443 | 4 | Unlimited | 300/s |
| SYN cookies at the `banking` listener | 4 | Off | On |
| Egress scheduling toward the OT and Safety zones | 2–4 | One FIFO queue at 50 Mbit/s | Three strict-priority bands at 50 Mbit/s; ports 9444 and 9543 in the first |
| CPU pinning and quotas per service | Host | Off | On (Table XI) |
| Token bucket on the public API | 7 | Off | 20 requests/s per source, burst 40; 400 requests/s in total |
| Separate listener, worker pool, and queue for priority commands in `city` | 7 | Off | On |

The hardened values are starting values. If a run without attack shows that a limit rejects legitimate traffic, the limit is changed, and the old value, the new value, and the run that motivated the change are recorded and reported as part of the second trade-off of Section VIII.

## C. Workload and Run Procedure

The legitimate workload consists of 50 seeded resident accounts that together offer 200 payment requests per second: 70% fiat EV charging, 15% transit pass, 10% utility payment, and 5% EV charging paid in cryptocurrency. Each resident logs in once, uses one kept-alive HTTPS connection, and sends from its own source address, so that the per-source limits act on residents individually, as they would on separate customers. At 4 requests per second per resident, the workload stays below the per-source limits of Table XII by design. The hourly limit on crypto-funded actuations (five per user, Section V-E) is switched off for the load runs (`RunExperiment --crypto-limit 0`, recorded with each run), because the mix sends about 28 crypto payments per resident in one run; the saved results were measured before the limit existed.

A run has the following timeline. Packet capture starts 5 s before the load. The availability probes and the legitimate load start at T0. The first 20 s are warm-up and are discarded. The attack, if any, starts at T0 + 20 s and lasts the whole 120 s measured window. Before each run the filter rule set is reloaded, which resets its counters and meters, and the router's connection-tracking table is flushed.

The load generator (`LoadClient`) is open-loop: arrivals form a Poisson process driven by the clock and a fixed seed, so a slow server does not lower the offered rate. Latency is measured at the client, from the instant a request was due to the instant its complete response was read, so that time spent waiting inside the generator counts against the system. A request is successful only if the payment is reported as committed and, for an actuating payment, the response carries a receipt that verifies under the public key of the City Controller. For each run the following are reported separately: offered rate, successful throughput, the 50th, 95th, and 99th percentile latency of successful requests, the error rate, and the share of legitimate requests rejected by a limiter (HTTP 429 or 503). The primary figure for NFR1 is fiat EV charging in the hardened profile without attack. The other payment types are reported beside it, and the requirement is claimed only for the types that meet it.

Each condition is run three times in each profile, with the same accounts and workload. Every run is reported, together with the median of the three.

The single-host runs made so far used a shortened window of 30 s after a 10 s warm-up, which gives 290 probes per run; one late probe then equals 0.34 percentage points, so these runs cannot resolve the 99.5% criterion more finely than "no probe missed". They are reported with that limitation and are to be repeated at full length. A Locust script that reproduces the same workload serves as a second, closed-loop generator; where it is used, the offered rate is reported as measured.

## D. Availability Probes

Availability of the two priority functions is measured by an external probe (`AvailabilityProbe`) and never taken from metrics that the services report about themselves. Two probes run during every run:

1. **Emergency Override.** Issued from the officer station on the Safety LAN (10.50.20.9), with the officer's client certificate and login, through `emergency` to the priority listener of `city`. This is the complete path an operator would use.
2. **Grid telemetry.** A signed telemetry read sent from the Management zone under the `monitor` identity to the priority listener of `city`.

Each probe issues one request every 100 ms on an absolute timetable, which gives 1200 attempts in the measured window. A probe is counted as successful only if a valid, correctly signed response arrives within 250 ms of its scheduled time. It is counted as a failure if the response is late, absent, an error or rejection, or carries an invalid signature, or if the request could not be sent in its slot because the prober itself was blocked. Because the deadline is counted from the scheduled time and not from the actual send time, a stalled prober cannot hide an outage. Availability is the number of successes divided by the number of attempts. The 99.5% requirement (NFR2) allows at most 6 failures in 1200.

The probe processes run on CPUs that are shared neither with the attacker machine nor with the load generator. In the hardened profile the load generator shares CPUs 8–9 with `crypto` and `monitor`, which is noted as a threat to validity.

## E. Attack Conditions

Table XIII lists the conditions. All attack traffic originates from the Kali Linux virtual machine on the WAN segment and targets the public interface (boundary B1), which is the position of adversary A1.

**TABLE XIII. ATTACK CONDITIONS**

| Condition | Tool and traffic | Layer |
|---|---|---|
| Normal | None | – |
| SYN flood | `hping3` in flood mode, TCP SYN to `banking` port 8443 [@rfc4987] | 4 |
| HTTP flood | Locust, 400 concurrent unauthenticated clients sending login and payment requests as fast as the connection allows [@tripathi2022appdos] | 7 |
| Combined | SYN flood and HTTP flood at the same time | 4 and 7 |

The four conditions, two profiles, and three repetitions give the 24 runs of Table IV. The availability requirement is judged on the three flood conditions in the hardened profile; the baseline runs show what the same floods do without the defenses.

Three supplementary runs are made outside the matrix and reported separately: a SYN flood with forged source addresses, a UDP flood against the public address and the metrics port, and an HTTP flood that uses real account names with wrong passwords. The last one tests whether the account lockout of SR10 can be turned against legitimate residents, and its outcome is reported as a residual risk if it can.

The flood rate is not taken from the attack tool's own output. The SYN rate is computed from the packet captures on the WAN side and on the DMZ side of the router, which shows both the offered flood and the share that passed the filter.

## F. Security Verification Cases

The security requirements are verified by attempts that must fail, made without background load. Because every link uses TLS 1.3, a packet capture shows which endpoints communicated and how the connection ended, but not the payload. Each case is therefore documented by three artifacts with matching timestamps: the capture, the rejection line in the server log, and either the `REJECTED` audit record with its reason code or evidence that the audit index did not advance. Table XIV maps the cases to the requirements.

**TABLE XIV. SECURITY VERIFICATION CASES**

| Case | Attempt | Position | Requirement | Expected outcome |
|---|---|---|---|---|
| E1 | Packet-level replay of a recorded payment; reuse of an expired session token; replay of a signed command envelope, stale timestamp, sequence rewind | WAN; DMZ | SR3, SR10 | No second payment; HTTP 401; `REPLAY_NONCE`, `STALE_TIMESTAMP`, `REPLAY_SEQUENCE` |
| E2 | Modified request body; forged session token; command sent to `city` from the WAN; forged signature and token used with another key | WAN; DMZ | SR2, SR4, SR5 | HTTP 400 or 401; no route; `BAD_SIGNATURE`, `BAD_TOKEN` |
| E3 | Resident reads another account; request outside the caller's assigned targets; resident contacts `emergency`; bank identity used for override or throttle; foreign `Origin`, token sent as a cookie | WAN; DMZ | SR2, SR10, SR11 | Own data only or HTTP 403; no route; `OUT_OF_SCOPE`; HTTP 403 and 401 |
| E4 | SQL injection strings and `sqlmap` on login and payment; shell metacharacters in the target identifier; oversized and deeply nested bodies | WAN | SR4 | HTTP 401, 400, or 413; no parameter reported injectable; no outbound connection |
| E5 | Connection attempts to OT, Sandbox, and Management ports from the WAN, and to `city` from inside the sandbox namespace | WAN; Sandbox | NFR3, SR5 | No response; drop counters increase; nothing appears in the OT-side capture |
| E6 | TLS 1.2 handshake against the public port | WAN | SR1 | `protocol_version` alert |

Cases at the DMZ position represent adversary A3, who already controls the banking host and uses its key and capability token.

Isolation (NFR3, SR5, SR7) is additionally checked by a script that reports one pass or fail line per check together with the command that was run. A connection that must be blocked passes only if it times out, since the router drops and never rejects. The script tests network reachability and file access separately: that the sandbox cannot initiate any connection, that only port 8443 answers from the WAN, that each permitted flow works while its neighboring ports do not, that each service user can read only its own directory, and that the audit log is append-only for its writer. Reconnaissance with Nmap from the attacker machine is recorded for both profiles.

Requirements that cannot be exercised from outside are verified by automated tests against the real classes, and the paper cites the test output of the evaluated commit: refusal of clients without an accepted certificate (SR1); detection of modified, deleted, reordered, and truncated audit records, and of a fully rewritten log, against the witness checkpoints (SR8); rejection of forged, replayed, oversized, and wrong-source metric datagrams (SR9); receipt validation (SR13); and payment consistency under a lost request, a lost reply, repeated losses, a restart of either side, and a tampered receipt (SR12). These tests demonstrate the behavior of the implementation under injected faults. They are not measurements of the deployed system.

The cases at the DMZ and Sandbox positions are issued by an attack client (`AttackClient`) that holds the key material of the assumed adversary and reports each case as blocked or not blocked together with the server's reply and the audit index. Its 19 cases are also part of the regression suite, where the harness is additionally pointed at a stub that executes every command it receives and must then report the cases as not blocked; this guards against a harness that reports success unconditionally.

*[pending]* No test yet shows that TLS early data is refused (SR1).

## G. Supporting Measurements

**Verification cost.** The latency contribution of each stage of the verification pipeline (queue wait, session check, capability check, signature verification, replay validation, execution, audit persistence, receipt signing) is to be obtained from monotonic timestamps inside `city` during the normal-condition runs. *[pending]* At the inspected commit only the total processing time per command is recorded.

**Signature algorithms.** A microbenchmark times signing and verification with HMAC-SHA256, Ed25519, ECDSA P-256, and RSA-2048 over a 300-byte message, the size of a command envelope, after a discarded warm-up. One command round trip is counted as two signatures and two verifications. The result supports the first trade-off of Section VIII. It is not a substitute for the end-to-end latency measurement.

**Audit exposure.** The interval between an audit record and the checkpoint that covers it is measured, since records after the last checkpoint are not protected against an attacker who controls the log.

**Static analysis.** The compiled classes are analyzed with SpotBugs and the FindSecBugs plug-in at maximum effort and the lowest confidence threshold, before and after the fixes. Every finding is classified against the source, and at least one confirmed defect is reported with its patch.

## H. Evidence and Reproducibility

Each run is identified as `<condition>-<profile>-<n>` and produces: packet captures on the WAN, DMZ, and OT sides of the router; filter and queue counters before and after; both probe logs with one line per attempt; the load generator's per-request log; kernel log lines of dropped packets; and the service logs. The configuration files, filter rule sets, scripts, and seeds are part of the submitted source, and the commit identifier, kernel, JDK, and tool versions are recorded with the results. Raw captures are kept outside the submitted archive because of its size limit; the tables and figures of Section VII are derived from them.

## I. Threats to Validity

- **Shared host.** The attacker, the router, and the services share one physical machine. CPU pinning separates them in the hardened profile only. A loss of availability in the baseline profile can therefore come from CPU contention as well as from the network path, and this experiment does not separate the two causes.
- **Shared CPUs.** In the hardened profile the legitimate load generator shares two CPUs with the `crypto` and `monitor` services, and the probes share CPUs with the services they measure.
- **Router cost.** Forwarding between the attacker machine and the namespaces is done by the host kernel, not by a separate device, so a flood consumes host CPU time that a hardware router would absorb.
- **Imposed bottleneck.** The 50 Mbit/s rate is chosen, not measured from a real link. The queuing results would differ at another rate.
- **Workload realism.** Fifty residents are emulated from one host over a loss-free virtual link with negligible propagation delay. The reported latency excludes wide-area delay and is a lower bound for a real deployment.
- **Attack scale.** A single attacker machine with one address, apart from the forged-source run, is not a distributed attack. The results show the behavior of the mechanisms at the tested rates and do not establish resistance to volumetric attacks that exhaust the access link [@zargar2013ddos].
- **Simulated endpoints.** Actuators, payment rails, and the cryptocurrency provider are simulated. Their real latency and failure behavior are not part of the measurement.
- **Repetitions.** Three runs per condition show the order of magnitude and gross instability. They do not support confidence intervals, and none are reported.
- **Closed-loop load.** If the closed-loop generator is used, a slow server reduces the offered load, which can make latency under attack look better than it would under a constant arrival rate.

---

Notes and open points (not part of the paper text):
- **Run count.** The build session's runbook treats the UDP flood as a fifth scenario with three runs per profile (30 runs). This draft keeps the approved 24-run matrix of Table IV and lists the UDP flood, the forged-source SYN flood, and the lockout flood as supplementary runs. Decide which is intended; Table IV and the runbook should agree.
- **Load and attack clients** now exist (`LoadClient`, `AttackClient`, `RunExperiment`); the runbook still has placeholders for their command lines in places.
- **Per-stage timing** is still absent: `CityMain` records only `cmd.latency`.
- **Early data.** No test and no runbook case covers TLS 1.3 early data; SR1's evaluation row asks for it.
- **Wrong-certificate attempts** exist as unit tests (`LineTransportTest`), not as a testbed case. The evaluation row of SR1 can be satisfied from the test output; say so in Section VII.
- **Merchant.** Case E3 is worded "outside the caller's assigned targets". At `0b1ab00` the runbook's E3b describes a merchant viewing a payment outside its targets (expected 404); only the Javadoc of `AuthService.createUser` still says "may pay for".
- The rate-limit versus workload concern from the last round is resolved: each resident has its own source address at 4 requests/s.
- Tool versions (nftables, iproute2, hping3, Nmap, Locust, sqlmap, Wireshark, Kali release) are to be filled from the machine at the time of the runs; the build session's rootless rehearsal reports nftables 1.1.7 and iproute2 7.3.
- The host figures (12 CPUs, 30 GB) are from the build session's notes; CPU count, kernel, and JDK were confirmed on the machine on 2026-12-24.
- The single-host flood in `RunExperiment` is 256 connections from one address generated inside `LoadClient`; it is a different flood from the Locust one of Table XIII (400 clients from Kali). Section VII must name which flood each figure belongs to.
- Consolidation: Tables XI and XIV and subsection H can move to an appendix; target for this section is about 800 words.
- **Runs made so far (33f14a6).** The first namespace runs were made by the build session as root in a Debian 12 KVM guest (12 vCPUs, 3-4 GiB) on the development host, with `hping3` inside the guest, not with the Kali VM and not on the host described in subsection A. If the final runs also use a VM, subsection A and Table XI must describe that environment (kernel, CPU pinning inside the guest). The HTTP flood needs about 6 GiB free.
