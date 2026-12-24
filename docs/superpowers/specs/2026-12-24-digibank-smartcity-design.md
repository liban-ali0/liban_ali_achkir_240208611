# DigiBank / SmartCity IT-OT Bridge: Design Baseline

Date: 2026-12-24. Status: approved 2026-12-24 with the corrections of review round 2, all incorporated below. Course: CENG 501 term project.

## 1. Intent

Build a Java prototype of the bridge between DigiBank (IT) and the CityController (OT) that
demonstrably meets the four constraints of the brief: p95 actuation latency of 250 ms or less,
99.5% availability of Emergency Override and grid telemetry during a flood on the public portal,
zero-trust compartmentalisation, and non-repudiable, replay-resistant, auditable commands.
The evidence has to come from the network (packet traces, Kali runs, measured numbers), because
this is a networks course; application-level checks alone are not enough.

## 2. Goals, non-goals, anti-goals

Goals
- Five separate OS processes in five network zones (DMZ/IT, Sandbox, OT, Safety, Management), with isolation enforced below the JVM.
- Ed25519-signed commands, capability tokens, anti-replay, TLS on every TCP link (the UDP
  metric datagrams are individually authenticated instead).
- Tamper-evident audit logging with independent process-level checkpoint storage (not
  absolutely immutable storage; see the limitations in section 7).
- Live dashboard: p95 latency, throughput, error rate, availability, intrusion alerts.
- A baseline (defences off) and a hardened profile, so before/after numbers can be measured.
- The five patterns visible as named classes.
- Everything the later Kali, Locust, Wireshark, Packet Tracer and SpotBugs work needs.

Non-goals
- Real payment rails, real cryptocurrency networks, real actuators (all simulated).
- Rewriting or reverse-engineering `digibank.exe`.
- High availability across hosts, key rotation, HSMs.

Anti-goals
- Claiming an isolation or availability property that was not measured.
- A code base so large that the patterns are hard to find.

## 3. Constraints

- JDK 27 is installed; no Maven or Gradle. Build with `javac` and shell scripts.
- Compile with `--release 21` so SpotBugs/FindSecBugs can read the class files and the code
  runs on a stock cloud VM.
- Submission zip must be 5 MB or less. H2 (about 2.6 MB) is therefore downloaded by `build.sh`
  with a pinned SHA-256 and is not placed in the zip. Tools (SpotBugs, Jazzer) likewise.
- No third-party library other than H2. JSON, SMTP and the test harness are written in-house.
- The netns profile needs root on a Linux host; the dev profile does not.

## 4. Approaches considered

1. One JVM, separate ports and thread pools (my first proposal). Rejected: shared CPU, heap
   and file access mean neither the availability nor the sandbox claim can be defended.
2. Spring Boot services with a web dashboard. Workable (dependencies need not be bundled), but
   it needs a build tool and hides the patterns behind framework code.
3. **Chosen: plain-Java multi-process system with OS-level network isolation.** Each zone is a
   separate JVM; on the test host each runs in its own Linux network namespace joined by a
   software router that carries the ACLs and QoS. The same zones map one-to-one onto the
   VLANs in the Packet Tracer model.

## 5. Architecture

### 5.1 Processes and zones

| Process | Zone | Dev address | Listens on | Purpose |
|---|---|---|---|---|
| `banking` | DMZ / IT | 127.0.10.1 | 8443 HTTPS (public) | Resident login, payments, H2 database, issues actuation commands |
| `crypto` | Sandbox | 127.0.30.1 | 9100 TLS | Wraps the untrusted crypto provider; quotes and settles crypto payments |
| `city` | OT | 127.0.40.1 | 9443 mTLS (normal), 9444 mTLS (priority) | CityController, SecurityGateway, actuators, grid telemetry, audit log |
| `emergency` | Safety | 127.0.20.1 | 9543 mTLS | Authenticates Public Safety officers, issues Emergency Override |
| `monitor` | Mgmt | 127.0.50.1 | 9700 UDP (metrics), 9701 TLS (checkpoints) | Metrics collector, audit witness, Swing dashboard (`--headless` to disable) |

Allowed flows (everything else is dropped at the router and refused by the receiver):

| From | To | Port | Carries |
|---|---|---|---|
| WAN | banking | 8443 | Resident and merchant API |
| banking | crypto | 9100 | Quote / settle requests |
| banking | city | 9443 | Signed actuation commands |
| emergency | city | 9444 | Signed Emergency Override, streetlight commands |
| monitor | city | 9444 | Telemetry reads |
| Safety LAN | emergency | 9543 | Officer requests |
| all | monitor | 9700/udp | Metric and alert datagrams |
| city | monitor | 9701 | Signed audit checkpoints |

`crypto` has no permitted flow to `city`, `emergency` or `monitor:9701`, holds no signing key
and no capability token.

### 5.1.1 OS-level sandboxing (netns profile)

A network namespace isolates only the network, so each process also runs as its own
unprivileged OS user (`sc-banking`, `sc-crypto`, `sc-city`, `sc-emergency`, `sc-monitor`).
Each service's keys and data live in a directory with mode 0700 owned by that user, so
`crypto` cannot read the banking signing key. Services are started through `systemd-run`
(or `setpriv` plus cgroups where systemd is unavailable) with all Linux capabilities dropped,
`NoNewPrivileges`, a read-only view of the file system apart from the service's own data
directory, and CPU and memory limits. The crypto sandbox gets the tightest limits. A test
proves that `sc-crypto` cannot open another service's key file.

### 5.1.2 Priority isolation inside `city`

Because `banking` and `emergency` both talk to the one `city` JVM, the two listeners share
nothing that can queue: each has its own acceptor, its own fixed worker pool and its own
bounded queue, and the normal queue rejects when full instead of growing. Actuators are locked
per device and only for the state change itself. Audit appends go through a single writer
thread fed by two queues, and the writer always drains the priority queue first; group commit
bounds the time any record waits. A test floods the normal listener to saturation and asserts
that priority commands still meet their deadline.

### 5.2 Deployment profiles

- **dev**: all processes on one host, bound to distinct loopback addresses. Each server also
  checks the peer address against its allowlist. Good for development and the regression tests;
  it does not prove network isolation and the report will say so.
- **netns**: `network/netns-up.sh` (root) creates one namespace per zone (five), veth links to a
  router namespace, nftables ACLs implementing the flow table, SYN-cookie and per-source
  connection limits on 8443, and `tc` priority queuing that puts ports 9444 and 9543 in the
  top band. CPU isolation uses `taskset`/cgroup shares so the public process cannot take the
  cores of `city` and `emergency`. Kali attacks the WAN-side veth. This is the profile the
  availability and isolation evidence comes from.
- **cloud**: the same scripts on one cloud VM, with only 8443 exposed in the provider firewall.

Two config files select behaviour: `config/hardened.properties` and
`config/baseline.properties`. Baseline switches off only the DoS defences (rate limiting,
nftables limits, `tc` priorities, CPU pinning, and the split between normal and priority
resources). Signature, RBAC and SQL defences are never switchable. Absolute resource-safety
limits stay on in both profiles: maximum message size, a large hard cap on queues and
connections, heap and cgroup memory limits, so a baseline run cannot take down the host.

### 5.3 Module responsibilities (package `tr.smartcity.*` under `src/`)

| Package | Responsibility |
|---|---|
| `common` | Strict JSON codec (size and depth limited), config loader, Ed25519/HMAC helpers, TLS context factory, command envelope and canonical encoding, metric datagram format |
| `gateway` | `SecurityGateway` (Singleton), capability token verification, RBAC policy, anti-replay window, `SecureCommandProcessor` (Template Method) and its two subclasses |
| `city` | `CityController` (Singleton), simulated actuators, `ActuationCommand` hierarchy (Command), telemetry source, the two listeners |
| `banking` | HTTPS API, login and sessions, payment service with parameterised SQL, token-bucket limiter, bounded worker queue, city link client |
| `crypto` | `CryptoPaymentProvider` target interface, `CryptoGatewayAdapter` (Adapter) over a simulated third-party API, sandbox server, input sanitiser |
| `emergency` | Officer authentication, override issuance, dedicated queue |
| `audit` | Append-only hash-chained log, checkpoint signer, witness store, `AuditVerifier` CLI |
| `monitoring` | `SecurityEventBus` and observers (Observer), percentile histogram, UDP emitter and collector |
| `gui` | Swing dashboard |
| `legacy` | `LegacyFileWatcher`, `EmailObserver`, minimal SMTP-over-TLS client |
| `tools` | `Provision` (keys, certificates, tokens), `AttackClient`, `LoadClient`, `AvailabilityProbe`, `SigBenchmark` |

Top-level layout: `src/`, `tests/`, `lib/` (downloaded), `config/`, `network/` (netns,
nftables, tc, Packet Tracer file, Locust file, capture scripts), `diagrams/`, `evidence/`,
`build.sh`, `run.sh`, `test.sh`, `README.md`.

### 5.4 Patterns

| Pattern | Classes |
|---|---|
| Singleton | `CityController`, `SecurityGateway` |
| Command | `ActuationCommand`; `UnlockChargerCommand`, `OpenTransitGateCommand`, `ThrottleMeterCommand`, `ToggleStreetlightCommand`, `EmergencyOverrideCommand` |
| Adapter | `CryptoGatewayAdapter` adapts `ThirdPartyCryptoApi` to `CryptoPaymentProvider` |
| Observer | `SecurityEventBus` with `MetricsObserver`, `AuditObserver`, `AlertObserver`; `LegacyFileWatcher` with `EmailObserver` |
| Template Method | `SecureCommandProcessor.process()` is final and calls `verifyTransportSession()`, `checkRBAC()`, `validateNonceAndSignature()`, `executeAndAudit()`; `PaymentCommandProcessor` and `EmergencyCommandProcessor` override the steps |

## 6. Communication contracts

All TCP links use TLS 1.3 with certificates from a project CA created by `Provision`. Links
into `city` and `emergency` require client certificates. Connections are kept alive so the
handshake is not paid per command. Messages are single-line JSON, at most 4 KB, one request
and one response per line.

**Public API (banking, HTTPS)**
- `POST /api/login` `{user, password}` returns a bearer session token (15 minutes).
- `POST /api/pay` `{service, target, amount, method}` with `service` in `EV_CHARGE`,
  `TRANSIT_PASS`, `UTILITY`; `method` in `FIAT`, `CRYPTO`. Returns the payment id and the
  city's signed receipt.
- `GET /api/balance`, `GET /api/history`.
- Tokens travel in the `Authorization` header only (no cookies), and `Origin` is checked, which
  removes the XSRF vector.

**Command envelope (banking or emergency to city)**

```
{ "v":1, "type":"UNLOCK_CHARGER", "target":"charger-07", "params":{...},
  "issuer":"banking", "keyId":"banking-1", "cap":"<capability token>",
  "nonce":"<128-bit base64>", "seq":18231, "ts":1798113600123,
  "sig":"<Ed25519 over the canonical bytes of all other fields>" }
```

`params` carries `paymentId` for payment-driven commands. The command id is the SHA-256 of
the canonical bytes.

Receipt: `{ "cmdId":..., "paymentId":..., "cmdHash":..., "status":"EXECUTED"|"REJECTED",
"reason":..., "auditIdx":n, "ts":..., "sig":<city key> }`. The receipt is bound to exactly one
command and payment, and the bank stores it.

`QUERY_OUTCOME {paymentId}` on 9443 returns the stored receipt for a payment, or
`UNKNOWN_PAYMENT` if the city never accepted a command for it. It is read-only and signed.

**Capability token**: `{id, subject, role, scopes:["UNLOCK_CHARGER:charger-*", ...], exp}`
signed by an offline authority key. `Provision` issues them; services cannot mint their own.

**Crypto sandbox**: `QUOTE {asset, fiatAmount}` and `SETTLE {quoteId, txRef}`. Replies are
re-validated by `banking` (type, range, length) before use. 100 ms timeout and a circuit
breaker, so a hung adapter degrades crypto payments only.

**Telemetry**: `GET_TELEMETRY {gridSegment}` on 9444 returns signed meter readings.

**Metrics**: UDP datagrams `{proc, kind, name, value, ts, ctr, mac}` to the monitor. UDP is
chosen so a slow or dead monitor can never block or back-pressure a service. Each process has
its own HMAC-SHA256 metrics key; the monitor checks the MAC, that the source address matches
the claimed process, and a per-source counter (replay), and applies a size limit and a
per-source rate limit. Datagrams from `crypto` are accepted only for its own metric names and
are shown as untrusted. Availability figures never come from self-reported metrics: they come
from `AvailabilityProbe`, which measures from outside the service.

**Checkpoints**: `{idx, headHash, ts, sig}` from `city` to the witness over TLS.

## 7. Security model

- **Authentication**: residents by password (PBKDF2-HMAC-SHA256, per-user salt) and session
  token; officers likewise on the emergency service; services by client certificate plus
  their Ed25519 command key.
- **Authorisation**: human roles are `RESIDENT` (own payments and history), `MERCHANT`
  (payments for its assigned targets) and `SAFETY_OFFICER` (emergency operations). Machine
  identities each have their own key and capability token: `banking-payments`
  (`UNLOCK_CHARGER`, `OPEN_TRANSIT_GATE`), `banking-delinquency` (the scheduled job;
  `THROTTLE_METER` only), `emergency` (`EMERGENCY_OVERRIDE`, `TOGGLE_STREETLIGHT`) and
  `monitor` (read-only telemetry). The payment path therefore cannot throttle meters. The
  SecurityGateway checks the capability token's signature, expiry, subject-to-key binding and
  that a scope matches `type:target`. `banking` can never issue `EMERGENCY_OVERRIDE`; a
  confused-deputy attempt through the bank fails at this step.
- **Non-repudiation**: Ed25519 per issuer. The city holds only public keys, so it cannot forge
  a command, and the bank cannot deny one. HMAC-SHA256 is implemented only in `SigBenchmark`
  for the trade-off comparison (with RSA-2048 and ECDSA P-256).
- **Replay resistance**: timestamp within 5 s of city time; nonce inserted atomically
  (`putIfAbsent`) into a cache kept for twice the window; per-issuer sequence numbers checked
  with a 1024-entry sliding window, as IPsec does, so concurrent in-flight commands are not
  falsely rejected. All three must pass. Order matters: certificate, signature and capability
  are verified first, and only then is replay state touched, so an unauthenticated sender
  cannot burn nonces or advance a window. Acceptance of nonce and sequence is one atomic step
  under a per-issuer lock. Across restarts: the per-issuer sequence high-water mark and the
  payment outcome table are persisted by the city; on start-up the city rejects any command
  whose timestamp is earlier than its own start time (so nothing captured before the restart
  can be replayed into the empty nonce cache; a legitimate in-flight command rejected this way
  is recovered by reconciliation), and issuers resume from a persisted counter advanced by a
  block reservation. Tests cover concurrent duplicates, valid out-of-order
  delivery and restart of each side.
- **Injection**: every SQL statement is a `PreparedStatement`; identifiers such as `target`
  must match a strict pattern; the JSON codec rejects oversized, deep or malformed input; no
  shell is ever invoked.
- **DoS**: nftables SYN and connection limits at the edge, per-source token bucket, bounded
  queue with immediate `429`/`503`, separate processes, cores and priority band for the
  critical path.
- **Audit** (tamper-evident, with independent process-level checkpoint storage): the city appends a record before acknowledging a command. Records carry the
  previous record's hash. Every 50 records or 2 s it signs a checkpoint and sends it to the
  witness, which stores it in its own directory under its own OS user. `AuditVerifier`
  recomputes the chain and compares against the witness. In the netns profile the log file is
  set append-only (`chattr +a`).
- **Stated limitations**: records after the last checkpoint can be rewritten by an attacker
  who controls the city host; an attacker with root on both city and witness defeats the
  scheme, and because both run on one physical host the storage is independent at process
  and OS-user level only; keys sit in files; the dev profile gives process isolation only.

## 8. Measurement

- `LoadClient` and a Locust file drive the public API; `AvailabilityProbe` sends Emergency
  Override and telemetry requests at 10 Hz with a 250 ms deadline and reports
  successes / attempts. Both are run under baseline and hardened profiles, with hping3 and
  Locust floods from Kali.
- `AttackClient` covers forged signature, replay, expired timestamp, out-of-scope command,
  privilege escalation, SQL and command injection, and a crypto-sandbox attempt to reach
  `city`. The same cases are repeated from Kali (Burp, Nmap, scripts) with `tcpdump` captures.
  Because TLS hides payloads, captures show the handshake and connection resets; the matching
  rejection is shown from server logs and the audit trail.
- Trade-off 1: sign and verify cost of HMAC-SHA256, Ed25519, ECDSA P-256, RSA-2048 against the
  250 ms budget. Trade-off 2: token-bucket rate and burst against the share of legitimate
  resident requests dropped. (A third, audit fsync policy against latency, is available.)
- SpotBugs with FindSecBugs over the compiled classes; one finding fixed and documented.
  Jazzer on the JSON codec if time allows.

### 8.1 Measurement definitions (my calls)

- Latency is measured end to end at the client: resident HTTPS request sent to signed receipt
  received, on kept-alive connections. Load: 50 concurrent residents at an offered 200
  requests/s for 120 s, after a 20 s warm-up that is discarded. These figures are our starting
  point, not values set by the brief.
- Every condition is run at least three times; the report gives each run and the median.
  Baseline and hardened runs use the same seeded data set and the same legitimate workload.
- Reported per run: p50, p95, p99, offered rate, successful throughput, error rate, and the
  share of legitimate requests rejected by the defences.
- Fiat EV charging is the primary latency benchmark; transit, utility and crypto payments are
  measured and reported too, and criterion 1 is claimed only for the flows that meet it.
- Probes are scheduled on a fixed timetable; a probe that is late, unanswered or never sent
  because the prober was blocked counts as a failure.
- Flood: a SYN flood (hping3) and an HTTP flood (Locust) on 8443, run separately and then
  together, 120 s each. Availability is successes / attempts over that 120 s window, per
  service, at 10 Hz (1200 probes; at most 6 may miss the 250 ms deadline).
- The flood generator must not share cores with `city`, `emergency` or the probe. If Kali runs
  on the same machine it is pinned to its own cores and the report states this.

## 9. Legacy DigiBank

Static inspection shows `digibank.exe` is a Free Pascal Win32 console program (source dated 2005 by its banner, binary rebuilt with Free Pascal 3.2.2) that stores
customer records in `C:\BANKA.TXT`. It has not been executed. It will be run only in an
isolated Windows VM or a fresh Wine prefix with no network, and its file format recorded,
before `LegacyFileWatcher` is written. The watcher takes the directory from configuration, so
it works with whichever path the program actually uses. SMTP credentials come from environment
variables. Whether this executable is the whole "DigiBank Alpha hybrid-cloud package" is open
(section 11).

## 10. Phases

Each phase ends with passing tests and a short demonstration before the next begins. UML,
report text and evidence (logs, numbers, screenshots to take) are produced in the phase that
creates them, not at the end.

0. Scaffold, build scripts, `common`, `Provision`, initial UML (class, use case, deployment).
1. `city`: commands, CityController, SecurityGateway, template processor, anti-replay, audit.
2. `banking`: H2, login, payments, transaction consistency and reconciliation, limiter, TLS.
3. `crypto` sandbox and adapter; `emergency`; telemetry; priority isolation in `city`.
4. `monitor`: authenticated collector, audit witness, Swing dashboard.
5. Automated tests and benchmarks: `AttackClient`, `LoadClient`, `AvailabilityProbe`,
   `SigBenchmark`, baseline profile.
6. Network isolation and external verification: netns, OS sandboxing, nftables, tc, capture
   scripts, Locust file, Kali runbook, Packet Tracer specification, SpotBugs.
7. Research paper, funding proposal and final report (mandatory).
8. Legacy watcher and email (bonus; last, so it cannot endanger the mandatory work).

## 11. Acceptance criteria

1. Normal actuation p95 of 250 ms or less under load.
2. Emergency Override availability of 99.5% or more during the flood.
3. Grid telemetry availability of 99.5% or more during the flood.
4. Unauthorised and out-of-scope commands rejected.
5. Forged signatures rejected.
6. Duplicate and expired commands rejected.
7. Parameterised SQL and strict input validation.
8. Crypto adapter cannot reach OT actuators (shown at network level in netns).
9. Audit modification detected by `AuditVerifier`.
10. Dashboard shows live p95, throughput, error rate, availability, alerts.
11. All five patterns present.
12. Static analysis run and one flaw fixed.
13. Submission zip of 5 MB or less.

Criteria 1 to 3 and 8 count as met only with numbers from the netns or cloud profile.

## 12. Environment and open items

- Kali runs in a local VM on the 12-core, 30 GB host; the Java processes and namespaces run on
  the host; the legacy executable runs in a Windows VM. Flood and exploit tests run only in
  this isolated local set-up. The cloud VM demonstrates deployment and reachability and is not
  flooded; no provider is assumed.
- `digibank.exe` is provisionally treated as the DigiBank Alpha component. To confirm with the
  instructor or on OTU LMS.
- The submission deadline is not confirmed. No mandatory deliverable is cut on an assumed date.

## 13. Further decisions (my calls)

- **Brief**: `/home/luffy/Downloads/CNG 501 - TermProject-1.pdf`. Grading: UML, pseudocode and
  mock-up 20%; live-metrics GUI 20%; Java implementation 30%; IEEE paper 10%; report 20%;
  bonus 10 points.
- **Who does what**: I write all code, scripts, configurations, the Kali runbook, the Packet
  Tracer topology specification (devices, VLANs, ACLs, QoS, step by step), UML as draw.io
  files and all report text. The student builds the `.pkt` file in Packet Tracer, runs the
  Kali and cloud steps, takes the screenshots, and submits the funding draft and the zip.
- **Payment lifecycle**: `RESERVED` -> `SENT` -> `COMMITTED` on a signed `EXECUTED` receipt, or
  `RELEASED` on a signed `REJECTED` receipt. A timeout means the outcome is unknown: the
  payment goes to `PENDING_RECONCILE` and the funds stay reserved. A reconciler in `banking`
  calls `QUERY_OUTCOME`; it commits on `EXECUTED`, releases on `REJECTED`, and on
  `UNKNOWN_PAYMENT` resends the command (new nonce, same payment id). The city stores the
  payment id and receipt durably before actuating and returns the stored receipt for any
  repeat, so a device is never actuated twice and funds are never released for a delivered
  service. Funds are released without a receipt only by an explicit, audited manual action.
- **Roles**: `OPERATOR` is dropped (section 7 lists the roles and machine identities).
- **Dashboard**: runs on the desktop in the dev and netns profiles (the monitor namespace is
  started with the user's display). On a headless cloud VM the collector writes CSV and the
  dashboard is not shown; criterion 10 is evidenced from the netns profile.
- **Legacy watcher**: any `.txt` file created or modified in the watched directory is emailed
  as an attachment to one configured address, with the file's modification time and the send
  time in the body.
- **Provision** may call the JDK's `keytool` to create the CA and certificates. This is a
  setup-time tool; the rule against invoking a shell applies to the running services.

## 14. Left to the builder

Class-internal structure, thread-pool sizes, queue lengths and limiter rates (tuned in
phase 5), dashboard layout, test names, log formats.
