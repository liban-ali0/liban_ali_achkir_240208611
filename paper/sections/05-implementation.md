## V. SECURE JAVA IMPLEMENTATION

Status: draft 2 (2026-12-24). Citations use the keys of `paper/references.bib`.
Inspected commit: `0b1ab00` (main; `33f14a6` adds evidence only). Everything stated as implemented below was read in the source at that commit. The test figures were obtained by building and running the complete suite on a clean copy of that commit with OpenJDK 27.0.1 (`47 suites, 503 tests passed, 0 failed`). Items marked *[incomplete]* are not in the source.

Section IV described the design. This section reports what has been built and how each security requirement of Section III is enforced in code. Class names refer to the package `tr.smartcity`. A passing unit test shows that a mechanism behaves as specified in isolation; the experimental verification of the requirements is the subject of Section VII.

### A. Development Environment

The prototype is written in plain Java and built with `javac` and shell scripts, without a build tool or application framework, so that the security logic and the design patterns are directly visible in the source. It is compiled with `--release 21`, with all compiler warnings enabled and treated as errors, and was built and tested on OpenJDK 27.0.1 using the JDK's own TLS and cryptography providers. The only third-party library is the embedded H2 database (version 2.3.232), which the build script downloads and checks against a pinned SHA-256 digest. JSON handling, the TLS line protocol and the test harness are written in-house. At the inspected commit the code base comprises about 19,200 lines of source and 12,200 lines of tests in 45 test suites.

Key material is created by a set-up tool, `Provision`: a project certificate authority, one TLS certificate per service, the officer's client certificate, the Ed25519 command keys, the capability tokens signed by the authority key, and the per-process metrics keys. Each service receives a directory with mode 0700 that contains only its own secrets; the authority's private key is placed in a directory that no service reads.

### B. Authentication and Authorization

*Human users.* `banking.AuthService` stores passwords as PBKDF2-HMAC-SHA256 hashes with 210,000 iterations and a 16-byte salt per user. A session token is 32 random bytes of which only the SHA-256 digest is stored, so a copy of the session table cannot be used to log in. Every failure produces the same exception, and an unknown user name costs the same hashing work as a known one, so that neither the response nor its timing reveals which accounts exist. Guessing is limited per user-and-source pair, per source and per user name, and each limit is applied in one atomic step before the password is checked (SR10). `emergency.OfficerAuth` applies the same scheme to Public Safety officers, who additionally need the client certificate accepted by the emergency listener. All database access in `banking.Db` uses constant SQL text executed through `PreparedStatement`, and account constraints in the schema make an overdraft impossible at the storage level (SR4).

*Service identities.* `Provision` issues the capability tokens of Table I with these scopes: `banking-payments` holds `UNLOCK_CHARGER:charger-*` and `OPEN_TRANSIT_GATE:gate-*`; `banking-delinquency` holds `THROTTLE_METER:meter-*`; `emergency` holds `EMERGENCY_OVERRIDE:corridor-*` and `TOGGLE_STREETLIGHT:light-*`; and `monitor` holds `GET_TELEMETRY:grid-*`. `SecurityGateway` holds public keys only. It checks that a token is signed by the authority, has not expired, is bound to the key that signed the command, belongs to the certificate name of the connected peer, and contains a scope that matches the command's type and target. Until it has been initialized with its trust material it refuses every command (SR2).

*Roles on the public API.* `PaymentService` accepts a payment only from a session with the role `RESIDENT` and answers any other role with HTTP 403. A resident sees only its own payments and a `MERCHANT` only the payments on its assigned targets; a payment that is not visible to the caller is reported as not found, exactly like one that does not exist. The user is always taken from the session and never from the request.

### C. Secure Communication Protocol

`common.TlsContexts` creates all TLS contexts from PKCS#12 files and offers TLS 1.3 only. `LineServer` implements the internal line protocol with fixed resources: one acceptor thread, a fixed worker pool and a bounded queue of waiting connections. A connection that arrives when the queue is full receives a fixed busy reply and is closed, so load cannot increase the server's memory or thread count. A watchdog places an absolute deadline on every handshake, request line and reply; a per-read socket timeout alone would restart with every byte and allow a slow peer to occupy a worker indefinitely. `LineClient` verifies that the server certificate chains to the trust store and names the address dialed, and it does not resend a request once bytes have been written, because a resend could turn a lost reply into a second command (SR1). The listeners of `city`, `emergency`, `crypto` and the witness require a client certificate with an allowed name.

Commands are encoded by `common.Envelope`, whose Ed25519 signature covers the canonical JSON of all fields except the signature. `common.Json` is a strict recursive-descent codec that refuses input larger than 4096 bytes or nested deeper than eight levels, duplicate keys, trailing text and malformed numbers or strings (SR4).

Whether the runtime can accept TLS early data has not yet been verified; SR1 remains an unconfirmed requirement in this respect.

### D. Command Verification Pipeline

`gateway.SecureCommandProcessor.process()` is the final template method described in Section IV-D. Listing 1 gives its structure.

```
Listing 1. The verification pipeline (condensed from SecureCommandProcessor).

function PROCESS(line, peer) -> signed reply          // final: subclasses cannot reorder
    try
        VERIFY_TRANSPORT_SESSION(peer)                // certificate name and address allowlists
        envelope <- STRICT_PARSE(line)
        CHECK_RBAC(envelope, peer)                    // token signature, expiry, key binding, scope
        with the lock of the payment identifier held  // serializes concurrent retries
            VERIFY_SIGNATURE(envelope)                // replay state not yet touched
            if no outcome is recorded for this payment
                CHECK_REPLAY(envelope)                // timestamp, nonce, sequence: one atomic step
            return EXECUTE_AND_AUDIT(envelope)
    on rejection(reason) -> return SIGNED_REJECTION(reason)
```

`gateway.ReplayGuard` implements the replay check with a 5 s timestamp window, a per-issuer nonce cache and a 1024-entry sliding sequence window in the manner of IPsec [@rfc4303], all under one lock per issuer. The highest sequence number per issuer is persisted. The state file is created when the guard is constructed, and after a restart state-changing commands timestamped within one window of the start time are refused, which closes the interval in which a command accepted just before a crash could be replayed (SR3). Read-only requests (`GET_TELEMETRY`, `QUERY_OUTCOME`) are exempt from this floor only and pass every other check, so telemetry and outcome queries are answered immediately after a restart, whereas payment commands and Emergency Override are refused for 5 s. Token expiry is evaluated against the clock supplied by the processor. Each listener has its own guard and state file.

`gateway.PaymentCommandProcessor` adds idempotency through `city.OutcomeStore`, an append-only journal that is written to disk before the method returns: a `BEGIN` entry before the device is touched and a `DONE` entry with the signed receipt afterwards. A later, correctly signed command with the same payment identifier, type and target receives the stored receipt and actuates nothing; a payment with a `BEGIN` but no `DONE` entry is reported as `IN_DOUBT` and is never actuated again. Only executed outcomes are stored (SR12, city side).

### E. Payment Processing

*Public API.* `banking.ApiHandlers` serves six endpoints (login, logout, pay, balance, history, payment status) over HTTPS with the JDK's built-in HTTP server. Every request passes the same checks in the same order: rate limit (HTTP 429), overload (503), `Origin` (403), route and method (404, 405), body size and type (413, 415), JSON structure (400), session (401), and then the operation. The session token is accepted only in the `Authorization` header and no cookie is used; a request that carries an `Origin` header whose value is not on the allow-list is refused, while a request without that header is processed (SR11). Error responses contain a fixed code and never an exception message or SQL text.

*Admission before queuing.* The JDK server passes every request to one executor and offers no earlier hook. `BankingMain` therefore gives it a small admission pool of 8 threads that only consults the limiter and offers admitted requests to the worker pool of 32 threads with a bounded queue of 128; a full queue is answered with 503 from the admission thread. A request that the limiter refuses can thus never occupy a place in the worker queue. This structure replaced an earlier one in which the limiter ran on the worker (Section VII-E). The token-bucket limiter (`RateLimiter`, `TokenBucket`) keeps one bucket per client address and one global bucket, and its memory is bounded: idle buckets are evicted, and beyond a configured number of tracked addresses all further unknown addresses share a single bucket, so a flood of spoofed sources can neither exhaust the heap nor obtain a fresh burst for each address. The admission pool still performs the TLS handshake of every new connection, which is a stated limit of an application-level defense.

*Payment lifecycle.* `PaymentService` implements the states of Table VIII. The amount is reserved and the payment row created in one transaction that locks the account row, so concurrent payments cannot reserve more than the balance. The signed command, its identifier, and its exact text are stored before the command is sent, so that a restarted bank knows what it sent. A payment is committed only on a receipt signed by the City Controller that reports execution for that payment identifier. Funds are released only on a signed rejection that carries the identifier and hash of the very command stored for the payment and whose reason is one of four deterministic ones (`BAD_INPUT`, `OUT_OF_SCOPE`, `BAD_TOKEN`, `BAD_SIGNATURE`). Every other outcome, including a timeout, an unverifiable reply, a stale-timestamp or replay rejection, and `IN_DOUBT`, leaves the funds reserved in the state `PENDING_RECONCILE`. An optional `Idempotency-Key` header makes repeated client requests map to one payment. The property `banking.crypto.maxPerHour` (5 in every profile) limits the crypto-funded actuations of one user per hour; a further request is answered with HTTP 429 (`crypto_limit_reached`) before the provider is called. The limit bounds what a logged-in resident can obtain from a provider that confirms transfers that never took place; it does not detect such a provider.

*Link and reconciliation.* `CityLink` holds one identity (key, capability token, and sequence counter); two instances exist, for payments and for the delinquency job, and neither can use the other's scopes. It accepts a reply only if it is signed by the City Controller and bound to the command just sent, or is the stored receipt of the same payment; anything else is treated as an unknown outcome and never as a rejection (SR13). `Reconciler` resolves unknown outcomes with `QUERY_OUTCOME`: a stored receipt commits the payment; if the controller never accepted a command for it, the command is sent again as a new envelope with the same payment identifier, but only after more than twice the replay window has passed, so that the earlier command can no longer be accepted. A payment that stays unresolved is retried with exponential backoff and raises an operator alert; its funds stay reserved (SR12). `DelinquencyJob` is the only code that sends `THROTTLE_METER` and uses only the delinquency identity.

*Cryptocurrency payments.* A payment through the sandbox never credits, reserves, or debits the fiat account. The customer's transfer reference is claimed in the database, under a uniqueness constraint over all users, before the provider is called, so that one reference pays for one payment only.

*[incomplete]* There is no operator procedure for resolving an `IN_DOUBT` payment, and no automatic refund of a cryptocurrency payment that was settled but not served; both are recorded for an operator.

### F. Service Compartmentalization

`crypto.CryptoGatewayAdapter` adapts the string-based `ThirdPartyCryptoApi` to the typed `CryptoPaymentProvider`. Every reply of the adaptee, and every field in it, passes through the allow-list validators of `Sanitizer`; anything unexpected becomes a `CryptoException` that carries a fixed code and never text supplied by the provider. On the bank's side, `CryptoClient` validates each reply field again, waits at most 100 ms measured against an absolute deadline, and stops calling a provider that keeps failing (circuit breaker). `CryptoMain` owns TLS material only: it has no command key, no capability token and no code path to the city (SR7). The provider itself is `SimulatedCryptoApi`, which quotes at fixed rates, settles each quote once and has fault modes for testing.

*Operating-system and network confinement.* The scripts in `network/` build the namespace testbed of Section VI-A. `sandbox-run.sh` starts each service as a transient `systemd` unit under its own user and in its own network namespace, with an empty capability bounding set, `NoNewPrivileges`, a file-system view in which only the service's own run directory is writable, a system-call filter, and control-group limits; `crypto` receives the tightest limits (256 MB, half of one CPU). Two `nftables` rule sets implement the flow table under a default-drop policy, with an explicit, logged, and counted rule for traffic from the sandbox to the OT zone; `tc-qos.sh` configures the egress scheduling; and `verify-isolation.sh` checks the result. The set-up fails closed: the rule set is loaded before forwarding is enabled, and a service is not started when the filter table is missing. These scripts have been exercised only in an unprivileged rehearsal; their execution as root, with separate users and resource limits, is part of the pending testbed runs (Section VII-G).

### G. Emergency and Telemetry Services

`city.CityMain` starts two mutual-TLS listeners that share nothing that can queue: each has its own acceptor, worker pool, bounded queue, processor instance and replay state file. The shared parts are the device table of `CityController`, in which every device is its own lock and no method holds two locks, and the audit writer. In the hardened configuration the normal listener has 32 workers and a queue of 64 and the priority listener 4 workers and a queue of 32. `gateway.EmergencyCommandProcessor` accepts `EMERGENCY_OVERRIDE`, `TOGGLE_STREETLIGHT` and `GET_TELEMETRY` from peers named `emergency` or `monitor`, and telemetry replies are signed (`TelemetryReply`). `emergency.OverrideService` signs the officer's commands and sends them over its own pool of kept-alive connections; it accepts a reply only if it is signed by the city and names the command that was sent.

A unit-level test (`PriorityIsolationTest`) saturates the normal listener of an in-process city with 64 threads sending valid signed payment commands, while an override and a telemetry request are issued at 10 Hz on the priority listener, and it requires all priority requests to succeed within 250 ms. This test exercises the application-level split inside one process on the development host. It is not the availability experiment of Section VI and its result is not reported as a measurement of NFR2.

### H. Audit and Monitoring

`audit.AuditLog` has a single writer thread fed by a priority queue and a normal queue. It writes a batch, forces it to disk once (group commit) and only then releases the waiting callers, so a returned index means that the record is durable; the batch size is capped so that a priority record never waits behind more than the batch in progress. `WitnessClient` passes signed checkpoints to the witness through a bounded queue and retries while the witness is unreachable, so the witness cannot delay the writer. `WitnessStore` and `AuditVerifier` behave as described in Section IV-H (SR8). When the log is opened and its last line is incomplete, which is what a crash during a write leaves behind, `AuditLog` removes that partial record, prints a warning and continues the chain; the record was never acknowledged, because callers are released only after the batch is forced. Any other damage still prevents the service from starting. This repair sees only the local file, so `AuditVerifier` checks the witnessed checkpoints first: a log that ends below a witnessed checkpoint is reported as truncated, and the milder verdict for a partial last record is given only when at least one checkpoint was verified and none lies beyond the last complete record. If an audit append fails, the processor stops actuating and answers an affected command with `IN_DOUBT`.

`monitoring.SecurityEventBus` is the subject of the Observer pattern; `MetricsObserver` and `AlertObserver` are its observers. Events are queued in a bounded buffer and delivered by one thread, and are dropped and counted when the buffer is full. `MetricEmitter` aggregates counters, gauges and latency histograms in memory and sends them once per second from its own thread; its methods return immediately and never throw. `MetricCollector` authenticates each datagram in the order of size, known source address, per-source rate cap, well-formed JSON, known process, matching source, message authentication code and counter (SR9). Rejection alerts, which an attacker can cause at will, are coalesced to one per reason per second and use a budget separate from that of genuine alerts. The Swing dashboard (`gui.DashboardPanel`) shows metric tiles, latency and throughput charts, zone states, audit status and the alert table; text received from the network is painted literally and HTML rendering is disabled, because alert text can be chosen by an attacker.

`monitoring.MonitorMain` is the `monitor` process. It runs the collector, the witness listener (mutual TLS, accepting only the certificate of `city`), a telemetry probe, the dashboard, and a one-second log of the displayed figures. A conflicting or rolled-back checkpoint is stored durably and shown as a mismatch until an operator acknowledges it. The Emergency Override availability shown on the dashboard is built from the totals reported by the external probe and never from the emergency service itself.

*[incomplete]* Per-stage timing of the pipeline has not been added; `CityMain` records only the total processing time of a command.

### I. Tools, Legacy Observer, and Implementation Status

The package `tools` contains the experiment instruments described in Section VI: `LoadClient`, `AttackClient`, `AvailabilityProbe`, `RunExperiment`, and `SigBenchmark`. The package `legacy` implements the bonus task with the Observer pattern: `LegacyFileWatcher` is the subject, which watches the directory of the legacy program's data file and notifies its observers once a changed file has stopped changing; `EmailObserver` makes a time-stamped copy and sends it by e-mail. Because the watched directory is written by an untrusted program, the watcher follows no links and ignores oversized files.

Table X summarizes the state at the inspected commit.

**TABLE X. IMPLEMENTATION STATUS AT COMMIT 0b1ab00**

| Area | Implemented and covered by tests | Not implemented or not yet exercised |
|---|---|---|
| Shared code | Strict JSON, envelope, receipt, capability token, TLS line transport, provisioning | Test of TLS early-data refusal |
| `city` | Controller, five commands, gateway, verification pipeline, replay guard, outcome store, audit log, two listeners, telemetry | Per-stage timing |
| `banking` | HTTPS API, admission pool, rate limiter, authentication, payment service, city link, reconciler, delinquency job | Operator procedure for `IN_DOUBT`; automatic refund |
| `crypto` | Adapter, sanitizer, simulated provider, sandbox process, bank-side client | |
| `emergency` | Officer authentication, override service, listener | |
| `monitor` | Event bus, observers, emitter, collector, witness, dashboard, monitor process | |
| Tools | Load client, attack client, availability probe, experiment orchestrator, signature benchmark | |
| Network | Namespace scripts, two filter profiles, QoS, sandbox launcher, isolation check (run as root in a virtual machine, Section VII), Packet Tracer specification | Packet Tracer model (specified, not built); cloud deployment |
| Assurance | Regression suite; SpotBugs with FindSecBugs before and after; random-input test of the JSON codec | Coverage-guided fuzzing |
| Legacy | File watcher, e-mail observer, SMTP client | Execution of the legacy program; a real e-mail |

---

Notes (not part of the paper text):
- Re-inspect and update this section whenever the build session merges a phase; record the new commit and re-run the suite on a clean copy (the run takes about two minutes).
- Source size counted with `cat | wc -l` at `0b1ab00`: 19,500 lines under `src`, 12,838 under `tests`.
- The Javadoc of `AuthService.createUser` still says "target ids a MERCHANT may pay for", although `PaymentService.pay` refuses every role but `RESIDENT`. The code matches the user's decision; the comment does not (still so at `0b1ab00`; the use-case diagram and runbook case E3b were corrected).
- `Origin` absent is accepted by design (non-browser clients); only a present, non-allowed `Origin` is refused. Section III SR11 and Table XVI are worded accordingly.
- Listing 1 is condensed from `docs/report/pseudocode-verification-pipeline.md`; the full pseudocode is a candidate for the appendix or the zip.
