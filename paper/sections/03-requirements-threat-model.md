## III. SYSTEM REQUIREMENTS AND THREAT MODEL

Status: draft 3 (third review applied, 2026-12-24). Frozen apart from corrections: no further threats are to be added. Citations use the keys of `paper/references.bib`.
Sources: project brief; design baseline (`docs/superpowers/specs/2026-12-24-digibank-smartcity-design.md`, sections 5 to 8, 11 and 13); build-session notes (`docs/report/01-threat-model.md`, `docs/report/pseudocode-verification-pipeline.md`).

This section states what the system must do, what is protected, against whom, and how each claim will be checked. It describes requirements and the design that answers them. Which countermeasures are implemented is reported in Section V, and which are experimentally verified in Section VII; no countermeasure is treated as effective here on the basis of design alone.

### A. System Context and Actors

DigiBank is the IT side of the bridge: a public payment service reached by residents and merchants over the WAN. The CityController is the OT side: it operates EV chargers, transit gates, smart meters and streetlights and provides grid telemetry. Two paths cross the boundary. On the payment path, an authorized payment, for which funds have been reserved, causes the bank to send an actuation command to the city. On the priority path, Public Safety officers issue Emergency Override commands, and telemetry is read by the monitoring service.

Human roles and service identities are distinct, and each is granted only the operations in Table I. Every service identity that issues commands has its own signing key and its own capability token.

**TABLE I. IDENTITIES AND AUTHORIZED OPERATIONS**

| Identity | Kind | Authorized operations |
|---|---|---|
| `RESIDENT` | Human | Make payments; view own balance and history |
| `MERCHANT` | Human | View transactions associated with its assigned targets |
| `SAFETY_OFFICER` | Human | Emergency operations; exists only on the emergency service |
| `banking-payments` | Service | Unlock chargers and open transit gates for authorized payments |
| `banking-delinquency` | Service | Throttle meters of delinquent accounts |
| `emergency` | Service | Emergency Override and streetlight commands |
| `monitor` | Service | Read-only telemetry |
| `crypto` | Service | Cryptocurrency quotation and settlement only; no signing key and no capability token |

### B. Functional Requirements

- **FR1 Payment.** A resident shall be able to authenticate and pay for EV charging, a transit pass or a utility bill by fiat or cryptocurrency.
- **FR2 Automated actuation.** An authorized EV-charging or transit payment shall unlock the corresponding charger or gate; a delinquent utility account shall cause the meter to be throttled.
- **FR3 Emergency Override.** An authenticated officer shall be able to override gates and signals through a dedicated priority channel.
- **FR4 Telemetry.** Grid telemetry shall be readable on the priority channel.
- **FR5 Transaction consistency.** A payment shall be authorized and its funds reserved before the actuation command is sent, and committed only on a signed confirmation of execution. Funds shall be released only when the transaction is definitively rejected, that is, when it is established that no attempt for the payment was or can still be executed; the rejection of a single command attempt is not sufficient. A timeout shall be treated as an unknown outcome and resolved by reconciliation, during which the funds stay reserved. An outcome that the system cannot determine (`IN_DOUBT`) shall never release funds automatically and shall be resolved only by an authorized, documented and audited manual action. The intended properties are that no service is delivered without a committed payment and that no device is actuated more than once for one payment. These are requirements on the design; whether the prototype meets them is established by the fault-injection tests of Section VI.
- **FR6 Monitoring.** An operator shall see latency percentiles, throughput, error rate, availability and intrusion alerts while the system runs.

### C. Non-Functional Requirements

The project brief defines four principal engineering constraints. These requirements guide the proposed architecture and its experimental evaluation.

- **NFR1 End-to-End Latency.** Normal actuation requests shall complete within 250 ms at the 95th percentile under load, including authentication, authorization, command verification, execution, and audit logging.
- **NFR2 Critical Service Availability.** Emergency Override and grid telemetry shall each maintain at least 99.5% availability during denial-of-service conditions targeting the public payment interface.
- **NFR3 Zero-Trust Compartmentalization.** Public banking services, cryptocurrency processing, and OT interfaces shall be isolated through network segmentation, least privilege, and OS-enforced fault isolation. Compromise of the cryptocurrency component shall not provide unauthorized network reachability or actuation authority.
- **NFR4 Accountability and Auditability.** State-changing commands shall support technical non-repudiation through asymmetric digital signatures, resist replay through nonce, sequence-number, and timestamp validation, and be recorded in an immutable audit trail as required by the project brief.

Within the constraints of the prototype, NFR4 is addressed through protected append-only logging, hash chaining, digitally signed checkpoints, and independent witness storage. These mechanisms provide tamper evidence under the stated adversary assumptions rather than absolute immutability (Section II-G). This distinction is acknowledged as a limitation of the proposed implementation.

### D. Assets and Trust Boundaries

The assets are (i) resident accounts, balances and credentials; (ii) the physical state of actuators; (iii) the availability of Emergency Override and telemetry; (iv) the private signing keys of the services and of the offline authority that issues capability tokens; and (v) the integrity of the audit log and of the monitoring data.

The system is partitioned into five zones, each hosting one process: DMZ/IT (`banking`), Sandbox (`crypto`), OT (`city`), Safety (`emergency`) and Management (`monitor`). The partitioning follows the zone-and-conduit principle of IEC 62443-3-2 [@iec62443-3-2]; the design draws on that principle and no conformity with the standard is claimed. Only the flows listed in Section IV are permitted between zones. Six trust boundaries follow.

- **B1** Public WAN to `banking`: the only interface that an anonymous party can address.
- **B2** `banking` to and from `crypto`: the wrapped third-party provider is treated as hostile.
- **B3** `banking` and `emergency` to `city`: the IT/OT bridge.
- **B4** Safety LAN to `emergency`: officer access to the priority path.
- **B5** All services to `monitor`: metric datagrams from every service and audit checkpoints from `city`.
- **B6** `monitor` to `city`: read-only telemetry requests.

### E. Adversary Model and Assumptions

Six adversaries are considered.

- **A1 External attacker.** Holds no credentials, can send arbitrary traffic to the public interface and can flood it from many sources.
- **A2 Malicious authenticated user.** A resident or merchant with a valid session who attempts injection, access to other accounts and escalation to officer or service privileges.
- **A3 Compromised cryptocurrency process.** Has full control of `crypto`, for example through a vulnerability in the third-party code. Tries to reach or command the OT zone, to stall payments and to report false monitoring data.
- **A4 Network adversary.** On a link between zones; can capture, replay, reorder, modify and drop traffic.
- **A5 Compromised banking service.** Controls `banking` and can use the signing keys and capability tokens assigned to it. It can therefore issue any command within the scope of those tokens. The design aims to confine it to that scope; it does not prevent misuse inside it.
- **A6 Audit-tampering adversary.** Can modify, delete, truncate or reorder records in the city's local audit log, but cannot alter the checkpoints held by the witness and does not hold the city's signing key.

Two cases that are easily conflated are kept apart. A *confused deputy* attack [@hardy1988deputy] is one in which a less privileged caller (A2) induces a trusted service to use the service's own authority on the caller's behalf, for example by crafting a payment request so that the bank asks the city for an operation the caller could not request. *Misuse by a compromised service* (A5) involves no deception of the service: the attacker simply exercises the authority that the service already holds. The first is addressed by validation and scoping; the second can only be limited, and its residual risk is stated in Table II.

The following are assumed and lie outside the evaluation: the cryptographic primitives and their JDK implementations are sound; the offline authority key is not compromised; the host kernel and its namespace and packet-filter mechanisms are correct; the clocks of the services agree to within the 5 s command window; and the attacker has no administrative (root) access to the hosts, no physical access to actuators and no side channel. A flood that saturates the access link upstream of the system is also out of scope, because the system itself cannot counter it. A6 is deliberately weaker than root-level compromise of the host: because the evaluation runs city and witness on one physical machine, an attacker with root on that machine can alter both the log and the checkpoints, and this case is not defended. Keys are held in files and are protected only by file permissions.

### F. Cross-Layer Threat Analysis

Threats were identified per trust boundary with STRIDE [@shostack2014threat], mapped to the confidentiality, integrity and availability properties they affect, and named after the attack vectors of Payer [@payer2021ss3p]. Table II lists them with the network layer at which each acts.

Boundary B1 carries the widest range, because it is reachable by A1 and A2: spoofing of residents, injection, information leakage, cross-site request forgery and denial of service. Because the bank is also the party that asks the city to move physical devices, B1 is the primary externally exposed attack surface. On B2 the dominant concerns are malformed or delayed replies and lateral movement by A3. On B3 integrity and availability dominate: a forged or replayed command actuates a device without payment, and an out-of-scope command abuses the bank's position. On B4 the safety-critical failure is loss of the priority path while the public portal is flooded. B5 and B6 expose the operator's view of the system and the evidence on which the audit guarantee rests.

The design principle that answers these threats is that network reachability and application-level authority are enforced independently, and each service is granted only the connectivity and permissions necessary for its designated function. Reachability is restricted at L2 to L4 by segmentation and packet filtering. Authority is restricted at L7 by signatures and scoped capability tokens. A failure of one mechanism therefore does not by itself grant what the other protects.

**TABLE II. CROSS-LAYER THREAT MODEL**

S = spoofing, T = tampering, R = repudiation, I = information disclosure, D = denial of service, E = elevation of privilege. C, I, A = confidentiality, integrity, availability. Countermeasures are those of the design; evidence is planned and is reported in Section VII.

| ID | Threat (boundary; adversary) | Attack vector [@payer2021ss3p] | STRIDE / CIA | Layer | Designed countermeasure | Planned verification evidence |
|---|---|---|---|---|---|---|
| T1 | SYN or HTTP flood exhausts the payment portal (B1; A1) | Denial of service | D / A | L3, L4, L7 | SYN cookies and per-source connection limits at the edge filter; per-source token bucket; bounded request queue that rejects early | Offered and achieved throughput, rejection and timeout rates, latency percentiles under hping3 and Locust floods, both profiles |
| T2 | Flood on the portal starves Emergency Override and telemetry (B1, B4; A1) | Denial of service | D / A | L3, L4, L7 | Separate processes and zones; priority queuing class for the priority ports; reserved CPU capacity for `city` and `emergency` | Availability probe during each flood, per service |
| T3 | SQL injection through login or payment fields (B1; A1 at login, A2 elsewhere) | SQL injection | T, I, E / C, I | L7 | Parameterized statements only; strict patterns for identifiers | Injection attempts before and after login; server log; source scan for non-parameterized SQL |
| T4 | Command or code injection through command fields (B1, B3; A2) | Code and command injection | T, E / I | L7 | Running services invoke no shell or external process; command fields are type- and pattern-checked; unknown fields rejected | Injection attempts; rejection (`BAD_INPUT`) in server log |
| T5 | Malformed, oversized or deeply nested input crashes or exhausts the parser (B1, B2, B3; A1, A3) | Denial of service, tampering | T, D / I, A | L7 | Strict JSON codec limited in size and depth; no duplicate keys or trailing data | Fuzzing of the codec (robustness only) |
| T6 | Input diverts control flow of a service (B1, B2, B3; A1, A3) | Control-flow hijacking | E / C, I, A | L7 | Memory-safe language; no native code, object deserialization or dynamic code loading from input | Static analysis (SpotBugs with FindSecBugs); code review of the three excluded mechanisms. Fuzzing does not by itself demonstrate control-flow integrity |
| T7 | Forged cross-site request spends a logged-in resident's funds (B1; A1) | XSRF | S, T / I | L7 | The session token is accepted only in the `Authorization` header and is never set as a cookie, so a browser does not attach it automatically; a request whose `Origin` header is present and not on the allowlist is refused | Cross-origin requests with and without credentials; responses and server log. Exact response codes are documented from the implementation |
| T8 | Credential guessing (B1; A1) | Spoofing | S / C | L7 | Salted PBKDF2 password hashes; temporary lockout and per-source throttling; identical response for unknown user and wrong password | Guessing attempt; lockout in server log |
| T9 | Theft and reuse of a session token (B1; A1, A4) | Spoofing | S / C | L4 to L7 | TLS 1.3 against capture in transit; 15-minute token lifetime; only a hash of the token stored by the server. Theft from a compromised client device is not prevented | Packet capture showing an encrypted session; expired-token rejection. Residual risk stated |
| T10 | A resident reads another account, or errors reveal internals (B1; A2) | Information leakage | I / C | L7 | Queries bound to the session's user and role; generic error bodies | Cross-account requests; response bodies |
| T11 | A resident session is used for officer or service operations (B1, B4; A2) | Privilege escalation | E / I | L4, L7 | Officer role exists only on the emergency service, behind client-certificate authentication; capability tokens bound to the signing key | Escalation attempts; rejection (`BAD_TOKEN`, `OUT_OF_SCOPE`) in the audit log |
| T12 | A caller induces the bank to request an operation outside the caller's entitlement, e.g. a target not paid for or an Emergency Override (B1, B3; A2) | Confused deputy | E / I, A | L7 | The bank derives command type and target from the authorized payment and not from free caller input; capability scope `TYPE:target-pattern` checked by the SecurityGateway; no banking identity holds the override scope | Crafted payment requests; out-of-scope commands; rejection (`OUT_OF_SCOPE`) |
| T13 | Forged or modified actuation command (B3; A4) | Tampering, spoofing | S, T / I | L4 to L7 | Mutual TLS 1.3 between zones; Ed25519 signature over the canonical command; the city holds public keys only | Forged and altered commands; rejection (`BAD_SIGNATURE`); packet capture |
| T14 | Captured command replayed, including concurrently and after a restart (B3; A4) | Replay | T / I | L7 | Timestamp window, nonce cache and sliding sequence window, updated in one atomic step and only after signature and token verification; replay state persisted across restarts. A legitimate retry of a known payment is not a replay: it returns the stored receipt without actuating | Replayed, delayed, duplicated, concurrent and out-of-order commands; restart of each side; rejection (`STALE_TIMESTAMP`, `REPLAY_NONCE`, `REPLAY_SEQUENCE`) |
| T15 | An issuer denies a command, or the city denies an execution (B3; A5, city) | Repudiation | R / I | L7 | Per-issuer signatures; signed receipt bound to the command and payment identifiers, verified and stored by the bank | Receipt verification; tampered and mismatched receipts refused |
| T16 | Audit records modified, deleted, truncated or reordered (city host; A6) | Tampering | T, R / I | L7 | Hash-chained append-only log; signed checkpoints held by a separate witness. Changes to records covered by a checkpoint are detectable; records after the last checkpoint are not protected | Each of the four manipulations, before and after a checkpoint; audit verifier result |
| T17 | Compromised crypto process reaches or commands OT (B2, B3; A3) | Privilege escalation | E / I, A | L2 to L4, L7 | Sandbox traffic to `city` and `emergency` is dropped by the packet filter (reachability is denied by policy, not by the absence of a route); no key, token or accepted certificate; separate OS user with restricted file system, CPU and memory | Connection attempts from inside the sandbox; filter counters and packet capture; file-access attempts, tested separately |
| T18 | Crypto provider hangs or returns invalid data (B2; A3) | Denial of service, tampering | T, D / I, A | L7 | Input sanitization in the adapter and re-validation in the bank; short timeout and circuit breaker | Fault injection in the simulated provider; fiat-payment latency during the fault |
| T19 | Monitoring data forged or replayed, or falsely self-reported (B5; A3, A4) | Spoofing, tampering | S, T / I | L3, L7 | Per-process MAC with source-address and counter checks prevents impersonation and replay. It does not prevent a compromised service from reporting false values about itself: `crypto` metrics are confined to their own names and marked untrusted, and availability is measured by an external probe | Forged and replayed datagrams; collector rejection counts; comparison of probe results with self-reported metrics |
| T20 | Lost acknowledgment leaves payment and actuation inconsistent (B3; A4 or fault) | Tampering, denial of service | T, D / I | L4, L7 | Persistent payment state; idempotent handling by payment identifier; reconciliation by outcome query; funds stay reserved while the outcome is unknown | Dropped requests and replies; restarts of bank and city mid-payment |
| T21 | Shared resources inside `city` delay emergency operations (B3, B4; A1, A5) | Denial of service | D / A | L7 | Separate listener, worker pool and bounded queue per path; device locks held only for the state change; audit writer serves the priority queue first | Saturation of the normal listener while priority commands are timed |
| T22 | Compromised service abuses operations within its valid capability scope (B3; A5) | Privilege misuse | T, E / I, A | L7 | Narrow target scopes; separate identities for payments and delinquency; every command signed and audited. Residual risk: commands within scope are accepted | Scope tests; audit trail attributes every command to its issuer. Not preventable by this design |

### G. Security Requirements

The analysis yields the following requirements, each traceable to Table II.

- **SR1 Transport protection.** Every inter-zone TCP link uses TLS 1.3, with client certificates on links into the OT and Safety zones. State-changing operations are not accepted as TLS early data (T9, T13).
- **SR2 Command authentication and scoped authority.** Every state-changing command carries an Ed25519 signature of its issuer and a capability token issued by an offline authority; services cannot issue tokens for themselves (T11, T12, T13, T22).
- **SR3 Replay resistance.** A command is accepted only if its timestamp, nonce and sequence number are all fresh. Replay state is updated atomically, only after the signature and token have been verified, and persists across restarts (T14).
- **SR4 Input safety.** All database access uses parameterized statements, and all external input is validated against explicit size, type and pattern limits (T3, T4, T5, T6).
- **SR5 Default-deny segmentation.** Inter-zone traffic is denied by default, and only the enumerated flows are permitted, at the packet filter and again at the receiving service (T17).
- **SR6 Protected priority path.** The priority path has reserved processing capacity and its own listener, worker pool and bounded queue. Contention over the resources it necessarily shares with the public path inside `city`, namely device state and audit persistence, is bounded. Public requests are rate-limited and rejected early when capacity is exceeded (T1, T2, T21).
- **SR7 Sandboxing.** The crypto adapter runs without signing keys or tokens under a separate OS identity with restricted file-system, CPU and memory access (T17, T18).
- **SR8 Audit.** Each command is recorded in a hash-chained log before it is acknowledged, and signed checkpoints are stored by a separate witness process (T16).
- **SR9 Trustworthy monitoring.** Monitoring data are authenticated per source, and availability is measured externally (T19).
- **SR10 Human authentication and authorization.** Users authenticate with salted, iterated password hashes; sessions are short-lived and bound to a role; every query is restricted to the data of the authenticated account (T8, T9, T10, T11).
- **SR11 Cross-origin request protection.** A browser-initiated request from another origin cannot cause a transaction (T7).
- **SR12 Transaction consistency.** Payment state is persistent; a payment identifier is bound to the immutable details of its operation (type and target); actuation is idempotent per payment identifier, also under concurrent retries; unknown outcomes are resolved by reconciliation; funds are released only on a definitive rejection of the transaction; and an `IN_DOUBT` outcome keeps the funds reserved until an authorized and audited manual resolution (T20).
- **SR13 Verifiable receipts.** Every execution or rejection is answered with a signed receipt bound to the original command and payment identifiers, which the issuer verifies before acting on it (T15, T20).

### H. Evaluation Criteria

Table III gives the criterion by which each requirement is judged. The workload parameters are choices of this study and are not set by the brief. Latency, availability and isolation are claimed only from measurements in the network-isolated deployment described in Section VI, and not from the single-host development configuration.

Performance is evaluated in the eight conditions of Table IV, each run three times with the same seeded data and the same legitimate workload, giving 24 runs. For every run the following are reported: offered request rate, achieved throughput, p50, p95 and p99 latency of successful requests, and the success, rejection and timeout rates. All three runs are reported together with their median. Latency is never reported without the success rate, because a system can lower its latency percentiles by rejecting requests.

**TABLE III. EVALUATION CRITERIA**

| Requirement | Criterion | Measurement |
|---|---|---|
| NFR1 | p95 end-to-end latency of a fiat EV-charging payment ≤ 250 ms, with the success rate reported | Client-side, from request sent to signed receipt received; 50 concurrent residents, 200 requests/s offered, 120 s after a discarded 20 s warm-up |
| NFR2, SR6 | Emergency Override availability ≥ 99.5% in each flood condition | Fixed-schedule probe at 10 Hz over 120 s (1200 probes, at most 6 failures). A probe succeeds only if a valid, correctly signed response arrives within 250 ms |
| NFR2, SR6 | Telemetry availability ≥ 99.5% in each flood condition | As above |
| SR6 | Priority commands meet their deadline while the normal listener is saturated | Saturation test inside `city` |
| SR6 | The cost of the defenses to legitimate users is quantified | Share of legitimate requests rejected, both profiles |
| NFR3, SR5 | The sandbox cannot open a connection to `city` or `emergency`; from the WAN only the public port answers | Connection attempts from the sandbox namespace and port scan from Kali; filter counters; packet capture |
| NFR3, SR7 | The sandbox user cannot read another service's keys | File-access attempts as the sandbox user |
| SR1 | Inter-zone links negotiate TLS 1.3; a peer without an accepted certificate is refused; early data is not accepted | Packet capture of handshakes; connection attempts without and with a wrong certificate |
| NFR4, SR2 | Forged, out-of-scope and escalated commands are all rejected; each service identity can perform only the operations of Table I | Attack client and Kali tools, including telemetry-only use of the `monitor` token; rejection reason in server and audit logs |
| NFR4, SR3 | Replayed, expired, duplicated, concurrent-duplicate and beyond-window commands are rejected; valid out-of-order commands are accepted; protection holds across a restart of each side | Attack client and automated tests |
| NFR4, SR8 | Modification, deletion, truncation and reordering of checkpointed audit records are each detected | Audit verifier against the witness checkpoints; the unprotected interval after the last checkpoint is measured and reported |
| SR4 | Injection attempts do not alter queries or execute code | Attack client and Burp Suite; static analysis |
| SR9 | Forged, replayed and wrong-source metric datagrams are rejected; availability figures come from the external probe | Crafted datagrams; collector counters |
| SR10 | Guessing triggers lockout; an expired or foreign session token is refused; one account cannot read another | API tests; server log |
| SR11 | A cross-origin request without the token, or with a disallowed `Origin`, causes no transaction | Crafted browser-style requests |
| SR12 | With a lost request, a lost reply, concurrent retries, and a restart of either side mid-payment, each payment ends committed, released, or in a reported `IN_DOUBT` state with its funds still reserved; funds are never released for an executed command or because a retry was rejected; a repeated payment identifier with a different type or target is refused; the device is actuated at most once | Fault-injection tests; final database, device and audit state; number of `IN_DOUBT` outcomes reported |
| SR13 | A tampered receipt, or a receipt for a different command or payment, is refused by the issuer | Automated tests |

**TABLE IV. PERFORMANCE EXPERIMENT MATRIX**

| Condition | Baseline profile | Hardened profile | Runs |
|---|---|---|---|
| Normal workload, no flood | Yes | Yes | 3 each |
| Transport-layer flood (SYN) | Yes | Yes | 3 each |
| Application-layer flood (HTTP) | Yes | Yes | 3 each |
| Combined flood | Yes | Yes | 3 each |

A probe that is late, unanswered, invalid, or not sent because the prober was blocked counts as a failure. Because the baseline profile disables only the DoS defenses and keeps cryptographic verification, the comparison of profiles does not isolate the latency cost of command verification. That cost is obtained separately, from per-stage timing of the verification pipeline (Section VI). The signature microbenchmark is reported separately as well and is not used as a substitute for the end-to-end measurement.

---

Notes for later sections and open points (not part of the paper text):
- **Merchant role, unresolved.** Table I follows the reviewed permission model (view only). The plan's test says "merchant sees only its targets", but the Javadoc of `AuthService.createUser` describes `merchantTargets` as "target ids a MERCHANT may pay for", and `PaymentService` is not written yet. The build session must state which is intended.
- **TLS early data.** SR1 states a requirement. The JDK's TLS implementation is believed not to offer 0-RTT at all, which would satisfy it by construction; confirm with the build session and a JDK source before Section V describes it as implemented.
- **XSRF conditions (T7, SR11).** The public HTTP API is not merged yet; take the exact conditions and response codes from the code when it is.
- **Per-stage timing** is not in the design baseline and not in `SecureCommandProcessor` as of commit 154169d; requested from the build session.
- The rejection reason codes are those of `tr.smartcity.gateway.Reason` as of commit 154169d; `IN_DOUBT` is a receipt status added by the build session and is described in Section IV.
- Section IV must contain the flow table that subsection D refers to.
