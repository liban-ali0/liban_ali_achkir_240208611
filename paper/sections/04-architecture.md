## IV. PROPOSED SYSTEM ARCHITECTURE

Status: draft 2 (third review applied, 2026-12-24). Citations use the keys of `paper/references.bib`.
Sources: design baseline sections 5 to 7 and 13; implementation plan (Task 6.1 for the network profile); `docs/report/pseudocode-verification-pipeline.md`; class names checked against the code at commit 154169d.

This section describes the architecture as designed. Section V reports which parts are implemented and Section VII which properties were measured. The requirements, adversaries and threats that the architecture answers are those of Section III and are referred to by their identifiers.

### A. Architectural Overview

The system consists of five services, each running as a separate operating-system process in its own network zone (Fig. 1, Table V). Separate processes were chosen over a single process with several ports because threads of one process share a heap, a scheduler allocation and file access, so neither the availability requirement (NFR2) nor the sandbox requirement (NFR3) could be argued for that structure.

**TABLE V. SERVICES AND ZONES**

| Service | Zone | VLAN / subnet | Listens on | Responsibility |
|---|---|---|---|---|
| `banking` | DMZ / IT | 10 / 10.50.10.0/24 | 8443 HTTPS | Resident and merchant API, accounts and payments, issues actuation commands |
| `emergency` | Safety | 20 / 10.50.20.0/24 | 9543 mutual TLS | Authenticates officers, issues Emergency Override |
| `crypto` | Sandbox | 30 / 10.50.30.0/24 | 9100 TLS | Wraps the untrusted cryptocurrency provider |
| `city` | OT | 40 / 10.50.40.0/24 | 9443 mutual TLS (normal), 9444 mutual TLS (priority) | CityController, SecurityGateway, actuators, telemetry, audit log |
| `monitor` | Management | 50 / 10.50.50.0/24 | 9700 UDP, 9701 TLS | Metrics collector, audit witness, dashboard |

> **Fig. 1.** System architecture: five zones, the router with its packet filter and priority queuing, and the permitted flows. *(To be drawn from `diagrams/deployment.drawio`.)*

### B. Network Topology

Each zone is a separate subnet attached to a central router that enforces the inter-zone policy; the WAN attaches to the same router and is the only segment an outside party can reach. The topology is realized in two forms that share the addressing plan and rule set of Table V and Table VI. In the experimental testbed, each zone is a Linux network namespace connected by virtual Ethernet links to a router namespace, which applies an nftables rule set and a priority queuing discipline. In the Cisco Packet Tracer model, each zone is a VLAN on a layer-3 switch behind a firewall and an edge router, with extended access control lists equivalent to the nftables rules, a QoS policy that prioritizes the two priority ports, and a wireless access segment for residents. The Packet Tracer model is used to analyze the topology and its packet-level behavior; the measurements of this study come from the namespace testbed.

The trust boundaries B1 to B6 of Section III are logical communication boundaries and do not correspond one-to-one to router interfaces. Every flow between two zones passes the router and its packet filter. The devices chosen for the Packet Tracer model must support extended access control lists and class-based QoS; this is checked when the model is built.

### C. Communication Architecture

Table VI lists every permitted flow by its initiator. Return traffic of an established connection is admitted by stateful filtering; no flow can be initiated in the reverse direction. All other inter-zone traffic is dropped by the router and, independently, refused by the receiving service, which checks the peer against its own allowlist (SR5).

**TABLE VI. PERMITTED FLOWS (BY INITIATOR)**

| From | To | Port | Peer authentication | Application authorization | Carries | Boundary |
|---|---|---|---|---|---|---|
| WAN | `banking` | 8443/tcp | Server certificate | Session token and role | Resident and merchant API (HTTPS) | B1 |
| `banking` | `crypto` | 9100/tcp | Server and client certificates | None (replies are untrusted and re-validated) | Quote and settle requests | B2 |
| `banking` | `city` | 9443/tcp | Server and client certificates | Signed command with capability token | Payment-driven actuation, outcome queries | B3 |
| `emergency` | `city` | 9444/tcp | Server and client certificates | Signed command with capability token | Emergency Override, streetlight commands | B3 |
| Safety LAN | `emergency` | 9543/tcp | Server and client (officer) certificates | Officer login and role | Officer requests | B4 |
| all services | `monitor` | 9700/udp | Per-datagram MAC, source address | Per-process metric names | Metrics and alerts | B5 |
| `city` | `monitor` | 9701/tcp | Server and client certificates | Checkpoint signature | Audit checkpoints | B5 |
| `monitor` | `city` | 9444/tcp | Server and client certificates | Signed request with read-only token | Telemetry reads | B6 |

Three things are kept distinct in Table VI. *Server authentication* applies to every TLS link. *Client authentication* by certificate applies to every internal TCP link; only the public HTTPS interface accepts clients without a certificate. *Application authorization* is a separate decision made after the transport is established, and it does not follow from a valid certificate. The `crypto` service appears only as the destination of one flow and as a source of metric datagrams. It has no permitted flow to `city`, to `emergency` or to the checkpoint port.

Two protocols are used. The public interface of `banking` is an HTTPS API for residents and merchants. All internal links use a purpose-built line protocol over TLS 1.3: one single-line JSON request of at most 4 kB and one single-line reply, on a connection that is kept open so that the handshake cost is not paid per command. Certificates are issued by a project certificate authority. Metrics use UDP, which has no receiver-driven flow control, so a slow or failed monitor does not exert back-pressure on a service; the sender additionally aggregates and transmits on a separate thread, because the choice of UDP alone does not guarantee that a send can never block.

A state-changing command is carried in an envelope that contains the command type, target and parameters, the issuer and its key identifier, the capability token, a 128-bit nonce, a per-issuer sequence number, a timestamp, and an Ed25519 signature over a canonical encoding of all other fields. The capability token names a subject, a role, a list of scopes of the form `TYPE:target-pattern` and an expiry time, and is signed by an offline authority key; services cannot create tokens. The city answers every command that reaches the verification pipeline with a signed receipt that carries the command identifier, the payment identifier, a hash of the received command, the status, the reason for a rejection and the index of the audit record (SR13).

### D. Software Design Patterns

The five patterns required by the brief are each used where the pattern's intent matches a security need of the design (Fig. 2).

**TABLE VII. DESIGN PATTERNS**

| Pattern | Classes | Role in the design |
|---|---|---|
| Singleton | `CityController`, `SecurityGateway` | One authoritative device state and one set of keys and authorization rules, so that every listener applies the same policy. Both use the initialization-on-demand holder idiom |
| Command | `ActuationCommand`; `UnlockChargerCommand`, `OpenTransitGateCommand`, `ThrottleMeterCommand`, `ToggleStreetlightCommand`, `EmergencyOverrideCommand`; `CommandFactory` | A verified envelope is turned into a command object that is executed on the `CityController` as receiver. Verification and execution are thereby separated, and each command is audited uniformly |
| Adapter | `CryptoGatewayAdapter` adapts `ThirdPartyCryptoApi` to `CryptoPaymentProvider`; `Sanitizer` | The bank depends only on a narrow, typed interface. The untrusted provider's interface and data never reach the bank unvalidated |
| Observer | `SecurityEventBus`, `SecurityEventObserver`; `MetricsObserver`, `AlertObserver` | Security events such as rejections are published once and consumed independently for metrics and alerts. The pattern itself does not make delivery asynchronous; the bus therefore queues events in a bounded buffer and delivers them on its own thread, dropping and counting events when the buffer is full, so that observers cannot delay command processing |
| Template Method | `SecureCommandProcessor.process()`; `PaymentCommandProcessor`, `EmergencyCommandProcessor` | The order of the verification stages is fixed in a final method; the two listeners differ only in hook methods such as the permitted peers and command types |

> **Fig. 2.** UML class diagram with the five patterns marked. *(From `diagrams/class.drawio`.)*

The Template Method is the central element. `process()` executes, in a fixed order that subclasses cannot change, `verifyTransportSession()`, strict parsing of the envelope, `checkRBAC()`, `validateNonceAndSignature()` and `executeAndAudit()`. The order encodes two security decisions. First, cheap and unauthenticated checks come before expensive ones. Second, within `validateNonceAndSignature()` the signature is verified before the replay state is consulted, so that a sender who cannot produce a valid signature and token cannot consume nonces or advance a sequence window (SR3). A request line that reaches the pipeline and fails any stage is answered with a signed rejection that names the reason, and the rejection is published as a security event. Failures below the pipeline are not answered in this way: a failed TLS handshake ends the connection, and a connection that arrives when the listener's queue is full receives a fixed, unsigned busy reply and is closed.

### E. Secure Payment-to-Actuation Workflow

Fig. 3 shows the payment path, and Table VIII its states. The bank authorizes the payment and reserves the amount on the resident's account, signs an actuation command that carries the payment identifier, and sends it to the city. The city verifies the command, writes a durable in-progress marker for the payment identifier before actuating, executes the command, appends the audit record, stores the signed receipt durably, and returns it. The bank verifies the receipt and commits the reservation on `EXECUTED`. For a cryptocurrency payment, the quotation and settlement with the provider precede this sequence and are simulated (subsection G); the reservation, command and commitment are the same as for a fiat payment.

**TABLE VIII. PAYMENT STATES**

| State | Meaning | Funds |
|---|---|---|
| `RESERVED` | Payment authorized; command not yet sent | Reserved |
| `SENT` | Command sent; execution confirmation pending | Reserved |
| `PENDING_RECONCILE` | No reply or an unusable reply; outcome unknown | Reserved |
| `COMMITTED` | Signed `EXECUTED` receipt verified | Charged |
| `RELEASED` | Transaction definitively rejected | Returned |
| `IN_DOUBT` (city outcome) | The city began an actuation and has no stored receipt | Reserved until an authorized, audited manual resolution |

A timeout is not treated as a failure, because the command may have been executed and only the reply lost (T20). The payment then becomes `PENDING_RECONCILE` and the funds remain reserved. A reconciler in the bank queries the city for the outcome of the payment identifier. It commits on a stored `EXECUTED` receipt and resends the command, with a new nonce and sequence number and the same payment identifier, only if the city reports that it never accepted a command for that payment. If the city finds an in-progress marker without a receipt, for example after a crash between actuation and logging, or if the audit record cannot be written after the device has changed state, it answers `IN_DOUBT`. Funds are then never released automatically; the case is settled only by an authorized and audited manual action. After an audit failure the city also stops actuating altogether, because it can no longer record what it does.

Two distinctions are essential to the correctness of this workflow.

*Command attempt versus transaction.* A payment may be transmitted in several attempts. Each attempt has its own nonce, sequence number and command hash, while the payment identifier and the operation it stands for (command type and target) do not change. The rejection of one attempt, for instance because its timestamp had expired in transit, says nothing about an earlier attempt that may have been executed. Funds are therefore released only on a definitive rejection of the transaction, established against the city's recorded outcome for the payment identifier, and not merely because some attempt was rejected.

*Retry versus replay.* A repeated command for a payment that already has a receipt returns the stored receipt unchanged and does not actuate again, provided that it is correctly signed and names the same type and target; a repeated payment identifier with a different operation is refused. Concurrent attempts for one payment identifier are serialized, so that only one can actuate. A replayed copy of an earlier message, in contrast, carries no new signature and fails the nonce and sequence checks (T14). The stored receipt contains the hash of the attempt that was executed, which in general is not the attempt that elicited it; the issuer therefore validates a stored receipt against the payment identifier and the attempts it recorded for that payment, and not against the latest transmission alone.

```mermaid
sequenceDiagram
    participant R as Resident
    participant B as banking
    participant C as city (SecurityGateway, CityController)
    participant M as monitor (witness)
    R->>B: POST /api/pay (session token)
    B->>B: reserve funds (RESERVED)
    B->>C: signed command {type, target, paymentId, nonce, seq, ts, cap, sig}
    C->>C: verifyTransportSession, parse, checkRBAC
    C->>C: validateNonceAndSignature
    C->>C: store paymentId, execute command, append audit record
    C-->>B: signed receipt {EXECUTED | REJECTED}
    B->>B: verify receipt, commit or release
    B-->>R: payment result and receipt
    C-)M: signed audit checkpoint (periodic)
    Note over B,C: no reply: PENDING_RECONCILE, funds stay reserved, QUERY_OUTCOME(paymentId)
```

> **Fig. 3.** Payment-to-actuation sequence, including the unknown-outcome case. *(Mermaid source above; to be redrawn in draw.io for the final paper.)*

### F. Critical Service Isolation

Emergency Override and telemetry are protected at three levels (SR6). At the network level, the router places traffic of the priority services in the highest class of a strict-priority queuing discipline in both directions, classifying requests by destination port (9444, 9543) and replies by source port, and applies SYN cookies, a SYN rate limit and a per-source connection limit to the public port. At the host level, `city` and `emergency` are assigned CPU cores that `banking` cannot use, so that work caused by a flood on the public service does not compete with them for processor time. At the application level, the `city` process serves the normal port and the priority port with separate acceptors, worker pools, bounded queues and replay state, and a full queue rejects new work instead of growing.

The two paths cannot be fully independent inside `city`, because both change the same device state and write to the same audit log (T21). The design attempts to bound contention over these: a device is locked individually and only for the state change itself, and the single audit writer serves its priority queue before its normal queue and commits records in size-limited groups. Whether these measures suffice is a question for the experiments of Section VII and is not assumed. The public API applies a per-source token bucket in front of a bounded worker queue and answers immediately when either limit is exceeded.

A baseline configuration disables the denial-of-service defenses only: rate limiting, the connection limits, the priority classes, the CPU assignment and the split between normal and priority resources. Signature, authorization and injection defenses cannot be switched off, and absolute resource-safety limits (maximum message size, hard caps on queues and connections, and memory limits) remain in force, so that a baseline run cannot endanger the host. This baseline provides the "before" measurements of Section VII.

Availability is measured by probes that are independent of the services and that exercise the complete priority paths, not `city` alone: the Emergency Override probe acts as an officer client on the Safety LAN and passes through `emergency` to `city`, and the telemetry probe issues signed read requests from the Management zone with the read-only token. Both use only flows of Table VI and run on processor cores that are shared neither with the flood generator nor with the services under test.

### G. Crypto Sandbox

The cryptocurrency provider stands for third-party code and is assumed to be compromisable (A3). In the prototype it is a simulated provider that quotes at fixed rates and settles each quote once, with switchable fault modes; no real cryptocurrency network or asset is involved, and a settlement means only that the simulated provider has confirmed the quote. It is confined at four levels (SR7). (i) *Interface:* the bank reaches it only through `CryptoPaymentProvider`; the adapter sanitizes requests, and the bank validates the type, range and length of every reply again before use. (ii) *Authority:* the process holds no signing key, no capability token and no certificate that `city` or `emergency` accepts. (iii) *Network:* its zone has no permitted flow to the OT or Safety zones. (iv) *Operating system:* it runs under its own unprivileged user with all capabilities dropped, a read-only view of the file system apart from its own data directory, no access to the key directories of other services, and limits on CPU and memory. A timeout of 100 ms and a circuit breaker are intended to confine the effect of a stalled provider to cryptocurrency payments (T18); the effect on fiat payments is measured and not presumed to be zero.

This is fault isolation enforced by the operating system and the network. It is not instruction-level software-based fault isolation in the sense of Wahbe et al. [@wahbe1993sfi] (Section II-E).

### H. Audit and Monitoring Architecture

The city appends a record to its audit log before it acknowledges a command. Each record contains the hash of its predecessor. After every 50 records or 2 s, whichever comes first, the city signs a checkpoint consisting of the record index, the head hash and the time, and sends it to the witness in the Management zone, which stores it under a different operating-system user. The witness accepts a checkpoint only if its signature is valid and its index is higher than the last one stored; a repeated checkpoint for the same index and hash is acknowledged without being stored again, and a checkpoint with a lower index, or with the same index and a different hash, is refused and reported as a conflict, since it indicates that a witnessed log was changed. Earlier checkpoints are never overwritten. An unreachable witness does not stop the city: checkpoints are queued and retried, and the records concerned remain unattested until a later checkpoint covers them. An offline verifier recomputes the chain and compares it with the witness's checkpoints (SR8). The limits of this scheme are those stated for adversary A6 in Section III-E.

Not all events are audited in the same way (Table IX). Rejections arrive at a very different rate from executions during an attack, and writing every one of them individually would turn the audit log into a denial-of-service target. Rejections of requests that failed before authentication are therefore recorded individually at a bounded rate of 50 per second, and the number of suppressed records is carried in the next record so that the omission remains visible. This limits the amplification an attacker obtains; it does not prevent the log from growing without bound under a sustained flood, which at that rate still adds up to 6000 records in a two-minute experiment. The limit never applies to executed commands or to the priority path.

**TABLE IX. AUDIT POLICY**

| Event | Policy |
|---|---|
| Executed state-changing command | Always recorded before acknowledgment |
| Rejection of an authenticated command | Always recorded |
| Rejection before authentication | Individual records at a bounded rate |
| Suppressed rejections | Counted; count carried in the next record |
| Manual resolution of an `IN_DOUBT` payment | Always recorded |
| Failure to write an audit record | Reported; the city stops actuating (fail closed); an affected command is answered `IN_DOUBT` |

Each service emits metric datagrams that carry a per-process message authentication code and a counter. The collector accepts a datagram only if the code is valid, the source address matches the claimed service and the counter has advanced, and it limits the rate per source (SR9). The counter is initialized from the clock, so that it continues to increase across a restart of the service. Metrics from `crypto` are restricted to that service's own metric names and are displayed as untrusted. Availability is not derived from these self-reported metrics; it is measured by the external probes of subsection F. The dashboard presents latency percentiles, throughput, error rate, availability and intrusion alerts per zone; its layout was first specified as a mock-up (Fig. 4) and is shown running in Section VII.

> **Fig. 4.** Dashboard mock-up. *(From the GUI mock-up; the screenshot of the running dashboard belongs to Section VII.)*

### I. Deployment Profiles

Three profiles run the same code and differ only in configuration. The *development* profile runs all services on one host on distinct loopback addresses; it supports functional and regression testing and demonstrates no network isolation. The *namespace* profile is the experimental testbed of subsection B, with per-service users, resource limits and the attack host attached to the WAN segment; all latency, availability and isolation results are taken from it. The *cloud* profile deploys the same scripts on a single virtual machine with only the public port exposed, to demonstrate deployment and reachability; it is not subjected to flooding.

---

Notes and open points (not part of the paper text):
- The namespace scripts, nftables rules, QoS script and Packet Tracer specification belong to phase 6 of the plan and do not exist yet (no `network/` directory at commit 154169d). Subsections B and F describe the design; re-check addresses, core assignment and rule details against the scripts when they are written.
- The design baseline lists an `AuditObserver` and a `LegacyFileWatcher` with `EmailObserver` for the Observer pattern. Only `MetricsObserver` and `AlertObserver` exist so far, so Table VII names those two. Update when the others are merged.
- `emergency` has no source package yet; its description follows the design baseline.
- The bounded audit rate for unauthenticated rejections (50 per second) and the `IN_DOUBT` status come from the build session's pipeline note and code, not from the design baseline.
- Figures 1 and 2 need exporting from the draw.io files; the payment sequence diagram is planned by the build session (Task 2.3) and can replace the Mermaid source.
- Table numbering continues from Section III (Tables I to IV) and will be regenerated at assembly.
- **Open protocol points raised with the build session:** (1) the exact rule by which the bank decides that a rejection is definitive (the pipeline note says a `REJECTED` receipt whose `cmdId` is the bank's own command releases the funds; this must not apply while an earlier attempt may still be executed); (2) how `CityLink` validates a stored receipt whose `cmdHash` belongs to an earlier attempt; (3) the authorization and audit of manual `IN_DOUBT` resolution, which has no code yet; (4) where the availability probes run in the namespace profile. Subsection E states these as requirements.
- The witness behaviour, audit-failure behaviour, event-bus queuing and metric counter are taken from `WitnessStore`, `WitnessClient`, `SecureCommandProcessor`, `SecurityEventBus` and `MetricEmitter` at commit 154169d.
- The crypto link (9100) requires a client certificate named `banking` (`CryptoMain`, commit 6ba4b77).
