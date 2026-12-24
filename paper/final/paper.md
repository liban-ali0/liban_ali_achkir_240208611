# Design and Experimental Evaluation of a Secure Zero-Trust IT/OT Banking Bridge for Smart City Infrastructure

!abstract
Digital banking platforms that trigger physical operations in a smart city, such as electric vehicle charging, transit gate access, and utility management, connect a public Information Technology (IT) network to an Operational Technology (OT) network. This paper presents the design and experimental evaluation of a compartmentalized bridge between the DigiBank banking system and a central City Controller. The design combines five network zones with default-deny filtering, mutually authenticated TLS 1.3, Ed25519-signed commands with scoped capability tokens and replay protection, a separate priority path for emergency functions, and a hash-chained audit log with independently stored checkpoints. A Java prototype of five services implements the design. In a namespace-based testbed, all 74 isolation checks passed. Under a SYN flood and under an HTTP flood, the hardened configuration served all 24,241 legitimate requests with a 95th-percentile latency of 18.0 ms and 16.4 ms, against a bound of 250 ms, and all 1,501 Emergency Override probes were answered in time. A baseline without the denial-of-service defenses withstood the SYN flood but reached 1,010 ms under the HTTP flood, while its emergency path, in a separate zone, stayed available. All 19 adversarial cases at application level were rejected. The network-level results rest on one run per configuration, and the limitations are stated.

!keywords
Denial of service, digital banking, IT/OT integration, network security, network segmentation, quality of service, smart city, zero-trust architecture.

## I. INTRODUCTION

Smart city infrastructures depend on interconnected digital services to manage transportation, energy distribution, utilities, and public safety [@cui2018smartcity]. When financial platforms are integrated with these services, a transaction can directly initiate a physical operation: a successful payment may unlock an electric vehicle (EV) charger or open a transit gate. The security of such charging infrastructure is itself an active research topic [@garofalaki2022ocpp].

This integration connects two environments with different security properties. Public-facing financial applications are exposed to a wider range of threats than restricted control networks, while OT systems place stricter demands on availability and timing than conventional IT systems [@stouffer2023ot]. A compromised payment interface, an untrusted cryptocurrency component, or an improperly authorized command may therefore affect not only financial data but also the availability and integrity of physical infrastructure.

Application-level security mechanisms alone are insufficient for this setting. Authentication and authorization must be supported by network segmentation, transport protection, and resource isolation, in line with zero-trust principles that grant no implicit trust on the basis of network location [@rose2020zta]. At the same time, protective mechanisms must not add excessive latency to time-sensitive operations, and critical services, in particular emergency dispatch and grid telemetry, must remain available when the public service is flooded [@zargar2013ddos].

This paper addresses these requirements through the design, implementation, and evaluation of a secure bridge between the DigiBank banking system and the SmartCity City Controller. Banking, cryptocurrency processing, city operations, emergency services, and monitoring run as separate processes in separate network zones. Communication between zones is governed by explicit flow rules, cryptographic authentication, and traffic prioritization. The question examined is whether such a compartmentalized architecture can enforce its security controls while keeping actuation latency within 250 ms at the 95th percentile and the availability of emergency functions at or above 99.5% during a denial-of-service attack on the public interface.

The contributions are as follows.

1. A segmented architecture that applies zero-trust principles to a payment-driven smart city environment.
2. A modular Java client-server prototype that uses the Singleton, Command, Adapter, Observer, and Template Method patterns for security-relevant purposes.
3. A command verification mechanism that combines digital signatures, scoped capability tokens, and replay protection.
4. An experimental methodology and first measurements of isolation, command security, latency, and critical-service availability.
5. A quantitative analysis of two trade-offs: symmetric versus asymmetric command authentication, and rate-limit strictness versus legitimate requests refused.

Section II reviews related work. Section III states the requirements and the threat model. Sections IV and V describe the design and its implementation. Sections VI and VII give the methodology and the results, Section VIII discusses them, and Section IX concludes.

## II. RELATED WORK

### A. Zero Trust and Segmentation

Zero trust removes implicit trust based on network location: access to each resource is granted per session, after explicit authentication and authorization [@rose2020zta]. NIST SP 800-207 names micro-segmentation as one deployment approach [@rose2020zta], and SP 800-207A extends the model to service-to-service communication, combining network-level policies with policies based on service identity [@chandramouli2023zta]. Syed et al. survey the field and list the application of zero trust to critical infrastructure as an open direction [@syed2022zta]. Basta et al. observe that the effect of micro-segmentation is rarely quantified and propose a graph-based evaluation framework for enterprise networks [@basta2022microseg]; their evaluation is analytical and does not measure latency or availability under attack.

### B. Operational Technology and Smart City Services

NIST SP 800-82 stresses that availability and timing requirements distinguish OT from IT and recommends separating OT from public networks by zones and controlled paths [@stouffer2023ot], an approach that IEC 62443-3-2 formalizes as zones and conduits [@iec62443-3-2]. Recent joint guidance addresses the adaptation of zero-trust principles to OT [@cisa2026ztot]. Zanasi et al. build a zero-trust prototype for industrial control with per-device segmentation and continuous authorization [@zanasi2022zt]; it does not consider a public financial service that issues actuation commands across the IT/OT boundary.

Cui et al. argue that the heterogeneity and scale of smart cities prevent the direct reuse of traditional security strategies [@cui2018smartcity]. For EV charging, Garofalaki et al. survey the security of the Open Charge Point Protocol (OCPP) [@garofalaki2022ocpp], and the Open Charge Alliance specifies security enhancements for OCPP 1.6 [@oca2026ocpp16sec]. These sources concern the link between a charging station and its management system. The present study does not implement OCPP; it addresses the preceding step, in which an authorized payment triggers an actuation command, for which the reviewed sources present no evaluated design.

### C. Command Authentication and Replay Protection

HMAC authenticates messages between parties that share a key [@rfc2104]; because either party can produce a valid tag, a tag cannot show a third party who issued a message. A digital signature is verifiable with the public key alone and thus provides technical evidence of origin, although non-repudiation in practice also depends on how the private key is protected. Ed25519 was designed for fast signing and verification with small keys and signatures [@bernstein2012ed25519] and is standardized in RFC 8032 [@rfc8032]. Its cost in this system is measured in Section VII.

For replay protection, IPsec ESP combines a sequence number with a sliding receive window, which tolerates reordering while rejecting duplicates [@rfc4303]. TLS 1.3 [@rfc8446], [@rfc9846] authenticates the peers and protects records within a session, with weaker replay guarantees for early data [@rfc9846]. Its protection ends at the connection endpoints and rests on symmetric session keys, so it leaves no independently verifiable record of who issued a command. Command-level signatures complement transport security in this respect.

### D. Least Privilege and Fault Isolation

Hardy's confused deputy is a program that misuses its own authority on behalf of a less privileged caller, which motivates capabilities that bind authority to a request [@hardy1988deputy]. Macaroons carry this idea to distributed systems as credentials whose scope can be narrowed [@birgisson2014macaroons]. Payer classifies the relevant attack vectors, including confused deputy, privilege escalation, control-flow hijacking, and code injection, and treats compartmentalization and least privilege as basic defense principles [@payer2021ss3p]. Software-based fault isolation (SFI) confines an untrusted module inside a shared address space by rewriting its code [@wahbe1993sfi]. Operating-system mechanisms reach the same goal more coarsely, with a separate process, user identity, file-system view, and network namespace. This study uses the second approach and does not implement instruction-level SFI.

### E. Denial-of-Service Resilience

Zargar et al. classify flooding defenses by deployment point and distinguish network- and transport-level floods from application-level floods [@zargar2013ddos]; Tripathi and Hubballi survey application-layer attacks [@tripathi2022appdos]; and Zhang et al. relate three decades of volumetric defenses to properties of the IP architecture [@zhang2025ddos]. SYN cookies mitigate SYN floods without per-connection state for unverified clients [@rfc4987]. These surveys concern the targeted service. The question here is narrower: whether services that share infrastructure with the target keep their availability.

### F. Tamper-Evident Logging

A hash chain makes changes to earlier records detectable, but an attacker who controls the logging host can rewrite the log and recompute the chain. Schneier and Kelsey authenticate entries with evolving keys that are erased after use [@schneier1999logs]; Crosby and Wallach use a tree-based history with commitments checked by auditors [@crosby2009logging]. In both designs the log is tamper-evident, not tamper-proof, and the guarantee depends on secrets or commitments beyond the attacker's reach. This motivates the witnessed checkpoints of the present design and defines their limit.

### G. Research Gap

The reviewed literature provides established mechanisms for each of these areas, but examines them largely within their own domains. The reviewed studies do not address their combined implementation and experimental evaluation in a payment-driven IT/OT bridge. The contribution of this paper is therefore the integration of known mechanisms and their quantitative evaluation in one scenario, and not a new cryptographic primitive or security mechanism.

## III. SYSTEM REQUIREMENTS AND THREAT MODEL

### A. Context and Requirements

DigiBank is the IT side of the bridge: a public payment service reached over the WAN. The City Controller is the OT side: it operates EV chargers, transit gates, smart meters, and streetlights and provides grid telemetry. On the payment path, an authorized payment causes the bank to send an actuation command to the city. On the priority path, Public Safety officers issue Emergency Override commands and the monitoring service reads telemetry.

Residents make payments and view their own history; merchants only view the payments on their assigned targets; safety officers exist only on the emergency service. Each service identity that issues commands (`banking-payments`, `banking-delinquency`, `emergency`, `monitor`) has its own signing key and its own capability token, and the `crypto` service has neither.

Functionally, a resident pays for EV charging, a transit pass, or a utility bill by fiat or cryptocurrency; an authorized payment unlocks the charger or gate; a delinquent utility account causes its meter to be throttled; an officer can override gates and signals; and an operator sees latency, throughput, errors, availability, and alerts. A payment must be consistent with its actuation: funds are reserved before the command is sent, committed only on a signed confirmation of execution, and released only on a definitive rejection. A timeout is an unknown outcome and never a failure.

The project brief sets four non-functional requirements.

- **NFR1, latency.** Actuation requests complete within 250 ms at the 95th percentile under load.
- **NFR2, availability.** Emergency Override and grid telemetry each stay at least 99.5% available during denial-of-service conditions on the public interface.
- **NFR3, compartmentalization.** Banking, cryptocurrency processing, and OT interfaces are isolated; a compromised cryptocurrency component gains neither reachability nor actuation authority.
- **NFR4, accountability.** State-changing commands are signed, resist replay, and are recorded in an audit trail.

The brief asks for an immutable audit trail. The prototype provides tamper evidence under the stated adversary assumptions, not absolute immutability (Section II-F).

### B. Trust Boundaries and Adversaries

The system has five zones, each hosting one process: DMZ (`banking`), Sandbox (`crypto`), OT (`city`), Safety (`emergency`), and Management (`monitor`). The partitioning follows the zone-and-conduit principle of IEC 62443-3-2 [@iec62443-3-2]; no conformity with that standard is claimed. Six trust boundaries follow: B1, WAN to `banking`; B2, `banking` to `crypto`; B3, `banking` and `emergency` to `city`; B4, Safety LAN to `emergency`; B5, all services to `monitor`; and B6, `monitor` to `city`.

Six adversaries are considered: A1, an external attacker without credentials who can flood the public interface; A2, a malicious authenticated user; A3, a fully compromised `crypto` process; A4, a network adversary on an inter-zone link; A5, a compromised `banking` service that can use its own keys and tokens; and A6, an adversary who can alter the city's local audit log but not the witness's checkpoints. A confused-deputy attack [@hardy1988deputy], in which A2 induces the bank to use its authority on the caller's behalf, is distinguished from misuse by A5, which simply exercises authority the service holds; the first is addressed by validation and scoping, and the second can only be limited.

The following are assumed: sound cryptographic primitives, an uncompromised offline authority key, a correct kernel, clocks that agree within 5 s, and no administrative access by the attacker. A flood that saturates the access link upstream is out of scope. Because city and witness share one physical machine in the evaluation, an attacker with root on that machine is not defended against.

### C. Threats and Security Requirements

Threats were identified per boundary with STRIDE [@shostack2014threat] and named after the attack vectors of Payer [@payer2021ss3p]. The analysis yields 22 threats, T1 to T22, listed with their layers and countermeasures in Appendix A. B1 carries the widest range, because it is reachable by A1 and A2. On B3, a forged or replayed command would actuate a device without payment; on B4, the critical failure is loss of the priority path while the portal is flooded.

The guiding principle is that network reachability and application-level authority are enforced independently: reachability is restricted at layers 2 to 4 by segmentation and filtering, authority at layer 7 by signatures and scoped tokens, so that a failure of one mechanism does not by itself grant what the other protects. Table I states the resulting security requirements.

!table: TABLE I. SECURITY REQUIREMENTS | wide | 9,62,29
| ID | Requirement | Threats |
|---|---|---|
| SR1 | Every inter-zone TCP link uses TLS 1.3, with client certificates on links into the OT and Safety zones; state-changing operations are not accepted as early data | T9, T13 |
| SR2 | Every state-changing command carries an Ed25519 signature and a capability token issued by an offline authority | T11–T13, T22 |
| SR3 | A command is accepted only with a fresh timestamp, nonce, and sequence number; replay state is updated atomically, after signature and token verification, and persists across restarts | T14 |
| SR4 | All database access is parameterized; all input is validated against size, type, and pattern limits | T3–T6 |
| SR5 | Inter-zone traffic is denied by default at the packet filter and again at the receiving service | T17 |
| SR6 | The priority path has reserved capacity and its own listener, pool, and queue; public requests are rate-limited and rejected early | T1, T2, T21 |
| SR7 | The crypto adapter runs without keys or tokens under a separate, restricted OS identity | T17, T18 |
| SR8 | Each command is recorded in a hash-chained log before acknowledgment; signed checkpoints are stored by a separate witness | T16 |
| SR9 | Monitoring data are authenticated per source; availability is measured externally | T19 |
| SR10 | Salted, iterated password hashes; short-lived, role-bound sessions; queries restricted to the authenticated account | T8–T11 |
| SR11 | A browser request from another origin cannot cause a transaction | T7 |
| SR12 | Persistent payment state; idempotent actuation per payment identifier; reconciliation of unknown outcomes; funds released only on a definitive rejection | T20 |
| SR13 | Every execution or rejection is answered with a signed receipt bound to the command and payment | T15, T20 |

Each requirement is judged by a criterion fixed before the experiments (Section VI). No countermeasure is treated as effective on the basis of design alone.

## IV. PROPOSED SYSTEM ARCHITECTURE

### A. Overview and Topology

The system consists of five services, each a separate operating-system process in its own zone (Table II, Fig. 1). Separate processes were chosen over one process with several ports because threads of one process share a heap, a scheduler allocation, and file access, so neither NFR2 nor NFR3 could be argued for that structure.

!table: TABLE II. SERVICES AND ZONES | col | 17,25,22,36
| Service | Zone, subnet | Listens on | Responsibility |
|---|---|---|---|
| `banking` | DMZ, 10.50.10.0/24 | 8443 HTTPS | Public API, accounts, payments; issues actuation commands |
| `emergency` | Safety, 10.50.20.0/24 | 9543 mutual TLS | Authenticates officers; issues Emergency Override |
| `crypto` | Sandbox, 10.50.30.0/24 | 9100 TLS | Wraps the untrusted cryptocurrency provider |
| `city` | OT, 10.50.40.0/24 | 9443 normal, 9444 priority (mutual TLS) | City Controller, security gateway, actuators, telemetry, audit log |
| `monitor` | Management, 10.50.50.0/24 | 9700 UDP, 9701 TLS | Metrics collector, audit witness, dashboard |

!fig: diagrams/export/deployment.png | Fig. 1. Deployment: five zones, the router with its packet filter and priority queuing, and the permitted flows. | wide

Each zone is a subnet attached to one router that enforces the inter-zone policy; the WAN attaches to the same router and is the only segment an outside party can reach. In the experimental testbed, each zone is a Linux network namespace connected by a virtual Ethernet link to a router namespace that applies an nftables rule set and a priority queuing discipline. The same topology is specified as a Cisco Packet Tracer model with one VLAN per zone and equivalent access control lists (Section VI-A).

### B. Communication Architecture

Table III lists every permitted flow by its initiator. Return traffic is admitted by stateful filtering; no flow can be initiated in the reverse direction. All other inter-zone traffic is dropped by the router and, independently, refused by the receiving service, which checks the peer against its own allow-list (SR5). The `crypto` service has no permitted flow to `city`, to `emergency`, or to the checkpoint port.

!table: TABLE III. PERMITTED FLOWS (BY INITIATOR) | wide | 13,12,10,22,23,20
| From | To | Port | Peer authentication | Application authorization | Carries |
|---|---|---|---|---|---|
| WAN | `banking` | 8443/tcp | Server certificate | Session token and role | Resident and merchant API |
| `banking` | `crypto` | 9100/tcp | Server and client certificates | None; replies are re-validated | Quote and settle requests |
| `banking` | `city` | 9443/tcp | Server and client certificates | Signed command with token | Actuation, outcome queries |
| `emergency` | `city` | 9444/tcp | Server and client certificates | Signed command with token | Emergency Override, streetlights |
| Safety LAN | `emergency` | 9543/tcp | Server and officer certificates | Officer login and role | Officer requests |
| All services | `monitor` | 9700/udp | Per-datagram MAC, source address | Per-process metric names | Metrics and alerts |
| `city` | `monitor` | 9701/tcp | Server and client certificates | Checkpoint signature | Audit checkpoints |
| `monitor` | `city` | 9444/tcp | Server and client certificates | Signed request, read-only token | Telemetry reads |

Peer authentication and application authorization are separate decisions: a valid certificate does not authorize a command. The public interface is an HTTPS API. All internal links use a purpose-built line protocol over TLS 1.3, with one single-line JSON request of at most 4 kB and one reply on a kept-alive connection. Metrics use UDP, so that a slow monitor exerts no back-pressure on a service.

A state-changing command is carried in an envelope that contains the command type, target, and parameters, the issuer and its key identifier, the capability token, a 128-bit nonce, a per-issuer sequence number, a timestamp, and an Ed25519 signature over a canonical encoding of all other fields. The token names a subject, scopes of the form `TYPE:target-pattern`, and an expiry time, and is signed by an offline authority; services cannot create tokens. The city answers every command that reaches its verification pipeline with a signed receipt that carries the command identifier, the payment identifier, a hash of the command, the status, and the index of the audit record (SR13).

### C. Software Design Patterns

Each of the five required patterns is used where its intent matches a security need (Table IV, Fig. 2).

!table: TABLE IV. DESIGN PATTERNS | col | 17,35,48
| Pattern | Classes | Role |
|---|---|---|
| Singleton | `CityController`, `SecurityGateway` | One authoritative device state and one set of keys and authorization rules for all listeners |
| Command | `ActuationCommand` and five concrete commands; `CommandFactory` | A verified envelope becomes a command object executed on the controller, so verification and execution are separated and every command is audited uniformly |
| Adapter | `CryptoGatewayAdapter`, `Sanitizer` | The bank depends on a narrow typed interface; the untrusted provider's data never reach it unvalidated |
| Observer | `SecurityEventBus`; `MetricsObserver`, `AlertObserver`, `AuditObserver` | Security events are published once and consumed independently, through a bounded queue so that observers cannot delay command processing |
| Template Method | `SecureCommandProcessor.process()` and two subclasses | The order of the verification stages is fixed in a final method; the two listeners differ only in hook methods |

!fig: diagrams/export/class-overview.png | Fig. 2. Class overview with the participants of the five design patterns marked. | wide

The Template Method is the central element. `process()` executes, in an order that subclasses cannot change, the transport-session check, strict parsing, the capability check, signature and replay validation, and execution with audit. Cheap checks precede expensive ones, and the signature is verified before the replay state is consulted, so that a sender without a valid signature and token cannot consume nonces or advance a sequence window (SR3). A request that fails any stage is answered with a signed rejection that names the reason.

### D. Payment-to-Actuation Workflow

Fig. 3 shows the payment path. The bank reserves the amount (state `RESERVED`), signs a command that carries the payment identifier, and sends it (`SENT`). The city verifies the command, writes a durable in-progress marker, executes, appends the audit record, stores the signed receipt, and returns it. The bank verifies the receipt and commits the reservation (`COMMITTED`), or returns the funds on a definitive rejection (`RELEASED`).

!fig: diagrams/export/sequence-payment.png | Fig. 3. Payment-to-actuation sequence for a fiat EV-charging payment, with the lost-response branch. | wide

A timeout is not a failure, because the command may have been executed and only the reply lost (T20). The payment becomes `PENDING_RECONCILE` with its funds reserved, and a reconciler queries the city for the outcome. It commits on a stored receipt, and it resends the command, with a new nonce and the same payment identifier, only if the city reports that it never accepted a command for that payment. If the city finds an in-progress marker without a receipt, it answers `IN_DOUBT`, and the funds are never released automatically.

Two distinctions keep this workflow correct. The rejection of one command attempt says nothing about an earlier attempt for the same payment, so funds are released only when the transaction as a whole is definitively rejected. A retry for a payment that already has a receipt returns the stored receipt without actuating again, whereas a replayed copy of an earlier message fails the nonce and sequence checks.

### E. Critical-Service Isolation and Sandbox

Emergency Override and telemetry are protected at three levels (SR6). The router places traffic to ports 9444 and 9543 in the highest class of a strict-priority discipline and applies per-source and global limits on new connections to the public port. The `city` and `emergency` processes are assigned CPU cores that `banking` cannot use. Inside `city`, the normal and the priority port have separate acceptors, worker pools, bounded queues, and replay state. The two paths still share the device state and the audit log (T21); devices are therefore locked individually and briefly, and the audit writer serves priority records first. A baseline configuration disables these denial-of-service defenses only; signature, authorization, and input checks cannot be switched off.

The cryptocurrency provider stands for third-party code and is simulated. It is confined at four levels (SR7): the bank reaches it only through an adapter and re-validates every reply; the process holds no signing key, token, or certificate accepted by `city`; its zone has no permitted flow to the OT or Safety zones; and it runs under an unprivileged user without capabilities, with a restricted file-system view and limits on CPU and memory. A 100 ms timeout and a circuit breaker confine a stalled provider to cryptocurrency payments (T18). This is fault isolation by the operating system and the network, not instruction-level SFI [@wahbe1993sfi].

### F. Audit and Monitoring

The city appends a record to its hash-chained log before it acknowledges a command. After every 50 records or 2 s, it signs a checkpoint of the record index and head hash and sends it to the witness in the Management zone. The witness accepts only checkpoints with a valid signature and a higher index, and reports a conflicting checkpoint. An offline verifier recomputes the chain and compares it with the witnessed checkpoints (SR8). Records after the last checkpoint are protected by the chain alone. Executed commands and rejections of authenticated commands are always recorded; rejections before authentication are recorded at a bounded rate of 50 per second with a count of those suppressed, so that a flood cannot turn the log into a target.

Each service emits metric datagrams with a per-process message authentication code and a counter, which the collector checks together with the source address (SR9). Availability is never derived from these self-reported metrics; it is measured by external probes that use the complete priority paths. A dashboard shows latency percentiles, throughput, error rate, availability, and intrusion alerts per zone (Fig. 4).

!fig: evidence/phase4/dashboard-attack.png | Fig. 4. The monitoring dashboard in its under-attack state. The screenshot was rendered from a scripted demonstration feed; the values shown are not measurements. | col

## V. SECURE JAVA IMPLEMENTATION

This section reports what was built, as inspected at commit `0b1ab00`. Class names refer to the package `tr.smartcity`.

### A. Environment

The prototype is written in plain Java and built with `javac` and shell scripts, without an application framework, so that the security logic is directly visible in the source. It is compiled for Java 21 with warnings treated as errors and was tested on OpenJDK 27.0.1 with the JDK's own TLS and cryptography providers. The only third-party library is the embedded H2 database, verified against a pinned SHA-256 digest. The code base comprises about 19,500 lines of source and 12,800 lines of tests. A provisioning tool creates the certificate authority, one TLS certificate per service, the Ed25519 command keys, the capability tokens, and the metrics keys; each service receives a directory that contains only its own secrets.

### B. Authentication and Authorization

`AuthService` stores passwords as PBKDF2-HMAC-SHA256 hashes with 210,000 iterations and a per-user salt, and stores only the SHA-256 digest of each session token. Every login failure produces the same response at the same cost, and guessing is limited per user-and-source pair, per source, and per user name (SR10). All database access uses constant SQL text through prepared statements (SR4). `PaymentService` accepts a payment only from a resident session; a payment that is not visible to the caller is reported as not found.

`SecurityGateway` holds public keys only. It checks that a token is signed by the authority, has not expired, is bound to the key that signed the command, belongs to the certificate name of the connected peer, and contains a scope that matches the command's type and target (SR2). The payment identity holds only `UNLOCK_CHARGER:charger-*` and `OPEN_TRANSIT_GATE:gate-*`; a separate delinquency identity holds `THROTTLE_METER:meter-*`; and only the emergency identity holds the override scope.

### C. Communication Protocol

All TLS contexts offer TLS 1.3 only. `LineServer` implements the line protocol with fixed resources: one acceptor, a fixed worker pool, and a bounded queue; a connection that arrives when the queue is full receives a busy reply and is closed. A watchdog places an absolute deadline on every handshake, request, and reply. `LineClient` never resends a request once bytes have been written, because a resend could turn a lost reply into a second command. The strict JSON codec refuses input above 4,096 bytes or eight levels of nesting, duplicate keys, and trailing text (SR4). No test yet shows that TLS early data is refused, so SR1 is unconfirmed in that respect.

### D. Verification Pipeline

Listing 1 shows the structure of the template method `SecureCommandProcessor.process()`.

```
Listing 1. The verification pipeline (condensed).
function PROCESS(line, peer) -> signed reply     // final
  try
    VERIFY_TRANSPORT_SESSION(peer)   // certificate name, address
    envelope <- STRICT_PARSE(line)
    CHECK_RBAC(envelope, peer)       // token, expiry, key, scope
    with the lock of the payment identifier held
      VERIFY_SIGNATURE(envelope)     // replay state untouched
      if no outcome is recorded for this payment
        CHECK_REPLAY(envelope)       // timestamp, nonce, sequence
      return EXECUTE_AND_AUDIT(envelope)
  on rejection(reason) -> return SIGNED_REJECTION(reason)
```

`ReplayGuard` uses a 5 s timestamp window, a per-issuer nonce cache, and a 1,024-entry sliding sequence window in the manner of IPsec [@rfc4303], under one lock per issuer. The highest sequence number is persisted. After a restart, state-changing commands timestamped within one window of the start time are refused, which closes the interval in which a command accepted just before a crash could be replayed; read-only requests are exempt from this rule only. `PaymentCommandProcessor` adds idempotency through a durable journal: a `BEGIN` entry before the device is touched and a `DONE` entry with the signed receipt afterwards. A repeated command for the same payment, type, and target receives the stored receipt and actuates nothing (SR12).

### E. Payment Processing

The public API serves six endpoints. Every request passes the same checks in the same order: rate limit (HTTP 429), overload (503), `Origin` (403), route and method, body size and type, JSON structure (400), and session (401). The session token is accepted only in the `Authorization` header and never as a cookie, and a request with a foreign `Origin` header is refused (SR11).

The JDK's HTTP server offers no hook before its executor. `BankingMain` therefore uses a small admission pool of 8 threads that only consults the limiter and passes admitted requests to a worker pool of 32 threads with a bounded queue of 128. A refused request can thus never occupy a place in the worker queue. The token-bucket limiter keeps one bucket per client address and one global bucket, with bounded memory.

`PaymentService` reserves the amount in one transaction that locks the account row and stores the signed command before sending it. A payment is committed only on a receipt signed by the City Controller for that payment. Funds are released only on a signed rejection that is bound to the stored command and whose reason is one of four deterministic ones (`BAD_INPUT`, `OUT_OF_SCOPE`, `BAD_TOKEN`, `BAD_SIGNATURE`); every other outcome leaves the funds reserved. `Reconciler` resolves unknown outcomes by query and resends only after more than twice the replay window has passed. A cryptocurrency transfer reference is claimed under a uniqueness constraint before the provider is called, and at most five crypto-funded actuations per user and hour are accepted. There is no operator procedure for resolving an `IN_DOUBT` payment.

### F. Compartmentalization

`CryptoGatewayAdapter` adapts the string-based third-party interface to a typed one; every field of every reply passes allow-list validators, and the bank's `CryptoClient` validates each field again, enforces the 100 ms deadline, and stops calling a failing provider. The `crypto` process owns TLS material only (SR7).

A launcher script starts each service as a transient `systemd` unit under its own user and network namespace, with an empty capability bounding set, a system-call filter, a file-system view in which only its own run directory is writable, and control-group limits. Two nftables rule sets implement the flow table under a default-drop policy, a script configures the egress scheduling, and an isolation script checks the result. The set-up fails closed: the rule set is loaded before forwarding is enabled.

### G. Priority Path, Audit, and Monitoring

`CityMain` starts two mutual-TLS listeners that share nothing that can queue. In the hardened configuration the normal listener has 32 workers and the priority listener 4. `AuditLog` has a single writer that serves a priority queue before a normal queue, forces each batch to disk once, and only then releases the waiting callers, so a returned index means a durable record. A partial last record left by a crash is removed at the next start, since it was never acknowledged; the verifier checks the witnessed checkpoints first and reports a log that ends below a witnessed checkpoint as truncated. If an audit append fails, the processor stops actuating.

`SecurityEventBus` delivers events to its observers from a bounded buffer on its own thread. `MetricCollector` authenticates each datagram by size, source address, rate, process, authentication code, and counter (SR9). The Swing dashboard paints network-supplied text literally, because alert text can be chosen by an attacker. A separate `legacy` package applies the Observer pattern to the legacy DigiBank program: a file watcher notifies an observer that exports the changed data file and sends it by e-mail.

The regression suite of the inspected commit comprises 47 suites and 503 tests, all of which passed. Per-stage timing of the pipeline is not implemented; the status of all parts is given in Appendix C.

## VI. EXPERIMENTAL METHODOLOGY

### A. Test Environments

Two environments are used, and every figure names the one it comes from.

*Single-host profile.* The five services run as separate JVM processes on loopback addresses of one 12-core host, with the load generator, the flood, and the probes on the same machine. An orchestration tool provisions fresh keys and an empty database for each repetition and verifies the audit log afterwards. This profile has no router, packet filter, or operating-system confinement. It compares the application-level defenses and is not evidence for NFR1 to NFR3.

*Namespace testbed.* The services run in five network namespaces, each joined by a virtual Ethernet pair to a router namespace; a bridge on the router represents the WAN, where legitimate clients and the attacker reside. Each service runs under its own user with the confinement of Section V-F. Because a virtual link has no rate of its own, the router's egress toward the OT and Safety zones is shaped to 50 Mbit/s in both profiles. The runs reported here were made as root in a KVM guest (Debian 12, 12 virtual CPUs, 3 to 4 GiB of memory) on the development host.

The topology is also specified as a Cisco Packet Tracer model: one router with the inter-zone access control lists and a low-latency queuing policy, three switches, one VLAN per zone, and a resident wireless network behind address translation. Its access control lists restate Table III in IOS syntax. The Packet Tracer file was not built, and no result in this paper comes from it.

The packet-level risks considered, by layer, are the following. At layer 2: MAC flooding, ARP spoofing, VLAN hopping, and rogue DHCP servers, answered in the specified model by port security, BPDU guard, disabled trunk negotiation, and DHCP snooping, and in the testbed by the absence of any shared segment between zones. At layer 3: source spoofing, routed lateral movement, and fragmentation, answered by per-interface source checks, default-deny forwarding, and the dropping of fragments. At layer 4: SYN and UDP floods, scans, and starvation of the priority channel, answered by connection limits, SYN cookies, the dropping of invalid packets, and strict-priority queuing. At layers 5 to 7: downgrade, replay, request floods, injection, and forged commands, answered by TLS 1.3, the signed envelope, admission control, input validation, and capability tokens.

### B. Compared Configurations

The two configurations differ only in the denial-of-service defenses of Table V. TLS, signatures, capability checks, replay protection, and the forwarding policy are identical in both. The comparison therefore measures the effect of these defenses and not the cost of command verification.

!table: TABLE V. DEFENSES THAT DIFFER BETWEEN THE PROFILES | col | 46,22,32
| Defense | Baseline | Hardened |
|---|---|---|
| Anti-spoofing, fragment drop, invalid-state drop | Off | On |
| New connections per source on port 8443 | Unlimited | 10/s, burst 20 |
| Tracked connections per source; new connections in total | Unlimited | 20; 300/s |
| Egress scheduling toward OT and Safety | One FIFO queue | Three strict-priority bands |
| CPU pinning and quotas per service | Off | On |
| Token bucket on the public API | Off | 20 requests/s per source, burst 40; 400/s in total |
| Separate listener, pool, and queue for priority commands | Off | On |

### C. Workload and Probes

The legitimate workload consists of 50 resident accounts that together offer 200 payment requests per second: 70% fiat EV charging, 15% transit, 10% utility, and 5% EV charging paid in cryptocurrency. Each resident uses one kept-alive connection and its own source address. The load generator is open-loop: arrivals form a Poisson process with a fixed seed, so a slow server does not lower the offered rate. Latency is measured at the client from the instant a request was due to the instant its response was read. A request is successful only if the payment is committed and, for an actuating payment, the receipt verifies under the City Controller's public key. Latency is always reported with the success rate, since a system can lower its percentiles by rejecting requests. The defined run is 120 s after a 20 s warm-up, three times per condition.

Availability is measured by an external probe. An Emergency Override probe acts as an officer on the Safety LAN and passes through `emergency` to `city`; a telemetry probe sends signed read requests under the `monitor` identity. Each issues one request every 100 ms on an absolute timetable. A probe succeeds only if a valid, correctly signed response arrives within 250 ms of its scheduled time, so a stalled prober cannot hide an outage. With 1,200 attempts, NFR2 allows at most six failures.

### D. Attack Conditions and Security Cases

Four conditions are defined: normal load, a SYN flood on port 8443 generated with `hping3` [@rfc4987], an HTTP flood of unauthenticated requests [@tripathi2022appdos], and both combined. With two profiles and three repetitions this gives 24 runs. Section VII reports the subset that was made: one run per profile for the SYN flood and for the HTTP flood.

The security requirements are verified by attempts that must fail. An attack client holds the key material of the assumed adversary and issues 19 cases covering forged and altered commands, replay, stale timestamps, out-of-scope commands, cross-account access, injection, oversized input, cross-origin requests, sandbox escape, forged metrics, audit tampering, and duplicated payments. It reports each case as blocked or not blocked with the server's reply and the audit index. To guard against a harness that reports success unconditionally, the regression suite also points it at a stub that executes everything, where it must report the cases as not blocked. Isolation (NFR3, SR5, SR7) is checked by a script that tests reachability and file access separately; a connection that must be blocked passes only if it times out, since the router drops and never rejects.

Supporting measurements are a microbenchmark of HMAC-SHA256, Ed25519, ECDSA P-256, and RSA-2048 over a 300-byte message, and static analysis with SpotBugs and FindSecBugs before and after the fixes.

### E. Threats to Validity

The attacker, the router, and the services share one physical machine, so a flood consumes CPU time that separate hardware would absorb. The 50 Mbit/s bottleneck is imposed. Residents are emulated over a loss-free link, so the latencies exclude wide-area delay. A single attacker address is not a distributed attack, and the results do not establish resistance to volumetric attacks [@zargar2013ddos]. Actuators and the cryptocurrency provider are simulated. Three or fewer repetitions support no confidence intervals, and none are reported.

## VII. EXPERIMENTAL RESULTS

All figures were produced by the project's own tools. Subsections A to C come from the single-host profile, where the measured window was 30 s after a 10 s warm-up and the machine was not idle. Subsections D and E come from the namespace testbed, with one 120 s run per configuration and flood.

### A. Latency Under HTTP Flood (Single Host)

Table VI gives the medians of three runs for fiat EV charging. The flood consisted of 256 attacker connections from one address sending unauthenticated requests as fast as the server answered.

!table: TABLE VI. SINGLE-HOST RESULTS, MEDIAN OF THREE RUNS | col | 25,28,15,16,16
| Condition | p50 / p95 / p99 (ms) | Success | Refused (503) | Flood served |
|---|---|---|---|---|
| Hardened, normal | 13.4 / 16.2 / 19.6 | 100% | 0% | – |
| Baseline, normal | 13.4 / 16.3 / 20.0 | 100% | 0% | – |
| Hardened, flood | 81.0 / 212.5 / 521.0 | 100% | 0% | 0.49% |
| Baseline, flood | 78.1 / 155.5 / 509.6 | 94.8% | 5.15% | 79.9% |

Without attack, the two profiles are indistinguishable: rate limiting and the separate priority path add no measurable latency at this load. Under the flood, the hardened profile served every legitimate request in all three runs and turned away about 99.5% of the flood, whereas the baseline served about 80% of the attacker's requests and refused about 5% of legitimate ones. The hardened profile did not keep latency within 250 ms reliably: its 95th-percentile values were 412.5, 125.4, and 212.5 ms. In this profile the banking process still pays a TLS handshake for every attacker connection on CPUs it shares with the other services.

In all twelve runs, every Emergency Override probe and every telemetry probe was answered in time (290 of 290 per run), in the baseline as well. The single-host profile therefore does not separate the profiles on NFR2.

### B. Adversarial Cases

All 19 cases of the attack client were blocked (Table VII).

!table: TABLE VII. ADVERSARIAL CASES (19 OF 19 BLOCKED) | col | 44,40,16
| Case | Observed reply | Req. |
|---|---|---|
| Altered command; command signed with a foreign key | `BAD_SIGNATURE`, audited | SR2 |
| Replayed command; stale or future timestamp; reused sequence number | `REPLAY_NONCE`, `STALE_TIMESTAMP`, `REPLAY_SEQUENCE`, audited | SR3 |
| Bank identity issues override or throttle; token of another identity | `OUT_OF_SCOPE`; `BAD_TOKEN`, audited | SR2 |
| Resident requests an officer operation; reads another account | HTTP 400, handshake refused; HTTP 404 | SR5, SR10 |
| SQL injection; shell metacharacters; oversized body | HTTP 401, 400, 413; `BAD_INPUT` | SR4 |
| Foreign `Origin`; session token sent as a cookie | HTTP 403; HTTP 401 | SR11 |
| Sandbox connects to `city`; sends forged metrics | Connection closed; datagrams rejected | SR7, SR9 |
| Audit log edited, rewritten consistently, truncated | Verifier fails in each case | SR8 |
| Six identical payments; reused transfer reference | Charged once; HTTP 409 | SR12 |

The consistent rewrite of the audit log passed the chain check alone and failed only against the witness checkpoint, which confirms the limit stated in Section IV-F. The fault-injection tests of payment consistency in the regression suite (lost request, lost reply, restart of either side, tampered receipt) passed.

### C. Supporting Measurements

Table VIII gives the signature microbenchmark; "per command" counts two signatures and two verifications, for the command and its receipt.

!table: TABLE VIII. SIGNING AND VERIFICATION COST, 300-BYTE MESSAGE | col | 24,13,15,15,17,16
| Scheme | Size (bytes) | Sign (µs) | Verify (µs) | Per command (µs) | Share of 250 ms |
|---|---|---|---|---|---|
| HMAC-SHA256 | 32 | 0.85 | 0.85 | 3.4 | 0.001% |
| Ed25519 | 64 | 396.8 | 398.4 | 1,590 | 0.64% |
| ECDSA P-256 | 72 | 150.5 | 495.0 | 1,291 | 0.52% |
| RSA-2048 | 256 | 855.4 | 27.3 | 1,766 | 0.71% |

In one run on a memory-backed file system the median payment latency was 8.9 ms against 13.4 ms on disk, so durable audit records account for about 4.5 ms of the median payment on this machine.

In the first hardened flood runs, only 41.5% of legitimate requests succeeded, although the limits were the same. The limiter then ran on a worker thread, after a request had been queued, so requests about to be refused kept the queue full. Moving the limiter into the admission pool removed the effect (Table VI). The tuning runs of the limiter are given in Appendix B.

Static analysis with SpotBugs 4.10.5 and FindSecBugs 1.14.0 reported 182 findings before the fixes and 156 on the final code. None was judged an exploitable vulnerability; 21 were real low-severity defects and were fixed, and the rest were classified as false positives or deliberate choices. The documented fix concerns locale-dependent text conversion. Its first version was incomplete, because the analyzer reported only 2 of 13 locale-dependent calls; the others were found by running the City Controller under an Arabic locale, where telemetry and Emergency Override failed. The fix was completed and is guarded by two tests.

### D. Floods in the Namespace Testbed

Two floods were directed at the public API for 120 s each, while 50 residents offered 202 requests/s and Emergency Override was probed at 10 Hz for 150 s: a SYN flood generated with `hping3`, and an HTTP flood of 150 attacker connections sending unauthenticated requests as fast as they were answered. Each configuration was run once per flood (Table IX).

!table: TABLE IX. FLOODS IN THE NAMESPACE TESTBED (ONE RUN PER PROFILE AND FLOOD) | wide | 30,17,17,18,18
| Metric | SYN flood, hardened | SYN flood, baseline | HTTP flood, hardened | HTTP flood, baseline |
|---|---|---|---|---|
| Legitimate requests succeeded / sent | 24,241 / 24,241 | 24,241 / 24,241 | 24,241 / 24,241 | 24,185 / 24,241 |
| All flows, p50 / p95 / p99 (ms) | 11.3 / 18.0 / 51.9 | 11.4 / 19.7 / 65.3 | 11.0 / 16.4 / 51.8 | 13.0 / 1,010.2 / 1,545.8 |
| EV charging, p95 / p99 (ms) | 18.1 / 53.0 | 20.2 / 68.6 | 16.5 / 52.9 | 1,018.9 / 1,543.2 |
| Legitimate requests refused (503) | 0% | 0% | 0% | 0.22% |
| Emergency Override probes in time | 1,501 of 1,501 | 1,501 of 1,501 | 1,501 of 1,501 | 1,501 of 1,501 |
| SYN packets dropped by the per-source limit | 14,505,533 | 0 | 10,691 | 0 |
| Flood requests sent / served | – | – | 17,703 / 13.8% | 363,494 / 96.6% |

*SYN flood.* In the hardened profile the router discarded 14.5 million flood packets, about 121,000 per second. The capture on the DMZ side, which covers the whole run, contains 1,219 SYN segments from the attacker's address, about ten per second, which is the configured per-source rate. The baseline profile also served every request and every probe: the kernel's SYN cookies, which are active in both profiles, absorb a SYN flood without the filter. The only measured difference is a higher tail latency in the baseline, which a single run cannot establish as significant. A SYN flood from one address therefore does not separate the two configurations.

*HTTP flood.* This flood separates them. In the hardened profile the connection limits at the router and the token bucket held the attacker to 17,703 requests in the run, of which 13.8% were served; every legitimate request succeeded, and the 95th-percentile latency was 16.4 ms, the same as without attack. In the baseline profile the attacker completed 363,494 requests, 96.6% of which were served. The median latency of legitimate requests barely changed (13.0 ms), but the 95th percentile rose to 1,010 ms and the 99th to 1,546 ms, four and six times the bound of NFR1, and 0.22% of legitimate requests were refused. Emergency Override was not affected in either profile: all probes were answered in time, because the priority path lies in zones that the flood on the public interface does not reach.

Telemetry was not probed independently in these runs; the monitor's own figure of 100% is not counted as evidence. The combined flood and the repetitions were not made.

### E. Isolation

The isolation script passed all 74 checks in the hardened profile. The sandbox could not open a connection to the City Controller, the emergency service, or the witness; the attempts timed out, and the router's drop counters for these flows increased, which shows that the filter refused them. The sandbox user could read neither the bank's signing key nor the audit log. Every service ran under its own user and namespace with an empty capability set, a system-call filter, and resource limits, and the City Controller's user could not truncate its append-only audit log. A payment sent from the WAN through the router was committed on a signed receipt. The script was not run in the baseline profile. The DMZ-side capture was also inspected in Wireshark (Fig. 9, Appendix C).

### F. Summary

!table: TABLE X. STATUS OF THE REQUIREMENTS | col | 20,32,48
| Requirement | Status | Basis |
|---|---|---|
| NFR1 | Met in the runs made (hardened) | p95 of 18.0 ms under SYN flood and 16.4 ms under HTTP flood, one run each; baseline 1,010 ms under HTTP flood |
| NFR2 | Met in the runs made, override only | 1,501 of 1,501 override probes under both floods, in both profiles; telemetry not probed independently |
| NFR3, SR5, SR7 | Demonstrated, hardened profile | 74 of 74 isolation checks |
| NFR4, SR2–SR4, SR9–SR13 | Demonstrated at application level | Table VII; regression suite |
| SR8 | Demonstrated for checkpointed records | Table VII |
| SR1 | Partly demonstrated | TLS 1.3 only; early data not tested |
| SR6 | Demonstrated in the runs made | No probe missed under either flood; legitimate requests unaffected in the hardened profile |

## VIII. DISCUSSION AND ENGINEERING TRADE-OFFS

### A. Symmetric Authentication or Digital Signatures

HMAC-SHA256 cost 3.4 µs per command against 1.3 to 1.8 ms for the signature schemes, a factor of about 400. Even the most expensive scheme uses less than 1% of the 250 ms budget, and the measured median of a complete payment was 13.4 ms, so latency does not decide the choice.

The trust relation decides it. With a shared key, the verifier holds the same secret as the signer: a compromised City Controller could forge commands in the bank's name, and the bank could deny a command it sent. With Ed25519 [@bernstein2012ed25519], [@rfc8032], the controller holds public keys only, so a signed command in the audit log is evidence against one issuer, and a signed receipt is evidence against the controller. This supports attribution to a signing key. It does not establish non-repudiation in the legal sense, which would require protected key storage and key management that the prototype lacks.

Among the signature schemes, the controller both verifies commands and signs receipts, so the sum of both operations matters, and the three are within 30% of one another. ECDSA was fastest but depends on a fresh random value per signature; Ed25519 signatures are deterministic and the smallest, and it was chosen. HMAC is retained for metric datagrams, where both ends belong to one administrative domain.

### B. Rate-Limit Strictness

A token bucket per address refuses a flooding source but also an honest one that exceeds it. The tuning runs (Appendix B) quantify both sides for residents who send four requests per second on average.

First, there is a sharp threshold just above the honest rate. A bucket at exactly four requests per second refused 5.8% of legitimate requests, because random arrivals outrun the refill; at five it refused 0.18%, and from eight upward none. Above the threshold, slack is cheap: at the chosen setting of 20 with a burst of 40, a single flooding address obtained 0.49% of its requests.

Second, the limit applies to an address and not to a person. With 50 residents behind five shared addresses, as behind a network address translator, the chosen setting refused half of the legitimate requests.

Third, the mechanism has a limit. When the flood was spread over 64 addresses, each within its allowance, the per-address limit had no effect, and the global limit refused 71% of legitimate requests together with the attacker's. Raising the global limit reduced the refusals to 14% and let 30% of the flood through. No setting separates honest from hostile addresses in a distributed attack [@zargar2013ddos]; this is a residual risk.

The position of the check mattered more than its parameters: with identical limits, applying the limiter after the worker queue left 41.5% of legitimate requests successful, and applying it before the queue left all of them successful.

### C. What the Evidence Shows

The application-level requirements are supported directly: forged, replayed, out-of-scope, and injected requests were rejected with the expected reason and an audit record. The isolation requirement was demonstrated for the hardened profile.

The flood runs separate two effects that are easily conflated. The availability of Emergency Override did not depend on the denial-of-service defenses: no probe was missed in the baseline either, under either flood. What protected it was the architecture, namely a separate zone, process, and listener that the public flood does not reach. The defenses protected something else, the legitimate users of the public service: with them, the 95th-percentile latency under the HTTP flood was 16.4 ms; without them it was about one second. The SYN flood shows no such difference, because SYN cookies already protect the listener in both profiles.

Two qualifications remain. Each network-level figure comes from one run. And process separation does not isolate services that share CPUs: on the single host, where no connection-level filter stands in front of the bank, the hardened profile exceeded 250 ms in one of three HTTP-flood runs, and with 32 admission threads the override probe fell to 98.3% in a tuning run. The CPU assignment of the testbed is therefore part of the defense and not an optimization.

### D. Limitations

The network-level figures come from one run per profile and flood in a virtual machine, without the combined flood, and the single-host figures from short windows on a machine that was not idle. Telemetry availability was probed independently only on the single host. Actuators, payment rails, and the cryptocurrency provider are simulated. Keys are files protected by directory permissions, without a hardware security module, rotation, or token revocation. The audit trail is tamper-evident, not immutable; records after the last checkpoint are protected by the chain only, and city and witness share one host.

A restarted City Controller refuses state-changing commands, including Emergency Override, for one replay window of 5 s; one restart thus consumes the unavailability budget of about 17 minutes of operation. The sandbox does not close the application-layer path from the cryptocurrency provider to the actuators: the bank actuates when the provider confirms a transfer, so a compromised provider could obtain actuations for a colluding resident, limited to five per user and hour. An `IN_DOUBT` payment is not resolved automatically. Each service is a single process, and the database is not replicated. The Packet Tracer model was specified and not built, the cloud deployment was not made, and the legacy observer was tested without the legacy program.

## IX. CONCLUSION AND FUTURE WORK

This paper presented a compartmentalized bridge between a digital banking system and smart city infrastructure and evaluated a Java prototype of it. The design separates banking, the cryptocurrency adapter, the City Controller, the emergency service, and monitoring into zones with default-deny filtering, authenticates internal links with mutual TLS 1.3, and accepts a command only with a valid signature, a covering capability token, and fresh replay data.

The evaluation supports the following statements. In the namespace testbed, all 74 isolation checks passed in the hardened configuration. Under a 120 s SYN flood and a 120 s HTTP flood, that configuration served every legitimate request with a 95th-percentile latency of 18.0 ms and 16.4 ms, and answered all 1,501 Emergency Override probes in time. Without the denial-of-service defenses, the HTTP flood raised the 95th-percentile latency to about one second, while Emergency Override remained available, which attributes its availability to the zone separation and the protection of legitimate users to the defenses. All 19 adversarial cases were rejected. Signing and verifying a command and its receipt with Ed25519 cost about 1.6 ms, or 0.64% of the latency bound.

These statements have limits. Each network-level result is a single run; the combined flood was not run; telemetry was not probed independently at network level; and on a single host without connection-level filtering, the hardened configuration exceeded 250 ms in one of three runs. The latency and availability requirements are therefore met in the runs that were made and are not established with repetitions.

Future work follows from these gaps: repeated runs and the combined flood at network level, with an independent telemetry probe; timing of the individual verification stages; a test that TLS 1.3 early data is refused; a measurement of the interval in which audit records are not yet covered by a checkpoint; an operator procedure for payments whose outcome remains in doubt; replay state that survives a restart; independent verification of cryptocurrency transfers; and replicated deployment with hardware-protected keys.

!references

## APPENDIX A. CROSS-LAYER THREAT MODEL

!table: TABLE XI. THREATS, LAYERS, AND DESIGNED COUNTERMEASURES | wide | 6,34,9,51
| ID | Threat (boundary; adversary) | Layer | Designed countermeasure |
|---|---|---|---|
| T1 | SYN or HTTP flood exhausts the payment portal (B1; A1) | 3, 4, 7 | SYN cookies and per-source connection limits; per-source token bucket; bounded queue that rejects early |
| T2 | Flood on the portal starves Emergency Override and telemetry (B1, B4; A1) | 3, 4, 7 | Separate processes and zones; priority queuing class; reserved CPU capacity |
| T3 | SQL injection through login or payment fields (B1; A1, A2) | 7 | Parameterized statements only; strict identifier patterns |
| T4 | Command or code injection through command fields (B1, B3; A2) | 7 | No shell or external process; fields type- and pattern-checked |
| T5 | Malformed, oversized, or deeply nested input (B1–B3; A1, A3) | 7 | Strict JSON codec limited in size and depth |
| T6 | Input diverts control flow of a service (B1–B3; A1, A3) | 7 | Memory-safe language; no native code, deserialization, or dynamic loading from input |
| T7 | Cross-site request spends a resident's funds (B1; A1) | 7 | Token accepted only in the `Authorization` header; foreign `Origin` refused |
| T8 | Credential guessing (B1; A1) | 7 | Salted PBKDF2 hashes; lockout and throttling; uniform failure response |
| T9 | Theft and reuse of a session token (B1; A1, A4) | 4–7 | TLS 1.3; 15-minute lifetime; only a hash stored |
| T10 | A resident reads another account, or errors reveal internals (B1; A2) | 7 | Queries bound to the session's user and role; generic errors |
| T11 | A resident session used for officer or service operations (B1, B4; A2) | 4, 7 | Officer role only on the emergency service, behind client certificates; tokens bound to keys |
| T12 | Caller induces the bank to request an operation outside its entitlement (B1, B3; A2) | 7 | Command type and target derived from the payment; scopes checked by the gateway |
| T13 | Forged or modified actuation command (B3; A4) | 4–7 | Mutual TLS 1.3; Ed25519 signature; the city holds public keys only |
| T14 | Captured command replayed, also after a restart (B3; A4) | 7 | Timestamp window, nonce cache, sequence window, updated atomically after verification |
| T15 | An issuer denies a command, or the city an execution (B3; A5) | 7 | Per-issuer signatures; signed receipts bound to command and payment |
| T16 | Audit records modified, deleted, truncated, or reordered (city host; A6) | 7 | Hash-chained log; signed checkpoints held by a separate witness |
| T17 | Compromised crypto process reaches or commands OT (B2, B3; A3) | 2–4, 7 | Sandbox traffic dropped by the filter; no key, token, or accepted certificate; restricted OS user |
| T18 | Crypto provider hangs or returns invalid data (B2; A3) | 7 | Sanitization and re-validation; short timeout and circuit breaker |
| T19 | Monitoring data forged, replayed, or falsely self-reported (B5; A3, A4) | 3, 7 | Per-process MAC with source and counter checks; external availability probe |
| T20 | Lost acknowledgment leaves payment and actuation inconsistent (B3; A4) | 4, 7 | Persistent state; idempotency by payment identifier; reconciliation |
| T21 | Shared resources inside `city` delay emergency operations (B3, B4; A1, A5) | 7 | Separate listener, pool, and queue per path; short device locks; priority audit queue |
| T22 | Compromised service abuses operations within its scope (B3; A5) | 7 | Narrow scopes; separate identities; every command signed and audited. Not preventable by this design |

## APPENDIX B. RATE-LIMITER TUNING RUNS

!table: TABLE XII. RATE-LIMITER SETTINGS UNDER HTTP FLOOD (SINGLE-HOST, SINGLE 30 S RUNS) | col | 52,26,22
| Setting (rate / burst per address; global rate) | Legitimate refused | Flood served |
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

## APPENDIX C. IMPLEMENTATION STATUS AND DESIGN ARTIFACTS

!table: TABLE XIII. IMPLEMENTATION STATUS AT COMMIT 0b1ab00 | wide | 12,50,38
| Area | Implemented and covered by tests | Not implemented or not exercised |
|---|---|---|
| Shared code | Strict JSON, envelope, receipt, capability token, TLS line transport, provisioning | Test of TLS early-data refusal |
| `city` | Controller, five commands, gateway, verification pipeline, replay guard, outcome store, audit log, two listeners, telemetry | Per-stage timing |
| `banking` | HTTPS API, admission pool, rate limiter, authentication, payment service, city link, reconciler, delinquency job | Operator procedure for `IN_DOUBT`; automatic refund |
| `crypto` | Adapter, sanitizer, simulated provider, sandbox process, bank-side client | – |
| `emergency` | Officer authentication, override service, listener | – |
| `monitor` | Event bus, observers, emitter, collector, witness, dashboard | – |
| Tools | Load client, attack client, availability probe, experiment orchestrator, signature benchmark | – |
| Network | Namespace scripts, two filter profiles, QoS, sandbox launcher, isolation check | Packet Tracer model (specified, not built); cloud deployment |
| Assurance | Regression suite; SpotBugs with FindSecBugs; random-input test of the JSON codec | Coverage-guided fuzzing |
| Legacy | File watcher, e-mail observer, SMTP client | Run with the legacy program; a real e-mail |

!fig: diagrams/export/usecase.png | Fig. 5. Use-case diagram with misuse cases. | wide
!fig: diagrams/export/sequence-emergency.png | Fig. 6. Emergency Override sequence on the priority path. | wide
!fig: diagrams/export/gui-mockup.png | Fig. 7. Mock-up of the monitoring dashboard. | wide
!fig: evidence/phase6/shots/shot-03-isolation.png | Fig. 8. Summary of the isolation script's output in the namespace testbed (rendered from the saved text output). | col
!fig: paper/final/shots/wireshark-synflood-dmz.png | Fig. 9. Wireshark view of the DMZ-side capture of the hardened SYN-flood run, filtered to SYN segments from the attacker's address to port 8443: 1,219 of 272,918 captured packets. | wide

## APPENDIX D. RESEARCH FUNDING PROPOSAL

A research proposal that continues this work was drafted for the TÜBİTAK 1002-A Rapid Support Module. Its working title is "Measured Deadline and Availability Guarantees for a Zero-Trust Payment-to-Actuation Bridge between Banking IT and Smart-City OT under Distributed Denial of Service." The rules of the module require the project leader to hold a doctorate, so the proposal is prepared with the course instructor as project leader and the author as scholarship holder. At the time of writing the proposal is a prepared draft; it has not been submitted.

*Proposal abstract.* Smart-city services increasingly let a public payment platform trigger physical actuation: a settled fee unlocks an EV charger or opens a transit gate. A prototype bridge between banking IT and a city controller, with five isolated zones, signed and scoped commands, and a separate priority path, met its latency and availability targets under SYN and HTTP floods in a single-host namespace testbed, but its admission control could not separate legitimate from hostile sources when a flood was spread over many addresses, and its audit witness shared a host with the service it attests. The proposed 12-month project turns the prototype into a measured multi-host reference design. Its objectives are a three-host testbed with hardware-separated audit storage; session-aware admission that refuses at most 1% of legitimate requests and keeps the 95th-percentile latency within 250 ms under a flood from at least 1,000 source addresses; at least 99.5% availability of emergency functions in every flood scenario, measured over at least ten runs and reported with confidence intervals; a machine-checked model of the command, replay, and reconciliation rules; and an open artifact with the code, scripts, and captures.

!figopt: paper/final/shots/tubitak-draft.png | Fig. 10. The draft application in the TÜBİTAK project application system. | wide
