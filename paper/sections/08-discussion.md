# VIII. Discussion and Engineering Trade-offs

*Draft 1, **provisional**. The discussion rests on the single-host results of Section VII. Statements about the network-level defenses are design arguments until the namespace runs exist, and are marked as such.*

## A. Symmetric Authentication or Digital Signatures for Commands

A message authentication code is the cheapest way to authenticate a command: HMAC-SHA256 [@rfc2104] cost 3.4 µs per command on the development host, against 1.3 to 1.8 ms for the three signature schemes (Table XVII). The difference is a factor of about 400, yet even the most expensive scheme uses less than 1% of the 250 ms budget, and the measured median of a complete payment was 13.4 ms. Latency therefore does not decide the choice. Throughput could: at 0.8 ms for one verification and one receipt signature, one core of the City Controller processes on the order of 1,250 commands per second, which is about six times the evaluated load.

What decides the choice is the trust relation. With a shared key, the verifier holds the same secret as the signer. A compromised City Controller could then forge commands in the bank's name, and the bank could deny a command it sent. With Ed25519 [@bernstein2012ed25519; @rfc8032], the City Controller holds public keys only, so a signed command in the audit log is evidence against one issuer, and a signed receipt is evidence against the controller. This supports attribution to a signing key. It does not establish non-repudiation in the legal sense, which would also require protected key storage and a key-management process that the prototype does not have.

Among the signature schemes, the City Controller verifies each command and signs each receipt, so the sum of both operations matters, and the three schemes are within 30% of one another. ECDSA P-256 was the fastest in this runtime but depends on a fresh random value for every signature; Ed25519 signatures are deterministic and the smallest. RSA-2048 verifies fastest and signs slowest, which would suit a verifier that never signs. Ed25519 was chosen for commands, receipts, capability tokens, and audit checkpoints. HMAC-SHA256 is retained for metric datagrams, where both ends belong to one administrative domain and the messages are sent unconditionally.

## B. Rate-Limit Strictness and Legitimate Requests Refused

A token bucket per source address refuses a flooding source but also refuses an honest one that exceeds it. Table XVIII quantifies both sides for a workload in which each resident sends four requests per second on average.

The first finding is a sharp threshold just above the honest rate. A bucket at exactly four requests per second refused 5.8% of legitimate requests, because random arrivals outrun the refill; at five it refused 0.18%, and from eight upward none. Below the threshold, each step halves the service to honest users while the flood is already reduced to about 0.1% of its volume. Above it, slack is cheap: a single flooding address is served exactly its allowance, which is 21 requests per second at the chosen setting of 20 with a burst of 40.

The second finding is that the limit applies to an address and not to a person. With 50 residents behind five shared addresses, as behind a campus or carrier-grade network address translator, the chosen setting refused half of the legitimate requests. A higher rate removed the refusals and still held the flood to 1.2%. The chosen setting tolerates about five active residents per address, and larger groups pay the measured cost.

The third finding is the limit of the mechanism. When the flood was spread over 64 addresses, each within its own allowance, the per-address limit had no effect, and the global limit refused 71% of legitimate requests together with the attacker's. Raising the global limit reduced the refusals to 14% and let 30% of the flood through. No setting of the two parameters separates honest from hostile addresses in a distributed attack [@zargar2013ddos]. This is a residual risk of the design. The network-level limits of the hardened profile address connection-level floods, not this case.

The measurements also showed that the position of the check matters more than its parameters. With identical limits, applying the limiter after the worker queue left 41.5% of legitimate requests successful; applying it before the queue left all of them successful (Section VII-E).

## C. Other Trade-offs Observed

**Durability and latency.** Forcing every audit record to disk before a command is acknowledged accounted for about 4.5 ms of a 13.4 ms median payment in a single comparison run. The design accepts this cost because an acknowledged command without a durable record would contradict SR8. Group commit keeps the cost per command from growing with concurrency.

**Bounded pools and throughput.** Fixed pools and queues prevent load from growing a service's memory, but they also cap throughput. With four connections from the bank to the City Controller, one of three runs without attack had a 95th-percentile latency above 1.5 s when disk writes slowed. The pools were enlarged, which trades a larger exposed capacity for stability under normal load.

**Admission threads.** Too few admission threads delayed every answer; too many let the flood's TLS handshakes take CPU time from the workers and from other services on the same host, and the Emergency Override probe fell to 98.3% in one run. Process-level separation does not isolate services that share CPUs.

**Account lockout.** Limiting password guessing per account gives a distributed attacker a means to delay a legitimate user's login. The design limits per account-and-source pair first, so that a single hostile source cannot lock an account, but the residual risk for a distributed attacker remains.

**Audit checkpoints.** A shorter checkpoint interval shrinks the unprotected tail of the log and increases the load on the witness. The configured interval is 50 records or 2 s.

## D. What the Evidence Does and Does Not Show

The application-level security requirements are supported by direct evidence: forged, replayed, out-of-scope, and injected requests were rejected with the expected reason and an audit record, and the payment-consistency cases passed under injected faults. These results concern the implementation's logic and hold independently of the network.

The network-related requirements are supported in part. In the namespace testbed the isolation requirement was demonstrated for the hardened profile: all 74 isolation checks passed, the forbidden flows were dropped at the router, and every service ran under its own user without capabilities. Under a SYN flood the hardened profile met the latency bound (18.0 ms at the 95th percentile) and lost no priority probe, and its per-source limit discarded the flood at the router.

The same run shows what the evidence does not yet establish. The baseline profile survived the SYN flood as well, because the kernel's SYN cookies protect the listener in both profiles; the measured difference is confined to the tail latency of a single run. The claim that the hardened configuration preserves service under an attack that degrades the baseline therefore rests on the HTTP flood alone, and that contrast exists only on the single host: there the hardened profile served every legitimate request and the baseline refused about 5% of them, while the hardened profile exceeded 250 ms at the 95th percentile in one of three runs and neither profile lost a priority probe. *[pending]* The HTTP flood and the combined scenario at network level, with three repetitions, are needed before a conclusion on NFR1 and NFR2 can be drawn.

## E. Limitations

- **Evidence.** The application-level figures come from one host, short windows, three repetitions, and a machine that was not idle. The network-level figures come from one run per profile in a virtual machine on the same host.
- **Simulation.** Actuators, payment rails, and the cryptocurrency provider are simulated. The simulated provider offers no refund or settlement query, so a cryptocurrency payment that was settled but not served is recorded for an operator and not refunded automatically.
- **Key management.** Keys are files protected by directory permissions and operating-system users. There is no hardware security module, no key rotation, and no revocation of a capability token before it expires.
- **Audit trail.** The log is tamper-evident with independent checkpoint storage, not immutable. Records after the last checkpoint are protected by the hash chain only, and the City Controller and the witness share one physical host in the testbed. A partial last record left by a crash is removed at the next start on the evidence of the local file alone; a deliberate truncation disguised in this way is detected only for records that the witness has seen.
- **Isolation.** The sandbox is a process, operating-system user, namespace, and control-group boundary. It is not instruction-level software fault isolation [@wahbe1993sfi], and it does not protect against a kernel compromise.
- **Restart.** A restarted City Controller refuses state-changing commands, including Emergency Override, for one replay window of 5 s, because its nonce cache is lost. One restart therefore consumes the 0.5% unavailability budget of about 17 minutes of operation (5 s / 0.005 = 1,000 s), before the start-up time of the process, which was not measured. A persistent nonce cache or a second instance for the priority listener would remove this cost.
- **Cryptocurrency provider.** The sandbox does not close the application-layer path from the provider to the actuators: the bank cannot verify a transfer itself and actuates when the provider confirms it. A compromised provider can thus obtain EV charging or transit actuations for a logged-in resident who colludes with it. The effect is limited to the two payment-driven commands, each transfer reference pays once, every actuation is audited, and at most five crypto-funded actuations per user and hour are accepted. Independent verification of the transfer is not implemented.
- **Unresolved outcomes.** An `IN_DOUBT` payment keeps its funds reserved and is not resolved automatically; the prototype has no operator procedure for it.
- **Availability of the design itself.** Each service is a single process on a single host, and the embedded database is not replicated.
- **Standards.** The zone and conduit structure follows the concepts of IEC 62443-3-2 [@iec62443-3-2]; no compliance with that standard is claimed. The prototype does not implement OCPP.

---

Notes (not part of the paper text):
- Sources: `docs/report/06-tradeoffs.md`, `docs/report/13-limitations.md`, `evidence/phase5/summary.md`, `evidence/phase5/sig-benchmark.csv`. The reasoning in A and B follows the build session's trade-off note, re-worded and limited to what the figures show.
- "About 1,250 commands per second per core" is derived from the benchmark means (396.8 + 398.4 µs), not measured as throughput.
- The lockout rule wording (per account-and-source pair) is from `AuthService` tests; check the exact thresholds before the final text.
- Subsection D must be rewritten after the namespace runs; the abstract and conclusion follow it.
- Target for this section is about 700 words; subsections C and E are the first candidates to shorten.

> Note (2026-12-24, evidence commit `15ef6ee`): the network-level HTTP-flood run changed the conclusions on NFR1 and NFR2. The current wording is in `paper/final/paper.md`; this draft predates that run.
