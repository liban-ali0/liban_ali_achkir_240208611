# IX. Conclusion and Future Work

*Draft 1 (2026-12-24), written from the evidence at commit `37d1631`. Every figure is taken from Section VII. Revise if further runs are made.*

This paper presented a compartmentalized bridge between a digital banking system and smart city infrastructure, and evaluated a Java prototype of it. The design places the public banking service, the third-party cryptocurrency adapter, the City Controller, the emergency service, and monitoring in separate zones with default-deny filtering between them, authenticates every internal link with mutual TLS 1.3, and accepts a command at the City Controller only if it carries a valid signature, a capability token that covers it, and fresh replay data. Emergency functions use their own listener, worker pool, and queue.

The evaluation supports the following statements and no stronger ones. In the namespace testbed, all 74 isolation checks passed in the hardened configuration, and each service ran under its own user without capabilities. Under a SYN flood of 120 s, the hardened configuration served every legitimate request with a 95th-percentile latency of 18.0 ms, and all 1,501 Emergency Override probes were answered in time; the router discarded 14.5 million flood packets. All 19 adversarial cases at application level were rejected with an audit record, and the payment-consistency tests passed under injected faults. Signing and verifying a command and its receipt with Ed25519 cost about 1.6 ms, or 0.64% of the latency bound.

Three results limit these statements. First, the baseline configuration also withstood the SYN flood, because SYN cookies protect both; the benefit of the hardened configuration was observed only under an HTTP flood on a single host, where the baseline refused about 5% of legitimate requests and the hardened configuration none. Second, in that single-host experiment the hardened configuration exceeded 250 ms at the 95th percentile in one of three runs. Third, the network-level figures come from one run per configuration in a virtual machine. The latency and availability requirements are therefore met in the runs that were made, and are not established over the planned matrix of repeated runs.

Future work follows from these gaps: the HTTP-flood and combined scenarios at network level with repetitions; timing of the individual verification stages; a test that TLS 1.3 early data is refused; a measurement of the interval in which audit records are not yet covered by a checkpoint; an operator procedure for payments whose outcome remains in doubt; a replay state that survives a restart of the City Controller; independent verification of cryptocurrency transfers; and replicated deployment with hardware-protected keys.

---

Notes (not part of the paper text):
- 1.6 ms and 0.64% are the "per command" figures of Table XVII (two signatures, two verifications).
- Target length 250 words; this draft is longer and is shortened at consolidation.

> Note (2026-12-24, evidence commit `15ef6ee`): the network-level HTTP-flood run changed the conclusions on NFR1 and NFR2. The current wording is in `paper/final/paper.md`; this draft predates that run.
