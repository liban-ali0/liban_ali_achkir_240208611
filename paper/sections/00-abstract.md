# Design and Experimental Evaluation of a Secure Zero-Trust IT/OT Banking Bridge for Smart City Infrastructure

Status: draft 2 (2026-12-24), written from the evidence at commit `37d1631`. Revise again if the HTTP-flood runs at network level or the three-repetition matrix are made.

## Abstract

Digital banking platforms that trigger physical operations in a smart city, such as electric vehicle charging, transit gate access, and utility management, connect a public Information Technology (IT) network to an Operational Technology (OT) network. This paper presents the design and experimental evaluation of a compartmentalized bridge between the DigiBank banking system and a central City Controller. The design combines five network zones with default-deny filtering, mutually authenticated TLS 1.3, Ed25519-signed commands with scoped capability tokens and replay protection, a separate priority path for emergency functions, and a hash-chained audit log with independently stored checkpoints. A Java prototype of five services implements the design with the Singleton, Command, Adapter, Observer, and Template Method patterns. In a namespace-based testbed, all 74 isolation checks passed, and under a SYN flood the hardened configuration served all 24,241 legitimate requests with a 95th-percentile latency of 18.0 ms, against a bound of 250 ms, while every one of 1,501 Emergency Override probes was answered in time. All 19 adversarial cases at application level were rejected. The SYN flood did not separate the hardened from the baseline configuration; under an HTTP flood, measured on a single host only, the baseline refused about 5% of legitimate requests and the hardened configuration none. The results rest on single runs at network level, and the remaining limitations are stated.

**Index Terms—** Denial of service, digital banking, IT/OT integration, network security, network segmentation, quality of service, smart city, zero-trust architecture.

> Note (2026-12-24, evidence commit `15ef6ee`): the network-level HTTP-flood run changed the conclusions on NFR1 and NFR2. The current wording is in `paper/final/paper.md`; this draft predates that run.
