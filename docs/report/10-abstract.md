# Research Abstract (brief Task 2.A)

One paragraph on the threat vectors of a smart-city IT/OT bridge, the defence methodology, the
results measured so far and future research directions. The same text is the abstract of the
IEEE report (`docs/paper/main.tex`) and of the funding proposal
(`11-proposal-tubitak1002.md`); change the three together.

## Abstract (about 250 words)

Smart-city services increasingly let a public payment platform trigger physical actuation: a
settled fee unlocks an EV charger or opens a transit gate, and an unpaid account throttles a
meter. The bridge between the financial (IT) side and the city controller (OT) therefore
inherits the attack surface of a public web API: denial of service, injection, cross-site request forgery, information leakage, privilege escalation,
control-flow hijacking and confused-deputy misuse of the bank's authority.
This work designs and implements in Java a compartmentalised bridge for DigiBank/SmartCity: five processes in five network zones with a default-drop flow table;
commands as Ed25519-signed envelopes that carry scoped capability tokens and pass a fixed four-stage verification pipeline with time-window, nonce and sequence checks against replay; a sandboxed cryptocurrency adapter that holds no key and no route to the
OT zone; a separate priority path for Emergency Override and grid telemetry; and a hash-chained
audit log whose checkpoints are held by an independent witness. On a single development host
over loopback, the 95th-percentile latency of a paid charger actuation was 16.2 ms at 200
requests/s (median of three 30 s runs), 19 of 19 scripted attacks were blocked, and under an
HTTP flood the hardened configuration served every legitimate request while the baseline
refused 5.2 %; one of three hardened flood runs exceeded the 250 ms budget. Network-level
results from the namespace test bed are pending. Future work covers flood admission for
distributed sources, a witness on separate hardware, hardware-held keys and formal verification
of the command protocol.

**Index terms:** IT/OT integration, smart city, zero trust, network segmentation, capability
tokens, digital signatures, replay protection, denial of service, tamper-evident logging.

## Where each number comes from

| Statement | Source | Conditions |
|---|---|---|
| p95 16.2 ms at 200 requests/s | `evidence/phase5/summary.md`, condition `hardened-normal`, EV (fiat) p95: 16.226, 16.197, 16.392 ms, median 16.226 | dev profile: one 12-core host, loopback, five JVMs; 50 residents; 30 s measured after 10 s warm-up; other work running on the machine |
| 19 of 19 attacks blocked | `evidence/phase5/attack-client.txt` | dev profile, hardened configuration, five separate processes, 2026-12-24 |
| hardened served every legitimate request under an HTTP flood | `summary.md`, `hardened-http-flood`: error rate 0.000 % in all three runs | flood of 256 connections from one address, about 4 400 requests/s |
| baseline refused 5.2 % | `summary.md`, `baseline-http-flood`: refused 5.302, 5.034, 5.151 %, median 5.151 | same flood, rate limit and priority split off |
| one of three hardened flood runs exceeded 250 ms | `summary.md`, `hardened-http-flood`, EV p95: 412.452, 125.418, 212.513 ms | same |

## To change when the network-level runs exist

The sentence "Network-level results from the namespace test bed are pending" is placeholder
T05 of the report. Replace it with the netns medians (p95 under normal load, Emergency Override
and telemetry availability under the combined flood, baseline against hardened) once
`09-network-verification.md` section 5 is filled, and state in the same sentence that those are
the figures on which the 250 ms and 99.5 % constraints are judged. Keep the dev-profile figures
labelled as single-host results.

## Research directions named in the abstract

1. Flood admission for distributed sources: the per-address token bucket does not separate
   honest from hostile addresses once the flood is spread (71 % of legitimate requests refused
   in the 64-address tuning run, `06-tradeoffs.md` section 6.2 c).
2. A witness on separate hardware, so that audit storage is independent of the city host and
   not only of its process (and, in the netns profile, its OS user).
3. Keys held in hardware instead of files.
4. A machine-checked model of the command, replay and reconciliation rules (the invariants of
   `03-transaction-consistency.md`).
