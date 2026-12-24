# Phase 6 — network-level evidence (netns profile, in a local VM as root)

All runs below were produced inside a throwaway Debian 12 KVM guest (12 vCPU, 3-4 GiB),
as root, with the real `netns` profile: five services each in its own Linux network
namespace and its own unprivileged OS user under systemd, an nftables router, tc QoS, and
`chattr +a` on the audit log. The lab is self-contained on 10.50.0.0/16 (no external route).
This is the network-level evidence the single-host (loopback) runs in `evidence/phase5/`
could not give. Raw captures and per-request CSVs are in `raw/` (git-ignored).

## Compartmentalisation and OS sandboxing (criteria 8, 9)

`verify-isolation.sh` (full, parts A-F): **74 passed, 0 failed, 0 skipped** (hardened).
See `verify-isolation-hardened.txt`. Highlights:
- The crypto sandbox (`sc-crypto`, netns `sc-sandbox`) cannot open a TCP connection to the
  city (9443/9444), emergency (9543) or the witness (9701): all time out at the router.
- `sc-crypto` cannot read banking's signing key or the audit log (filesystem permission).
- Every service runs with `CapEff=0000000000000000`, `NoNewPrivs=1`, `Seccomp=2`, its own
  user and namespace, and a memory/CPU limit (see `sandbox-status.txt`).
- Audit log is append-only for its own writer: `sc-city` cannot truncate or re-open its own
  `audit.log` (Operation not permitted); `sc-crypto` cannot read it (Permission denied).
- The router's logged-drop counters incremented during the forbidden-flow probes
  (`cnt_drop_sandbox_ot`, `cnt_drop_sandbox`, `cnt_drop_wan`), i.e. the blocks were made by
  the firewall, not merely by a refused connection.

A real resident payment over the WAN path (WAN client -> `sc-wan` bridge -> router ->
banking in the DMZ -> city in the OT zone) returned `COMMITTED` with an `EXECUTED` receipt
signed by the city (`one-payment.txt`).

## SYN-flood resilience (criteria 1, 2, 3)

hping3 SYN flood on the public API (banking:8443) for 120 s, 50 legitimate residents at an
offered 200 req/s alongside, Emergency Override probed at 10 Hz from the Safety zone,
telemetry probed by the monitor. Numbers from the per-run LoadClient and probe summaries in
`netns-synflood/`; the metrics.csv peak column is cumulative across runs and is not used.

| Metric | Hardened | Baseline |
|---|---|---|
| Legitimate p95 (all flows) | 18.0 ms | 19.7 ms |
| Legitimate p99 (all flows) | 51.9 ms | 65.3 ms |
| EV-charge p95 | 18.1 ms | 20.2 ms |
| Legitimate error rate | 0.00 % | 0.00 % |
| Emergency Override availability | 100.00 % (1501/1501) | 100.00 % (1501/1501) |
| Grid telemetry availability (monitor-reported) | 100.00 % | 100.00 % |
| Router SYN packets dropped (per-source limit) | 14,505,533 | 0 |

Reading: the hardened profile met all four constraints under load — p95 well under 250 ms,
both critical-service availabilities at 100 % — and its nftables per-source SYN rate limit
absorbed 14.5 million flood packets at the router, so the flood never reached banking. The
baseline profile (DoS defences off) also survived the SYN flood, because the Linux kernel's
SYN cookies (on by default) neutralise a SYN flood independently of the application; its only
visible cost was a modestly higher tail latency (p99 65 vs 52 ms). A SYN flood therefore
proves the hardened profile's constraints but does not, on its own, separate the two profiles.

Note on telemetry: in the netns runs grid-telemetry availability is the monitor's own
`telemetry_avail_pct` (a 120 s rolling window), not an independent probe — only Emergency
Override was probed independently here (1501/1501). An independent telemetry probe exists in the
single-host runs (`--telemetry` is a dev-profile option; one process cannot sit in two zones).

Where the flood was stopped (verified): the authoritative figure is the in-kernel nftables
counter `cnt_drop_syn_source` = 14,505,533 SYNs dropped at the router (~121,000 SYN/s over the
120 s flood). The DMZ capture (full run) holds 1,389 SYNs to 8443, of which 1,219 are from the
attacker — about 10 SYN/s, which matches the configured per-source limit: the token bucket held
the attacker to ~10 SYN/s at the bank. The WAN-edge pcap is NOT a reliable count: `tcpdump`
cannot keep up with a ~121k pps flood, so it undercounts; the kept 29 MB WAN file is only the
first ~25 s chunk of the split capture and is illustrative, not a measurement. The DMZ (50 MB)
and OT (17 MB) captures are kept for Wireshark.

## HTTP-flood resilience — the before/after that separates the profiles (criteria 1-3)

Application-layer flood: 150 unauthenticated attacker connections issuing requests as fast as
possible against banking:8443, alongside the same 50 legitimate residents at 200 req/s and the
Emergency Override probe. Source: `netns-httpflood/` (one run per profile at 120 s; the guest
held memory this time). This is the scenario the SYN flood could not separate.

| Metric | Hardened | Baseline |
|---|---|---|
| Legitimate p95 (all flows) | 16.4 ms | 1010.2 ms |
| Legitimate p99 (all flows) | 51.8 ms | 1545.8 ms |
| Legitimate error rate | 0.00 % | 0.23 % (503) |
| Flood requests admitted | 13.8 % (86 % refused) | 96.6 % |
| Emergency Override availability | 100.00 % (1501/1501) | 100.00 % (1501/1501) |

Reading: the application-layer defences (per-source token-bucket rate limiting + bounded-queue
admission, with the admission check moved ahead of the worker queue) are what hold the public
API's p95 at 16 ms under an HTTP flood; with them off (baseline) p95 rises to ~1.0 s and p99 to
~1.5 s, well past the 250 ms target, and the flood takes 96.6 % of the offered capacity. Emergency
Override stays 100 % in both profiles because it lives in a different zone that the public flood
cannot reach -- the architecture keeps the critical service up even with the DoS defences off, and
the DoS defences additionally protect the public service's own legitimate users. This netns result
corroborates the single-host figures in `evidence/phase5/summary.md`.

## Not completed here

- **Application-layer (HTTP) flood at the netns level.** This is the scenario that separates
  hardened from baseline (hardened's token-bucket admission refuses the flood; baseline lets it
  fill the queue and drop legitimate users). The run was attempted in the VM but the host, a
  live desktop, lacked the free memory to hold six JVMs plus the flood, and qemu was OOM-killed
  mid-run. The before/after HTTP-flood contrast is measured at single-host level in
  `evidence/phase5/summary.md` (hardened 100 % legitimate success vs baseline 94.8 %, and the
  admission fix 41.5 % -> 100 %). Re-running it at netns level needs a machine with ~6 GiB free.
- **Three-repeat 120 s matrix, Wireshark GUI screenshots, Packet Tracer, cloud deployment,
  legacy `digibank.exe`.** These remain for the student on dedicated hardware / the GUIs.
