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
| Grid telemetry availability | 100.00 % | 100.00 % |
| Router SYN packets dropped (per-source limit) | 14,505,533 | 0 |

Reading: the hardened profile met all four constraints under load — p95 well under 250 ms,
both critical-service availabilities at 100 % — and its nftables per-source SYN rate limit
absorbed 14.5 million flood packets at the router, so the flood never reached banking. The
baseline profile (DoS defences off) also survived the SYN flood, because the Linux kernel's
SYN cookies (on by default) neutralise a SYN flood independently of the application; its only
visible cost was a modestly higher tail latency (p99 65 vs 52 ms). A SYN flood therefore
proves the hardened profile's constraints but does not, on its own, separate the two profiles.

The capture sizes show where the flood was stopped: WAN interface ~1003 MB, DMZ interface
50 MB, OT interface 17 MB — the router discarded the great majority of the flood. A 29 MB WAN
sample (`raw/synflood-hardened-wan-sample.pcap`) and the DMZ/OT captures are kept for Wireshark.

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
