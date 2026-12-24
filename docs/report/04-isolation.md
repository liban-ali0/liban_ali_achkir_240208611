# 4. Compartmentalisation and Priority Isolation

Constraint 3 of the brief (zero-trust compartments; a compromised crypto module gains neither
L3/L4 reachability nor L7 authority over actuators) and constraint 2 (the emergency path stays
available while the public portal is flooded) are met by isolation at four levels: process and
zone, operating system, network, and inside the one process that both paths must share.
Diagrams: `diagrams/deployment.drawio`, `diagrams/sequence-emergency.drawio`.

Status of the evidence. The operating-system level (own OS user per service, dropped
capabilities, cgroup limits, `chattr +a`) and the network level (namespaces, router rules, `tc`)
belong to the netns profile, which needs root and has not yet been run as root. The network
level was rehearsed without root (`evidence/phase6/rehearsal-rules.txt`, `rehearsal-e2e.txt`);
in that rehearsal and in the dev profile all services run as one OS user. Where this section
says "is" about those two levels, read "is configured to be"; the measured results are in
`09-network-verification.md` once the root runs exist.

## 4.1 Five processes in five zones

| Process (main class) | Zone, namespace, subnet | Listens on | Holds | May open (everything else is dropped) |
|---|---|---|---|---|
| `banking` (`BankingMain`) | DMZ / IT, `sc-dmz`, 10.50.10.0/24 | 8443 HTTPS, public | keys and tokens `banking-payments`, `banking-delinquency`; H2 database | crypto:9100, city:9443, monitor:9700/udp |
| `crypto` (`CryptoMain`) | Sandbox, `sc-sandbox`, 10.50.30.0/24 | 9100 TLS, CN `banking` | TLS material and a metrics key only | monitor:9700/udp (rate-capped, `crypto.*` names) |
| `city` (`CityMain`) | OT, `sc-ot`, 10.50.40.0/24 | 9443 mTLS (CN `banking`), 9444 mTLS (CN `emergency`, `monitor`) | public keys of the issuers; `city-receipt` and `city-audit` keys | monitor:9701, monitor:9700/udp |
| `emergency` (`EmergencyMain`) | Safety, `sc-safety`, 10.50.20.0/24 | 9543 mTLS, CN `officer-01`, peer 10.50.20.9 | key and token `emergency` | city:9444, monitor:9700/udp |
| `monitor` (`MonitorMain`) | Management, `sc-mgmt`, 10.50.50.0/24 | 9700 UDP, 9701 mTLS (CN `city`) | metrics keys, `witness` key, read-only `monitor` token | city:9444 (telemetry reads) |

Each flow of this table is one accept rule in `network/nftables-hardened.nft` (rules F1 to F8,
policy drop in `forward`), and each receiver checks the peer again: client-certificate CN in
`LineServer`, source address in `SecureCommandProcessor.verifyTransportSession`. The same zones
are VLANs 10 to 50 in the Packet Tracer model (`network/packet-tracer-spec.md`).

Three deployment profiles use the same code. In **dev** all processes run on one host on
distinct loopback addresses (127.0.10.1 and so on); this gives process isolation and
receiver-side checks only and proves nothing about the network. In **netns** each zone is a
Linux network namespace joined to a router namespace that carries the ACLs and the QoS; the
Kali VM attaches to the bridge `sc-wan`. **cloud** runs the same scripts on one VM with only
8443 exposed.

## 4.2 Why the crypto sandbox cannot reach the actuators

The claim is made at each layer separately, so that no single failure removes it.

| Layer | Mechanism | Where |
|---|---|---|
| L3/L4 | No accept rule from `sc-sandbox` to OT, Safety or `monitor:9701`; such packets are counted and dropped (`cnt_drop_sandbox_ot`). Anti-spoofing per router interface | `nftables-hardened.nft`; checked by `network/verify-isolation.sh` (TCP connects from `sc-sandbox` time out) |
| TLS | The city's listeners require a client certificate with CN `banking`, `emergency` or `monitor`; `crypto` has none | `LineServer`, `Provision` |
| L7 authority | `crypto` holds no command key and no capability token; the city holds public keys only | `Provision`: `run/crypto/` contains no `.key` and no `cap.token` |
| Code | The `crypto` package has no reference to the `city` or `gateway` packages or to signing | source scan in `CryptoFailureTest` |
| OS | Own unprivileged user `sc-crypto`, 0700 key directories of the other services, all capabilities dropped, `NoNewPrivileges`, read-only file system except its own directory, `MemoryMax=256M` | `network/sandbox-run.sh` |
| Data it does emit | Metric datagrams only, accepted for `crypto.*` names, flagged untrusted, capped at the router | `MetricCollector`, rule F7 |

On the bank's side the sandbox is treated as hostile as well: `CryptoClient` re-validates every
reply field, waits at most 100 ms per call on an absolute deadline, and opens a circuit breaker
after repeated failures, so a hanging or babbling adapter degrades crypto payments only.

Status of the evidence: the application-level part (TLS, keys, tokens, source scan) is covered by
automated tests in the dev profile. The network-level part (criterion 8) counts only with
`verify-isolation.sh` output and captures from the netns profile, which the student collects
(`docs/report/09-network-verification.md`); no such result is claimed here.

## 4.3 Priority isolation inside the city process

`banking` and `emergency` are separate processes, but both talk to the one `city` JVM. Inside it
the two listeners share nothing that can queue (`CityMain`): each has its own acceptor thread,
fixed worker pool, bounded queue, processor instance (`PaymentCommandProcessor` or
`EmergencyCommandProcessor`) and replay state. In `config/hardened.properties` the normal
listener has 32 workers and a queue of 64, the priority listener 4 workers and a queue of 32; a
full queue answers `BUSY` at once instead of growing. Only two things are shared:

- the device table of `CityController`, with one lock per device held only for the state change;
- the writer thread of `AuditLog`, fed by two queues. The writer always drains the priority
  queue first, commits a batch of at most 256 records with one `force` (group commit, 5 ms
  batch window), and only then releases the callers.

`defence.prioritySplit=false` (the baseline profile) removes the split so that its effect can be
measured: both listeners then share one pool and one queue.

### Measured effect (dev profile, one host)

`PriorityIsolationTest` saturates the normal listener with valid, signed payment commands while
one thread sends `EMERGENCY_OVERRIDE` and one sends `GET_TELEMETRY` at 10 Hz on the priority
listener. Results from `evidence/phase3/priority-isolation.txt`:

| Configuration | Load on 9443 | Override ok | Override p50 / p95 / p99 / max (ms) | Telemetry ok | Telemetry p50 / p95 / p99 / max (ms) | Normal listener |
|---|---|---|---|---|---|---|
| Split on | 64 threads, 10 s | 100/100 | 18.2 / 35.0 / 55.3 / 66.9 | 100/100 | 18.6 / 37.0 / 50.4 / 56.7 | 499 commands/s executed; of 42 566 attempts 0.3% answered `BUSY`, 88.0% dropped or timed out |
| Split off | 64 threads, 5 s | 50/50 | 61.1 / 65.1 / 69.6 / 69.6 | 50/50 | 60.7 / 64.3 / 67.0 / 67.0 | 1093 commands/s executed; of 5 467 attempts none refused |
| Split off | 160 threads, 3 s | 24/30 | 98.1 / 113.6 / 131.6 / 131.6 | 27/30 | 94.1 / 119.0 / 120.3 / 120.3 | 750 commands/s executed; of 10 422 attempts 2.0% `BUSY`, 76.4% dropped or timed out |

Reading. With the split on, every priority request succeeded inside the 250 ms deadline while
the normal listener was saturated to the point of shedding most of its offered load. With the
split off and the same 64 threads, the priority requests still succeeded but their median rose
from about 18 ms to about 61 ms, because they waited in the shared queue. With the shared queue
overflowing (160 threads), 6 of 30 overrides and 3 of 30 telemetry reads failed: that is the
failure the split removes.

Limits of this result, stated plainly. It is a single run per configuration of an in-process
test on one machine in the dev profile; the three runs differ in duration and thread count, so
the table shows the mechanism and not a controlled comparison. The split costs the normal path
throughput in this test (499 against 1093 commands/s), since the normal listener is confined to
its own pool. The sample sizes (100, 50 and 30 priority requests) are far too small to support
the 99.5% availability figure of constraint 2, which needs the 1200-probe runs of
`AvailabilityProbe` under an external flood in the netns profile.

## 4.4 What the network adds in the netns profile

| Mechanism | Setting | File |
|---|---|---|
| Edge limits on WAN to 8443 | 10 new connections/s (burst 20) and 20 concurrent connections per source; 300 new connections/s in total; SYN cookies; fragments and impossible TCP flag combinations dropped | `nftables-hardened.nft` |
| QoS | HTB shaper with a strict three-band `prio` below it: band 0 for TCP 9444 and 9543 (and ARP), band 1 for 9443, band 2 for the rest | `tc-qos.sh` |
| CPU and memory | Per-service `AllowedCPUs`, `CPUQuota`, `MemoryMax`, `TasksMax`; the flood generator does not share cores with `city`, `emergency` or the probe | `sandbox-run.sh` |
| Host protection | The bridge that the Kali VM joins gives no path to the host itself | `nftables-host-guard.nft` |
| Measurement from outside | `AvailabilityProbe` runs `OfficerOverrideCall` from the officer / probe station (10.50.20.9, user `sc-probe`, certificate `officer-01`), through the whole path | `tools/` |

The baseline profile keeps the flow table (isolation is never switched off) and removes only the
limits, the priorities, the CPU pinning and the listener split.
