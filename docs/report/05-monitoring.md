# 5. Monitoring: Metrics Path, Dashboard and Audit Witness

The monitor answers three questions for the operator and for the evaluation: how fast and how
available is the system right now, is it under attack, and can the audit trail still be trusted.
It must do so without becoming a dependency of the services it watches. Mock-up of the
dashboard: `diagrams/gui-mockup.drawio`; classes: `diagrams/pattern-observer.drawio` and
`diagrams/class.drawio` (packages `monitoring`, `gui`, `audit`).

## 5.1 Metrics path

```
service code -> MetricEmitter (in-process aggregation) --UDP 9700, HMAC--> MetricCollector -> Snapshot
refused command -> RejectionListener -> SecurityEventBus -> MetricsObserver / AlertObserver / AuditObserver
Snapshot + probes + witness state -> DashboardModel (MonitorMain) -> Dashboard, metrics.csv
```

**Emitting.** Each service owns a `MetricEmitter`. Its methods (`count`, `timing`, `gauge`,
`alert`, `alertCoalesced`) return at once and never throw: counters, gauges and latency
histograms (`Histogram`, log-scale buckets) are aggregated in memory and sent once a second by a
daemon thread, alerts immediately. UDP was chosen so that a slow or dead monitor can never block
or back-pressure a service; an error is swallowed, counted and reported as `emitter.dropped`.
`banking` reaches the emitter through the interface `BankMetrics`, so payment code does not
depend on it.

**Security events.** A command refused by the gateway reaches monitoring through the Observer
pattern (section 2.4): `CityMain` bridges the processor's `RejectionListener` to a
`SecurityEventBus`, whose observers produce the counter `reject.<reason>` (`MetricsObserver`), a
coalesced alert `alert.<reason>` (`AlertObserver`) and an audit record (`AuditObserver`, at most
20 a second). Rejections are what an attacker can produce at will, so they are coalesced to one
alert per reason per second with a count, and they use a budget separate from genuine alerts.

**Metrics reported.** `banking`: `pay.latency`, `pay.offered`, `pay.ok`, `pay.err`,
`ratelimit.drop`, `queue.depth`. `city`: `cmd.latency`, `cmd.ok`, one `reject.<reason>` per
`Reason`, `audit.lastIdx`, `queue.depth.normal`, `queue.depth.priority`. `emergency`:
`override.latency`, `override.ok`, `override.err`. `crypto`: `crypto.quote`, `crypto.settle`,
`crypto.error`, `crypto.bad_request`.

## 5.2 Authentication of datagrams

UDP has no sender authentication, and the collector is reachable from every zone, including the
sandbox. Each datagram is one line of JSON of at most 1024 bytes,
`{proc, kind, name, value, ts, ctr, mac}`, where `mac` is HMAC-SHA256 under the process's own
metrics key over the canonical JSON of all other fields. `MetricCollector` believes nothing
before it has passed, in this order:

1. size (at most 1024 bytes) and a known source address; a cap of 2000 datagrams a second per
   registered source bounds the work done before authentication;
2. well-formed JSON, a known process, and a source address equal to the one registered for the
   claimed process;
3. the HMAC, compared in constant time;
4. field shapes, a timestamp within 5 s, a strictly increasing counter per process (replay);
5. for `crypto`: only names that start with `crypto.`, and everything it reports is flagged
   untrusted;
6. only then the per-process budgets, 50 metric datagrams and 20 alerts a second.

The budgets are charged last on purpose: forged or replayed datagrams that spoof a service's
address cannot use up that service's budget and silence its alerts. Every drop is counted under
`monitor.rejected` with its cause and shown on the dashboard ("forged metric datagrams dropped").
Alerts are retained per process and per class (the last 50 genuine and the last 50 coalesced
ones), so a flood of rejections cannot push a genuine alert out of view. This HMAC is the one
place where a symmetric MAC is used; commands are signed with Ed25519 because they need
non-repudiation (section 6, trade-off 1).

Availability is never taken from these self-reported metrics. `tools.AvailabilityProbe` measures
from outside the service on an absolute timetable (slot *n* is due at start + *n* / hz); a slot
ends as ok, late or failed, and availability is ok / attempts, so a probe that could not be sent
counts against the service. Emergency Override is probed from the officer / probe station
(`OfficerOverrideCall`: mutual TLS, login, signed receipt checked and bound to the request);
Grid Telemetry by the monitor itself (`TelemetryCall`, signed `GET_TELEMETRY` on port 9444).

## 5.3 Dashboard

`MonitorMain` implements `gui.DashboardModel` (`snapshot`, `probes`, `audit`); `gui.Dashboard`
polls it once a second with a Swing timer, so every update runs on the event dispatch thread and
no model method may block on the network. `DashboardPanel` paints the whole window and can also
be rendered to an image without a display (`DashboardDemo --snapshot`). Regions:

| Region | Content | Source |
|---|---|---|
| Header | Title, count of conditions that need attention, clock | derived |
| Nine tiles in four groups | Latency p50, p95 (against 250 ms), p99; offered and successful requests/s; error rate; share of legitimate requests answered 429 or 503; Emergency and Telemetry availability (against 99.5%) | `Figures.of(snapshot, probes)` |
| Two charts | Payment latency (p50, p95, p99) with the 250 ms line; offered, successful and rejected requests/s; rolling 120 s | `ChartPanel` |
| Zones | One row per process: zone, address and ports, `UP` / `STALE` (silent for 3 s) / `DOWN` (10 s) from the last authenticated datagram, trusted or untrusted data | `ZoneState.derive` |
| Audit trail | Last audit index, last witnessed checkpoint and its age, verifier status | witness, `audit.lastIdx` |
| Intrusion alerts | Newest first: time, process, alert, detail, source; counters of gateway rejections and of datagrams the collector dropped | `AlertTableModel` |

Alert text, process names and the verifier status come from the network. They are painted as
literal text and HTML rendering is switched off on the table, so a compromised process cannot
inject markup into the operator's screen. Started with `--headless` or without a display, the
monitor writes the same key figures once a second to `run/monitor/metrics.csv`; the file is
written in both modes.

## 5.4 Audit witness

The city's `AuditLog` is a hash chain (`idx|ts|prevHash|record|hash`). After every 50 records, or
2 s after the previous checkpoint if there are new records, its writer signs the head as a
`Checkpoint {idx, headHash, ts, sig}` with the `city-audit` key. `WitnessClient` carries it to
the monitor over mutual TLS (port 9701) from a bounded queue on its own thread, so a slow or dead
witness never holds up the audit writer and with it command processing.

`WitnessStore`, in the monitor process (a separate process; under another OS user in the netns
profile only, which has not yet been run as root), stores a checkpoint only if
the city's signature is valid and its index is higher than the last one, and countersigns each
stored line. The same index with the same hash is acknowledged and not stored again. The same
index with another hash, or a lower index, means the city's log was changed after it had been
witnessed: it is refused, written to `conflicts.log`, raised as an alert, and the dashboard's
verifier status becomes `MISMATCH`. The state survives a restart of the monitor and is cleared
only by an operator (`MonitorMain --ack-conflicts`). `AuditVerifier` recomputes the chain offline
and compares it against the witnessed checkpoints.

Limits, as in the design: records after the last checkpoint can be rewritten by an attacker who
controls the city host; city and witness run on one physical machine, so the storage is
independent at process and OS-user level only.

## 5.5 Evidence

Behaviour described here is covered by `CollectorAuthTest`, `EventBusTest`, `WitnessTest` and
`AvailabilityProbeTest`; the `AttackClient` cases `crypto-forged-metrics` and `audit-tamper` are
recorded in `evidence/phase5/attack-client.txt`. Dashboard screenshots (idle, under load, under
attack) are taken by the student from the running system; the image produced by
`DashboardDemo --snapshot` shows synthetic demonstration data and must not be presented as a
measurement.
