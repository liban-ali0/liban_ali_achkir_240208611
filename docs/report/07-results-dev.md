# 7. Results in the dev profile

Sources: `evidence/phase5/summary.md` (generated; every run and its conditions),
`evidence/phase5/<profile>-<scenario>-<n>.csv` (one file per run),
`evidence/phase5/attack-client.txt`, tools `LoadClient`, `RunExperiment`, `AvailabilityProbe`,
`AttackClient` in `src/tr/smartcity/tools/`.

**What these numbers are, and are not.** Everything in this section was measured on ONE host: the
five services, the load generator, the flood and the probes are processes on the same 12-core
machine and talk over loopback addresses. They show that the measurement pipeline works, that the
defences behave as designed, and how the hardened and baseline profiles compare on equal terms.
They are NOT the network-level evidence: acceptance criteria 1 to 3 (and 8) are claimed only from
the netns profile, with the flood coming from the Kali VM (section on network verification). Three
further limits of these runs are stated once here and apply throughout:

- The measured window is 30 s after a 10 s warm-up (shortened from the 120 s / 20 s of the
  measurement definitions, so that the pipeline could be proven; the runs are to be repeated at
  full length). At 10 Hz that is 290 probes per run, so a single late probe is 0.34 percentage
  points and the 99.5 % criterion cannot be resolved finer than "no probe missed".
- Other work was running on the machine during the runs (1-minute load average between 4 and 13
  before the runs; each run file records it). Latencies under flood vary accordingly between runs.
- The load generator, with the flood inside it, was pinned to CPUs 8-11 (`taskset`); the services
  and the probes were not pinned and shared the remaining cores with the other work.

## 7.1 Method

One command per condition: `RunExperiment <hardened|baseline> <normal|http-flood> --repeats 3
--seconds 30 --warmup 10 --port-offset 10000 --load-cpus 8-11`. For each repeat it provisions fresh
keys and an empty database, starts the five services as separate JVMs (heap limit 512 MB each),
runs the workload, stops the services and verifies the city's audit log against the witness.

- Legitimate workload (identical in all four conditions, seed 1): 50 residents, each on its own
  source address and kept-alive connections, 200 requests/s offered as a Poisson process (open
  loop: arrivals follow the clock, not the server), mix 70 % fiat EV charging, 15 % transit pass,
  10 % utility payment, 5 % crypto-paid EV charging. Logins are made once before the warm-up.
- Latency is taken at the client from the instant a request was due to the instant its complete
  answer was read; percentiles are over successful requests. A success is HTTP 200 with state
  `COMMITTED` and, for actuating flows, a receipt that verifies under the city's key.
- `http-flood`: 256 attacker connections from one other address, without accounts, sending as fast
  as the server answers (nine unauthenticated reads to one login attempt), for the measured window.
- Availability: `AvailabilityProbe` sends an Emergency Override (as a logged-in officer, through
  the emergency service) and a Grid Telemetry read at 10 Hz each with a 250 ms deadline, from
  outside the services, during the measured window; a late, failed or unsent probe is a miss.
- Hardened: rate limit 20 requests/s (burst 40) per address and 400/s in total, priority split on.
  Baseline: both off. Pool sizes are the same in both (section 7.4).

## 7.2 Latency, throughput and availability (three runs each, medians)

| Condition | EV p50 / p95 / p99 ms | Successful | Refused (429 / 503) | Emergency avail. | Telemetry avail. | Flood served |
|---|---|---|---|---|---|---|
| hardened, normal | 13.4 / 16.2 / 19.6 | 100.00 % | 0 / 0 % | 100 % | 100 % | - |
| baseline, normal | 13.4 / 16.3 / 20.0 | 100.00 % | 0 / 0 % | 100 % | 100 % | - |
| hardened, http-flood | 81.0 / 212.5 / 521.0 | 100.00 % | 0 / 0 % | 100 % | 100 % | 0.49 % of 4 400 req/s |
| baseline, http-flood | 78.1 / 155.5 / 509.6 | 94.83 % | 0 / 5.15 % | 100 % | 100 % | 79.9 % of 4 900 req/s |

Per run, fiat EV p95 in ms: hardened normal 16.2, 16.2, 16.4; baseline normal 16.3, 16.3, 16.3;
hardened flood 412.5, 125.4, 212.5; baseline flood 155.5, 200.4, 141.1. The other flows under
normal load (hardened, medians): transit 13.3 / 16.4 / 19.2 ms, crypto 13.9 / 17.3 / 19.9 ms,
utility (no actuation) 0.6 / 1.2 / 2.8 ms; all four flows are in `summary.md` for every condition.
The audit log verified against the witness after all twelve runs.

Reading of these results:

1. **No load penalty for the defences.** Under normal load the two profiles are indistinguishable
   (p95 16.2 ms against 16.3 ms): signature checks, capability tokens, replay state and rate
   limiting cost nothing measurable against the roughly 13 ms a payment spends on its durable
   audit record and database commits. The 250 ms budget is met with a wide margin in this profile.
2. **Under the HTTP flood the hardened bank serves every legitimate request; the baseline sheds
   one in twenty.** The limiter turns away 99.5 % of the flood with 429 before it can take a
   place in the worker queue, so no legitimate request was refused in any hardened run. Without
   the limiter 80 % of the attacker's requests are served and legitimate users receive 503
   (5.0 to 5.3 % in the three runs).
3. **The hardened profile does not yet meet the latency budget under flood on a single host**:
   median p95 212.5 ms, but one run at 412.5 ms. The time is spent in the bank's admission stage,
   which pays a TLS handshake for every new attacker connection and answers about 4 400
   requests/s, on cores it shares with the other services; legitimate requests wait in that
   stage behind attacker requests. The baseline shows similar latencies for the requests it does
   serve. This is the expected limit of an application-level defence (section 7.5): the
   connection-level part of the flood has to be stopped before the process, which is the job of
   the nftables per-source limits of the netns profile.
4. **Emergency Override and Grid Telemetry were never late**: 290 of 290 probes in all twelve
   runs, in both profiles. In this profile the baseline does not lose the priority path either:
   the bank's bounded pools limit what reaches the city to what 24 connections can carry, far
   below what the city's shared pool handles. The dev profile therefore does not separate the two
   profiles on criteria 2 and 3; the comparison that matters is the netns one, where the flood
   also competes for network and CPU. In an earlier set of runs without CPU pinning of the load
   generator (same day, files not kept), the first two to four probes of every flood run were
   late, at the instant 256 attack connections opened on the cores the probe was using;
   availability was 98.6 to 99.3 % in five of six flood runs. With the generator pinned this
   disappeared. It is reported because it shows how much a single-host result depends on where
   the attacker's CPU time comes from.

## 7.3 Adversarial cases

`AttackClient --config <profile> all` against the five services running as separate processes
(hardened profile, output in `evidence/phase5/attack-client.txt`): 19 of 19 cases `BLOCKED`.
`AttackClientTest` repeats the cases in the regression suite and also proves the opposite verdict:
pointed at a stub city that executes whatever it receives, the harness reports `NOT BLOCKED`.

| Case | Attacker position | Stopped by | Server reply |
|---|---|---|---|
| forged-signature | DMZ insider, no command key | Ed25519 signature check | `REJECTED/BAD_SIGNATURE`, audited |
| replay | DMZ insider, recorded command | nonce cache | `REJECTED/REPLAY_NONCE`, audited |
| stale-timestamp, future-timestamp | DMZ insider with a command key | 5 s timestamp window | `REJECTED/STALE_TIMESTAMP`, audited |
| sequence-rewind | DMZ insider with a command key | sliding sequence window | `REJECTED/REPLAY_SEQUENCE`, audited |
| out-of-scope | compromised payment path | capability token scopes | `REJECTED/OUT_OF_SCOPE`, audited |
| stolen-token-other-key | payment key plus another identity's token | token bound to its key | `REJECTED/BAD_TOKEN`, audited |
| resident-as-officer | resident | fixed service list; officer client certificate | HTTP 400; TLS handshake refused |
| resident-reads-other | resident | queries bound to the session's user | HTTP 404, nothing in own history |
| sqli-login, sqli-target | outside / resident | PreparedStatements, strict patterns | HTTP 401 / 400, tables intact |
| command-injection-target | resident; DMZ insider with a key | identifier pattern at API and envelope | HTTP 400; `REJECTED/BAD_INPUT`, audited |
| oversize-body | resident; DMZ insider | 4096-byte limits | HTTP 413; connection dropped |
| xsrf-origin | hostile web page | Origin check, token only in the Authorization header | HTTP 403; 401 for a cookie |
| crypto-to-city | crypto sandbox | listener serves CN `banking` only; no key, no token | connection dropped after the handshake |
| crypto-forged-metrics | crypto sandbox | per-process HMAC key, source address, `crypto.` name rule | 3 of 3 datagrams dropped and counted |
| audit-tamper | city host (on a copy) | hash chain; signed checkpoints at the witness | verifier fails for edit, consistent rewrite and truncation |
| double-spend-retry | resident | unique idempotency key; one actuation per payment id | six requests, one payment, charged once |
| crypto-txref-reuse | two residents | transfer reference unique over all users | HTTP 409 `tx_ref_reused` |

`crypto-to-city` is blocked here by the city's certificate check; that the connection attempt does
not even reach the city is a property of the network and is shown in the netns profile.

## 7.4 Two changes that came out of these measurements

**Rate limiting before the queue (security fix).** The bank's limiter originally ran on a worker
thread, after a request had been queued. 256 flooding connections therefore kept the bounded queue
full with requests that were about to be refused, and legitimate users were shed. Measured with the
old code (tag `before_fix`, three runs, hardened profile, same flood): 41.5 % of legitimate
requests succeeded (58.1 to 59.5 % errors, of which 21.3 to 22.3 points were 503 and the rest
dropped connections). The JDK HTTP server offers no hook before its executor, so the executor it is
given is now a small admission pool that only asks the limiter (429) and offers admitted requests
to the bounded worker pool (503 from the admission thread when that is full). Same flood, new
code: 100 % success in all three runs (table above). A second weakness of the same kind was closed
in review: a refused request's unread body is no longer drained by the server (its connection is
closed instead), so refused uploads cannot occupy admission threads. Both have regression tests
(`LoadClientTest`, `ApiTest`).

**Pool sizes.** With 4 bank-to-city connections and 8 city workers, throughput was capped at
4 / (time per command). When the audit log's `fsync` slowed (other disk activity on the host), the
cap fell below the offered 200 requests/s, the queue filled and requests were shed: one of three
normal-load runs with those sizes had p95 1 538.5 ms (the other two 18.1 and 18.2 ms; tag
`pool4_w8`), and under flood 17.9 % of legitimate requests received 503. The audit log commits in
groups, so its throughput grows with concurrency; the profiles now use 24 connections, 32 city
workers and 32 bank workers. With these, all six normal-load runs above stayed between 16.2 and
16.4 ms p95.

A side measurement: with the run directory on `tmpfs` (no physical `fsync`; one run, tag
`tmpfs_audit`) fiat EV p50 / p95 were 8.9 / 10.4 ms instead of 13.4 / 16.2 ms. Durable audit
records therefore cost about 4.5 ms of the median payment on this machine's disk.

## 7.5 Residual limits

- The admission stage still pays the TLS handshake of every new connection and reads each request
  head on its threads. A flood that reconnects for every request, one from very many addresses, or
  clients that trickle their request head can exhaust it. SYN cookies and per-source connection
  limits (nftables, netns profile) are the defence for that layer; a volumetric SYN flood never
  reaches the process at all.
- A flood spread over many addresses defeats per-address limiting; the global limit then protects
  the back end but refuses legitimate users with the attackers (quantified in section 6.2).
- Records newer than the last witnessed checkpoint are protected by the hash chain only.
- The first crypto payment after the sandbox link had been idle in a cold JVM could exceed the
  100 ms call timeout and fail cleanly with 502 (seen once while testing `AttackClient`; nothing
  was charged). This was fixed after these runs: the bank now keeps the sandbox link warm
  (`CryptoClient.keepWarm`), and a payment after 8 s idle committed in a live check.

## 7.6 Profile switches

`defence.rateLimit` is read by `BankingMain` and `defence.prioritySplit` by `CityMain`;
`defence.cpuPinning` is read by `network/sandbox-run.sh`. `defence.nftLimits` and
`defence.tcPriority` are not read by any code or script: the network scripts choose their rule set
by profile name. `limit.maxMessageBytes` and `limit.maxJsonDepth` are documentation of constants
fixed in the code (`Json.MAX_BYTES`, `Json.MAX_DEPTH`) and are not read either.
