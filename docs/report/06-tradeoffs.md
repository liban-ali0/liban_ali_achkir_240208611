# 6. Design trade-offs

Two decisions of the design are justified here with measurements: which signature scheme
authenticates commands across the IT/OT boundary, and how strict the rate limiter on the public
API may be. Sources: `evidence/phase5/sig-benchmark.csv` (tool `SigBenchmark`) and the tuning
table of `evidence/phase5/summary.md` (tools `RunExperiment`, `LoadClient`; one file per run under
`evidence/phase5/tuning/`). All figures are single-host measurements on the development machine
(12 cores, Linux 6.12, OpenJDK 27.0.1, JDK providers only); they are dev-profile figures.

## 6.1 Trade-off 1: symmetric MAC or asymmetric signature for commands

**Question.** A command from the bank must reach the city, be verified and be answered with a
verifiable receipt inside the 250 ms budget. HMAC-SHA256 is the cheapest way to authenticate a
message; signatures cost orders of magnitude more. Is the difference worth paying?

**Measurement.** `SigBenchmark`: a 300-byte message (the size of a command envelope), one timed
operation at a time, 5 000 warm-up operations discarded, then 5 repeats of 20 000, pooled. A fresh
`Signature` or `Mac` object per operation, as the services do it. Run on 2026-12-24; the 1-minute
load average was 13 at the start and 1.4 at the end of the run (other work on the machine), and
the p95 values of the three asymmetric schemes stayed within 4 % of their medians, so the run was
not visibly disturbed.

| Scheme | Signature bytes | Sign mean (p95) µs | Verify mean (p95) µs | Sign ops/s | Verify ops/s | Per command µs | Share of 250 ms |
|---|---|---|---|---|---|---|---|
| HMAC-SHA256 | 32 | 0.85 (1.28) | 0.85 (1.30) | 1 173 208 | 1 175 894 | 3.4 | 0.0014 % |
| Ed25519 | 64 | 396.8 (404.4) | 398.4 (405.8) | 2 520 | 2 510 | 1 590.3 | 0.64 % |
| ECDSA P-256 | 72 | 150.5 (154.7) | 495.0 (501.1) | 6 645 | 2 020 | 1 291.0 | 0.52 % |
| RSA-2048 | 256 | 855.4 (860.1) | 27.3 (27.6) | 1 169 | 36 573 | 1 765.5 | 0.71 % |

"Per command" is two signatures and two verifications: the bank signs the command and the city
verifies it, the city signs the receipt and the bank verifies it.

**Reasoning.**

- *Latency.* The asymmetric schemes cost 1.3 to 1.8 ms per command, 370 to 520 times HMAC, and
  that is still under 1 % of the budget. Measured end to end (section 7.2), a fiat EV payment has
  a median of 13.4 ms, of which Ed25519 is about 1.6 ms and the durable audit record about 4.5 ms.
  Latency does not decide between the schemes.
- *Throughput.* It could: one core of the city verifies and signs about 1 250 Ed25519 commands a
  second (one verification plus one receipt signature, 795 µs). The target load is 200 commands
  a second, 16 % of one core. HMAC would remove that ceiling, but nothing in the workload comes
  near it.
- *What HMAC cannot give.* With a shared key the verifier holds the same secret as the signer.
  The city could then forge a command "from the bank", the bank could deny having sent one, and
  an attacker who reads the key from the OT host can issue commands in the bank's name. The
  brief asks for non-repudiation: with Ed25519 the city holds only public keys, so a signed
  command in the audit log is evidence against exactly one issuer, and a signed receipt is
  evidence against the city. A compromise of the city does not yield a key that can sign
  commands. No amount of HMAC speed buys this back.
- *Among the asymmetric schemes.* The city verifies commands and signs receipts in equal number,
  so the sum decides, and all three are within 30 % of each other. ECDSA P-256 is the fastest in
  this JDK (1.29 ms) but needs a fresh random value for every signature, and a repeated or biased
  value reveals the private key; Ed25519 signatures are deterministic and its keys and signatures
  are the smallest (64 bytes against 256 for RSA-2048, inside a 4096-byte message limit).
  RSA-2048 is the cheapest to verify (27 µs) and the dearest to sign (855 µs), which would suit a
  design where only the city verifies; here the city also signs every receipt.

**Decision.** Ed25519 for commands, receipts, capability tokens and audit checkpoints. Its cost is
0.64 % of the latency budget; in exchange the design gets non-repudiation and a city that holds no
signing key of any issuer. HMAC-SHA256 is used where both ends are the same trust domain and only
integrity against outsiders is needed: the metrics datagrams (one key per process), where a
1 µs tag matters because they are sent unconditionally.

## 6.2 Trade-off 2: rate-limit strictness against legitimate requests refused

**Question.** The public API refuses a source address that exceeds a token bucket (rate, burst)
with 429, and refuses everybody above a global rate. A low rate turns more of a flood away and
refuses more honest users; a high rate does the opposite. Where is the setting that refuses no
resident and still starves the flood?

**Measurement.** `RunExperiment hardened http-flood --tag <name> --set ...`: the workload of
section 7.1 (50 residents, 200 requests/s in total, so 4 requests/s per resident on average,
Poisson arrivals) together with a flood of 256 connections sending 4 300 to 6 200 requests/s.
30 s measured after 10 s warm-up, one run per setting (three for `before_fix`), global limit
400/s unless stated, 32 workers and a queue of 128. "Refused" is the share of legitimate requests
answered 429 or 503: the false positives of the defence. "Flood served" is the share of the
attacker's requests that got past the limiter. The load generator was not pinned to CPUs in these
runs; that affects latencies, not the two shares.

*(a) Per-address rate and burst; every resident has an address of its own; flood from one address.*

| Rate / burst per address | Legitimate refused | Flood served | Flood served, requests/s |
|---|---|---|---|
| 2 / 4 | 49.84 % | 0.03 % | about 2 |
| 4 / 8 | 5.77 % | 0.08 % | about 4 |
| 5 / 10 | 0.18 % | 0.12 % | about 5 |
| 8 / 16 | 0.00 % | 0.20 % | about 8 |
| 20 / 40 (chosen) | 0.00 % | 0.49 % | about 21 |
| 100 / 200 | 0.00 % | 2.44 % | about 107 |

*(b) Residents behind shared addresses (5 addresses for 50 residents, 40 requests/s each, as
behind a campus or carrier NAT).*

| Rate / burst per address | Legitimate refused | Flood served |
|---|---|---|
| 20 / 40 | 49.71 % | 0.35 % |
| 60 / 120 | 0.00 % | 1.23 % |

*(c) The flood spread over 64 addresses (each inside its own 20/s allowance).*

| Global limit | Legitimate refused (429 / 503) | Flood served |
|---|---|---|
| 400 / s | 71.28 % (71.12 / 0.17) | 6.09 % |
| 2 000 / s | 14.38 % (0 / 14.38) | 29.59 % |

*(d) Other settings tried.*

| Setting | Legitimate refused | Successful | Fiat EV p95 ms | Remark |
|---|---|---|---|---|
| limiter after the queue (`before_fix`, 16 workers, 3 runs) | 22.31 % (all 503) | 41.53 % | 132.4 | the weakness of section 7.4; the remaining failures were dropped connections |
| 4 city connections, 8 city workers, 16 bank workers (`pool4_w8`) | 17.90 % (all 503) | 82.10 % | 1 571.3 | city link is the bottleneck |
| 2 admission threads (`intake2`) | 0.00 % | 100.00 % | 190.4 | flood answered at 3 480 requests/s |
| 8 admission threads (default, `ip20_b40`) | 0.00 % | 100.00 % | 120.3 | 4 360 requests/s |
| 32 admission threads (`intake32`) | 0.40 % (503) | 99.58 % | 787.7 | 5 260 requests/s; admission takes the workers' CPU; Emergency probes 98.3 % |
| baseline, queue 1024 instead of 128 (`base_q1024`) | 0.00 % | 99.98 % | 153.6 | 82.9 % of the flood served |

**Reasoning.**

- *The knee is just above the honest per-address rate.* A resident sends 4 requests/s on average.
  A bucket at exactly that rate refuses 5.8 % of honest requests (Poisson bursts outrun the
  refill), one at half of it refuses half; at 5/s the loss is 0.18 % and from 8/s upward it is
  zero in these runs. Below the knee every step halves the service to honest users and saves
  almost nothing: the flood is already at 0.1 % of its volume.
- *Above the knee the price of slack is small and linear.* A single flooding address is served
  exactly its allowance: 8, 21 or 107 requests/s against 200 honest ones. Each of those is an
  unauthenticated request that costs the bank well under a millisecond (logins have their own,
  much stricter limits per source). Raising the rate from 8 to 20 costs 13 attacker requests/s.
- *Shared addresses decide the choice.* The per-address rate limits an address, not a person.
  Ten residents behind one address need 40/s; at 20/40 half of their requests are refused, at
  60/120 none, and the flood is still held to 1.2 %. A setting tuned tightly to one resident
  (8/16) would punish every shared address. 20/40 is five times one resident's average rate: it
  refuses nobody with an address of their own and tolerates five active residents per address;
  the measurement in (b) is the stated cost for larger groups.
- *Per-address limiting ends where the flood becomes distributed.* With 64 addresses the
  attacker stays inside every per-address allowance (64 × 20 = 1 280 requests/s). The global
  limit of 400/s then protects the back end but is shared by honest and hostile requests alike:
  71 % of honest requests are refused. Raising it to 2 000/s lets everything through to the
  workers; refusals fall to 14 % and change from 429 to 503 (the queue is now the limit). No
  setting of these two numbers separates honest from hostile addresses; that needs a signal the
  limiter does not have (authenticated sessions exempt from the global limit, or per-source
  connection limits and SYN cookies at the network edge, which is where the netns profile puts
  them). This is the residual risk of the chosen setting and it is stated as such.
- *Where the check runs matters more than its numbers.* Row `before_fix` uses the same 20/40
  limits and loses 58 % of honest requests, because refused requests were allowed into the worker
  queue first. No tuning of rate or burst repairs that.
- *Pools.* Too few admission threads slow the answers to everybody (p95 190 ms with 2); too many
  let the flood's handshakes take CPU from the workers and from the other services on the same
  host (p95 788 ms and late Emergency probes with 32). A longer queue in the baseline hides the
  503s (0 % refused with 1024 slots) at the price of serving 83 % of the flood; it removes the
  symptom while the attacker's traffic is served in full.

**Decision.** 20 requests/s with a burst of 40 per address, 400/s in total, 8 admission threads,
32 workers with a queue of 128: no honest request refused in any run with one address per
resident (sections 6.2 a and 7.2), 0.5 % of a single-source flood served. The cost accepted is
that five or more active residents behind one address start to be refused, and that a flood from
many addresses is contained only by the global limit, at the expense of honest users.

**Limits of this evidence.** One 30 s run per setting, on a machine that was doing other work;
the shares of refused and served requests are determined by the buckets and repeat closely
(compare `ip20_b40` here with the three hardened runs of section 7.2: 0.49 % against 0.48 to
0.50 %), the latencies are not and are quoted as observations only.
