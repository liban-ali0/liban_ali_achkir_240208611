# 1. Threat Profile and Attack Surface

Sources: the design of the system (architecture, communication contracts, security model), `diagrams/usecase.drawio` (misuse cases) and
`diagrams/deployment.drawio` (zones and allowed flows). Everything below describes the design;
which of these countermeasures have been measured is reported in the evaluation sections, not here.

## 1.1 Threat profile

The system has five principals separated by four trust boundaries, and each boundary exposes a
different part of the CIA triad. Residents and merchants reach BankingService over the public WAN
(boundary B1), which is the only interface an anonymous attacker can address and therefore carries
the full STRIDE range: spoofing of a resident by credential guessing or session theft, tampering and
SQL or command injection through `user`, `target` and `amount` fields, information leakage through
verbose errors or another resident's history, cross-site request forgery against a logged-in
browser, and volumetric denial of service (SYN and HTTP floods) against the payment portal. The
asset at risk on B1 is mainly confidentiality and integrity of accounts, but because the bank is
also the party that asks the city to move physical devices, B1 is the entry point for every
cross-layer attack. BankingService calls the CryptoGateway (boundary B2), a wrapper around
third-party code that we treat as hostile: it may return malformed, oversized or delayed replies
(tampering, denial of service), it may be fully compromised (elevation of privilege, control-flow
hijacking inside the adapter process), and it may try to use its position inside the data centre to
reach the OT network or to forge monitoring data. BankingService and the emergency service send
commands to the CityController (boundary B3, the IT/OT bridge). Here integrity and availability
dominate: a forged, replayed or re-ordered command unlocks a charger that was never paid for or
throttles a meter, a repudiated command leaves no accountable issuer, and a compromised or merely
buggy bank can be used as a confused deputy, lending its network position and credentials to
operations it was never meant to perform, such as an Emergency Override. Public Safety officers
reach the emergency service from the Safety LAN (boundary B4); the threats are spoofing of an
officer, privilege escalation from resident to officer, and loss of availability of the override
and telemetry path while the public portal is under flood, which is the safety-critical failure of
the whole system.

The design answers these threats by never letting one compromised component hold both the network
path and the authority needed for the next step. On B1, DoS is absorbed at three layers (nftables
SYN and per-source connection limits with SYN cookies, a per-address token bucket, and a bounded
worker queue that answers `429`/`503` immediately), injection is closed by `PreparedStatement`
everywhere plus strict patterns for identifiers and a size- and depth-limited JSON codec, XSRF is
removed by carrying the session token only in the `Authorization` header and checking `Origin`, and
leakage is limited by generic error bodies and per-role row filtering. On B2, the Adapter isolates
the foreign API behind `CryptoPaymentProvider`; both the adapter and the bank validate every field,
the call has a 100 ms timeout and a circuit breaker, and the crypto process runs in its own
namespace and OS user with no signing key, no capability token, no client certificate the city
accepts and no permitted route to ports 9443, 9444 or 9543, so hijacking it yields neither L3/L4
reachability nor L7 authority over actuators. On B3, every command is an Ed25519-signed envelope
carrying a capability token issued offline; the `SecurityGateway` and the fixed four-stage template
(`verifyTransportSession`, `checkRBAC`, `validateNonceAndSignature`, `executeAndAudit`) verify the
mutual-TLS peer, the token's signature, expiry, subject-to-key binding and scope, the signature, and
only then the replay state (5 s time window, nonce cache, 1024-entry sequence window), which blocks
forgery, replay and privilege escalation and prevents an unauthenticated sender from burning nonces.
Because scopes are bound to keys, the payments key cannot throttle meters and no banking key can
issue `EMERGENCY_OVERRIDE`, which is the confused-deputy case. Repudiation is addressed by
per-issuer signatures, signed receipts and a hash-chained audit log whose signed checkpoints are
stored by a separate witness process. On B4 and for availability in general, the priority path has
its own listener, worker pool, queue, audit queue, CPU cores and top `tc` band, so saturation of the
public path cannot queue in front of it. Residual risk is stated rather than hidden: keys are held
in files, audit records after the last checkpoint can be rewritten by an attacker who controls the
city host, city and witness share one physical machine, and the single-host dev profile provides
process isolation only.

## 1.2 Boundary, threat and countermeasure table

STRIDE: S spoofing, T tampering, R repudiation, I information disclosure, D denial of service,
E elevation of privilege. The "Payer vector" column names the attack vector from the course text.

| # | Trust boundary | Threat | Payer vector | STRIDE (CIA) | Countermeasure in this design |
|---|---|---|---|---|---|
| 1 | B1 Resident / WAN to BankingService (8443) | SYN and HTTP flood exhausts the payment portal | Denial of Service | D (A) | nftables SYN rate limit, per-source connection limit and SYN cookies on 8443; `RateLimiter`/`TokenBucket` per address with a global cap; bounded executor queue answering `429`/`503`; 4096-byte body cap and 5 s header timeout |
| 2 | B1 | Flood on the portal starves Emergency Override and telemetry | Denial of Service | D (A) | Separate processes and zones; `tc` priority band 0 for 9444 and 9543; dedicated cores for `city` and `emergency`; separate listener, pool and queue per channel in `city`; audit writer drains the priority queue first |
| 3 | B1 | SQL injection through login or payment fields | Code/SQL/Command Injection | T, I, E (C, I) | Every statement in `banking` is a `PreparedStatement` (a test scans the source for `createStatement(` and concatenated SQL); `target` must match `[a-z0-9-]{1,40}` |
| 4 | B1 and B3 | Shell metacharacters in `target` or `params` reach a command line | Code/SQL/Command Injection | T, E (I) | Running services never spawn a process or shell; `Envelope.fromJson` rejects unknown, missing or wrongly typed fields and any `type` or `target` outside its pattern |
| 5 | B1 | Malformed, oversized or deeply nested JSON crashes or diverts the parser | Control-Flow Hijacking | T, D (I, A) | In-house strict JSON codec: 4096 bytes, depth 8, no duplicate keys or trailing text; memory-safe Java, no native code and no object deserialisation; fuzz test and static analysis (SpotBugs with FindSecBugs) |
| 6 | B1 | Forged cross-site request spends a logged-in resident's funds | XSRF | S, T (I) | Session token only in the `Authorization` header, never in a cookie; `Origin` checked against `allowedOrigins`, otherwise `403` |
| 7 | B1 | Credential guessing, session theft | (spoofing) | S (C) | PBKDF2-HMAC-SHA256 with per-user salt; a (user, source) pair locked for 60 s after 5 failures, a per-source limit, and a user name throttled after 30 failures in 5 minutes across all sources; 15 min session token of which only the SHA-256 is stored; TLS 1.3 |
| 8 | B1 | Resident reads another resident's balance or history; errors reveal SQL or stack traces | Information Leakage | I (C) | Session-bound queries by `userId` and role (`RESIDENT`, `MERCHANT`); JSON errors `{error}` without stack trace or SQL text; identical error and similar timing for unknown user and wrong password |
| 9 | B1 to B4 | Resident session used to request officer operations | Privilege Escalation | E (I) | Officers authenticate on a different service (`emergency`, 9543) that requires client certificate `officer-01` plus `OfficerAuth`; role `SAFETY_OFFICER` exists only there; a resident token is refused |
| 10 | B2 BankingService to CryptoGateway (9100) | Provider returns garbage, oversized data or hangs | Denial of Service | T, D (I, A) | `CryptoGatewayAdapter` and `Sanitizer` validate asset, `txRef` and numeric ranges; replies re-validated by `banking`; 100 ms timeout and circuit breaker (5 failures, 10 s) so only crypto payments degrade |
| 11 | B2 to B3 | Compromised crypto adapter tries to reach or command OT actuators | Privilege Escalation, Control-Flow Hijacking | E (I, A) | No permitted flow from the sandbox to `city`, `emergency` or `monitor:9701` (default drop at the router); no signing key, no capability token, no accepted client certificate; own OS user, capabilities dropped, `NoNewPrivileges`, read-only file system, `MemoryMax=256M`, `CPUQuota=50%` |
| 11a | B2 to B3 (application layer) | Compromised crypto provider or adapter answers `CONFIRMED` for a transfer that never happened; a colluding or exploiting logged-in resident gets a charger unlocked or a gate opened without paying | Confused Deputy | S, T (I) | Not closed by network isolation: the bank issues the command itself. Limited, not prevented: only `UNLOCK_CHARGER` and `OPEN_TRANSIT_GATE` can result; each transfer reference pays once; `banking.crypto.maxPerHour` (5) caps crypto-funded actuations per user and hour; every actuation is audited with its payment id. Not implemented: independent verification of the transfer by the bank, per-day and value limits, delayed actuation (`13-limitations.md` section 5) |
| 12 | B2 to Mgmt | Compromised adapter forges metrics or alerts for other processes | (spoofing) | S, T (I) | Per-process HMAC-SHA256 metrics key; collector checks MAC, source address against claimed process and a per-source counter; `crypto` may report only `crypto.*` names and is shown as untrusted |
| 13 | B3 BankingService / emergency to CityController (9443, 9444) | Forged or modified actuation command | (tampering) | S, T (I) | Mutual TLS 1.3 with CN allowlist per listener; Ed25519 signature over the canonical envelope checked by `SecurityGateway.checkSignature`; the city holds public keys only |
| 14 | B3 | Captured command replayed, including after a city restart | (replay) | T (I) | `ReplayGuard`: timestamp within 5 s, nonce inserted atomically, 1024-entry sequence window, all under one per-issuer lock and only after signature and token pass; state-changing commands timestamped before start-up (after a restart: before start-up + 5 s) rejected, read-only requests exempt from that floor only; `OutcomeStore` returns the stored receipt for a repeated `paymentId` without actuating |
| 15 | B3 | Bank (or an attacker inside it) asks the city for an operation outside its mandate, for example `EMERGENCY_OVERRIDE` or `THROTTLE_METER` on the payment path | Confused Deputy | E (I) | Capability tokens issued offline by `Provision`, bound to the key (`subject == keyId`) and scoped as `TYPE:target-pattern`; `banking-payments` holds only `UNLOCK_CHARGER` and `OPEN_TRANSIT_GATE`, `banking-delinquency` only `THROTTLE_METER`; `PaymentCommandProcessor` accepts three command types from peer CN `banking` only |
| 16 | B3 | Issuer denies a command, or the city denies having executed it | (repudiation) | R (I) | Per-issuer Ed25519 keys; signed receipt bound to `cmdId`, `paymentId` and `cmdHash` and stored by the bank; audit record appended before the acknowledgement |
| 17 | B3 / city host | Audit trail edited or truncated after the fact | (tampering) | T, R (I) | Hash-chained append-only log, signed checkpoint every 50 records or 2 s sent to the witness on 9701 (separate process and OS user); `AuditVerifier` recomputes the chain; `chattr +a` in the netns profile. Limitation: records after the last checkpoint |
| 18 | B3 | Telemetry or receipts read or altered in transit | Information Leakage | I, T (C, I) | TLS 1.3 on every TCP link; telemetry and receipts signed with the `city-receipt` key; `monitor` holds a read-only `GET_TELEMETRY` capability |
| 19 | B4 Safety LAN to emergency service (9543) | Officer impersonation | (spoofing) | S (I) | Mutual TLS with client certificate `officer-01`, plus PBKDF2 password login; overrides signed with the `emergency` key and audited with priority |
| 20 | All zones | Lateral movement after any single compromise | Privilege Escalation | E (C, I, A) | Five processes in five network namespaces, default-drop router with one accept rule per permitted flow, receiver-side peer allowlists, one unprivileged OS user and 0700 key directory per service |
