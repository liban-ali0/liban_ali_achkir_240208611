# DigiBank / SmartCity IT-OT Bridge Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A five-process Java prototype of the DigiBank to CityController bridge whose latency, availability, isolation and audit properties are measured, plus the diagrams, runbooks and report text the course requires.

**Architecture:** Five JVMs (`banking`, `crypto`, `city`, `emergency`, `monitor`) in five network zones. Ed25519-signed command envelopes with capability tokens and anti-replay cross from IT to OT over mutual TLS; a hash-chained audit log is checkpointed to a separate witness. Linux namespaces, nftables, `tc` and per-service OS users give the isolation the evidence is taken from.

**Tech Stack:** Java (JDK 27, compiled `--release 21`), `javac` + bash, H2 embedded (only third-party jar), JDK `HttpsServer`, `SSLSocket`, Swing, Linux netns / nftables / tc / systemd-run, Locust, hping3, tcpdump, SpotBugs + FindSecBugs.

**Spec:** `docs/superpowers/specs/2026-12-24-digibank-smartcity-design.md` (read it first; this plan does not repeat it).

## Global Constraints

- Source root `src/`, tests `tests/`, package root `tr.smartcity`. Compile with `javac --release 21 -Xlint:all -Werror`.
- No third-party library except H2, downloaded by `build.sh` to `lib/` and verified against a pinned SHA-256. `lib/`, `out/`, `run/`, `tools/` are git-ignored and never enter the submission zip.
- Every class and public method carries a comment; pattern classes say which pattern and role they play.
- Messages are single-line JSON, 4096 bytes at most, nesting depth 8 at most.
- Timestamp window 5000 ms; sequence window 1024; checkpoint every 50 records or 2 s; session lifetime 15 min; crypto call timeout 100 ms; probe rate 10 Hz with a 250 ms deadline.
- Dev addresses and ports exactly as in spec section 5.1.
- Signature, RBAC and SQL defences have no off switch. Baseline profile disables DoS defences only; hard safety caps stay on.
- Running services never spawn a process or shell. `Provision` may call `keytool`.
- Secrets (SMTP password, key-store passwords) come from environment variables or `run/` files with mode 0600; none in the repository.
- Each task ends with `./test.sh` green and a commit. Each phase ends with its evidence saved under `evidence/phaseN/` and its section of `docs/report/` written.

## Review Focus

Conditions the spec implies that are most likely to bite; each has a named test in the task that owns the code.

1. A response is lost after the city has actuated: funds must stay reserved and the device must not actuate twice (`ReconcileTest`, Task 2.3).
2. The same valid command arrives on two connections at the same instant: exactly one executes (`ReplayGuardTest.concurrentDuplicate`, Task 1.2).
3. The normal listener is saturated: a priority command still completes inside 250 ms (`PriorityIsolationTest`, Task 3.3).
4. The crypto provider returns garbage, an oversized reply, or nothing: the payment fails cleanly and fiat payments are unaffected (`CryptoFailureTest`, Task 3.1).
5. The monitor is down or receives forged datagrams: services keep running and forged metrics are dropped (`CollectorAuthTest`, Task 4.1).

## File map

```
build.sh  run.sh  test.sh  package.sh  README.md  .gitignore
config/{hardened,baseline}.properties
src/tr/smartcity/
  common/     Json, JsonException, Config, Crypto, KeyRegistry, TlsContexts,
              Envelope, Receipt, CapabilityToken, LineServer, LineClient, PeerInfo
  gateway/    SecurityGateway, Reason, RejectedException, ReplayGuard,
              SecureCommandProcessor, PaymentCommandProcessor, EmergencyCommandProcessor
  city/       CityController, ActuationCommand, UnlockChargerCommand, OpenTransitGateCommand,
              ThrottleMeterCommand, ToggleStreetlightCommand, EmergencyOverrideCommand,
              CommandFactory, OutcomeStore, TelemetrySource, CityMain
  audit/      AuditLog, Checkpoint, WitnessClient, WitnessStore, AuditVerifier
  banking/    BankingMain, Db, AuthService, PaymentService, Reconciler, DelinquencyJob,
              CityLink, TokenBucket, RateLimiter, ApiHandlers
  crypto/     CryptoPaymentProvider, ThirdPartyCryptoApi, SimulatedCryptoApi,
              CryptoGatewayAdapter, Sanitizer, CryptoMain, CryptoClient
  emergency/  EmergencyMain, OfficerAuth, OverrideService
  monitoring/ SecurityEvent, SecurityEventObserver, SecurityEventBus, MetricsObserver,
              AuditObserver, AlertObserver, Histogram, MetricEmitter, MetricCollector, MonitorMain
  gui/        Dashboard, ChartPanel, AlertTableModel
  legacy/     LegacyFileWatcher, FileEventObserver, EmailObserver, SmtpClient, LegacyMain
  tools/      Provision, AttackClient, LoadClient, AvailabilityProbe, SigBenchmark
tests/tr/smartcity/testkit/{T,Suite,TestMain}.java   tests/tr/smartcity/**/*Test.java
network/  netns-up.sh netns-down.sh nftables-hardened.nft nftables-baseline.nft tc-qos.sh
          sandbox-run.sh capture.sh locustfile.py kali-runbook.md packet-tracer-spec.md
diagrams/ class.drawio usecase.drawio deployment.drawio sequence-payment.drawio gui-mockup.drawio
docs/report/  (one markdown file per report section, merged into the IEEE paper in phase 7)
evidence/phaseN/
```

---

## Phase 0: Scaffold, shared code, provisioning, initial UML

Depends on: nothing. Done when: `./build.sh && ./test.sh` is green from a clean clone, `Provision` produces a working key set, and the three initial diagrams exist.

### Task 0.1: Build, test harness, repository

**Files:** `build.sh`, `test.sh`, `.gitignore`, `README.md`, `tests/tr/smartcity/testkit/{T,Suite,TestMain}.java`, `tests/tr/smartcity/testkit/SelfTest.java`

**Interfaces (produces):**
- `interface Suite { void run(T t) throws Exception; }`
- `T`: `void test(String name, ThrowingRunnable body)`, `static void eq(Object expected, Object actual)`, `static void check(boolean cond, String msg)`, `static <X extends Throwable> X throwsEx(Class<X> type, ThrowingRunnable body)`.
- `TestMain.main(String[] filter)`: finds every class named `*Test` under `out/test`, runs it, prints `PASS`/`FAIL` per test, exits 1 on any failure.
- `./build.sh` compiles `src` to `out/main` and `tests` to `out/test`; downloads H2 2.3.232 from Maven Central to `lib/` and aborts if its SHA-256 differs from the value pinned in the script (pin it from the first verified download, cross-checked against the `.sha256` published beside the jar). `./test.sh [NameFilter]`.

- [ ] `git init`; write `.gitignore` (`out/ lib/ run/ tools/ *.pcap evidence/**/raw/`).
- [ ] Write `SelfTest` asserting `eq`, `check` and `throwsEx` behave, including that a failing `eq` is reported as FAIL (run a nested `T`).
- [ ] Write harness and scripts; `./build.sh && ./test.sh` prints all PASS.
- [ ] Commit.

### Task 0.2: Strict JSON codec and config

**Files:** `common/Json.java`, `common/JsonException.java`, `common/Config.java`, `tests/.../common/JsonTest.java`, `ConfigTest.java`

**Interfaces (produces):**
- `static Object Json.parse(String text)` returning `Map<String,Object>` (insertion-ordered), `List<Object>`, `String`, `Long`, `Double`, `Boolean` or `null`; throws `JsonException`.
- `static String Json.write(Object value)`; `static byte[] Json.canonical(Map<String,Object> map)` (keys sorted recursively, no whitespace, UTF-8).
- `Config.load(Path)`, `String get(String key)` (throws if missing), `int getInt`, `boolean getBool`, `String get(String key, String dflt)`.

Tests (`JsonTest`): round trip of nested object; rejects input over 4096 bytes; rejects depth 9; rejects duplicate keys, trailing text, unescaped control characters, lone surrogates, numbers with leading zeros, `NaN`; `canonical` of `{"b":1,"a":2}` equals bytes of `{"a":2,"b":1}`; 10 000 random byte strings never throw anything but `JsonException`.

- [ ] Tests first, watch them fail, implement a recursive-descent parser, green, commit.

### Task 0.3: Crypto helpers, envelope, receipt, capability token

**Files:** `common/Crypto.java`, `KeyRegistry.java`, `Envelope.java`, `Receipt.java`, `CapabilityToken.java`, tests `CryptoTest`, `EnvelopeTest`, `CapabilityTokenTest`

**Interfaces (produces):**
- `Crypto`: `KeyPair newEd25519()`, `byte[] sign(PrivateKey, byte[])`, `boolean verify(PublicKey, byte[] data, byte[] sig)`, `byte[] sha256(byte[])`, `byte[] hmacSha256(byte[] key, byte[] data)`, `String b64(byte[])`, `byte[] unb64(String)`, `String newNonce()` (16 random bytes, base64), `boolean constantTimeEquals(byte[], byte[])`, `PrivateKey loadPrivate(Path)`, `PublicKey loadPublic(Path)`.
- `KeyRegistry.load(Path dir)` reads `<keyId>.pub`; `PublicKey get(String keyId)` (null if unknown).
- `record Envelope(int v, String type, String target, Map<String,Object> params, String issuer, String keyId, String cap, String nonce, long seq, long ts, String sig)` with `static Envelope create(type, target, params, issuer, keyId, cap, seq, ts, PrivateKey)`, `byte[] canonicalBytes()` (all fields except `sig`), `String cmdId()` (hex SHA-256 of canonical bytes), `String toJson()`, `static Envelope fromJson(String)` (throws `JsonException` on missing, extra or wrongly typed fields; `type` must match `[A-Z_]{3,32}`, `target` `[a-z0-9-]{1,40}`).
- `record Receipt(String cmdId, String paymentId, String cmdHash, String status, String reason, long auditIdx, long ts, String sig)` with `create(..., PrivateKey)`, `boolean verify(PublicKey)`, `toJson`, `fromJson`.
- `record CapabilityToken(String id, String subject, String role, List<String> scopes, long exp, String sig)` with `issue(..., PrivateKey authority)`, `boolean verify(PublicKey authority)`, `boolean permits(String type, String target)` (scope `TYPE:pattern`, `*` only as a trailing wildcard), `encode()`, `decode(String)`.

Tests: signature verifies and fails after flipping any single field; `permits("UNLOCK_CHARGER","charger-07")` true for scope `UNLOCK_CHARGER:charger-*`, false for `gate-01` and for type `EMERGENCY_OVERRIDE`; `fromJson` rejects target `charger-07; rm -rf /` and `' OR 1=1--`.

- [ ] Tests, implement, green, commit.

### Task 0.4: TLS line transport

**Files:** `common/TlsContexts.java`, `PeerInfo.java`, `LineServer.java`, `LineClient.java`, test `LineTransportTest`

**Interfaces (produces):**
- `TlsContexts.server(Path p12, char[] pw, Path trustP12, char[] trustPw)` and `.client(...)` returning `SSLContext` restricted to TLS 1.3.
- `record PeerInfo(InetAddress address, String certCn)`.
- `interface LineHandler { String handle(String line, PeerInfo peer); }`
- `LineServer(String name, SSLContext ctx, InetSocketAddress bind, boolean needClientAuth, Set<String> allowedCns, int workers, int queueCapacity, String busyReply, LineHandler h)`; `start()`, `stop()`, `int queued()`. One acceptor thread, a fixed pool, an `ArrayBlockingQueue`; when the queue is full the connection gets `busyReply` and is closed. Lines over 4096 bytes close the connection. Read timeout 5 s.
- `LineClient(SSLContext ctx, InetSocketAddress local, InetSocketAddress remote, int timeoutMs)`; `String request(String line) throws IOException` (thread-safe, keeps the connection alive, reconnects once on failure); `close()`.

Tests (self-signed material generated in the test with `keytool`): echo round trip; client without certificate refused when `needClientAuth`; certificate with CN outside `allowedCns` refused; 5000-byte line closes the connection; with 1 worker blocked and capacity 2, the 4th concurrent connection receives `busyReply`.

- [ ] Tests, implement, green, commit.

### Task 0.5: Provisioning tool

**Files:** `tools/Provision.java`, `run.sh`, `config/hardened.properties`, `config/baseline.properties`, test `ProvisionTest`

**Produces:** `java tr.smartcity.tools.Provision <runDir>` creates `run/ca/`, and per service `run/<svc>/` (mode 0700) containing `tls.p12`, `trust.p12`, `<keyId>.key`, `cap.token`, `metrics.key`; `run/pub/` with every `<keyId>.pub` and `authority.pub`. Key ids and scopes: `banking-payments` (`UNLOCK_CHARGER:charger-*`, `OPEN_TRANSIT_GATE:gate-*`), `banking-delinquency` (`THROTTLE_METER:meter-*`), `emergency` (`EMERGENCY_OVERRIDE:corridor-*`, `TOGGLE_STREETLIGHT:light-*`), `monitor` (`GET_TELEMETRY:grid-*`), `city-receipt`, `city-audit`, `witness`. `crypto` gets TLS material and `metrics.key` only. A client certificate `officer-01` is written to `run/officer/` for the Safety LAN client. Token lifetime 30 days. `run.sh <service> [profile]` starts one service; `run.sh all` starts all five in dev.

Tests: all listed files exist with mode 0600/0700; `run/crypto/` contains no `.key` and no `cap.token`; every token verifies against `authority.pub`; the banking token does not permit `EMERGENCY_OVERRIDE` or `THROTTLE_METER`.

- [ ] Tests, implement, green, commit.

### Task 0.6: Initial UML and report skeleton

**Files:** `diagrams/class.drawio`, `usecase.drawio`, `deployment.drawio`, `docs/report/00-outline.md`, `docs/report/01-threat-model.md`

- [ ] Class diagram from the file map with the five patterns boxed and labelled; use-case diagram (actors: Resident, Merchant, Safety Officer, DigiBank, CryptoGateway, CityController, Attacker); deployment diagram of the five zones and the flow table.
- [ ] Write the 1 to 2 paragraph STRIDE/CIA threat profile covering the seven Payer attack vectors per trust boundary.
- [ ] Commit. Diagrams are revised at the end of every later phase that changes a class.

**Phase 0 evidence:** `evidence/phase0/build-and-test.txt` (script output), exported PNGs of the three diagrams.

---

## Phase 1: `city` (CityController, SecurityGateway, commands, replay, audit)

Depends on: Phase 0. Done when: a signed command sent with `LineClient` is executed, receipted and audited; every rejection reason has a passing test; `AuditVerifier` detects tampering.

### Task 1.1: CityController and commands (Singleton, Command)

**Files:** `city/CityController.java`, `ActuationCommand.java`, five command classes, `CommandFactory.java`, `TelemetrySource.java`, tests `CityControllerTest`, `CommandFactoryTest`

**Interfaces (produces):**
- `CityController.getInstance()`; `String unlockCharger(String id)`, `openGate(String id)`, `throttleMeter(String id, int percent)`, `setStreetlight(String id, boolean on)`, `emergencyOverride(String corridor)`; each returns a short state description and throws `IllegalArgumentException` for an unknown device. `Map<String,Object> telemetry(String segment)`. Devices seeded: `charger-01..20`, `gate-01..10`, `meter-001..100`, `light-01..50`, `corridor-a..d`, `grid-north|south`. One lock per device.
- `interface ActuationCommand { String type(); String target(); String execute(CityController c); }`
- `CommandFactory.from(Envelope)` returns the matching command or throws `RejectedException(Reason.BAD_INPUT)` (unknown type; `percent` outside 0..100; missing parameter).

Tests: `getInstance()` identical across 16 threads; each command changes exactly its device; 1000 concurrent unlocks on 20 chargers leave consistent state; unknown type and bad `percent` rejected.

### Task 1.2: ReplayGuard

**Files:** `gateway/ReplayGuard.java`, `Reason.java`, `RejectedException.java`, test `ReplayGuardTest`

**Interfaces (produces):**
- `enum Reason { BAD_SESSION, BAD_TOKEN, OUT_OF_SCOPE, BAD_SIGNATURE, STALE_TIMESTAMP, REPLAY_NONCE, REPLAY_SEQUENCE, BAD_INPUT, BUSY, INTERNAL }`
- `ReplayGuard(Path stateFile, long windowMs, int seqWindow, long startTimeMs)`; `void accept(String issuer, String nonce, long seq, long ts, long nowMs) throws RejectedException`; `void flush()`. Under one per-issuer lock: reject `ts < startTimeMs` or `|now - ts| > windowMs` (`STALE_TIMESTAMP`); reject a nonce already present (`REPLAY_NONCE`); reject `seq` already seen or more than `seqWindow` below the highest (`REPLAY_SEQUENCE`); then record all three. Nonces expire after `2 * windowMs`. High-water marks are written to `stateFile` once a second and on `flush()`.

Tests: `concurrentDuplicate` (64 threads submit the same triple; exactly 1 accepted); out-of-order within 1024 accepted once each; `seq` 1025 below the highest rejected; timestamps 5001 ms old and 5001 ms ahead rejected, 4999 accepted; nonce reusable after expiry only with a fresh `seq` and `ts`; `restart` (new guard on the same file with a later `startTimeMs` rejects a command timestamped before it); a rejected call leaves state unchanged.

### Task 1.3: AuditLog and verifier

**Files:** `audit/AuditLog.java`, `Checkpoint.java`, `AuditVerifier.java`, test `AuditLogTest`

**Interfaces (produces):**
- `AuditLog(Path file, PrivateKey auditKey, int checkpointEvery, long checkpointMs, Consumer<Checkpoint> sink)`; `long append(String record, boolean priority)` blocks until the record is on disk and returns its index; `close()`. Record line: `idx|ts|prevHashHex|recordJson|hashHex`, hash = SHA-256 of the first four fields. One writer thread, two queues, priority drained first, group commit with one `force()` per batch (batch window 5 ms). On open it re-verifies the existing chain and continues it.
- `record Checkpoint(long idx, String headHash, long ts, String sig)` with `verify(PublicKey)`.
- `AuditVerifier.verify(Path log, Path witnessDir, PublicKey auditKey)` returns a `Result(boolean ok, long firstBadIdx, String detail)`; `main` exits 0 or 1.

Tests: chain verifies after 1000 appends; editing one byte, deleting a line, reordering two lines, or truncating below a witnessed checkpoint each make `ok` false with the right index; rewriting the whole file with recomputed hashes is caught by the witness checkpoint mismatch; with 10 000 normal records queued, a priority append returns in under 50 ms.

### Task 1.4: SecurityGateway and the template processor (Singleton, Template Method)

**Files:** `gateway/SecurityGateway.java`, `SecureCommandProcessor.java`, `PaymentCommandProcessor.java`, `EmergencyCommandProcessor.java`, `city/OutcomeStore.java`, tests `SecurityGatewayTest`, `ProcessorTest`

**Interfaces (produces):**
- `SecurityGateway.getInstance()`; `void init(KeyRegistry keys, PublicKey authority)`; `CapabilityToken checkToken(Envelope e, PeerInfo peer)` (token signature, expiry, `subject == e.keyId()`, `permits`); `void checkSignature(Envelope e)`.
- `OutcomeStore(Path file)`: `Optional<Receipt> find(String paymentId)`, `void put(String paymentId, Receipt r)` (durable before return), reloads on start.
- `abstract class SecureCommandProcessor`: `public final Receipt process(String line, PeerInfo peer)` runs, in order, `verifyTransportSession(peer)`, parse, `checkRBAC(envelope, peer)`, `validateNonceAndSignature(envelope)` (signature first, then `ReplayGuard.accept`), `executeAndAudit(envelope)`; any `RejectedException` becomes a signed `REJECTED` receipt, an audit record and a `SecurityEvent`. Subclasses: `PaymentCommandProcessor` (peer CN must be `banking`; types `UNLOCK_CHARGER`, `OPEN_TRANSIT_GATE`, `THROTTLE_METER`; consults `OutcomeStore` so a repeated `paymentId` returns the stored receipt without actuating; also answers `QUERY_OUTCOME`), `EmergencyCommandProcessor` (peer CN `emergency` or `monitor`; types `EMERGENCY_OVERRIDE`, `TOGGLE_STREETLIGHT`, `GET_TELEMETRY`; audits with `priority = true`).

Tests (one per `Reason`): wrong peer CN; token signed by another key; token for another subject; expired token; banking token used for `EMERGENCY_OVERRIDE` (`OUT_OF_SCOPE`); payments key used for `THROTTLE_METER` (`OUT_OF_SCOPE`); flipped signature byte; replayed line; stale timestamp. Plus: a forged-signature command does not consume its nonce (the genuine one is then accepted); same `paymentId` twice actuates once and returns identical receipts; `process` is `final` (reflection check); receipt carries `cmdId`, `paymentId`, `cmdHash`, and verifies under `city-receipt`.

### Task 1.5: CityMain and first end-to-end run

**Files:** `city/CityMain.java`, test `CityEndToEndTest`

- [ ] `CityMain` wires two `LineServer`s (9443 normal: `workers=8, queue=64`; 9444 priority: `workers=4, queue=32`; values from config), each with its own processor instance and pool, and the `AuditLog`.
- [ ] `CityEndToEndTest` starts `CityMain` in-process on loopback with provisioned material, sends one valid and one forged command through `LineClient`, checks receipts and that `AuditVerifier` passes.
- [ ] Update class and sequence diagrams; write `docs/report/02-patterns.md` (Singleton, Command, Template Method sections) and pseudocode for the verification pipeline.

**Phase 1 acceptance:** criteria 4, 5, 6, 9 pass as automated tests in dev. **Evidence:** `evidence/phase1/test-output.txt`, a sample audit log with a verifier run before and after a manual one-byte edit.

---

## Phase 2: `banking` (public API, payments, consistency)

Depends on: Phase 1. Done when: a resident can log in and pay over HTTPS and a charger unlocks; lost responses reconcile correctly; injection attempts fail.

### Task 2.1: Database and authentication

**Files:** `banking/Db.java`, `AuthService.java`, tests `DbTest`, `AuthServiceTest`

**Interfaces (produces):**
- `Db(String jdbcUrl)`; `void migrate()` creating `users(id, username UNIQUE, pw_hash, salt, role, merchant_targets)`, `accounts(user_id, balance_minor, reserved_minor)`, `payments(id, user_id, service, target, amount_minor, method, state, cmd_id, receipt_json, created_ts, updated_ts)`, `sessions(token_hash, user_id, expires_ts)`; `Connection get()`. Every statement in `banking` is a `PreparedStatement`; a test greps the package source for `createStatement(` and string-concatenated SQL and fails on any hit.
- `AuthService`: `String login(String user, String password)` (PBKDF2-HMAC-SHA256, 210 000 iterations, 16-byte salt; returns a 32-byte random token, stores only its SHA-256; same error and similar timing for unknown user and wrong password; 5 failures lock the account for 60 s), `Session require(String bearer)` (throws `AuthException`), `record Session(long userId, String role)`. `seed()` creates residents `res001..res200`, merchants `mer01..05`, each with a random password written to `run/banking/seed-users.txt`.

Tests: login with `' OR '1'='1` as user and as password fails and the users table is unchanged; expired session rejected; token not recoverable from the table; lockout after 5 failures.

### Task 2.2: Rate limiter and HTTPS API shell

**Files:** `banking/TokenBucket.java`, `RateLimiter.java`, `ApiHandlers.java`, `BankingMain.java`, tests `TokenBucketTest`, `ApiTest`

**Interfaces (produces):**
- `TokenBucket(double ratePerSec, double burst)`, `boolean tryTake(long nowNanos)`.
- `RateLimiter(double perIpRate, double perIpBurst, double globalRate, int maxTracked)`; `boolean allow(InetAddress ip)`; evicts idle buckets; when `maxTracked` is reached unknown addresses share one bucket.
- `BankingMain` starts `HttpsServer` on 8443 with an executor of `workers` threads over a bounded queue (`queue`); full queue answers `503`. Request body cap 4096 bytes, header timeout 5 s. Endpoints as in spec section 6. Errors are JSON `{error}` with no stack trace or SQL text. Requests with an `Origin` header not in `config allowedOrigins` get `403`. Defaults (tuned in Phase 5): per-IP 20 req/s burst 40, global 400 req/s, workers 16, queue 128.

Tests: bucket refills at the configured rate; 41st immediate request from one IP gets `429` while another IP is served; body of 5000 bytes gets `413`; missing or malformed bearer gets `401`; foreign `Origin` gets `403`; resident A cannot read resident B's history; merchant sees only its targets.

### Task 2.3: Payment service, city link, reconciliation

**Files:** `banking/PaymentService.java`, `CityLink.java`, `Reconciler.java`, `DelinquencyJob.java`, tests `PaymentServiceTest`, `ReconcileTest`

**Interfaces (produces):**
- `CityLink(LineClient client, PrivateKey key, String keyId, String capToken, Path seqFile)`; `Receipt send(String type, String target, Map<String,Object> params) throws IOException` (allocates `seq` from a persisted counter reserved in blocks of 1000, verifies the receipt signature and that `cmdId` matches); `Optional<Receipt> queryOutcome(String paymentId)`. Two instances exist: one for `banking-payments`, one for `banking-delinquency`.
- `PaymentService.pay(Session s, String service, String target, long amountMinor, String method)` returns `PaymentResult(String paymentId, String state, Receipt receipt)`. States `RESERVED`, `SENT`, `COMMITTED`, `RELEASED`, `PENDING_RECONCILE`. Reserve and state change are one SQL transaction with `SELECT ... FOR UPDATE` on the account; insufficient funds returns `402` with nothing reserved. Service to command: `EV_CHARGE` -> `UNLOCK_CHARGER`, `TRANSIT_PASS` -> `OPEN_TRANSIT_GATE`, `UTILITY` -> no actuation (settles a utility balance).
- `Reconciler` runs every 2 s over `PENDING_RECONCILE` and stale `SENT` rows and applies the rule in spec section 13.
- `DelinquencyJob` runs on a schedule, selects accounts with overdue utility balance, and sends `THROTTLE_METER` through the delinquency link only.

Tests (`ReconcileTest`, against an in-process city with a fault-injecting `LineClient`): response dropped after execution -> state `PENDING_RECONCILE`, funds still reserved, then `COMMITTED` after reconcile, charger unlocked exactly once; request dropped before delivery -> reconcile sees `UNKNOWN_PAYMENT`, resends, ends `COMMITTED`, unlocked once; city rejects -> `RELEASED`, balance restored; city down for 10 s -> stays `PENDING_RECONCILE`, never released; banking restarted mid-payment -> reconciler finishes it; 50 concurrent payments on one account never overdraw; a tampered receipt is refused.

- [ ] Update diagrams (payment sequence diagram is new); write `docs/report/03-transaction-consistency.md`.

**Phase 2 acceptance:** criterion 7; first measured end-to-end latency (dev, no load) recorded. **Evidence:** `evidence/phase2/` test output, `curl` transcript of login and pay, the matching audit lines.

---

## Phase 3: `crypto`, `emergency`, telemetry, priority isolation

Depends on: Phase 2. Done when: crypto payments work through the sandbox, an officer can trigger an override, telemetry is readable, and saturation of the normal path does not delay the priority path.

### Task 3.1: Crypto sandbox and adapter (Adapter)

**Files:** all of `crypto/`, tests `SanitizerTest`, `CryptoAdapterTest`, `CryptoFailureTest`

**Interfaces (produces):**
- `interface CryptoPaymentProvider { Quote quote(String asset, long fiatMinor); Settlement settle(String quoteId, String txRef); }` with records `Quote(String quoteId, String asset, long assetUnits, long expiresTs)`, `Settlement(String quoteId, boolean confirmed)`.
- `interface ThirdPartyCryptoApi { String call(String method, String rawArgs); }` (the foreign, untrusted shape) and `SimulatedCryptoApi` with assets `BTC`, `ETH`, `USDT` and a fault mode (`garbage`, `oversize`, `hang`, `ok`) settable for tests.
- `CryptoGatewayAdapter implements CryptoPaymentProvider` over `ThirdPartyCryptoApi`, validating every field through `Sanitizer` (`asset` in the allow-list, `txRef` `[A-Za-z0-9]{8,64}`, numeric ranges).
- `CryptoMain`: `LineServer` on 9100, server-auth TLS, allowed CN `banking`, 2 workers, queue 8. `CryptoClient` (in `banking`'s process, lives in the `crypto` package): 100 ms timeout, circuit breaker opening after 5 consecutive failures for 10 s, re-validates replies with `Sanitizer`.

Tests (`CryptoFailureTest`): each fault mode makes a crypto payment fail with `502` and nothing reserved, while a fiat payment issued at the same moment succeeds; breaker opens and half-opens; the `crypto` package source contains no reference to `tr.smartcity.city`, `gateway` or `Crypto.sign` (source scan); a `CryptoMain` process started from `run/crypto/` cannot complete a TLS handshake with 9443 or 9444 (no client certificate the city accepts).

### Task 3.2: Emergency service

**Files:** all of `emergency/`, test `EmergencyTest`

**Produces:** `EmergencyMain`: `LineServer` on 9543 (mutual TLS, allowed CN `officer-01`), `OfficerAuth` (same PBKDF2 scheme, role `SAFETY_OFFICER`), `OverrideService.override(String corridor)` and `.streetlight(String id, boolean on)` signing with the `emergency` key and sending to 9444 over its own `LineClient`. Requests: `{op:"LOGIN"|"OVERRIDE"|"STREETLIGHT", ...}`.

Tests: officer override changes `corridor-a` and is audited with `priority`; a resident session token is refused; the emergency key cannot issue `UNLOCK_CHARGER`; `GET_TELEMETRY` with the monitor identity returns readings signed by `city-receipt`.

### Task 3.3: Priority isolation inside `city`

**Files:** modify `city/CityMain.java`, `audit/AuditLog.java` if needed; test `PriorityIsolationTest`

- [ ] `PriorityIsolationTest`: 64 client threads hammer 9443 with valid commands for 10 s (queue saturated, `BUSY` replies observed) while one thread sends `EMERGENCY_OVERRIDE` and one sends `GET_TELEMETRY` at 10 Hz on 9444; assert all 200 priority requests succeed with p99 under 250 ms.
- [ ] Fix whatever the test exposes (shared pools, locks held across I/O, audit queue ordering).
- [ ] Update deployment and class diagrams; write `docs/report/04-isolation.md` (application-level part).

**Phase 3 acceptance:** criteria 2, 3, 8 pass at application level in dev (network-level proof is Phase 6). **Evidence:** `evidence/phase3/` test output with the latency numbers printed by `PriorityIsolationTest`.

---

## Phase 4: `monitor` (collector, witness, dashboard)

Depends on: Phase 3. Done when: the dashboard shows live figures from all five processes, alerts appear within 1 s of an attack, and checkpoints are stored by the witness.

### Task 4.1: Event bus, metrics and authenticated collector (Observer)

**Files:** all of `monitoring/`, tests `EventBusTest`, `HistogramTest`, `CollectorAuthTest`

**Interfaces (produces):**
- `record SecurityEvent(String proc, String kind, Reason reason, String detail, long ts)`; `interface SecurityEventObserver { void onEvent(SecurityEvent e); }`; `SecurityEventBus.getDefault()`, `subscribe`, `unsubscribe`, `publish` (observers called on a dispatcher thread; a throwing observer does not affect others).
- Observers: `MetricsObserver` (counts per reason), `AuditObserver` (appends to `AuditLog` where one exists), `AlertObserver` (forwards through `MetricEmitter.alert`).
- `Histogram` (fixed log-scale buckets, 1 us to 10 s): `record(long micros)`, `long percentile(double p)`, `snapshotAndReset()`.
- `MetricEmitter(String proc, byte[] key, InetSocketAddress monitor)`: `count(String name)`, `timing(String name, long micros)`, `alert(String name, String detail)`; never blocks, never throws; aggregates and sends once a second plus alerts immediately.
- `MetricCollector(InetSocketAddress bind, Map<String,byte[]> keys, Map<String,InetAddress> sources)`; `Snapshot current()`; drops datagrams over 1024 bytes, with a bad MAC, a wrong source address for the claimed `proc`, a non-increasing `ctr`, or beyond 50 datagrams/s per source; `proc=crypto` may only report names starting `crypto.` and is flagged untrusted.

Tests (`CollectorAuthTest`): valid datagram counted; forged MAC, replayed counter, crypto claiming to be `city`, crypto sending `city.alert`, and a 2000-byte datagram are all dropped and counted as `monitor.rejected`; with the monitor port closed, 100 000 `count()` calls return in under 1 s.

- [ ] Wire emitters into the four services: `banking` (`pay.latency`, `pay.ok`, `pay.err`, `ratelimit.drop`, `queue.depth`), `city` (`cmd.latency`, `cmd.ok`, one counter per `Reason`), `emergency`, `crypto`.

### Task 4.2: Audit witness

**Files:** `audit/WitnessClient.java`, `WitnessStore.java`, modify `monitoring/MonitorMain.java`, test `WitnessTest`

**Produces:** `WitnessStore(Path dir, PublicKey cityAudit, PrivateKey witnessKey)`: `LineServer` handler on 9701 (allowed CN `city`) that verifies each checkpoint signature, refuses an index lower than the last stored or a different hash for a stored index, appends it with a witness countersignature. `WitnessClient` is the `Consumer<Checkpoint>` given to `AuditLog`; it queues up to 1000 checkpoints while the witness is down and never blocks command processing.

Tests: checkpoints stored in order; a conflicting checkpoint for the same index is refused and raises an alert; city keeps processing with the witness down and catches up afterwards.

### Task 4.3: Swing dashboard and availability probe

**Files:** all of `gui/`, `tools/AvailabilityProbe.java`, test `AvailabilityProbeTest`

**Produces:**
- `AvailabilityProbe(String name, Callable<Boolean> call, int hz, int deadlineMs)`; `start()`, `Result stop()` with `attempts`, `ok`, `late`, `failed`, `availability()`. Probes fire on a fixed schedule from a dedicated timer; a slot that could not be sent counts as failed. `main` probes Emergency Override and telemetry and prints a line per second plus a summary; `--csv` writes per-probe rows.
- `Dashboard` (started by `MonitorMain` unless `--headless`): top row of tiles (p50/p95/p99 payment latency with the 250 ms line, offered and successful throughput, error rate, legitimate-rejection rate, Emergency and Telemetry availability with the 99.5% line); two rolling 120 s charts (latency, throughput); zone status panel for the five processes; intrusion alert table (time, process, reason, detail, trusted flag); audit panel (last index, last witnessed checkpoint, verifier status). Headless mode writes the same figures to `run/monitor/metrics.csv` once a second.

Tests: probe against a callable that sleeps 300 ms every 10th call reports 90% and counts those as `late`; a blocked scheduler slot counts as failed. Dashboard is checked by running it and taking the screenshot for the evidence folder.

- [ ] `diagrams/gui-mockup.drawio` matching the real layout; `docs/report/05-monitoring.md`.

**Phase 4 acceptance:** criterion 10. **Evidence:** dashboard screenshots idle, under load, and during an attack burst; witness directory listing.

---

## Phase 5: Automated tests and benchmarks

Depends on: Phase 4. Done when: one command reproduces every dev-profile number in the report.

### Task 5.1: AttackClient

**Files:** `tools/AttackClient.java`, test `AttackClientTest`

**Produces:** `AttackClient <case|all>` printing one line per case, `BLOCKED` or `NOT BLOCKED`, exit 1 on any `NOT BLOCKED`. Cases: `forged-signature`, `replay`, `stale-timestamp`, `future-timestamp`, `sequence-rewind`, `out-of-scope`, `stolen-token-other-key`, `resident-as-officer`, `resident-reads-other`, `sqli-login`, `sqli-target`, `command-injection-target`, `oversize-body`, `xsrf-origin`, `crypto-to-city`, `crypto-forged-metrics`, `audit-tamper`, `double-spend-retry`. Each case records the server's reply and the audit index that logged the rejection.

### Task 5.2: LoadClient and baseline profile

**Files:** `tools/LoadClient.java`, complete `config/baseline.properties`, `tools/RunExperiment.java` (orchestrates start, warm-up, run, collect), test `LoadClientTest`

**Produces:** `LoadClient --rate 200 --users 50 --seconds 120 --warmup 20 --mix ev=70,transit=15,utility=10,crypto=5 --seed 1 --out file.csv`: open-loop arrivals (requests are scheduled by the clock, so a slow server does not lower the offered rate), per-request rows, and a summary of p50/p95/p99 per flow, offered rate, successful throughput, error rate, `429`/`503` share for legitimate users. `--flood N` adds N unauthenticated attacker connections issuing requests as fast as possible. `RunExperiment <profile> <scenario> --repeats 3` writes `evidence/phase5/<profile>-<scenario>-<n>.csv` and a `summary.md` table with per-run values and medians.

Scenarios: `normal`, `http-flood`. Tune limiter rate and burst, pool and queue sizes here; record each setting tried with its legitimate-rejection rate, because that table is trade-off 2.

### Task 5.3: Signature benchmark

**Files:** `tools/SigBenchmark.java`

**Produces:** sign and verify cost (mean, p95, operations/s) for HMAC-SHA256, Ed25519, ECDSA P-256 and RSA-2048 over a 300-byte envelope, 20 000 iterations after 5 000 warm-up, 5 repeats, written to `evidence/phase5/sig-benchmark.csv`, plus the share of the 250 ms budget each consumes per command (one sign and one verify at each end). This is trade-off 1.

- [ ] `docs/report/06-tradeoffs.md` with both analyses and their numbers; `docs/report/07-results-dev.md`.

**Phase 5 acceptance:** `AttackClient all` reports every case `BLOCKED`; criteria 1, 2, 3 measured in dev for both profiles, three runs each (stated as dev-profile figures, not the final claim). **Evidence:** the CSVs and `summary.md`.

---

## Phase 6: Network isolation and external verification

Depends on: Phase 5. Needs root on the host and a Kali VM attached to the WAN bridge. Done when: criteria 1, 2, 3 and 8 are met with netns-profile numbers and captures.

### Task 6.1: Namespaces, ACLs, QoS, OS sandboxing

**Files:** `network/netns-up.sh`, `netns-down.sh`, `nftables-hardened.nft`, `nftables-baseline.nft`, `tc-qos.sh`, `sandbox-run.sh`, `network/verify-isolation.sh`

**Produces:**
- Namespaces `sc-dmz`, `sc-sandbox`, `sc-ot`, `sc-safety`, `sc-mgmt` and `sc-router`; subnets `10.50.10.0/24`, `.30`, `.40`, `.20`, `.50`; a host bridge `sc-wan` (`10.50.0.0/24`) that the Kali VM joins. Services read their bind and peer addresses from the profile file, so no code changes.
- `nftables-hardened.nft`: default drop in `forward`; one accept rule per row of the spec flow table; on WAN to 8443, SYN rate limit and per-source connection limit; SYN cookies on. `nftables-baseline.nft`: same flow table (isolation stays) without the limits.
- `tc-qos.sh`: `prio` qdisc on router interfaces; ports 9444 and 9543 in band 0, 9443 in band 1, the rest in band 2.
- `sandbox-run.sh <service>`: creates user `sc-<service>` if missing, then `systemd-run` with `User=`, `NetworkNamespacePath=`, `CapabilityBoundingSet=` (empty), `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ReadWritePaths=run/<service>`, `InaccessiblePaths=` every other `run/*`, `MemoryMax=`, `CPUQuota=`, `AllowedCPUs=` (city and emergency on cores 0-3, banking 4-7, crypto 8, monitor 9; Kali VM pinned to 10-11). Crypto: `MemoryMax=256M`, `CPUQuota=50%`.
- `verify-isolation.sh` (run as root, prints PASS/FAIL): from `sc-sandbox`, TCP connect to city 9443 and 9444 and emergency 9543 times out; from WAN, only 8443 answers; as `sc-crypto`, reading `run/banking/*.key` gives permission denied; `chattr +a` on the audit log refuses truncation by `sc-city`.

Every script is idempotent and `netns-down.sh` removes everything it created. I write and review these; the student runs them (they need `sudo`).

### Task 6.2: Kali runbook, captures, Locust

**Files:** `network/kali-runbook.md`, `capture.sh`, `locustfile.py`

**Produces:** a numbered runbook, each step giving the command, what to capture, the expected observation and the screenshot to take: `nmap -sS -sV -p-` against the WAN address (only 8443 open); `hping3 -S --flood -p 8443`; Locust HTTP flood; both together; Burp or `curl` replays of the `AttackClient` cases from outside; `AvailabilityProbe` and `LoadClient` (legitimate traffic) running throughout from the host. `capture.sh <name>` runs `tcpdump` on the router's WAN and OT interfaces into `evidence/phase6/raw/<name>-{wan,ot}.pcap`. Because payloads are TLS, each exploit step lists the three artefacts that together prove the block: the capture (connection and reset or alert), the server log line, the audit record. Each condition is run three times in baseline and hardened.

### Task 6.3: Packet Tracer specification and static analysis

**Files:** `network/packet-tracer-spec.md`, `tools/spotbugs.sh`, `docs/report/08-static-analysis.md`

- [ ] Packet Tracer spec: device list (edge router, ASA or zone-based firewall, L3 switch, five VLANs 10/20/30/40/50 matching the subnets, wireless AP for residents, WAN cloud, Kali PC, servers), port assignments, VLAN and trunk configuration, the extended ACLs equivalent to the nftables rules, QoS class and policy maps prioritising 9444 and 9543, and the simulation-mode checks to screenshot (permitted and denied flows). Written as IOS commands the student pastes in.
- [ ] `spotbugs.sh` downloads SpotBugs and the FindSecBugs plugin to `tools/` (checksums pinned), runs them over `out/main`, writes `evidence/phase6/spotbugs-before.html`.
- [ ] Triage every finding; fix real ones with a regression test; rerun to `spotbugs-after.html`; document at least one finding with the before and after code.
- [ ] `docs/report/09-network-verification.md` with tables left for the student's measured numbers and the cloud deployment steps (single VM, only 8443 exposed, no flooding).

**Phase 6 acceptance:** criteria 1, 2, 3, 8, 12 with netns numbers. **Evidence (student-collected):** pcaps, Nmap output, three-run tables for both profiles, dashboard screenshots during the flood, `verify-isolation.sh` output, SpotBugs reports, Packet Tracer screenshots.

---

## Phase 7: Paper, proposal, final report, packaging

Depends on: Phases 0 to 6 evidence. Done when: the PDF and zip are ready to upload.

### Task 7.1: Written deliverables

**Files:** `docs/report/10-abstract.md`, `11-proposal-tubitak1002.md`, `paper/` (IEEE conference LaTeX: `main.tex`, `refs.bib`, figures)

- [ ] One-paragraph research abstract (threat vectors, defence method, measured results, future directions).
- [ ] Short TÜBİTAK 1002 proposal (aim, originality, method, work packages, schedule, budget lines, risks) for the student to enter in the application system and screenshot.
- [ ] IEEE-format paper merging `docs/report/*`: introduction, threat model, architecture and patterns, security protocol, implementation, evaluation (dev and netns, baseline versus hardened), trade-offs, static analysis, limitations, conclusion. Only measured numbers; every limitation from spec section 7 stated.
- [ ] Final exports of all diagrams; pseudocode appendix.

### Task 7.2: Packaging

**Files:** `package.sh`

- [ ] `package.sh <studentID> <fullName>` builds `studentID_fullName.zip` from source, configs, scripts, diagrams (drawio and PNG), pseudocode, selected screenshots and summary tables (no jars, class files, pcaps or databases), fails if the zip exceeds 5 MB, and prints the contents.

**Phase 7 acceptance:** criteria 11 and 13; all five graded deliverables present.

---

## Phase 8 (bonus): Legacy watcher and email

Depends on: nothing in Phases 1 to 7 except `common` and `monitoring`. Done when: saving users in DigiBank produces an email with the txt file within seconds.

### Task 8.1: Record the legacy program's behaviour

- [ ] Student runs `digibank.exe` in an isolated Windows VM (no network), saves a few users, and copies out the exported file. Record path, encoding and record layout in `docs/report/12-legacy.md`.

### Task 8.2: Watcher and SMTP (Observer)

**Files:** all of `legacy/`, tests `LegacyFileWatcherTest`, `SmtpClientTest`

**Interfaces (produces):**
- `interface FileEventObserver { void onFile(Path file, long modifiedMs); }`; `LegacyFileWatcher(Path dir, String glob, long settleMs)` with `subscribe`, `start`, `stop` (uses `WatchService`; waits until size is stable for `settleMs = 500` before notifying; one notification per change).
- `SmtpClient(String host, int port, String user, char[] password)`: `send(String from, String to, String subject, String body, Path attachment)` over implicit TLS (465), `AUTH LOGIN`, MIME multipart with base64 attachment, certificate validation on.
- `EmailObserver` sends the file with its modification time and the send time in subject and body. `LegacyMain` reads `LEGACY_DIR`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `MAIL_TO` from the environment.

Tests: creating and then modifying `BANKA.TXT` yields exactly two notifications; a file written in three chunks yields one; `SmtpClient` against an in-test TLS SMTP stub produces a well-formed message whose decoded attachment equals the file; a non-matching file is ignored.

**Evidence (student):** screenshots of the running program, the txt file with its timestamp, and the received email with its timestamp.

---

## Acceptance criteria to phase map

| # | Criterion | Automated in | Final evidence from |
|---|---|---|---|
| 1 | p95 of 250 ms or less | 5.2 | 6.2 |
| 2 | Emergency availability 99.5% | 3.3, 5.2 | 6.2 |
| 3 | Telemetry availability 99.5% | 3.3, 5.2 | 6.2 |
| 4 | Unauthorised commands rejected | 1.4, 5.1 | 6.2 |
| 5 | Forged signatures rejected | 1.4, 5.1 | 6.2 |
| 6 | Duplicate and expired rejected | 1.2, 1.4, 5.1 | 6.2 |
| 7 | Parameterised SQL, validation | 0.3, 2.1, 5.1 | 6.2 |
| 8 | Crypto cannot reach OT | 3.1 | 6.1 |
| 9 | Audit tampering detected | 1.3, 4.2 | 5.1 |
| 10 | Live dashboard | 4.3 | screenshots |
| 11 | Five patterns | 1.1, 1.4, 3.1, 4.1 | diagrams, report |
| 12 | Static analysis, one fix | 6.3 | reports |
| 13 | Zip of 5 MB or less | 7.2 | `package.sh` output |
