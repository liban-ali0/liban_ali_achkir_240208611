# Static Analysis (SpotBugs with FindSecBugs)

Brief, Task 2: "Run a static analyzer or fuzzer (SpotBugs/FindSecBugs or Atheris/Jazzer) on your
Java codebase ... and document how you patched at least one detected flaw." Acceptance criterion 12.

Status of this file: complete. The **before** run was made on the code as it stood when all
services, tools and the bonus package were finished; every finding was triaged; the findings judged
real were fixed, each with a regression test where the defect can be observed; the **after** run
was made with the same script. Section 5 documents one patched flaw in full. Section 5.1 records
that the first locale fix was incomplete: an independent review found the same defect in code
that SpotBugs had not flagged, and the fix was completed afterwards.

## 1. Method

| Item | Value |
|---|---|
| Analyser | SpotBugs 4.10.5 (release of 2026-10-12) |
| Security plugin | FindSecBugs 1.14.0 (`findsecbugs-plugin-1.14.0.jar`) |
| Script | `scripts/spotbugs.sh before`, and after the fixes `scripts/spotbugs.sh after` |
| Input | all classes under `out/main` (compiled by `./build.sh` with `javac --release 21`), 11 packages |
| Auxiliary class path | `lib/h2-2.3.232.jar` (referenced, not analysed) |
| Settings | `-effort:max` (all detectors, interprocedural), `-low` (every confidence level is reported) |
| Analysis JVM | OpenJDK 27.0.1; 0 analysis errors, 0 missing classes in both runs |
| Reports | `evidence/phase6/spotbugs-<label>.html`, `.xml`, `.txt`, and `spotbugs-<label>-filtered.txt` |

Integrity of the tools. Both downloads are checked against SHA-256 values pinned in the script.
The SpotBugs value is the digest GitHub records for the release asset `spotbugs-4.10.5.tgz`.
Maven Central publishes only SHA-1 and MD5 for the FindSecBugs jar; the downloaded jar matched
both, its SHA-256 was then computed and pinned, and the script checks the SHA-256 and the published
SHA-1 on every run. With no hash pinned the script prints the computed one and refuses to run.

The threshold is deliberately the lowest one. That produces many findings that are not defects;
each was read against the source and classified in section 3.

What is committed. The `.txt` files (one line per finding and the counts per pattern) for both
runs, the filtered lists, and `spotbugs-after.html`. `spotbugs-before.html` (324 KB) and the two
`.xml` files (about 0.4 to 0.5 MB each) are not committed; `scripts/spotbugs.sh` reproduces them.
The before run can be reproduced from commit `0720131`, the after run from the commit that
contains this file.

### 1.1 The exclude filter

Nothing is suppressed in the code: there is no `@SuppressFBWarnings` (it would need a third-party
annotation jar) and the three main reports are always written without a filter. The script makes a
second run with `scripts/spotbugs-exclude.xml` only to produce the `-filtered.txt` list, so that
the remaining findings can be read without three patterns that cannot apply to this project by
construction. Each entry, with its reason:

| Entry | Findings | Why the pattern cannot apply here |
|---|---|---|
| `SE_TRANSIENT_FIELD_NOT_RESTORED` in package `gui` | 4 | The pattern is about deserialisation. The classes are Swing components and a table model, `Serializable` only by inheritance; the project contains no `ObjectOutputStream` or `ObjectInputStream`, so no object is ever serialised. |
| `USO_UNSAFE_METHOD_SYNCHRONIZATION` | 21 | The pattern assumes hostile code in the same JVM that takes the object's monitor. Every service is its own process and loads only this project's classes and H2: no plug-ins, no scripting, no deserialised objects. |
| `THROWS_METHOD_THROWS_CLAUSE_BASIC_EXCEPTION`, only on `main(String[])` | 8 | An entry point that fails at start is meant to end the process with the stack trace and has no caller that could handle a narrower type. The same pattern on other methods (12) is not excluded. |

A finding that is a false positive for a reason found by reading the code (a constant SQL string,
a socket that is wrapped in TLS two lines later) is **not** in the filter; it stays in every list
and in the triage table.

## 2. Result of the before run

182 findings in 11 packages: 3 of high confidence (priority 1), 119 of medium (2), 60 of low (3).
The first triage, made when the code was smaller, had 92; the packages added since (`legacy`,
`tools.AttackClient`, `tools.LoadClient`, `tools.RunExperiment`, `monitoring.MonitorMain`, the
bank's two-stage admission) account for the rest, and every finding was triaged again.

| Category | Before | After |
|---|---|---|
| SECURITY (24 FindSecBugs patterns, 21 lock-exposure reports of SpotBugs) | 45 | 45 |
| MALICIOUS_CODE (exposed internal state) | 41 | 39 |
| MT_CORRECTNESS (threads) | 34 | 17 |
| BAD_PRACTICE | 33 | 31 |
| STYLE | 24 | 21 |
| CORRECTNESS | 3 | 3 |
| I18N | 1 | 0 |
| PERFORMANCE | 1 | 0 |
| **Total** | **182** | **156** |

The After column is the run of the final code (after the second locale fix of section 5.1). The
first after run, made directly after the first fixes, had 155 findings (SECURITY 44). The one
finding more is in code written between the two runs: `tools/OfficerOverrideCall.java:115`,
`UNENCRYPTED_SERVER_SOCKET`, a false positive (section 3.1).

Outcome of the triage: **no finding is an exploitable vulnerability.** 21 findings are real
defects of low severity (four distinct defects, one of them reported 17 times in five classes) and
are fixed; 6 are harmless but were cleaned up; the remaining 155 are false positives for this
code or deliberate choices, each with its reason below.

Real findings, all fixed (locations as in the before run, under `src/tr/smartcity/`):

| # | Pattern | Location | Defect | Fix, test |
|---|---|---|---|---|
| 1 | DM_CONVERT_CASE | `city/CityController.java:260` | Rejection text depends on the host's locale (Turkish dotless i). | `toLowerCase(Locale.ROOT)`; `CityControllerTest` under `tr-TR`. Section 5. |
| 2 | FORMAT_STRING_MANIPULATION | `city/CityController.java:80` | Device ids are seeded with the digits of the default locale: under `ar-SA` the table holds `charger-٠١` and no id a client sends matches, so every command is refused. | Ids built with `Integer.toString` and zero padding (`deviceId`); `CityControllerTest` under `ar-SA`. |
| 3 | RV_RETURN_VALUE_IGNORED_BAD_PRACTICE | `banking/Db.java:207` | See section 3.2: the reported call cannot fail, but the method it sits in loses a pool slot for good when a broken connection cannot be replaced. | `Db.get` reopens missing slots, `release` closes what it does not pool; `DbTest` with a failing JDBC driver. |
| 4 | NP_BOOLEAN_RETURN_NULL | `audit/WitnessClient.java:220` | A nullable `Boolean` as a three-valued result; a future caller that unboxes it gets a `NullPointerException`. | Private enum `Outcome` (STORED, REFUSED, UNKNOWN). Behaviour unchanged, covered by `WitnessTest`. |
| 5 to 21 | IS2_INCONSISTENT_SYNC (17) | `common/LineServer.java:126`; `emergency/EmergencyMain.java:135` (2), `:139`, `:151`; `city/CityMain.java:248`, `:266`, `:269`, `:276`, `:282`, `:314`, `:412`; `monitoring/MonitorMain.java:178`, `:195`, `:206`, `:213`; `banking/BankingMain.java:321` | Fields assigned in the synchronised `start()` and read without the lock by worker, sampler, ticker and dashboard threads. | The fields are `volatile`. No test: see section 3.3. |

## 3. Triage table

Locations are `file:line` under `src/tr/smartcity/`, as reported by the before run. "Real" means
the code can misbehave; "FP" means false positive: the reported condition cannot occur or has no
effect here; "Harmless" means the report is correct but nothing can go wrong.

### 3.1 Security patterns (FindSecBugs), 24 findings

| Pattern | Location | Real / FP | Reason, and fix if any |
|---|---|---|---|
| COMMAND_INJECTION | `tools/Provision.java:174` (`keytool`) | FP | `ProcessBuilder` gets an argument list, not a shell line; every argument is a constant or a path derived from the run directory named by the operator of this set-up tool. |
| COMMAND_INJECTION (2) | `tools/RunExperiment.java:82`, `:330` | FP | The experiment tool starts the five services and the load client as child JVMs, again from an argument list built from its own command line and the profile file. It is an operator's tool. No running service starts a process (Global Constraints). |
| SQL_INJECTION_JDBC, SQL_PREPARED_STATEMENT_GENERATED_FROM_NONCONSTANT_STRING | `banking/Db.java:119`, `:120` (`migrate`) | FP | One statement reported twice. Its text comes from the constant array `SCHEMA` (DDL only); the detector does not see that a loop variable over a constant array is constant. |
| SQL_INJECTION_JDBC | `banking/PaymentService.java:755` (`update`) | FP | A private helper that prepares the text it is given and binds the arguments with `setObject`. All 15 callers pass a `static final String` constant with `?` placeholders. |
| SQL_PREPARED_STATEMENT_GENERATED_FROM_NONCONSTANT_STRING | `banking/PaymentService.java:341` (`history`) | FP | The text is `merchant ? HISTORY_TARGETS : HISTORY_OWN`, a choice between two constants. For all four: `DbTest` scans the package's sources and fails on any SQL built by concatenation or formatting. |
| LDAP_INJECTION, IMPROPER_UNICODE | `common/LineServer.java:305`, `:306` (`commonName`) | FP | `LdapName` only parses the subject of a client certificate that TLS has already verified against the project CA; no directory is queried. `equalsIgnoreCase("CN")` compares an attribute type, not user text. |
| IMPROPER_UNICODE | `tools/LoadClient.java:560` | FP | The load tool lower-cases an HTTP response head (decoded as ISO-8859-1, with `Locale.ROOT`) to find `content-length`. No comparison of identities. |
| UNENCRYPTED_SERVER_SOCKET | `common/LineServer.java:92` | FP | The plain `ServerSocket` only accepts; every accepted socket is wrapped in an `SSLSocket` (TLS 1.3, client certificate where required) before a byte is read. The layering lets the watchdog close the raw socket. |
| UNENCRYPTED_SERVER_SOCKET (2; 3 in the final run) | `tools/LoadClient.java:658`, `tools/RunExperiment.java:280`; in the final run also `tools/OfficerOverrideCall.java:115` (code added after the before run) | FP | Bound and closed at once to learn whether an address or port is free, or whether this host owns the address. Nothing is accepted or sent. |
| UNENCRYPTED_SOCKET | `common/LineClient.java:104`, `tools/LoadClient.java:523` | FP | The raw socket exists to bind the zone's source address and apply the connect timeout; `SSLSocketFactory.createSocket(raw, ...)` wraps it before use. |
| UNENCRYPTED_SOCKET | `legacy/SmtpClient.java:116` | FP | With implicit TLS the socket is wrapped before the greeting is read. With STARTTLS only `EHLO` and `STARTTLS` travel in clear, as the protocol requires; a server that does not offer STARTTLS is refused, and credentials and the message are sent after the handshake with host-name verification. |
| UNENCRYPTED_SOCKET | `tools/RunExperiment.java:300` | FP | Connects and closes to see that a started service listens. No data. |
| PATH_TRAVERSAL_IN | `gui/DashboardDemo.java:68` | FP | The output path of a developer tool, given by the person who runs it. |
| PREDICTABLE_RANDOM (4) | `tools/SigBenchmark.java:101`, `:168`; `gui/DashboardDemo.java:169`; `tools/LoadClient.java:294` | FP | `java.util.Random` with a fixed seed for benchmark payloads, demo data and the workload mix, reproducible on purpose. Keys, nonces, salts, tokens and passwords come from `SecureRandom` (`Crypto`, `AuthService`, `Provision`). |
| FORMAT_STRING_MANIPULATION | `city/CityController.java:80` (`seed`) | **Real, low** | Row 2 of section 2. Not an injection (the format is a constant of the caller), but `String.format` without a locale uses the default locale's digits. Fixed: no format string any more. |
| FORMAT_STRING_MANIPULATION | `gui/Figures.java:112` (`fmtPct`) | FP | The format is built from an `int` (number of decimals) and already uses `Locale.ROOT`. |

SpotBugs files its own `USO_UNSAFE_METHOD_SYNCHRONIZATION` (21) under SECURITY as well; it is a
thread pattern and is listed in section 3.3. Exposed internal state (MALICIOUS_CODE) is section 3.4.

### 3.2 Correctness and robustness

| Pattern | Location | Real / FP | Reason, and fix if any |
|---|---|---|---|
| DM_CONVERT_CASE | `city/CityController.java:260` (`device`) | **Real, low** | Row 1 of section 2 and section 5. |
| RV_RETURN_VALUE_IGNORED_BAD_PRACTICE | `banking/Db.java:207` (`release`) | **Real, low** (next to the reported line) | The first triage called this a connection leak. Reading it again: `idle.offer(back)` cannot fail (the queue has one place per connection) and a connection returned after `close()` is closed by `close()` itself, which walks the list of all connections. The method does lose something else: when a returned connection is broken and the replacement cannot be opened either (database unreachable), the slot is dropped for good, so a short outage could leave the pool smaller or empty until restart, with every `get()` failing after five seconds. Fixed: `get()` opens missing slots again, and `release()` closes explicitly whatever it does not pool, so the invariant no longer depends on `close()`. Test: `DbTest` "pool slots lost while the database was unreachable are refilled once it is back" (a JDBC driver that can be told to fail; it failed with `no free database connection` before the fix). |
| RV_RETURN_VALUE_IGNORED_BAD_PRACTICE | `audit/AuditLog.java:241` (`awaitBatch`) | FP | The time returned by `awaitNanos` is not needed: the loop recomputes the deadline from the clock on every pass. |
| RV_RETURN_VALUE_IGNORED_BAD_PRACTICE (2) | `tools/AttackClient.java:683`, `tools/RunExperiment.java:397` | Harmless | `File.delete()` while removing a temporary directory tree of a tool; a file that stays behind is in the temp directory and affects nothing. Kept. |
| NP_BOOLEAN_RETURN_NULL | `audit/WitnessClient.java:220` (`send`) | **Real, low** (design) | Row 4 of section 2. Fixed with an enum. |
| NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE (2) | `gateway/ReplayGuard.java:186`, `city/OutcomeStore.java:56` | FP | `getParent()` is null only for a root path; both files are made absolute in the constructor and lie below the run directory. |
| NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE (7) | `common/KeyRegistry.java:30`, `legacy/EmailObserver.java:57`, `:71`, `legacy/SmtpClient.java:114`, `legacy/TimestampedExport.java:77`, `tools/RunExperiment.java:412`, `:423` | FP | `getFileName()` is null only for an empty or root path. These are entries of a directory stream or files that were just read or written. |
| NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE (5) | `banking/AuthService.java:334`, `banking/CityLink.java:292`, `tools/AvailabilityProbe.java:141`, `tools/LoadClient.java:623`, `tools/SigBenchmark.java:112` | FP | Each line is inside an explicit `getParent() != null` test; the detector reports the second call of the pair because it does not know that both calls return the same value. |
| DCN_NULLPOINTER_EXCEPTION (2) | `audit/Checkpoint.java:42`, `common/CapabilityToken.java:81` | Harmless, cleaned up | Catching `NullPointerException` to treat a missing base64 field as invalid gave the right result (rejected) but hid the intent. Now an explicit null test before decoding. |
| DE_MIGHT_IGNORE | `common/LineServer.java:296` (`closeQuietly`) | FP | Ignoring a failed `close()` of a socket that is being discarded is the purpose of the helper, and commented. |
| REC_CATCH_EXCEPTION | `tools/RunExperiment.java:348` | FP | The broad catch hands whatever the probe threw to a `CompletableFuture`, which rethrows it to the waiting thread. Nothing is swallowed. |
| UC_USELESS_OBJECT | `legacy/SmtpClient.java:268` (`writeData`) | FP | The buffer is filled with the dot-stuffed message and then written with `buf.writeTo(out)`; the detector misses that use. |
| UWF_UNWRITTEN_FIELD (2) | `banking/BankingMain.java:346`, `:369` | FP | `cryptoOverride` and `metricsOverride` are package-private test hooks, written by the tests (which SpotBugs does not analyse) before `start()`. |
| URF_UNREAD_FIELD | `gateway/ReplayGuard.java:75` (`startTimeMs`) | Harmless, cleaned up | The value is used in the constructor to compute `tsFloorMs`, which implements the restart rule; the field itself was never read. Removed. |
| DB_DUPLICATE_BRANCHES | `gui/DashboardPanel.java:649` | Harmless, cleaned up | Both branches of a conditional set the same colour. Conditional removed. |
| FL_FLOATS_AS_LOOP_COUNTERS | `gui/DashboardPanel.java:335` | FP | The loop steps a font size from 40 to 20 in steps of 1.0, all exactly representable. |
| BC_UNCONFIRMED_CAST_OF_RETURN_VALUE (4) | `common/LineClient.java:112`, `common/LineServer.java:245`, `legacy/SmtpClient.java:156`, `tools/LoadClient.java:529` | FP | `SSLSocketFactory.createSocket` is specified to return an `SSLSocket`. |
| BC_UNCONFIRMED_CAST | `gui/DashboardPanel.java:682` | FP | `Graphics` to `Graphics2D` in a Swing paint method, guaranteed by the toolkit. |
| THROWS_METHOD_THROWS_CLAUSE_BASIC_EXCEPTION (8) | `main` of `BankingMain:224`, `CityMain:324`, `CryptoMain:178`, `EmergencyMain:190`, `MonitorMain:393`, `LegacyMain:68`, `DashboardDemo:55`, `Provision:89` | FP (in the exclude filter) | An entry point ends the process with a stack trace on a start-up failure. |
| THROWS_METHOD_THROWS_CLAUSE_BASIC_EXCEPTION (12) | `tools/AttackClient.java`: the `Attack.run` interface and the attack cases at `:252`, `:271`, `:290`, `:307`, `:329`, `:347`, `:567`, `:595`, `:632`, the helper `:943`; `tools/RunExperiment.java:319` | FP | Each attack case is a scripted sequence of network, crypto and file steps run by one loop that records any exception as the case's result; a list of checked types would add nothing. Same for the experiment step. Tools, not services. |
| THROWS_METHOD_THROWS_RUNTIMEEXCEPTION | `gateway/SecureCommandProcessor.java:380` (`audit`) | FP | The method rethrows what it caught after recording that the audit failed, so no command is acknowledged without an audit record. Required behaviour. |
| DMI_RANDOM_USED_ONLY_ONCE (2, priority 1) | `tools/SigBenchmark.java:101`, `:168` | FP | One seeded `Random` fills one benchmark payload; see PREDICTABLE_RANDOM. |
| SE_TRANSIENT_FIELD_NOT_RESTORED (4) | `gui/AlertTableModel.java` (`rows`, `zone`), `gui/ChartPanel.java` (`samples`, `series`) | FP (in the exclude filter) | Swing base classes are `Serializable`; nothing is ever serialised. |

### 3.3 Threads

| Pattern | Location | Real / FP | Reason, and fix if any |
|---|---|---|---|
| IS2_INCONSISTENT_SYNC (17) | `LineServer.serverSocket`; `EmergencyMain`: `allowedPeers`, `overrides`, `emitter`, `bus`; `CityMain`: `audit`, `bus`, `emitter`, `normal`, `priority`, `sharedPool`, `witness`; `MonitorMain`: `collector`, `csv`, `telemetry`, `witness`; `BankingMain.workers` | **Real, low** | Each field is assigned in the synchronised `start()` and read without the lock by another thread: the acceptor, a listener's workers, the metrics sampler, the monitor's ticker, the Swing thread through the `DashboardModel` methods, the queue-depth gauge. Most readers are threads started after the assignment, which the language guarantees to see it, so nothing fails today. That guarantee does not cover `MonitorMain.snapshot()`, `probes()` and `audit()`, which are public and documented as callable before `start()` from any thread, and nowhere is it visible in the code. Fixed: the fields are `volatile`; `MonitorMain.tick` also reads `csv` once, so a row is not written to a file that `stop()` has just closed. No regression test: a missing `volatile` cannot be made to fail on demand. `PriorityIsolationTest`, `MonitorIntegrationTest` and `EmergencyTest` exercise the paths. |
| AT_UNSAFE_RESOURCE_ACCESS_IN_THREAD (13) | `audit/AuditLog.java:218`, `:233` (2), `:245` (2), `:251`, `:254`, `:257` (2), `:278`, `:280`, `:288`, `:289` (`writeLoop`, `awaitBatch`, `commit`) | FP | The queues, counters and the file channel in these reports are touched by the single writer thread or while the log's lock is held (`wake` is a condition of that lock). The detector does not model `ReentrantLock` and `Condition`. `AuditLogTest` and `PriorityIsolationTest` exercise the concurrency. |
| AT_UNSAFE_RESOURCE_ACCESS_IN_THREAD (4) | `tools/AvailabilityProbe.java:354`, `:368`, `:377`, `:384` (`timerLoop`, `fire`, `sweep`) | FP | `inFlight` and the counters are owned by the timer thread; results from pool threads arrive through `settle`, which is synchronised. |
| USO_UNSAFE_METHOD_SYNCHRONIZATION (21) | synchronised public methods of `BankingMain` (8), `CityMain` (4), `EmergencyMain` (3), `MonitorMain` (5), `MetricEmitter.flush` | FP (in the exclude filter) | Synchronising on `this` in an object that only `main` and the tests hold; no untrusted code runs in the process. |

### 3.4 Exposed internal representation

| Pattern | Location | Real / FP | Reason, and fix if any |
|---|---|---|---|
| EI_EXPOSE_REP (7), EI_EXPOSE_REP2 (7) | `monitoring/MetricCollector.java:92` (`ProcView`: `counters`, `rates`, `gauges`, `timings`), `:105` (`Snapshot`: `procs`, `alerts`, `rejected`) | FP | The records are documented as immutable views, and `current()` builds every one from a fresh copy wrapped in `Collections.unmodifiableMap` or `List.copyOf`, so no live map of the collector leaves it. The detector looks at the record alone. |
| EI_EXPOSE_REP, EI_EXPOSE_REP2 | `legacy/LegacyRecords.java:48` (`Summary.preview`) | FP | Both places that create a `Summary` pass `List.copyOf(...)`, which is immutable. |
| EI_EXPOSE_REP (3), EI_EXPOSE_REP2 (3) | `tools/LoadClient.java:111` (`Options.mix`), `:152` (`Summary.flows`, `floodStatuses`) | Harmless | Maps of a command-line tool's options and results, built once and only read afterwards, inside one tool run. Kept. |
| EI_EXPOSE_REP, EI_EXPOSE_REP2 | `common/PeerInfo.java:9` (`address`) | FP | `InetAddress` has no mutator. |
| EI_EXPOSE_REP, EI_EXPOSE_REP2 | `gui/ChartPanel.java:33` (`Series.dash`) | Harmless, cleaned up | A `float[]` was stored and returned without a copy; callers pass constants. Now cloned in the compact constructor and in the accessor. |
| EI_EXPOSE_REP | `gui/DashboardPanel.java:119` (`alertModel`) | FP | The table model is meant to be shared with the table. |
| EI_EXPOSE_REP (3) | `banking/BankingMain.java:194` (`db()`), `:204` (`payments()`), `monitoring/MonitorMain.java:298` (`witness()`) | FP | Accessors that hand the service's parts to the tests and to the embedding tools (`AttackClient`, `RunExperiment`); the parts are thread-safe objects, and handing them out is the purpose. |
| EI_EXPOSE_REP2 (11) | constructors of `banking/ApiHandlers:108`, `AuthService:160`, `DelinquencyJob:68`, `PaymentService:216`, `:219`, `Reconciler:85`, `:86`; `gateway/PaymentCommandProcessor:59`; `legacy/ConsoleObserver:28`, `EmailObserver:48`; `monitoring/AuditObserver:50` | FP | Constructor injection of a collaborator (`Db`, `PaymentService`, `CityLink`, the crypto provider, `OutcomeStore`, `AuditLog`, an output stream). Sharing the object is the design; a copy would be wrong. |

## 4. Before and after

| | Before | After | Difference |
|---|---|---|---|
| All findings (unfiltered reports) | 182 | 156 | 27 removed by the fixes; 1 new, a false positive in code added later |
| Priority 1 / 2 / 3 | 3 / 119 / 60 | 3 / 98 / 55 | |
| With `scripts/spotbugs-exclude.xml` (section 1.1) | 149 | 123 | |
| Judged real | 21 | 0 | all fixed |
| Harmless, cleaned up | 6 | 0 | |
| False positives and deliberate choices | 155 | 156 | the 155 of the before run, reasons in section 3, and the one above |

Patterns that changed (every other pattern has the same count in both runs):

| Pattern | Before | After |
|---|---|---|
| IS2_INCONSISTENT_SYNC | 17 | 0 |
| UNENCRYPTED_SERVER_SOCKET | 3 | 4 |
| EI_EXPOSE_REP2 | 24 | 23 |
| EI_EXPOSE_REP | 17 | 16 |
| RV_RETURN_VALUE_IGNORED_BAD_PRACTICE | 4 | 3 |
| DCN_NULLPOINTER_EXCEPTION | 2 | 0 |
| FORMAT_STRING_MANIPULATION | 2 | 1 |
| DM_CONVERT_CASE | 1 | 0 |
| NP_BOOLEAN_RETURN_NULL | 1 | 0 |
| DB_DUPLICATE_BRANCHES | 1 | 0 |
| URF_UNREAD_FIELD | 1 | 0 |

The three priority-1 findings that remain are the two fixed-seed `Random` objects of
`SigBenchmark` and the output path of `DashboardDemo`, all in developer tools (section 3).

The after run was repeated on the final code on 2026-12-24 (the committed `spotbugs-after.*`
files are that run). The second locale fix changed no count: SpotBugs had not reported the eleven
calls it removed. Two findings that the new code of the final fix pass first produced (a dead
store in `AuditLog.removeTornTail`, a non-constant-SQL report for a helper in `PaymentService`)
were removed before this run by simplifying the code.

Test suite: 449 tests before the fixes, 457 after (43 suites, 0 failed; later work brought the suite to 503 tests in 47 suites); the eight new ones are the
regression tests named in this file and those of the two loose ends fixed in the same pass (the
crypto link's keep-warm and `./run.sh cacert`).

## 5. The documented fix: a locale-dependent lower-casing (DM_CONVERT_CASE)

**The finding.** SpotBugs, category I18N: "Consider using Locale parameterized version of invoked
method" at `tr.smartcity.city.CityController.device(String, Kind)`, line 260.

**The flaw.** `CityController.device` is the single place that rejects a command for a device
that does not exist or is of the wrong kind. It builds the text of the rejection from the name of
an enum constant:

```java
// before
private Device device(String id, Kind kind) {
    Device d = id == null ? null : devices.get(id);
    if (d == null || (kind != null && d.kind != kind)) {
        throw new IllegalArgumentException("unknown " + (kind == null ? "device" : kind.name().toLowerCase())
                + ": " + id);
    }
    return d;
}
```

`String.toLowerCase()` without an argument uses the default locale of the JVM. In Turkish the
lower-case form of `I` is the dotless `ı` (U+0131), not `i`. On a host whose default locale is
Turkish, `"LIGHT".toLowerCase()` is therefore `"lıght"`, and the same happens to `GRID` and
`CORRIDOR`. The text differs from host to host, so a test, a log filter or an alert rule that
matches `unknown light` works on one machine and fails on the next. For a project built and
demonstrated in Turkey this is the expected deployment, not a corner case: the development host
has Turkish regional settings (`LC_TIME`, `LC_NUMERIC` = `tr_TR`) and escaped only because its
`LANG` is `en_US`. Severity is low: the text is not used for a decision, and the command is
rejected either way.

**The regression test, written before the fix** (`tests/tr/smartcity/city/CityControllerTest.java`):

```java
t.test("the rejection text for an unknown device is the same under a Turkish default locale", () -> {
    Locale saved = Locale.getDefault();
    Locale.setDefault(Locale.forLanguageTag("tr-TR"));
    try {
        T.eq("unknown light: nope", T.throwsEx(IllegalArgumentException.class,
                () -> c.setStreetlight("nope", true)).getMessage());
        T.eq("unknown corridor: gate-01", T.throwsEx(IllegalArgumentException.class,
                () -> c.emergencyOverride("gate-01")).getMessage());
        T.eq("unknown charger: charger-99", T.throwsEx(IllegalArgumentException.class,
                () -> c.unlockCharger("charger-99")).getMessage());
    } finally {
        Locale.setDefault(saved);
    }
});
```

Its output before the fix (`evidence/phase6/locale-test-before-fix.txt`, `./test.sh CityControllerTest`):

```
FAIL  the rejection text for an unknown device is the same under a Turkish default locale  -> java.lang.AssertionError: expected <unknown light: nope> but was <unknown lıght: nope>
        at tr.smartcity.testkit.T.eq(T.java:55)
        at tr.smartcity.city.CityControllerTest.lambda$run$17(CityControllerTest.java:146)
...
1 suites, 9 passed, 1 failed
```

**The patch** (commit `e796eb1`):

```java
// after
private Device device(String id, Kind kind) {
    Device d = id == null ? null : devices.get(id);
    if (d == null || (kind != null && d.kind != kind)) {
        // Locale.ROOT: with the default locale a Turkish host would turn LIGHT into "lıght" (dotless i).
        String what = kind == null ? "device" : kind.name().toLowerCase(Locale.ROOT);
        throw new IllegalArgumentException("unknown " + what + ": " + id);
    }
    return d;
}
```

Output after the fix (`evidence/phase6/locale-test-after-fix.txt`):

```
PASS  the rejection text for an unknown device is the same under a Turkish default locale
PASS  device ids are built with ASCII digits whatever the default locale
...
1 suites, 11 passed, 0 failed
```

**The neighbour found by the same reasoning.** The second locale report in the class
(`FORMAT_STRING_MANIPULATION` in `seed`, row 2 of section 2) is the more serious of the two. The
device table was filled with `String.format("charger-%02d", i)`, and `%d` prints the digits of the
default locale. Checked on this JDK:

```
$ java -Duser.language=ar -Duser.country=SA ...  String.format("charger-%02d", 1)
charger-٠١
```

On such a host the table would hold ids that no client can name, and the city would refuse every
payment and every emergency command as "unknown device": a complete loss of service caused by a
regional setting. The ids are now built by `CityController.deviceId` from `Integer.toString` and
zero padding, which do not depend on a locale, and a second test runs under `ar-SA`. Because no
format string is left, SpotBugs no longer reports the line.

### 5.1 The first fix was incomplete

The fix above changed the two lines SpotBugs had reported and nothing else. SpotBugs reports
`String.format` only where the format string is not a constant, so it was silent about every other
call with a constant format, and the first pass did not look for them. The final independent
review of the project did, by starting the city with `-Duser.language=ar -Duser.country=SA`:

| Place (before the second fix) | Effect under `ar-SA` or `fa-IR` |
|---|---|
| `CityController.telemetry`: `String.format("meter-%03d", i)` | The lookup returns no device; `GET_TELEMETRY` fails with a `NullPointerException`. |
| `CityController.corridorGates`: `String.format("gate-%02d", i)` | Emergency Override fails with a `NullPointerException` and is answered `IN_DOUBT`. It failed after the corridor hold was set and before any gate was held: a half-applied override. |
| `AuthService.seedPlan`, `range`: `res%03d`, `mer%02d`, `%s-%02d` | Seeding the bank's users fails (the names cannot be written as ASCII). |
| `OfficerAuth.seed`: `off%02d` | Seeding the officers fails in the same way; the emergency service does not start. |
| `LoadClient`: `gate-%02d`, `meter-%03d`, `charger-%02d` | The load tool sends targets that no device has. |
| `Json.quote` (`\u%04x`), `AttackClient` (a result line) | No effect found (`%x` and `%s` are not localised); changed for uniformity. |

So the statement in the first version of this file, that the locale defect was fixed, was true for
the device table and false for the system: on such a host telemetry and Emergency Override still
failed. Under `tr-TR` nothing failed, because Turkish uses ASCII digits; the first regression
tests could not have found it.

The second fix (commit `133cd58`):

- Every identifier, user name, target id and protocol field is built with `Locale.ROOT` or with
  `CityController.deviceId`.
- `emergencyOverride` looks up the corridor and every gate before it changes any state, so it is
  applied to all of them or to none (`CityControllerTest`: "an override that cannot be applied to
  every gate changes nothing").
- `LocaleTest` runs, under `tr-TR`, `ar-SA` and `fa-IR` in turn: the gate ids of every corridor,
  telemetry for both segments, Emergency Override on each corridor, seeding and login of residents,
  merchants and officers, and signed commands through both processors (18 tests). With the test
  alone, all 12 tests of `ar-SA` and `fa-IR` failed and the 6 of `tr-TR` passed.
- `LocaleGuardTest` scans `src/` and fails on any `String.format(`, `.printf(`, `toLowerCase(` or
  `toUpperCase(` whose first argument is not a `Locale`, on `DateTimeFormatter.ofPattern` without
  one, and on `.formatted(`, `Formatter`, `Scanner`, `NumberFormat`, `DecimalFormat`,
  `SimpleDateFormat` and `MessageFormat` anywhere. Its allow-list is empty. With the test alone it
  listed 11 calls in 6 files.

What this says about the method: the analyser pointed at the right kind of defect and the triage
fixed the reported instances instead of the kind. A source scan for the pattern is the control
that keeps it fixed.

| Item | Value |
|---|---|
| Commit of the fix | `e796eb1` (test and patch together; the failing output above was recorded with the test alone) |
| Regression tests | `CityControllerTest`: "the rejection text for an unknown device is the same under a Turkish default locale", "device ids are built with ASCII digits whatever the default locale" |
| Reproduce the flaw by hand | check out `0720131`, `./build.sh`, then `java -Duser.language=tr -Duser.country=TR -cp out/main:out/test:lib/h2-2.3.232.jar tr.smartcity.testkit.TestMain CityControllerTest` after adding the test |
| `DM_CONVERT_CASE` in `spotbugs-before` / `spotbugs-after` | 1 / 0 |
| Screenshots to take | `spotbugs-before.html`: the summary and the DM_CONVERT_CASE entry (category "Internationalization"); `spotbugs-after.html`: the summary, where that category is gone |

## 6. What the analysis does and does not show

- It supports the injection claims of the threat model: the only SQL and command-execution
  reports are constant statements and the argument lists of two operator tools, and there is no
  report of either kind in the request-handling paths of `banking`, `gateway`, `city`, `crypto` or
  `emergency`.
- It does not prove their absence. SpotBugs works on patterns in byte code; the claims rest on
  the tests (`AttackClient` cases, the source scan for concatenated SQL) and on the review.
- It found no concurrency defect that fails today, and its thread detectors do not understand
  `ReentrantLock`; the concurrency claims rest on `AuditLogTest`, `ReplayGuardTest` and
  `PriorityIsolationTest`.
- Its most useful results here were two it ranked lowest: the locale reports of section 5, one of
  which would have stopped the city on a host with Arabic regional settings. It reported two of
  thirteen locale-dependent calls; the other eleven were found by review (section 5.1).
- "Memory safety" in the sense of the brief is given by the JVM (bounds-checked arrays, no manual
  memory management). The input-safety part is the strict JSON codec (size and depth limits, which
  are constants in the code) and the envelope field patterns, which SpotBugs does not judge;
  fuzzing the codec with Jazzer is the optional complement; it has not been run (`13-limitations.md` section 1).
