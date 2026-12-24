# Static Analysis (SpotBugs with FindSecBugs)

Brief, Task 2: "Run a static analyzer or fuzzer (SpotBugs/FindSecBugs or Atheris/Jazzer) on your
Java codebase ... and document how you patched at least one detected flaw." Acceptance criterion 12.

Status of this file: the **before** run and its triage are complete. No Java code has been changed
yet. The fixes listed as planned are scheduled separately; after them the **after** run is made
with the same script and section 5 is filled in.

## 1. Method

| Item | Value |
|---|---|
| Analyser | SpotBugs 4.10.5 (release of 2026-10-12) |
| Security plugin | FindSecBugs 1.14.0 (`findsecbugs-plugin-1.14.0.jar`) |
| Script | `scripts/spotbugs.sh before` and, after the fixes, `scripts/spotbugs.sh after` |
| Input | all classes under `out/main` (compiled by `./build.sh` with `javac --release 21`) |
| Auxiliary class path | `lib/h2-2.3.232.jar` (referenced, not analysed) |
| Settings | `-effort:max` (all detectors, interprocedural), `-low` (every confidence level is reported) |
| Analysis JVM | OpenJDK 27.0.1; 0 analysis errors, 0 missing classes |
| Reports | `evidence/phase6/spotbugs-before.html`, `.xml`, `.txt` (not committed; reproduced by the script) |

Integrity of the tools. Both downloads are checked against SHA-256 values pinned in the script.
The SpotBugs value is the digest GitHub records for the release asset `spotbugs-4.10.5.tgz`.
Maven Central publishes only SHA-1 and MD5 for the FindSecBugs jar; the downloaded jar matched
both, its SHA-256 was then computed and pinned, and the script checks the SHA-256 and the published
SHA-1 on every run. With no hash pinned the script prints the computed one and refuses to run.

The threshold is deliberately the lowest one. That produces many findings that are not defects;
each was read against the source and classified below. Nothing was suppressed.

## 2. Result of the before run

92 findings in 10 packages: 3 of high confidence (priority 1), 52 of medium (2), 37 of low (3).

| Category | Findings |
|---|---|
| MALICIOUS_CODE (exposed internal state) | 21 |
| SECURITY (FindSecBugs) | 20 |
| MT_CORRECTNESS (threads) | 20 |
| BAD_PRACTICE | 16 |
| STYLE | 12 |
| PERFORMANCE | 1 |
| I18N | 1 |
| CORRECTNESS | 1 |

| Pattern | Count | Pattern | Count |
|---|---|---|---|
| AT_UNSAFE_RESOURCE_ACCESS_IN_THREAD | 17 | DCN_NULLPOINTER_EXCEPTION | 2 |
| EI_EXPOSE_REP2 | 11 | FORMAT_STRING_MANIPULATION | 2 |
| EI_EXPOSE_REP | 10 | BC_UNCONFIRMED_CAST_OF_RETURN_VALUE | 2 |
| USO_UNSAFE_METHOD_SYNCHRONIZATION | 7 | DMI_RANDOM_USED_ONLY_ONCE | 2 |
| NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE | 6 | RV_RETURN_VALUE_IGNORED_BAD_PRACTICE | 2 |
| THROWS_METHOD_THROWS_CLAUSE_BASIC_EXCEPTION | 5 | 16 further patterns | 1 each |
| SE_TRANSIENT_FIELD_NOT_RESTORED | 4 | | |
| IS2_INCONSISTENT_SYNC | 3 | | |
| PREDICTABLE_RANDOM | 3 | | |

The 16 patterns with one finding each: COMMAND_INJECTION, SQL_INJECTION_JDBC,
SQL_PREPARED_STATEMENT_GENERATED_FROM_NONCONSTANT_STRING, LDAP_INJECTION, IMPROPER_UNICODE,
PATH_TRAVERSAL_IN, UNENCRYPTED_SOCKET, UNENCRYPTED_SERVER_SOCKET, NP_BOOLEAN_RETURN_NULL,
DM_CONVERT_CASE, DE_MIGHT_IGNORE, URF_UNREAD_FIELD, THROWS_METHOD_THROWS_RUNTIMEEXCEPTION,
FL_FLOATS_AS_LOOP_COUNTERS, DB_DUPLICATE_BRANCHES, BC_UNCONFIRMED_CAST. The SQL pair is one
statement reported twice, and the LDAP and Unicode pair is one method.

Outcome of the triage: **no finding is an exploitable vulnerability.** Seven findings are real
defects of low severity and are scheduled for a fix (`CityController.java:80` and `:260`,
`Db.java:192`, `WitnessClient.java:220`, `LineServer.java:126`, `EmergencyMain.java:111` and
`:123`); six are harmless but worth a small clean-up; the remaining 79 are false positives for
this code, each with its reason.

## 3. Triage table

Locations are `file:line` under `src/tr/smartcity/`. "Real" means the code can misbehave;
"FP" means false positive: the reported condition cannot occur or has no effect here.

### 3.1 Security patterns (FindSecBugs)

| Pattern | Location | Real / FP | Reasoning and planned fix |
|---|---|---|---|
| COMMAND_INJECTION | `tools/Provision.java:171` (`keytool`) | FP | `ProcessBuilder` is given an argument list, not a shell line; every argument is a constant or a path derived from the run directory named on the command line of this set-up tool. No running service starts a process. No fix. |
| SQL_INJECTION_JDBC, SQL_PREPARED_STATEMENT_GENERATED_FROM_NONCONSTANT_STRING | `banking/Db.java:104`, `:105` (`migrate`) | FP | The statement text comes from the constant array `SCHEMA` (DDL only); the detector cannot see that a loop variable over a constant array is constant. No request data reaches it. No fix; the source scan test of Task 2.1 keeps guarding against concatenated SQL. |
| LDAP_INJECTION, IMPROPER_UNICODE | `common/LineServer.java:305`, `:306` (`commonName`) | FP | `LdapName` is used only to parse the subject DN of a client certificate that the TLS layer has already verified against the project CA; no directory query is made. `equalsIgnoreCase("CN")` compares an attribute type, not user text. No fix. |
| UNENCRYPTED_SERVER_SOCKET | `common/LineServer.java:92` | FP | The plain `ServerSocket` only accepts; every accepted socket is wrapped in an `SSLSocket` (TLS 1.3, client authentication where required) before a byte is read. The layering is deliberate so that the watchdog can close the raw socket. No fix. |
| UNENCRYPTED_SOCKET | `common/LineClient.java:104` | FP | The raw socket exists to bind the zone's source address and apply the connect timeout; it is wrapped by `SSLSocketFactory.createSocket(raw, ...)` with endpoint identification before use. No fix. |
| PATH_TRAVERSAL_IN | `gui/DashboardDemo.java:68` | FP | The path is the argument of a developer tool run by the user for a screenshot; it crosses no trust boundary. No fix. |
| PREDICTABLE_RANDOM | `tools/SigBenchmark.java:101`, `:168`; `gui/DashboardDemo.java:169` | FP | `java.util.Random` with a fixed seed produces benchmark payloads and demo data, on purpose reproducible. All keys, nonces, salts, tokens and passwords come from `SecureRandom` (`Crypto`, `AuthService`, `Provision`). No fix. |
| FORMAT_STRING_MANIPULATION | `city/CityController.java:80` (`seed`) | Real, low | The format argument is a constant passed by the caller, so there is no injection. But `String.format` without a locale formats digits with the default locale: on a host whose default locale uses other digits, the seeded device ids (`charger-01` ...) would not match the ids that clients send. Planned fix: `String.format(Locale.ROOT, ...)`. |
| FORMAT_STRING_MANIPULATION | `gui/Figures.java:112` (`fmtPct`) | FP | The format is built from an `int` (number of decimals) and already uses `Locale.ROOT`. No fix. |

### 3.2 Correctness and robustness

| Pattern | Location | Real / FP | Reasoning and planned fix |
|---|---|---|---|
| DM_CONVERT_CASE | `city/CityController.java:260` (`device`) | **Real, low** | `kind.name().toLowerCase()` uses the default locale. Under a Turkish default locale `"LIGHT".toLowerCase()` is `"lıght"` (dotless i; `GRID` and `CORRIDOR` are affected the same way), so the rejection text for an unknown device differs by host and a test or log filter that matches the text fails. The test host has Turkish regional settings (`LC_NUMERIC`, `LC_TIME` = `tr_TR`) with `LANG=en_US`, so it does not show the defect as configured; a machine installed in Turkish, or `java -Duser.language=tr -Duser.country=TR`, does. No security effect: the text is not used for a decision. Planned fix: `toLowerCase(Locale.ROOT)`, with a regression test that runs the lookup under `Locale.forLanguageTag("tr-TR")`. **This is the finding chosen for the before/after documentation in section 5**, because it is reproducible with one JVM option and is a realistic deployment condition for this project. |
| RV_RETURN_VALUE_IGNORED_BAD_PRACTICE | `banking/Db.java:192` (`release`) | **Real, low** | `idle.offer(back)` may return false, and when the pool is already closed the connection is not offered at all; in both cases the JDBC connection is neither pooled nor closed and leaks until the process ends. Planned fix: close the connection when the pool is closed or `offer` returns false; test: return a connection after `close()` and assert that it is closed. |
| RV_RETURN_VALUE_IGNORED_BAD_PRACTICE | `audit/AuditLog.java:236` (`awaitBatch`) | FP | The remaining time returned by `awaitNanos` is not needed: the enclosing loop recomputes the deadline from the clock on every pass. No fix. |
| NP_BOOLEAN_RETURN_NULL | `audit/WitnessClient.java:220` (`send`) | Real, low (design) | `Boolean` is used as a three-valued result (stored, refused, not delivered). The one caller handles null, so nothing fails today, but a future caller that unboxes it gets a `NullPointerException`. Planned fix: a three-valued enum. |
| NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE | `gateway/ReplayGuard.java:186`, `city/OutcomeStore.java:56` | FP | `getParent()` is null only for a root path; both files are made absolute in the constructor and are regular files below the run directory. No fix. |
| NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE | `common/KeyRegistry.java:30` | FP | `getFileName()` of an entry returned by a directory stream is never null. No fix. |
| NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE | `banking/AuthService.java:334`, `tools/AvailabilityProbe.java:131`, `tools/SigBenchmark.java:112` | FP | Each line is already inside an explicit `getParent() != null` test; the detector reports the second call of the pair because it does not know that two calls return the same value. Keeping the parent in a local variable would remove the three reports. |
| DCN_NULLPOINTER_EXCEPTION | `audit/Checkpoint.java:42`, `common/CapabilityToken.java:81` | Harmless, clean-up | Catching `NullPointerException` to treat a missing base64 field as invalid input gives the right result (the token or checkpoint is rejected) but hides the intent. Planned clean-up: explicit null test before decoding. |
| DE_MIGHT_IGNORE | `common/LineServer.java:296` (`closeQuietly`) | FP | Ignoring a failure of `close()` on a socket that is being discarded is the purpose of the helper and is commented. No fix. |
| URF_UNREAD_FIELD | `gateway/ReplayGuard.java:75` (`startTimeMs`) | Harmless, clean-up | The value is used in the constructor to compute `tsFloorMs` (line 77), which is what the restart rule of spec section 7 needs; the field itself is never read afterwards. The start-time rejection is therefore implemented. Planned clean-up: drop the field. |
| DB_DUPLICATE_BRANCHES | `gui/DashboardPanel.java:649` | Harmless, clean-up | Both branches of a conditional set the same colour (`Theme.INK`). Left over from a design change. Planned clean-up: remove the conditional. |
| FL_FLOATS_AS_LOOP_COUNTERS | `gui/DashboardPanel.java:335` | FP | The loop steps a font size from 40 down to 20 in steps of 1.0, all exactly representable. No fix. |
| BC_UNCONFIRMED_CAST_OF_RETURN_VALUE | `common/LineClient.java:112`, `common/LineServer.java:245` | FP | `SSLSocketFactory.createSocket` is specified to return an `SSLSocket`. No fix. |
| BC_UNCONFIRMED_CAST | `gui/DashboardPanel.java:682` | FP | `Graphics` to `Graphics2D` in a Swing paint method, guaranteed by the toolkit. No fix. |
| THROWS_METHOD_THROWS_CLAUSE_BASIC_EXCEPTION (5) | `main` of `CityMain:243`, `CryptoMain:138`, `EmergencyMain:156`, `DashboardDemo:55`, `Provision:86` | FP | `main(String[]) throws Exception` ends the process with a stack trace on a start-up failure, which is the intended behaviour of an entry point. No fix. |
| THROWS_METHOD_THROWS_RUNTIMEEXCEPTION | `gateway/SecureCommandProcessor.java:380` (`audit`) | FP | The method rethrows the exception it caught after recording that the audit failed, so the command is not acknowledged without an audit record. That is the required behaviour. No fix. |
| DMI_RANDOM_USED_ONLY_ONCE (2, priority 1) | `tools/SigBenchmark.java:101`, `:168` | FP | One seeded `Random` per benchmark fills one payload; see PREDICTABLE_RANDOM. No fix. |
| SE_TRANSIENT_FIELD_NOT_RESTORED (4) | `gui/AlertTableModel.java` (`rows`, `zone`), `gui/ChartPanel.java` (`samples`, `series`) | FP | Swing base classes are `Serializable`; these components are never serialised. No fix. |

### 3.3 Threads

| Pattern | Location | Real / FP | Reasoning and planned fix |
|---|---|---|---|
| AT_UNSAFE_RESOURCE_ACCESS_IN_THREAD (13) | `audit/AuditLog.java:213`, `:228` (2), `:240` (2), `:246`, `:249`, `:252` (2), `:273`, `:275`, `:283`, `:284` (`writeLoop`, `awaitBatch`, `commit`) | FP | The queues, counters and the file channel named in these reports are touched by the single writer thread or while the log's lock is held (`wake` is a condition of that lock). The detector does not model `ReentrantLock`/`Condition`. `AuditLogTest` and `PriorityIsolationTest` exercise the concurrency. No fix. |
| AT_UNSAFE_RESOURCE_ACCESS_IN_THREAD (4) | `tools/AvailabilityProbe.java:247`, `:261`, `:270`, `:277` (`timerLoop`, `fire`, `sweep`) | FP | `inFlight` and the counters are owned by the timer thread; results from pool threads arrive through `settle`, which is synchronised. No fix. |
| IS2_INCONSISTENT_SYNC | `common/LineServer.java:126` (`serverSocket`) | Real, low | `serverSocket` is written under the lock in `start`/`stop` and read without it by the acceptor thread. The acceptor is started after the assignment, so it sees the value (thread start is a happens-before edge), but the invariant is not visible in the code. Planned fix: make the field `volatile` or hand the socket to the acceptor as a parameter. |
| IS2_INCONSISTENT_SYNC (2) | `emergency/EmergencyMain.java:111` (`allowedPeers`), `:123` (`overrides`) | Real, low | Same shape: assigned in the synchronised `start`, read by handler threads without the lock. Safe today because the server that calls the handler is started after both assignments. Planned fix: `volatile`, or build both before the object is published and make them `final`. |
| USO_UNSAFE_METHOD_SYNCHRONIZATION (7) | `city/CityMain.java:121`, `:181`, `:228`, `:233`; `emergency/EmergencyMain.java:103`, `:136`, `:151` | FP | Synchronising on `this` in a class whose instance is created in `main` and by tests, and handed to no untrusted code; nobody else can take the monitor. No fix. |

### 3.4 Exposed internal representation

| Pattern | Location | Real / FP | Reasoning and planned fix |
|---|---|---|---|
| EI_EXPOSE_REP (7), EI_EXPOSE_REP2 (7) | `monitoring/MetricCollector.java:92` (`ProcView`: `counters`, `rates`, `gauges`, `timings`), `:105` (`Snapshot`: `procs`, `alerts`, `rejected`) | FP | The records are documented as immutable views, and `current()` (lines 222 to 239) builds every one of them from a fresh copy wrapped in `Collections.unmodifiableMap` or `List.copyOf`, so no live map of the collector leaves it. The detector looks at the record alone. Optional hardening: compact constructors that copy, which would make the guarantee local to the record and remove the 14 reports. |
| EI_EXPOSE_REP, EI_EXPOSE_REP2 | `common/PeerInfo.java:9` (`address`) | FP | `InetAddress` has no mutator. No fix. |
| EI_EXPOSE_REP, EI_EXPOSE_REP2 | `gui/ChartPanel.java:33` (`Series.dash`) | Harmless, clean-up | A `float[]` dash pattern is stored and returned without a copy; callers pass constants. Clean-up: clone in the compact constructor. |
| EI_EXPOSE_REP | `gui/DashboardPanel.java:119` (`alertModel`) | FP | The table model is meant to be shared with the table. No fix. |
| EI_EXPOSE_REP2 | `banking/AuthService.java:160` (`db`), `gateway/PaymentCommandProcessor.java:59` (`outcomes`) | FP | Constructor injection of a collaborator (`Db`, `OutcomeStore`); sharing the object is the design. No fix. |

## 4. What the analysis does and does not show

- It supports the injection claims of the threat model: the only SQL and command-execution
  reports are a constant DDL array and the set-up tool's `keytool` call, and there is no report in
  the request-handling paths of `banking`, `gateway`, `city`, `crypto` or `emergency`.
- It does not prove their absence. SpotBugs works on patterns in byte code; the claims rest on
  the tests (`AttackClient` cases, the source scan for concatenated SQL) and on the review.
- "Memory safety" in the sense of the brief is given by the JVM (bounds-checked arrays, no manual
  memory management). The input-safety part is the strict JSON codec (size and depth limits) and
  the envelope field patterns, which SpotBugs does not judge; fuzzing the codec with Jazzer is the
  optional complement named in spec section 8.

## 5. The documented fix (to be completed after the fix is merged)

Finding: `DM_CONVERT_CASE` at `city/CityController.java:260`.

Before (current code):

```java
throw new IllegalArgumentException("unknown " + (kind == null ? "device" : kind.name().toLowerCase())
        + ": " + id);
```

Planned after:

```java
throw new IllegalArgumentException("unknown " + (kind == null ? "device" : kind.name().toLowerCase(Locale.ROOT))
        + ": " + id);
```

To record here once done:

| Item | Value |
|---|---|
| Commit of the fix | _to fill_ |
| Regression test (name, what it asserts) | _to fill_ |
| Test output before the fix under `-Duser.language=tr -Duser.country=TR` | _to fill_ |
| Findings in `spotbugs-before` / `spotbugs-after` | 92 / _to fill_ |
| Patterns that disappeared in the after run | _to fill_ |
| Screenshots | `spotbugs-before.html` summary and the DM_CONVERT_CASE entry; `spotbugs-after.html` summary |

Other planned fixes from section 3, in order: `Db.release` connection leak; `IS2_INCONSISTENT_SYNC`
in `LineServer` and `EmergencyMain`; `String.format(Locale.ROOT, ...)` in `CityController.seed`;
`WitnessClient.send` result type; then the clean-ups (`DCN_NULLPOINTER_EXCEPTION` twice, the unread
field, the duplicate branch, the `float[]` copy).
