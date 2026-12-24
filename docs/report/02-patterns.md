# 2. Design Patterns

The five patterns asked for by the brief are each carried by named classes; the class comment of
every participant states the pattern and its role. Diagrams: `diagrams/class-overview.drawio`
(all packages on one page), `diagrams/pattern-*.drawio` (one diagram per pattern with full
members and role labels) and `diagrams/class.drawio` (complete reference). The code excerpts
below are taken from `src/tr/smartcity/` and shortened only by omitting comments.

| Pattern | Role | Class |
|---|---|---|
| Singleton | Singleton | `gateway.SecurityGateway`, `city.CityController` |
| Command | Command | `city.ActuationCommand` |
| | ConcreteCommand | `UnlockChargerCommand`, `OpenTransitGateCommand`, `ThrottleMeterCommand`, `ToggleStreetlightCommand`, `EmergencyOverrideCommand` |
| | Client (simple factory) | `city.CommandFactory` |
| | Invoker | `gateway.SecureCommandProcessor.executeAndAudit` |
| | Receiver | `city.CityController` |
| Adapter | Target | `crypto.CryptoPaymentProvider` |
| | Adapter | `crypto.CryptoGatewayAdapter` |
| | Adaptee | `crypto.ThirdPartyCryptoApi` (`SimulatedCryptoApi` stands in for the vendor) |
| | Client | `crypto.CryptoMain` in the sandbox; `banking.PaymentService` through `crypto.CryptoClient` |
| Observer | Subject | `monitoring.SecurityEventBus`; `legacy.LegacyFileWatcher` |
| | Observer | `monitoring.SecurityEventObserver`; `legacy.FileEventObserver` |
| | ConcreteObserver | `MetricsObserver`, `AlertObserver`, `AuditObserver`; `ConsoleObserver`, `CoalescingObserver`, `EmailObserver` |
| Template Method | AbstractClass | `gateway.SecureCommandProcessor` (template method `process`) |
| | ConcreteClass | `gateway.PaymentCommandProcessor`, `gateway.EmergencyCommandProcessor` |

## 2.1 Singleton: `SecurityGateway` and `CityController`

**Intent here.** The decision whether a command is authentic and authorised must be taken in one
place with one set of keys, and the simulated devices must have one owner. Two listeners with
their own copies could disagree about a key, a token rule or the state of a charger.

**Participants.** `SecurityGateway` holds the issuers' public keys and the authority key
(`init`), and offers `checkToken` and `checkSignature`. `CityController` holds the device table
(one lock per device) and the actuation methods. Both use the initialisation-on-demand holder
idiom: a private constructor and a nested `Holder` class whose static field the JVM initialises
once, lazily and thread-safely, without a lock on the read path.

**Why it fits.** The gateway holds public keys only, so the one object that every command passes
through can verify but never forge. Until `init` is called it refuses everything, so there is no
window in which a second, unconfigured instance could accept a command.

**Scalability, maintainability, responsiveness.** The gateway's trust material is one immutable
object behind a volatile reference and its checks keep no state, so any number of worker threads
call it without contention. A new key or rule is changed in one class. The controller never
holds two device locks, so a slow caller on one device does not delay another.

```java
public final class SecurityGateway {
    private static final class Holder {
        static final SecurityGateway INSTANCE = new SecurityGateway();
    }
    private volatile Trust trust;          // null until init(): everything is refused
    private SecurityGateway() { }
    public static SecurityGateway getInstance() {
        return Holder.INSTANCE;
    }
}
```

## 2.2 Command: the `ActuationCommand` hierarchy

**Intent here.** A request to move a physical device is turned into an object only after it has
passed every check, and the code that checks never names a concrete device operation.

**Participants.** On the wire the request is a signed `Envelope` (Ed25519 signature over the
canonical bytes, 128-bit nonce, sequence number, timestamp, capability token). `CommandFactory`
builds the `ActuationCommand` from a verified envelope and validates target and parameters at
creation, so `execute` cannot fail on bad input. The five concrete commands are records with one
line of behaviour each. `SecureCommandProcessor.executeAndAudit` is the invoker and
`CityController` the receiver.

**Why it fits.** The brief asks for actuation commands "wrapped with HMAC/digital signatures and
nonces". Separating the signed wrapper (`Envelope`) from the executable object
(`ActuationCommand`) means an unverified request never exists as something that can be executed.

**Scalability, maintainability, responsiveness.** A new device operation is one record and one
`case` in the factory; the verification pipeline, the audit record and the receipt are unchanged.
Commands are immutable and hold no lock; the receiver locks one device for the state change only.

```java
public record ThrottleMeterCommand(String target, int percent) implements ActuationCommand {
    @Override
    public String type() {
        return "THROTTLE_METER";
    }
    @Override
    public String execute(CityController c) {
        return c.throttleMeter(target, percent);
    }
}
```

## 2.3 Adapter: `CryptoGatewayAdapter`

**Intent here.** The third-party cryptocurrency API is stringly typed (`call(method, rawArgs)`
returning `OK;key=value;...` or `ERR;reason`) and untrusted. The bank needs a typed interface and
a single point where foreign data is sanitised.

**Participants.** `CryptoPaymentProvider` (Target: `quote`, `settle`, records `Quote` and
`Settlement`), `CryptoGatewayAdapter` (Adapter), `ThirdPartyCryptoApi` (Adaptee). The adapter runs
inside the sandbox process (`CryptoMain`, port 9100). In the banking process `CryptoClient`
implements the same Target as a remote proxy with a 100 ms deadline, a circuit breaker and a
second validation of every reply field, so `PaymentService` depends on the Target only.

**Why it fits.** Every field that crosses from the vendor passes `Sanitizer` in exactly one class,
and every failure becomes a `CryptoException` with a code. The adapter owns no key and no route
to the city, so the pattern boundary coincides with the sandbox boundary.

**Scalability, maintainability, responsiveness.** Another provider or asset means another Adaptee
and at most a change in the adapter; the bank is untouched. The deadline and the breaker keep a
hanging provider from holding payment threads, so only crypto payments degrade.

```java
public Quote quote(String asset, long fiatMinor) {
    try {
        Sanitizer.asset(asset);
        Sanitizer.fiatMinor(fiatMinor);
    } catch (IllegalArgumentException e) {
        throw new CryptoException(Code.BAD_REQUEST, e.getMessage());
    }
    Map<String, String> f = call("quote", "asset=" + asset + ";fiat=" + fiatMinor, Set.of("id", "units", "exp"));
    return new Quote(Sanitizer.quoteId(f.get("id")), asset,
            Sanitizer.assetUnits(Sanitizer.number(f.get("units"))),
            Sanitizer.expiry(Sanitizer.number(f.get("exp")), clockMs.getAsLong()));
}
```

(The second validation block is also wrapped in a `try` that maps failures to `BAD_REPLY`.)

## 2.4 Observer: `SecurityEventBus` and `LegacyFileWatcher`

**Intent here.** The component that detects an event (a refused command, a failed officer login,
a changed legacy file) must not know, wait for or be endangered by the components that react.

**Participants.** `SecurityEventBus` (Subject) with `subscribe`, `unsubscribe` and `publish`;
`SecurityEventObserver` (Observer); `MetricsObserver` (a counter `reject.<reason>`),
`AlertObserver` (a coalesced alert to the monitor) and `AuditObserver` (a `SECURITY_EVENT` audit
record). The gateway reports refusals through its own one-method hook `RejectionListener`;
`CityMain` bridges that hook to `bus.publish`, so the `gateway` package has no dependency on
`monitoring`. In the bonus part `LegacyFileWatcher` is the Subject, `FileEventObserver` the
Observer, and `ConsoleObserver`, `EmailObserver` and `CoalescingObserver` (a decorator that
rate-limits the observer it wraps) the ConcreteObservers.

**Why it fits.** Intrusion telemetry, alerting and audit notification are three independent
reactions to the same fact, which is the case the pattern is meant for, and the brief asks for
exactly these three.

**Scalability, maintainability, responsiveness.** `publish` only offers the event to a bounded
queue; one dispatcher thread delivers it. Under an attack that produces events faster than they
are consumed the bus drops and counts instead of blocking a worker, and an observer that throws
is counted and skipped. A new reaction is one class and one `subscribe` call.

```java
public boolean publish(SecurityEvent e) {
    if (e != null && !closed && queue.offer(e)) {
        return true;                       // never blocks the request path
    }
    dropped.incrementAndGet();
    return false;
}
// dispatcher thread:
for (SecurityEventObserver o : observers) {
    try { o.onEvent(e); } catch (Throwable ex) { observerErrors.incrementAndGet(); }
}
```

## 2.5 Template Method: `SecureCommandProcessor.process`

**Intent here.** The order of the security checks is part of the security argument: the
signature must be verified before replay state is touched, and nothing may be executed before
all checks have passed. That order is therefore fixed once, in a `final` method.

**Participants.** `SecureCommandProcessor.process` runs `verifyTransportSession`, a strict parse,
`checkRBAC`, `validateNonceAndSignature` and `executeAndAudit`, and turns any
`RejectedException` into a signed `REJECTED` receipt, an audit record and a call to the
`RejectionListener`. The concrete classes supply what differs per listener through two abstract
operations (`allowedPeerCns`, `allowedTypes`) and six hooks. `PaymentCommandProcessor` (port
9443) adds idempotency per payment id through `OutcomeStore` and answers `QUERY_OUTCOME`;
`EmergencyCommandProcessor` (port 9444) gives its audit records priority and answers
`GET_TELEMETRY`.

**Why it fits.** It matches the routine named in the brief (`verifyTransportSession()` ->
`checkRBAC()` -> `validateNonceAndSignature()` -> `executeAndAudit()`); the parse step sits
between the first two because nothing can be authorised before it has a strict form. A subclass
cannot reorder or skip a step, which a test checks by reflection (`process` is final).

**Scalability, maintainability, responsiveness.** A third listener is one subclass of a few
lines. Each listener has its own processor instance, pool and queue, so the two share only the
gateway, the device table and the audit writer; that is what the priority isolation of
section 4 rests on. Rejects of unauthenticated input are audited at most 50 times a second, so a
flood of forged commands cannot fill the disk or stall the writer.

```java
public final String process(String line, PeerInfo peer) {
    String cmdHash = Crypto.hex(Crypto.sha256(line.getBytes(StandardCharsets.UTF_8)));
    Envelope e = null;
    try {
        verifyTransportSession(peer);                 // step 1: who is connected
        e = parse(line);                              // step 2: strict format
        checkRBAC(e, peer);                           // step 3: capability token and scope
        validateNonceAndSignature(e);                 // step 4: signature first, then replay state
        return executeAndAudit(e, cmdHash, peer);     // step 5: actuate, audit, sign the receipt
    } catch (RejectedException x) {
        return reject(x.reason(), x.getMessage(), e, cmdHash, peer);
    }
}
```

(Shortened: the real method also takes a per-payment lock around steps 4 and 5 and maps any
`RuntimeException` to `INTERNAL`.)
