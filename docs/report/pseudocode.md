# Pseudocode

Deliverable D.1. Each block names the class that implements it under `src/tr/smartcity/`; the
pseudocode follows the code as built, with error handling reduced to what decides the outcome.
Diagrams: `diagrams/sequence-payment.drawio`, `diagrams/sequence-emergency.drawio`,
`diagrams/pattern-*.drawio`.

Contents: 1. command verification pipeline; 2. payment life cycle; 3. reconciler;
4. replay guard; 5. token bucket and admission; 6. audit append and checkpoint;
7. observer dispatch; 8. authenticated metric datagrams.

## 1. Command verification pipeline (Template Method)

Implemented by `SecureCommandProcessor.process()` (Template Method). The order of the steps
is fixed in the base class; the two listeners differ only in the values marked *hook*.

```
function PROCESS(line, peer) -> signed reply            // final: subclasses cannot reorder
    cmdHash <- SHA256(line)
    envelope <- none
    try
        VERIFY_TRANSPORT_SESSION(peer)                   // step 1
        envelope <- PARSE(line)                          // step 2
        CHECK_RBAC(envelope, peer)                       // step 3
        lock <- LOCK_FOR(IDEMPOTENCY_KEY(envelope))      // hook: payment id, or none
        with lock held
            VALIDATE_NONCE_AND_SIGNATURE(envelope)       // step 4
            return EXECUTE_AND_AUDIT(envelope, cmdHash, peer)   // step 5
    on REJECTED(reason)        -> return REJECT(reason, envelope, cmdHash, peer)
    on any other failure       -> return REJECT(INTERNAL, envelope, cmdHash, peer)

function VERIFY_TRANSPORT_SESSION(peer)
    if peer.certificateCN not in ALLOWED_CNS             // hook: {banking} | {emergency, monitor}
       or peer.address not in ALLOWED_ADDRESSES then reject BAD_SESSION

function PARSE(line)
    envelope <- strict JSON decode (size, depth, exact fields, identifier patterns)
    if decoding fails then reject BAD_INPUT              // the raw text is never logged

function CHECK_RBAC(envelope, peer)                      // SecurityGateway (Singleton)
    token <- decode(envelope.cap)
    if token malformed, not signed by the authority, or expired       then reject BAD_TOKEN
    if token.subject != envelope.keyId                                then reject BAD_TOKEN
    if envelope.keyId does not belong to peer.certificateCN           then reject BAD_TOKEN
    if no scope of token matches envelope.type : envelope.target      then reject OUT_OF_SCOPE
    if envelope.type not in ALLOWED_TYPES                             then reject OUT_OF_SCOPE   // hook
    // QUERY_OUTCOME (normal listener) needs a genuine token but no scope

function VALIDATE_NONCE_AND_SIGNATURE(envelope)
    if not Ed25519_VERIFY(publicKey[envelope.keyId], canonical(envelope), envelope.sig)
        then reject BAD_SIGNATURE                        // replay state not touched yet
    if HAS_RECORDED_OUTCOME(envelope) then return        // hook: a retry of a known payment
    under the lock of envelope.keyId                     // ReplayGuard, one atomic step
        if ts before city start or |now - ts| > 5 s            then reject STALE_TIMESTAMP
        if nonce in cache                                      then reject REPLAY_NONCE
        if seq already seen or more than 1024 below highest    then reject REPLAY_SEQUENCE
        record nonce (kept 10 s) and seq

function EXECUTE_AND_AUDIT(envelope, cmdHash, peer)
    reply <- ANSWER_WITHOUT_ACTUATION(envelope)          // hook, see below
    if reply exists then return reply
    command <- COMMAND_FACTORY(envelope)                 // unknown device or bad parameter: BAD_INPUT
    if payment id present then durably write marker BEGIN(paymentId, type, target)
    state <- command.execute(CityController)             // one device lock, state change only
    idx <- AUDIT_APPEND(EXECUTED, envelope, state)       // blocks until on disk
    receipt <- SIGN(cmdId, paymentId, cmdHash, EXECUTED, idx, now)
    if payment id present then durably write DONE(paymentId, receipt)
    return receipt
    // a failure after BEGIN returns status IN_DOUBT, never REJECTED

function ANSWER_WITHOUT_ACTUATION(envelope)
    normal listener:
        QUERY_OUTCOME      -> audit; return stored receipt | UNKNOWN_PAYMENT | IN_DOUBT
        payment has receipt-> same type and target? audit DUPLICATE, return the stored receipt unchanged
                              otherwise reject BAD_INPUT
        payment has only a marker -> audit; return IN_DOUBT (never actuate again)
    priority listener:
        GET_TELEMETRY      -> read segment; audit; return signed readings
    otherwise              -> nothing (the command is executed)

function REJECT(reason, envelope, cmdHash, peer)
    notify the rejection listener (security event)
    idx <- -1
    if the command was authenticated, or fewer than 50 unauthenticated rejects were audited this second
        idx <- AUDIT_APPEND(REJECTED, reason, count of rejects left out since the last one)
    else count it only                                   // a flood cannot fill the disk
    return SIGN(cmdId or cmdHash, paymentId, cmdHash, REJECTED, reason, idx, now)
```

What the bank's reconciler does with a reply for payment *p*: an `EXECUTED` receipt naming *p*
commits; a `REJECTED` receipt whose `cmdId` is the bank's own command releases the funds;
`UNKNOWN_PAYMENT` means resend (new nonce, same payment id); `IN_DOUBT`, `BUSY` or no reply
keep the funds reserved, and `IN_DOUBT` is settled only by a manual, audited action.

## 2. Payment life cycle

Implemented by `banking.PaymentService.pay` and `banking.CityLink`. Fiat payment that actuates a
device (`EV_CHARGE`, `TRANSIT_PASS`); a `UTILITY` payment reduces the debt and commits locally.

```
function PAY(session, request) -> (paymentId, state, receipt)
    validate service, target pattern, amount range, method          // else 400
    if request has idempotency key and a payment of this user has it
        then return that payment's current result                    // same key, other details: 409
    in one transaction                                               // PreparedStatement only
        lock the account row (SELECT ... FOR UPDATE)
        if balance - reserved < amount then fail 402                 // nothing reserved
        reserved <- reserved + amount
        insert payment(id, user, service, target, amount, state = RESERVED)
    command <- CITY_LINK.COMMAND(type for service, target, {paymentId})
    store command text and cmdId; state <- SENT                      // before it leaves the bank
    try
        receipt <- CITY_LINK.SEND(command)
    on any I/O failure or unverified reply
        state <- PENDING_RECONCILE; return                           // funds stay reserved
    return APPLY(payment, command, receipt)

function APPLY(payment, command, receipt)
    if receipt.status = EXECUTED and receipt.paymentId = payment.id
        in one transaction: balance -= amount; reserved -= amount; state <- COMMITTED
    else if receipt.status = REJECTED and receipt.reason in {BAD_INPUT, OUT_OF_SCOPE, BAD_TOKEN, BAD_SIGNATURE}
            and receipt.cmdId = command.cmdId and receipt.cmdHash = SHA256(command text)
        in one transaction: reserved -= amount; state <- RELEASED
    else                                                             // BUSY, STALE_TIMESTAMP, IN_DOUBT, ...
        state <- PENDING_RECONCILE

function CITY_LINK.COMMAND(type, target, params)
    seq <- next number from a counter persisted in blocks of 1000    // survives a restart
    return SIGN_Ed25519(key, canonical{v, type, target, params, issuer, keyId, capabilityToken,
                                       nonce = 128 random bits, seq, ts = now})

function CITY_LINK.SEND(command)
    reply <- one request line over the kept-alive mutual-TLS connection to city:9443
    receipt <- parse reply
    if not VERIFY(cityReceiptKey, receipt) then fail UNVERIFIED
    if receipt.cmdId != command.cmdId
       and not (receipt.status = EXECUTED and receipt.paymentId = command.paymentId) then fail UNVERIFIED
    if receipt.reason = REPLAY_SEQUENCE then move the counter to a fresh block
    return receipt
```

Crypto payment (`method = CRYPTO`), before the steps above: insert the row with the unique
`txRef` (a reused reference fails 409); `quote` then `settle` through `CryptoPaymentProvider`
(100 ms deadline, circuit breaker); not confirmed: delete the row; no answer to settle: state
`RELEASED`, `refund_state = UNCONFIRMED`; confirmed: continue at "command", with no fiat reserved.

## 3. Reconciler

Implemented by `banking.Reconciler.runOnce`, scheduled every 2 s.

```
function RECONCILE_ONCE()
    for each payment p that is due                                   // PENDING_RECONCILE, or SENT / RESERVED left by a stopped bank
        if p is a crypto payment whose settlement is unconfirmed then skip
        try
            answer <- CITY_LINK.QUERY_OUTCOME(p.id)                  // signed QUERY_OUTCOME envelope
        on failure -> BACKOFF(p); continue
        case answer.status
            EXECUTED for p.id   -> commit p
            UNKNOWN_PAYMENT     -> if now - p.lastSent > resendAfterMs       // > 2 x replay window
                                       command <- CITY_LINK.COMMAND(same type, target, {p.id})   // new nonce, seq, ts
                                       store command; receipt <- CITY_LINK.SEND(command)
                                       APPLY(p, command, receipt)
            IN_DOUBT, REJECTED query, anything else -> BACKOFF(p)   // funds stay reserved

function BACKOFF(p)
    p.attempts <- p.attempts + 1
    p.nextDue <- now + min(backoffMs * 2^(attempts - 1), maxBackoffMs)
    if p.attempts mod alertAfter = 0 then raise alert reconcile_stuck
```

## 4. Replay guard

Implemented by `gateway.ReplayGuard.accept`; called only after the signature has been verified.

```
function ACCEPT(issuer, nonce, seq, ts, now)
    s <- state of issuer (created on first use)
    under the lock of s                                              // one atomic step per issuer
        if ts < startFloor or ts < now - window or ts > now + window then reject STALE_TIMESTAMP
        drop nonces whose expiry has passed
        if nonce in s.nonces then reject REPLAY_NONCE
        if seq <= s.highest and (s.highest - seq >= seqWindow or s.seen[seq mod seqWindow])
            then reject REPLAY_SEQUENCE
        // all three passed: only now is state changed
        add nonce with expiry now + 2 * window
        if seq > s.highest then slide the window to seq (clear the bits that left it)
        s.seen[seq mod seqWindow] <- true
    once a second: save the highest sequence number of every issuer to the state file
```

`window` = 5000 ms, `seqWindow` = 1024. `startFloor` is the city's start time, so nothing captured
before a restart can be replayed into the empty nonce cache.

## 5. Token bucket and admission

Implemented by `banking.TokenBucket`, `banking.RateLimiter` and `banking.ApiHandlers.handle`.

```
function TRY_TAKE(bucket, now)                                       // one token per request
    elapsed <- now - bucket.last   (0 on first use; a clock that steps back earns nothing)
    bucket.tokens <- min(bucket.burst, bucket.tokens + elapsed * bucket.ratePerSec)
    bucket.last <- now
    if bucket.tokens >= 1 then bucket.tokens <- bucket.tokens - 1; return true
    return false

function ALLOW(ip, now)
    b <- bucket of ip; if maxTracked addresses are already tracked, one shared bucket for the rest
    return TRY_TAKE(b, now) and TRY_TAKE(globalBucket, now)

function HANDLE(request)                                             // on the small intake pool
    if not ALLOW(request.sourceAddress, now) then answer 429; return
    if the bounded worker queue is full          then answer 503; return
    hand over to a worker:                                           // everything expensive happens here
        Origin not allowed -> 403; unknown route or method -> 404 / 405
        body too large or wrong type -> 413 / 415; malformed JSON -> 400
        session = AUTH.REQUIRE(bearer token) -> 401 on failure
        run the operation
```

Only a request that passed the limiter can take a place in the worker queue, so a flood from a
few addresses is turned away before it can crowd legitimate requests out of that queue.
Configured values (`config/hardened.properties`): 20 requests/s and burst 40 per address, 400
requests/s in total, 32 workers, queue 128.

## 6. Audit append and checkpoint

Implemented by `audit.AuditLog`, `audit.WitnessClient` and `audit.WitnessStore`.

```
function APPEND(record, priority) -> index                           // called by a command worker
    put (record, future) into priorityQueue if priority else normalQueue
    wait for future                                                  // returns only when the record is on disk

writer thread WRITE_LOOP()
    loop
        batch <- up to 256 pending records, ALL priority records first, then normal ones
                 (waits up to 5 ms for more normal records; never while a priority record waits)
        for each record in batch
            line <- idx | ts | prevHash | record | SHA256(idx | ts | prevHash | record)
            write line; prevHash <- that hash; idx <- idx + 1
        force the file to disk once                                  // group commit
        complete the futures of the batch with their indices
        CHECKPOINT_IF_DUE()

function CHECKPOINT_IF_DUE()
    if no record since the last checkpoint then return
    if records since last checkpoint >= 50 or 2 s have passed since the last checkpoint
        c <- SIGN_Ed25519(cityAuditKey, {idx of head, headHash, ts})
        try sink(c)                                                  // WitnessClient: bounded queue, own sender thread
        on failure: keep the records unattested and retry later      // never stops command processing

witness WITNESS_ACCEPT(checkpoint)                                   // monitor process, port 9701, CN city only
    if signature invalid                           then refuse
    if idx = last.idx and headHash = last.headHash then answer OK    // repeat after a restart or a lost reply
    if idx <= last.idx                             then record conflict, raise alert, refuse
    append checkpoint + witness countersignature; force to disk; answer OK
```

`AuditVerifier.verify` recomputes every hash of the log and requires each witnessed checkpoint to
equal the chain's hash at its index; it reports the first bad index.

## 7. Observer dispatch

Implemented by `monitoring.SecurityEventBus` and its observers; `city.CityMain` connects the
gateway's `RejectionListener` to the bus.

```
function ON_REJECTED(processor, reason, detail, peer)                // on the command's worker thread
    PUBLISH(SecurityEvent.rejected("city", reason, detail))

function PUBLISH(event) -> accepted?
    if the bounded queue has room then enqueue; return true          // never blocks
    dropped <- dropped + 1; return false

dispatcher thread DISPATCH_LOOP()
    loop
        event <- next from queue
        for each observer in subscribers
            try observer.ON_EVENT(event)
            on any failure: observerErrors <- observerErrors + 1     // the others still get the event

MetricsObserver.ON_EVENT(e):  count "reject.<reason>" or "event.<kind>"
AlertObserver.ON_EVENT(e):    rejection -> emitter.alertCoalesced("alert.<reason>", detail)   // one per reason per second
                              ALERT     -> emitter.alert("alert.<kind>", detail)
AuditObserver.ON_EVENT(e):    at most 20 records a second: auditLog.append(SECURITY_EVENT record); count the rest
```

The legacy watcher (bonus) uses the same shape: `LegacyFileWatcher` notifies each
`FileEventObserver` once a changed file has been stable for `settleMs`; `CoalescingObserver`
forwards at most one call per interval and file to `EmailObserver`, which exports a time-stamped
copy and sends it.

## 8. Authenticated metric datagrams

Implemented by `monitoring.MetricEmitter` and `monitoring.MetricCollector`.

```
emitter, once a second (alerts at once):
    for each counter, gauge, timing summary and queued alert
        d <- {proc, kind, name, value, ts = now, ctr = ctr + 1}
        d.mac <- HMAC_SHA256(metricsKey[proc], canonical(d))
        send d as one UDP datagram to monitor:9700                   // errors are counted, never raised

collector RECEIVE(datagram, sourceAddress)
    if size > 1024 or sourceAddress unknown                 then drop
    if more than 2000 datagrams this second from the source then drop
    d <- strict JSON; if malformed or d.proc unknown        then drop
    if sourceAddress != registeredAddress[d.proc]           then drop
    if not constantTimeEquals(d.mac, HMAC_SHA256(key[d.proc], canonical(d without mac))) then drop
    if |now - d.ts| > 5 s or d.ctr <= lastCtr[d.proc]       then drop        // replay
    if d.proc = crypto and d.name does not start with "crypto." then drop
    if the per-process budget (50 metrics, 20 alerts a second) is spent then drop
    lastCtr[d.proc] <- d.ctr; update counters, gauges, timings or alerts; mark crypto data untrusted
    // every drop is counted under monitor.rejected with its cause
```
