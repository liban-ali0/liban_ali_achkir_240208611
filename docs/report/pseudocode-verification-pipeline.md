# Pseudocode: the command verification pipeline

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
