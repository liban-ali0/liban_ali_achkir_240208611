# 3. Transaction Consistency Across the IT/OT Bridge

A payment changes two things that live in different processes and zones: money in the bank's
database and a device in the city. No distributed transaction joins them, and the link between
them can lose a request or a reply. The design goal is therefore stated as two invariants and one
liveness property:

- **I1** a device is actuated at most once per payment;
- **I2** reserved funds are released only on proof that the city refused the command, never by
  timeout and never by the bank's own judgement;
- **L1** every payment eventually reaches `COMMITTED` or `RELEASED`, or is flagged to an operator.

Sequence diagram: `diagrams/sequence-payment.drawio`. Pseudocode: `pseudocode.md`, sections 2 and 3.

## 3.1 Payment life cycle (`banking.PaymentService`)

| State | Meaning | Entered when |
|---|---|---|
| `RESERVED` | The amount is reserved on the account and the payment row exists | One SQL transaction that locks the account row (`SELECT ... FOR UPDATE`), so concurrent payments cannot reserve more than the balance; insufficient funds answer `402` with nothing reserved |
| `SENT` | The signed command, its `cmdId` and its exact text are stored | Before the command leaves the bank, so a restarted bank knows what it sent |
| `COMMITTED` | Balance and reservation are both reduced by the amount | A receipt signed by the city says `EXECUTED` for this payment id |
| `RELEASED` | Only the reservation is reduced | A receipt signed by the city says `REJECTED` with a definitive reason (`PaymentService.FINAL_REASONS`: `BAD_INPUT`, `OUT_OF_SCOPE`, `BAD_TOKEN`, `BAD_SIGNATURE`) and carries the `cmdId` and hash of the very command stored for the payment |
| `PENDING_RECONCILE` | The outcome is unknown; funds stay reserved | No reply, a timeout, a reply that fails verification, a retryable rejection (`STALE_TIMESTAMP`, `BUSY`, `INTERNAL`, `REPLAY_*`, `BAD_SESSION`) or `IN_DOUBT` |

`CityLink` enforces the "proof" part of I2: a reply is passed on only if it is signed by the
`city-receipt` key and bound to what was sent (the `cmdId` of the envelope, or the stored
`EXECUTED` receipt of the same payment id). Anything else is an `UnverifiedReplyException`, which
like every `IOException` means "outcome unknown", not "rejected". The public API maps the states
to `200` (`COMMITTED`), `202` (pending) and `409` (`RELEASED`); a client may repeat a request
with an `Idempotency-Key` header and receives the result of the first one.

Service to command: `EV_CHARGE` sends `UNLOCK_CHARGER`, `TRANSIT_PASS` sends `OPEN_TRANSIT_GATE`,
and `UTILITY` actuates nothing (it reduces the utility debt and commits locally in one
transaction). `THROTTLE_METER` is never sent on the payment path: only `DelinquencyJob` sends it,
over a second `CityLink` with its own key and capability token (`banking-delinquency`).

## 3.2 Idempotency in the city (`gateway.PaymentCommandProcessor`, `city.OutcomeStore`)

I1 is enforced where the device is, not where the money is. For a payment id without a record
the processor's order is: replay check, durable `BEGIN` marker, actuation, audit record, signed
receipt, durable `DONE` with the receipt, reply. Commands of one payment id run one at a time
(a striped lock taken in the template method). Afterwards:

- a correctly signed command with the same payment id, type and target is answered with the
  stored receipt, unchanged, and nothing is actuated; it skips the replay check, because the
  reconciler legitimately resends with a new nonce;
- a payment with `BEGIN` but no `DONE` (the city stopped between the two) is answered
  `IN_DOUBT` and is never actuated again;
- only `EXECUTED` outcomes are stored, so a rejected command leaves no record and a corrected
  one can be accepted.

`OutcomeStore` is an append-only journal; both writes are forced to disk before the method
returns, with one `force` shared by concurrent writers.

## 3.3 Reconciliation (`banking.Reconciler`)

Every 2 s (`banking.reconcile.periodMs`) the reconciler takes the payments in
`PENDING_RECONCILE`, and `SENT` or `RESERVED` ones left behind by a bank that stopped
mid-payment, and asks the city with a signed `QUERY_OUTCOME {paymentId}`:

| Answer (signed by the city) | Action |
|---|---|
| The stored `EXECUTED` receipt of this payment | Commit |
| `UNKNOWN_PAYMENT` (no command for it was ever accepted) | Once the last command is older than `resendAfterMs`, store and send the command again as a new envelope (new nonce, sequence number and time, same payment id) and apply its receipt |
| `IN_DOUBT`, a refused query, an unverifiable answer, no answer | Leave the payment as it is; retry with exponential backoff up to `maxBackoffMs`; every `alertAfter` failed attempts raise `alert.reconcile_stuck` |

`resendAfterMs` (11 s in `config/hardened.properties`) must exceed twice the city's 5 s replay
window. The city accepts a command only within one window of its own clock, so after that time
the earlier command can no longer be accepted, whatever the clock offset was. Without this rule
a late first command could execute after a resend had been rejected and its funds released,
which would break I2. `IN_DOUBT` is the one case the system does not resolve by itself: it is
left to a manual, audited decision, because neither side can know whether the device moved.

## 3.4 The crypto path

A crypto payment never touches the fiat account: nothing is reserved, credited or debited. The
customer's transfer reference (`txRef`) is claimed first, by inserting the payment row with a
database-wide unique reference before the provider is called, so one transfer pays for one
payment. The row is inert until the provider confirms (no command is ever built for it); then one
quote is requested through `CryptoPaymentProvider` and settled once.

| Provider outcome | Result |
|---|---|
| Settlement confirmed | The row becomes an ordinary payment and follows 3.1 to 3.3; if it ends `RELEASED` the customer paid for nothing and `refund_state` becomes `DUE` |
| No quote, or "not confirmed" | Nothing was paid; the row is deleted and the reference is free again (`502` or `402`) |
| The settle call fails without an answer | The provider may have settled; the row ends `RELEASED` with `refund_state` `UNCONFIRMED` and the reference stays used (`502`) |

The simulated provider has no refund or settlement-query call, so `DUE` and `UNCONFIRMED` are
records for an operator (shown by `GET /api/payment`); nothing is paid out automatically. This is
a stated limitation: a real provider would need exactly those two calls.

## 3.5 Evidence

The cases above are covered by automated tests (`tests/tr/smartcity/banking/ReconcileTest`,
`PaymentServiceTest`, `tests/tr/smartcity/gateway/ProcessorTest`) and by the `AttackClient` case
`double-spend-retry` (`evidence/phase5/attack-client.txt`). No timing figure is claimed in this
section.
