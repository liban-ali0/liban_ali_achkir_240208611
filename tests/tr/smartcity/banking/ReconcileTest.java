package tr.smartcity.banking;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import tr.smartcity.banking.BankFixture.Bank;
import tr.smartcity.banking.BankFixture.Fault;
import tr.smartcity.city.CityController;
import tr.smartcity.city.CityMain;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.Receipt;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * Consistency between money and actuation when the link to the city fails
 * (review focus 1). An in-process city on real mutual TLS is reached through
 * a transport that loses requests or replies, rewrites replies or is down.
 * The invariants: funds stay reserved while the outcome is unknown, are
 * released only on the city's definitive rejection of the stored command,
 * and a device is actuated exactly once per committed payment.
 */
public final class ReconcileTest implements Suite {
    private static final CityController CITY = CityController.getInstance();

    /** Pays 300 for a charger from a fresh resident with 1000 and returns the session. */
    private static Session resident(Bank bank, String name) throws Exception {
        return BankFixture.user(bank.db, name, "RESIDENT", "", 1_000);
    }

    private static void assertPending(Bank bank, Session s, String paymentId) throws Exception {
        T.eq("PENDING_RECONCILE", BankFixture.state(bank.db, paymentId));
        T.eq(1_000L, BankFixture.balance(bank.db, s));
        T.eq(300L, BankFixture.reserved(bank.db, s));
        T.eq(700L, bank.payments.balance(s).availableMinor());
    }

    private static void assertCommitted(Bank bank, Session s, String paymentId, String charger) throws Exception {
        PaymentResult r = bank.payments.find(s, paymentId).orElseThrow();
        T.eq("COMMITTED", r.state());
        T.eq("EXECUTED", r.receipt().status());
        T.eq(paymentId, r.receipt().paymentId());
        T.check(r.receipt().verify(BankFixture.receiptKey()), "stored receipt verifies");
        T.eq(700L, BankFixture.balance(bank.db, s));
        T.eq(0L, BankFixture.reserved(bank.db, s));
        T.eq("UNLOCKED", CITY.deviceState(charger));
        T.eq(1L, CITY.actuations(charger));
    }

    @Override
    public void run(T t) throws Exception {
        CityMain city = BankFixture.freshCity();
        int port = city.normalPort();
        try {
            // One bank after the other: a newer link of the same key supersedes the older one.
            try (Bank bank = new Bank(port)) {
                lostMessages(t, bank);
                forgedReplies(t, bank);
            }
            resendWindow(t, port);
            unreachable(t, port);
            bankRestart(t, port);
        } finally {
            city.stop();
        }
        cityRestart(t, port);
        CITY.resetForTests();
    }

    private void lostMessages(T t, Bank bank) {
        t.test("response lost after execution: PENDING_RECONCILE with funds reserved, then COMMITTED, "
                + "charger unlocked exactly once", () -> {
            Session s = resident(bank, "res001");
            bank.net.failNext(Fault.DROP_RESPONSE);
            PaymentResult r = bank.payments.pay(s, "EV_CHARGE", "charger-01", 300, "FIAT");
            T.eq("PENDING_RECONCILE", r.state());
            T.eq(null, r.receipt());
            assertPending(bank, s, r.paymentId());
            T.eq(1L, CITY.actuations("charger-01")); // the city did act
            T.eq(1, bank.reconciler.runOnce());
            assertCommitted(bank, s, r.paymentId(), "charger-01");
            T.eq(1L, bank.net.sent("UNLOCK_CHARGER")); // the query was enough: nothing was resent
            T.eq(0, bank.reconciler.runOnce());         // and nothing is left to do
        });

        t.test("request lost before delivery: UNKNOWN_PAYMENT, resent as a new command, COMMITTED, "
                + "unlocked once", () -> {
            Session s = resident(bank, "res002");
            long before = bank.net.sent("UNLOCK_CHARGER");
            bank.net.failNext(Fault.DROP_REQUEST);
            PaymentResult r = bank.payments.pay(s, "EV_CHARGE", "charger-02", 300, "FIAT");
            assertPending(bank, s, r.paymentId());
            T.eq(0L, CITY.actuations("charger-02"));
            String firstCmd = BankFixture.str(bank.db, "SELECT cmd_id FROM payments WHERE id = ?", r.paymentId());
            T.eq(1, bank.reconciler.runOnce());
            assertCommitted(bank, s, r.paymentId(), "charger-02");
            T.eq(before + 2, bank.net.sent("UNLOCK_CHARGER"));
            // The resend was a new envelope, stored before it was sent, and the receipt is bound to it.
            String secondCmd = BankFixture.str(bank.db, "SELECT cmd_id FROM payments WHERE id = ?", r.paymentId());
            T.check(!firstCmd.equals(secondCmd), "new command id");
            T.eq(secondCmd, bank.payments.find(s, r.paymentId()).orElseThrow().receipt().cmdId());
        });

        t.test("lost again and again: query reply lost, then the resend's reply lost; still exactly once", () -> {
            Session s = resident(bank, "res003");
            long before = bank.net.sent("UNLOCK_CHARGER");
            bank.net.failNext(Fault.DROP_REQUEST);
            PaymentResult r = bank.payments.pay(s, "EV_CHARGE", "charger-03", 300, "FIAT");
            bank.net.failNext(Fault.DROP_RESPONSE); // the query's reply is lost
            T.eq(0, bank.reconciler.runOnce());
            assertPending(bank, s, r.paymentId());
            T.eq(0L, CITY.actuations("charger-03"));
            bank.net.failNext(Fault.NONE);          // the query says UNKNOWN_PAYMENT...
            bank.net.failNext(Fault.DROP_RESPONSE); // ...the resend executes, its reply is lost
            T.eq(0, bank.reconciler.runOnce());
            assertPending(bank, s, r.paymentId());
            T.eq(1L, CITY.actuations("charger-03"));
            T.eq(1, bank.reconciler.runOnce());     // now the query finds the stored receipt
            assertCommitted(bank, s, r.paymentId(), "charger-03");
            T.eq(before + 2, bank.net.sent("UNLOCK_CHARGER"));
        });

    }

    private void resendWindow(T t, int port) {
        t.test("a resend waits until the earlier command can no longer be accepted by the city", () -> {
            Reconciler.Settings slow = new Reconciler.Settings(11_000, 0, 0, 100);
            try (Bank b = new Bank(port, null, null, slow)) {
                Session s = resident(b, "res004");
                b.net.failNext(Fault.DROP_REQUEST);
                PaymentResult r = b.payments.pay(s, "EV_CHARGE", "charger-04", 300, "FIAT");
                T.eq(0, b.reconciler.runOnce());
                T.eq(0, b.reconciler.runOnce());
                T.eq(1L, b.net.sent("UNLOCK_CHARGER")); // queries only so far
                T.eq(2L, b.net.sent("QUERY_OUTCOME"));
                assertPending(b, s, r.paymentId());
                b.skew.set(10_000);
                T.eq(0, b.reconciler.runOnce());
                T.eq(1L, b.net.sent("UNLOCK_CHARGER"));
                b.skew.set(11_100);
                T.eq(1, b.reconciler.runOnce());
                assertCommitted(b, s, r.paymentId(), "charger-04");
            }
        });
    }

    private void forgedReplies(T t, Bank bank) {
        t.test("a tampered receipt is refused and changes nothing; reconciliation then commits", () -> {
            Session s = resident(bank, "res010");
            // The city executes; in transit the reply is turned into a definitive rejection.
            bank.net.rewriteNext = (req, reply) -> {
                String forged = reply.replace("\"status\":\"EXECUTED\",\"reason\":null",
                        "\"status\":\"REJECTED\",\"reason\":\"BAD_INPUT\"");
                T.eq("BAD_INPUT", Receipt.fromJson(forged).reason());
                return forged;
            };
            PaymentResult r = bank.payments.pay(s, "EV_CHARGE", "charger-05", 300, "FIAT");
            T.eq(null, bank.net.rewriteNext); // the rewrite was applied
            assertPending(bank, s, r.paymentId());
            T.eq(1L, BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments WHERE id = ? AND receipt_json IS NULL",
                    r.paymentId()));
            T.eq(1, bank.reconciler.runOnce());
            assertCommitted(bank, s, r.paymentId(), "charger-05");
        });

        t.test("a genuine rejection of some other line never releases funds", () -> {
            Session s = resident(bank, "res011");
            // A real, city-signed BAD_INPUT receipt, but for a different request line.
            String foreign = bank.net.direct().request("{\"not\":\"an envelope\"}");
            Receipt f = Receipt.fromJson(foreign);
            T.check(f.verify(BankFixture.receiptKey()) && "BAD_INPUT".equals(f.reason()), "foreign receipt is genuine");
            bank.net.rewriteNext = (req, reply) -> foreign;
            PaymentResult r = bank.payments.pay(s, "EV_CHARGE", "charger-06", 300, "FIAT");
            assertPending(bank, s, r.paymentId());
            T.eq("PENDING_RECONCILE", bank.payments.apply(r.paymentId(), f).state()); // nor when applied directly
            assertPending(bank, s, r.paymentId());

            // The same for the reconciler's query: a refusal of the query is not a refusal of the payment.
            bank.net.rewriteNext = (req, reply) -> {
                Envelope q = Envelope.fromJson(req);
                String hash = Crypto.hex(Crypto.sha256(req.getBytes(StandardCharsets.UTF_8)));
                return Receipt.create(q.cmdId(), null, hash, "REJECTED", "BAD_INPUT", 1, 1, cityKey()).toJson();
            };
            T.eq(0, bank.reconciler.runOnce());
            assertPending(bank, s, r.paymentId());
            // IN_DOUBT: the city cannot say; funds stay reserved and nothing is resent.
            long sent = bank.net.sent("UNLOCK_CHARGER");
            bank.net.rewriteNext = (req, reply) -> {
                Envelope q = Envelope.fromJson(req);
                String hash = Crypto.hex(Crypto.sha256(req.getBytes(StandardCharsets.UTF_8)));
                return Receipt.create(q.cmdId(), null, hash, "IN_DOUBT", null, 1, 1, cityKey()).toJson();
            };
            T.eq(0, bank.reconciler.runOnce());
            assertPending(bank, s, r.paymentId());
            T.eq(sent, bank.net.sent("UNLOCK_CHARGER"));
            // A stored receipt of another payment does not commit this one.
            String other = BankFixture.str(bank.db, "SELECT receipt_json FROM payments WHERE state = 'COMMITTED' "
                    + "LIMIT 1");
            bank.net.rewriteNext = (req, reply) -> other;
            T.eq(0, bank.reconciler.runOnce());
            assertPending(bank, s, r.paymentId());
            T.eq("PENDING_RECONCILE", bank.payments.apply(r.paymentId(), Receipt.fromJson(other)).state());

            T.eq(1, bank.reconciler.runOnce());
            assertCommitted(bank, s, r.paymentId(), "charger-06");
        });

        t.test("a definitive rejection of the resent command releases; of an earlier command it does not", () -> {
            Session s = resident(bank, "res012");
            bank.net.failNext(Fault.DROP_REQUEST);
            PaymentResult r = bank.payments.pay(s, "EV_CHARGE", "charger-98", 300, "FIAT"); // no such charger
            assertPending(bank, s, r.paymentId());
            String line = BankFixture.str(bank.db, "SELECT cmd_line FROM payments WHERE id = ?", r.paymentId());
            Envelope first = Envelope.fromJson(line);
            String hash = Crypto.hex(Crypto.sha256(line.getBytes(StandardCharsets.UTF_8)));
            Receipt stale = Receipt.create(first.cmdId(), r.paymentId(), hash, "REJECTED", "BAD_INPUT", 1, 1,
                    cityKey());
            Envelope resend = bank.payments.prepare(r.paymentId()); // the stored command is now a newer one
            T.eq("PENDING_RECONCILE", bank.payments.apply(r.paymentId(), stale).state());
            assertPending(bank, s, r.paymentId());
            T.check(!resend.cmdId().equals(first.cmdId()), "prepare made a new command");

            T.eq(1, bank.reconciler.runOnce()); // UNKNOWN_PAYMENT, resend, the city says BAD_INPUT for it
            PaymentResult done = bank.payments.find(s, r.paymentId()).orElseThrow();
            T.eq("RELEASED", done.state());
            T.eq("BAD_INPUT", done.receipt().reason());
            T.eq(1_000L, BankFixture.balance(bank.db, s));
            T.eq(0L, BankFixture.reserved(bank.db, s));
            // Final is final: no later receipt moves it and no new command is prepared for it.
            T.eq("RELEASED", bank.payments.apply(r.paymentId(), stale).state());
            T.eq(null, bank.payments.prepare(r.paymentId()));
        });
    }

    private static java.security.PrivateKey cityKey() {
        try {
            return BankFixture.cityReceiptKey();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private void unreachable(T t, int port) {
        t.test("city unreachable for a long time: stays PENDING_RECONCILE, an alert is raised, funds are "
                + "never released; it commits once the city is back", () -> {
            Reconciler.Settings backoff = new Reconciler.Settings(0, 2_000, 60_000, 3);
            try (Bank bank = new Bank(port, null, null, backoff)) {
                Session s = resident(bank, "res020");
                bank.net.down = true;
                PaymentResult r = bank.payments.pay(s, "EV_CHARGE", "charger-07", 300, "FIAT");
                assertPending(bank, s, r.paymentId());
                long[] expectedBackoff = {2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000};
                for (int i = 0; i < expectedBackoff.length; i++) {
                    long queries = bank.net.sent("QUERY_OUTCOME");
                    T.eq(0, bank.reconciler.runOnce());
                    T.eq(queries + 1, bank.net.sent("QUERY_OUTCOME"));
                    T.eq(0, bank.reconciler.runOnce()); // not due again yet: backoff
                    T.eq(queries + 1, bank.net.sent("QUERY_OUTCOME"));
                    bank.skew.addAndGet(expectedBackoff[i] - 500);
                    T.eq(0, bank.reconciler.runOnce());
                    T.eq(queries + 1, bank.net.sent("QUERY_OUTCOME"));
                    bank.skew.addAndGet(500);
                    assertPending(bank, s, r.paymentId());
                }
                // Over two minutes of failures: alerted at attempts 3 and 6, and still nothing released.
                T.eq(2, bank.metrics.alerts.size());
                T.check(bank.metrics.alerts.get(0).startsWith(Reconciler.STUCK_ALERT + " payment " + r.paymentId()),
                        bank.metrics.alerts.get(0));
                T.eq(7L, BankFixture.num(bank.db, "SELECT attempts FROM payments WHERE id = ?", r.paymentId()));
                T.eq(0L, CITY.actuations("charger-07"));

                bank.net.down = false;
                T.eq(1, bank.reconciler.runOnce());
                assertCommitted(bank, s, r.paymentId(), "charger-07");
            }
        });

        t.test("an unreachable city ends the pass early instead of timing out on every payment", () -> {
            try (Bank bank = new Bank(port)) {
                Session a = resident(bank, "res021");
                Session b = resident(bank, "res022");
                bank.net.down = true;
                bank.payments.pay(a, "EV_CHARGE", "charger-08", 300, "FIAT");
                bank.payments.pay(b, "EV_CHARGE", "charger-09", 300, "FIAT");
                T.eq(0, bank.reconciler.runOnce());
                T.eq(1L, bank.net.sent("QUERY_OUTCOME"));
                bank.net.down = false;
                T.eq(2, bank.reconciler.runOnce());
                T.eq(1L, CITY.actuations("charger-08"));
                T.eq(1L, CITY.actuations("charger-09"));
            }
        });
    }

    private void bankRestart(T t, int port) {
        t.test("bank stops mid-payment (command stored and delivered, no receipt seen): a new bank on the "
                + "same database finishes it", () -> {
            try (Db db = BankFixture.memDb()) {
                Session s = BankFixture.user(db, "res030", "RESIDENT", "", 1_000);
                Session s2 = BankFixture.user(db, "res031", "RESIDENT", "", 1_000);
                String id;
                String id2;
                try (Bank bank = new Bank(port, db, null, Bank.IMMEDIATE)) {
                    bank.net.failNext(Fault.CRASH_AFTER_DELIVERY);
                    T.throwsEx(IllegalStateException.class,
                            () -> bank.payments.pay(s, "EV_CHARGE", "charger-10", 300, "FIAT"));
                    id = BankFixture.str(db, "SELECT id FROM payments WHERE user_id = ?", s.userId());
                    T.eq("SENT", BankFixture.state(db, id)); // the row says what was sent
                    T.eq(300L, BankFixture.reserved(db, s));
                    T.eq(1L, CITY.actuations("charger-10"));
                    // A second payment whose stored command never reached the city.
                    bank.net.down = true;
                    id2 = bank.payments.pay(s2, "EV_CHARGE", "charger-11", 300, "FIAT").paymentId();
                }
                try (Bank restarted = new Bank(port, db, null, Bank.IMMEDIATE)) {
                    T.eq(2, restarted.reconciler.runOnce());
                    assertCommitted(restarted, s, id, "charger-10");
                    assertCommitted(restarted, s2, id2, "charger-11");
                    T.eq(1L, restarted.net.sent("UNLOCK_CHARGER")); // only the undelivered one was sent again

                    // A payment left in RESERVED: the bank stopped before any command was stored.
                    Session s3 = BankFixture.user(db, "res032", "RESIDENT", "", 1_000);
                    String id3 = "f".repeat(32);
                    BankFixture.update(db, "UPDATE accounts SET reserved_minor = 300 WHERE user_id = ?", s3.userId());
                    BankFixture.update(db, "INSERT INTO payments(id, user_id, service, target, amount_minor, "
                            + "method, state, created_ts, updated_ts) VALUES (?, ?, 'EV_CHARGE', 'charger-12', 300, "
                            + "'FIAT', 'RESERVED', 1, 1)", id3, s3.userId());
                    T.eq(1, restarted.reconciler.runOnce());
                    assertCommitted(restarted, s3, id3, "charger-12");
                }
            }
        });
    }

    private void cityRestart(T t, int port) {
        t.test("city restarts: commands in its start-up window are refused as stale, which is retried, "
                + "never released", () -> {
            // The city comes back on the same port with a 1.5 s replay window (5 s in production).
            CityMain city = BankFixture.restartCity(port, Map.of("replay.windowMs", "1500"));
            try (Bank bank = new Bank(port)) {
                Session s = resident(bank, "res040");
                PaymentResult r = bank.payments.pay(s, "EV_CHARGE", "charger-13", 300, "FIAT");
                assertPending(bank, s, r.paymentId()); // REJECTED STALE_TIMESTAMP for our command: retryable
                T.eq(0, bank.reconciler.runOnce());     // the query is stale too
                assertPending(bank, s, r.paymentId());
                T.eq(0L, CITY.actuations("charger-13"));
                Thread.sleep(1_700);
                T.eq(1, bank.reconciler.runOnce());
                assertCommitted(bank, s, r.paymentId(), "charger-13");

                // A real outage: the city process is gone, connections are refused.
                city.stop();
                PaymentResult down = bank.payments.pay(s, "EV_CHARGE", "charger-14", 300, "FIAT");
                T.eq("PENDING_RECONCILE", down.state());
                T.eq(0, bank.reconciler.runOnce());
                T.eq(0, bank.reconciler.runOnce());
                T.eq("PENDING_RECONCILE", BankFixture.state(bank.db, down.paymentId()));
                T.eq(300L, BankFixture.reserved(bank.db, s));
                city = BankFixture.restartCity(port, Map.of("replay.windowMs", "1500"));
                Thread.sleep(1_700);
                T.eq(1, bank.reconciler.runOnce());
                T.eq("COMMITTED", BankFixture.state(bank.db, down.paymentId()));
                T.eq(1L, CITY.actuations("charger-14"));
                T.eq(400L, BankFixture.balance(bank.db, s));
                T.eq(0L, BankFixture.reserved(bank.db, s));
                // The earlier payment is still answered from the city's durable outcome table.
                T.eq("EXECUTED", bank.link.queryOutcome(r.paymentId()).status());
            } finally {
                city.stop();
            }
        });
    }
}
