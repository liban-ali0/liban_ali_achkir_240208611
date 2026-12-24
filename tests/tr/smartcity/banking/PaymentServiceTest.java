package tr.smartcity.banking;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicLong;

import tr.smartcity.banking.BankFixture.Bank;
import tr.smartcity.banking.PaymentService.Decision;
import tr.smartcity.banking.PaymentService.PayRequest;
import tr.smartcity.city.CityController;
import tr.smartcity.city.CityMain;
import tr.smartcity.common.Config;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.Receipt;
import tr.smartcity.crypto.CryptoGatewayAdapter;
import tr.smartcity.crypto.CryptoPaymentProvider;
import tr.smartcity.crypto.SimulatedCryptoApi;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * Payment service against an in-process city on real mutual TLS: the
 * lifecycle on the happy path and on a definitive rejection, the money
 * invariants under concurrency, input validation, idempotency keys, utility
 * and crypto payments, the receipt rule, and the delinquency job.
 */
public final class PaymentServiceTest implements Suite {
    private static final CityController CITY = CityController.getInstance();

    private static int status(T.ThrowingRunnable body) {
        return T.throwsEx(PaymentException.class, body).status();
    }

    @Override
    public void run(T t) throws Exception {
        CityMain city = BankFixture.freshCity();
        try {
            try (Bank bank = new Bank(city.normalPort())) {
                lifecycle(t, bank);
                validation(t, bank);
                utilityAndIdempotency(t, bank);
                receiptRule(t);
                scopesAndDelinquency(t, bank, city.normalPort());
            }
            // Each of these opens its own links, which supersede the bank's above.
            crypto(t, city.normalPort());
            sequenceCounter(t, city.normalPort());
        } finally {
            city.stop();
            CITY.resetForTests();
        }
    }

    private void lifecycle(T t, Bank bank) {
        t.test("pay: a fiat EV payment is committed on the city's signed receipt and the charger unlocks once", () -> {
            Session s = BankFixture.user(bank.db, "res001", "RESIDENT", "", 10_000);
            PaymentResult r = bank.payments.pay(s, "EV_CHARGE", "charger-01", 2_500, "FIAT");
            T.eq("COMMITTED", r.state());
            T.check(r.receipt().verify(BankFixture.receiptKey()), "receipt verifies under the city key");
            T.eq("EXECUTED", r.receipt().status());
            T.eq(r.paymentId(), r.receipt().paymentId());
            T.eq(7_500L, BankFixture.balance(bank.db, s));
            T.eq(0L, BankFixture.reserved(bank.db, s));
            T.eq("UNLOCKED", CITY.deviceState("charger-01"));
            T.eq(1L, CITY.actuations("charger-01"));
            // What was sent is on record: the command id, its exact text and the receipt.
            String line = BankFixture.str(bank.db, "SELECT cmd_line FROM payments WHERE id = ?", r.paymentId());
            T.eq(r.receipt().cmdId(), Envelope.fromJson(line).cmdId());
            T.eq(r.receipt().cmdId(), BankFixture.str(bank.db, "SELECT cmd_id FROM payments WHERE id = ?",
                    r.paymentId()));
            T.eq(r.receipt(), Receipt.fromJson(BankFixture.str(bank.db,
                    "SELECT receipt_json FROM payments WHERE id = ?", r.paymentId())));
            T.eq(r, bank.payments.find(s, r.paymentId()).orElseThrow());
        });

        t.test("pay: a transit payment opens the gate", () -> {
            Session s = BankFixture.user(bank.db, "res002", "RESIDENT", "", 1_000);
            T.eq("COMMITTED", bank.payments.pay(s, "TRANSIT_PASS", "gate-03", 400, "FIAT").state());
            T.eq("OPEN", CITY.deviceState("gate-03"));
            T.eq(600L, BankFixture.balance(bank.db, s));
        });

        t.test("pay: insufficient funds is 402 with nothing reserved, no payment row and no command", () -> {
            Session s = BankFixture.user(bank.db, "res003", "RESIDENT", "", 100);
            long sent = bank.net.sent("UNLOCK_CHARGER");
            T.eq(402, status(() -> bank.payments.pay(s, "EV_CHARGE", "charger-02", 101, "FIAT")));
            T.eq(100L, BankFixture.balance(bank.db, s));
            T.eq(0L, BankFixture.reserved(bank.db, s));
            T.eq(0L, BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments WHERE user_id = ?", s.userId()));
            T.eq(sent, bank.net.sent("UNLOCK_CHARGER"));
            T.eq("LOCKED", CITY.deviceState("charger-02"));
        });

        t.test("pay: a definitive rejection by the city releases the funds and restores the balance", () -> {
            Session s = BankFixture.user(bank.db, "res004", "RESIDENT", "", 1_000);
            // charger-99 passes the bank's pattern but does not exist in the city: BAD_INPUT.
            PaymentResult r = bank.payments.pay(s, "EV_CHARGE", "charger-99", 300, "FIAT");
            T.eq("RELEASED", r.state());
            T.eq("REJECTED", r.receipt().status());
            T.eq("BAD_INPUT", r.receipt().reason());
            T.check(r.receipt().verify(BankFixture.receiptKey()), "the rejection is signed");
            T.eq(1_000L, BankFixture.balance(bank.db, s));
            T.eq(0L, BankFixture.reserved(bank.db, s));
            T.eq("RELEASED", BankFixture.state(bank.db, r.paymentId()));
        });

        t.test("pay: 50 concurrent payments on one account never overdraw it", () -> {
            Session s = BankFixture.user(bank.db, "res005", "RESIDENT", "", 1_000);
            ExecutorService pool = Executors.newFixedThreadPool(50);
            CountDownLatch go = new CountDownLatch(1);
            List<Future<String>> results = new ArrayList<>();
            for (int i = 0; i < 50; i++) {
                String target = String.format("gate-%02d", i % 10 + 1);
                results.add(pool.submit(() -> {
                    go.await();
                    try {
                        return bank.payments.pay(s, "TRANSIT_PASS", target, 100, "FIAT").state();
                    } catch (PaymentException e) {
                        return Integer.toString(e.status());
                    }
                }));
            }
            go.countDown();
            int committed = 0;
            int refused = 0;
            for (Future<String> f : results) {
                String outcome = f.get();
                if (outcome.equals("COMMITTED")) {
                    committed++;
                } else if (outcome.equals("402")) {
                    refused++;
                }
            }
            pool.shutdown();
            T.eq(10, committed); // the balance pays for exactly ten
            T.eq(40, refused);
            T.eq(0L, BankFixture.balance(bank.db, s));
            T.eq(0L, BankFixture.reserved(bank.db, s));
            T.eq(10L, BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments WHERE user_id = ?", s.userId()));
        });
    }

    private void validation(T t, Bank bank) {
        t.test("pay: invalid and hostile input is 400 and changes nothing", () -> {
            Session s = BankFixture.user(bank.db, "res006", "RESIDENT", "", 5_000);
            long sent = bank.net.requests.size();
            String inj = "x' OR '1'='1'; DROP TABLE payments; --";
            List<PayRequest> bad = List.of(
                    new PayRequest("EV", "charger-01", 100, "FIAT", null, null, null),
                    new PayRequest(inj, "charger-01", 100, "FIAT", null, null, null),
                    new PayRequest(null, "charger-01", 100, "FIAT", null, null, null),
                    new PayRequest("EV_CHARGE", "gate-01", 100, "FIAT", null, null, null),
                    new PayRequest("EV_CHARGE", "charger-1", 100, "FIAT", null, null, null),
                    new PayRequest("EV_CHARGE", "charger-01\n", 100, "FIAT", null, null, null),
                    new PayRequest("EV_CHARGE", inj, 100, "FIAT", null, null, null),
                    new PayRequest("EV_CHARGE", null, 100, "FIAT", null, null, null),
                    new PayRequest("UTILITY", "meter-01", 100, "FIAT", null, null, null),
                    new PayRequest("EV_CHARGE", "charger-01", 0, "FIAT", null, null, null),
                    new PayRequest("EV_CHARGE", "charger-01", -5, "FIAT", null, null, null),
                    new PayRequest("EV_CHARGE", "charger-01", 1_000_001, "FIAT", null, null, null),
                    new PayRequest("EV_CHARGE", "charger-01", Long.MIN_VALUE, "FIAT", null, null, null),
                    new PayRequest("EV_CHARGE", "charger-01", 100, "CASH", null, null, null),
                    new PayRequest("EV_CHARGE", "charger-01", 100, inj, null, null, null),
                    new PayRequest("EV_CHARGE", "charger-01", 100, null, null, null, null),
                    new PayRequest("EV_CHARGE", "charger-01", 100, "FIAT", "BTC", null, null),
                    new PayRequest("EV_CHARGE", "charger-01", 100, "CRYPTO", "DOGE", "tx12345678", null),
                    new PayRequest("EV_CHARGE", "charger-01", 100, "CRYPTO", "BTC", null, null),
                    new PayRequest("EV_CHARGE", "charger-01", 100, "FIAT", null, "tx12345678", null),
                    new PayRequest("EV_CHARGE", "charger-01", 100, "CRYPTO", inj, "tx12345678", null),
                    new PayRequest("EV_CHARGE", "charger-01", 100, "CRYPTO", "BTC", inj, null),
                    new PayRequest("EV_CHARGE", "charger-01", 100, "FIAT", null, null, "short"),
                    new PayRequest("EV_CHARGE", "charger-01", 100, "FIAT", null, null, inj));
            for (PayRequest q : bad) {
                T.eq(400, status(() -> bank.payments.pay(s, q)));
            }
            T.eq(0L, BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments WHERE user_id = ?", s.userId()));
            T.eq(0L, BankFixture.reserved(bank.db, s));
            T.eq(sent, (long) bank.net.requests.size());
            T.check(bank.payments.find(s, inj).isEmpty(), "a hostile payment id finds nothing");
        });

        t.test("pay: only residents pay; a merchant gets 403", () -> {
            Session m = BankFixture.user(bank.db, "mer01", "MERCHANT", "charger-01,charger-02", 5_000);
            T.eq(403, status(() -> bank.payments.pay(m, "EV_CHARGE", "charger-01", 100, "FIAT")));
            T.eq(0L, BankFixture.reserved(bank.db, m));
        });

        t.test("history and find: a resident sees only its own payments, a merchant only those on its targets", () -> {
            Session a = BankFixture.user(bank.db, "res007", "RESIDENT", "", 5_000);
            Session b = BankFixture.user(bank.db, "res008", "RESIDENT", "", 5_000);
            Session m = BankFixture.user(bank.db, "mer02", "MERCHANT", "charger-05,charger-06", 0);
            Session officer = BankFixture.user(bank.db, "off01", "SAFETY_OFFICER", "", 0);
            String a5 = bank.payments.pay(a, "EV_CHARGE", "charger-05", 100, "FIAT").paymentId();
            String b6 = bank.payments.pay(b, "EV_CHARGE", "charger-06", 200, "FIAT").paymentId();
            String b7 = bank.payments.pay(b, "EV_CHARGE", "charger-07", 300, "FIAT").paymentId();
            T.eq(List.of(a5), bank.payments.history(a).stream().map(h -> h.paymentId()).toList());
            T.eq(2, bank.payments.history(b).size());
            T.eq(List.of("charger-05", "charger-06"),
                    bank.payments.history(m).stream().map(h -> h.target()).sorted().toList());
            T.check(bank.payments.find(a, b6).isEmpty(), "A cannot read B's payment");
            T.check(bank.payments.find(m, b6).isPresent(), "the merchant sees a payment on its target");
            T.check(bank.payments.find(m, b7).isEmpty(), "but not one on another merchant's target");
            T.check(bank.payments.history(officer).isEmpty() && bank.payments.find(officer, a5).isEmpty(),
                    "other roles see no payments");
            T.eq(4_900L, bank.payments.balance(a).availableMinor());
        });
    }

    private void utilityAndIdempotency(T t, Bank bank) {
        t.test("utility: a payment settles the payer's own debt locally, with no command to the city", () -> {
            Session s = BankFixture.user(bank.db, "res010", "RESIDENT", "", 5_000);
            bank.payments.addUtilityDue(s.userId(), 1_200);
            int sent = bank.net.requests.size();
            T.eq(400, status(() -> bank.payments.pay(s, "UTILITY", "meter-010", 1_201, "FIAT"))); // more than is due
            T.eq(403, status(() -> bank.payments.pay(s, "UTILITY", "meter-011", 100, "FIAT"))); // not its meter
            PaymentResult part = bank.payments.pay(s, "UTILITY", "meter-010", 200, "FIAT");
            T.eq("COMMITTED", part.state());
            T.eq(null, part.receipt());
            T.eq(1_000L, bank.payments.balance(s).utilityDueMinor());
            T.check(BankFixture.num(bank.db, "SELECT utility_due_since_ts FROM accounts WHERE user_id = ?",
                    s.userId()) > 0, "still overdue since the first charge");
            bank.payments.pay(s, "UTILITY", "meter-010", 1_000, "FIAT");
            T.eq(new PaymentService.Balance(3_800, 0, 3_800, 0), bank.payments.balance(s));
            T.eq(0L, BankFixture.num(bank.db, "SELECT utility_due_since_ts FROM accounts WHERE user_id = ?",
                    s.userId())); // NULL again
            T.eq(sent, bank.net.requests.size());
            T.eq(1L, CITY.actuations("meter-010") + 1); // the meter was never touched
        });

        t.test("idempotency key: a repeat returns the original payment and charges nothing", () -> {
            Session s = BankFixture.user(bank.db, "res011", "RESIDENT", "", 5_000);
            Session other = BankFixture.user(bank.db, "res012", "RESIDENT", "", 5_000);
            PayRequest q = new PayRequest("EV_CHARGE", "charger-08", 700, "FIAT", null, null, "key-0001-abcd");
            PaymentResult first = bank.payments.pay(s, q);
            T.eq("COMMITTED", first.state());
            T.eq(first, bank.payments.pay(s, q));
            T.eq(first, bank.payments.pay(s, q));
            T.eq(4_300L, BankFixture.balance(bank.db, s));
            T.eq(1L, CITY.actuations("charger-08"));
            T.eq(1L, BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments WHERE user_id = ?", s.userId()));
            // The same key with other details is a client error, never a second charge.
            T.eq(409, status(() -> bank.payments.pay(s,
                    new PayRequest("EV_CHARGE", "charger-08", 701, "FIAT", null, null, "key-0001-abcd"))));
            // Keys are per user: another resident using the same key pays normally.
            PaymentResult theirs = bank.payments.pay(other, q);
            T.check(!theirs.paymentId().equals(first.paymentId()), "another user's key is another payment");
            T.eq(2L, CITY.actuations("charger-08"));
        });

        t.test("idempotency key: concurrent repeats charge once", () -> {
            Session s = BankFixture.user(bank.db, "res013", "RESIDENT", "", 5_000);
            PayRequest q = new PayRequest("EV_CHARGE", "charger-09", 500, "FIAT", null, null, "key-0002-race");
            ExecutorService pool = Executors.newFixedThreadPool(8);
            List<Future<PaymentResult>> results = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                results.add(pool.submit(() -> bank.payments.pay(s, q)));
            }
            String id = results.get(0).get().paymentId();
            for (Future<PaymentResult> f : results) {
                T.eq(id, f.get().paymentId());
            }
            pool.shutdown();
            bank.reconciler.runOnce(); // a repeat may have seen the payment before its receipt arrived
            T.eq("COMMITTED", BankFixture.state(bank.db, id));
            T.eq(4_500L, BankFixture.balance(bank.db, s));
            T.eq(0L, BankFixture.reserved(bank.db, s));
            T.eq(1L, CITY.actuations("charger-09"));
        });
    }

    private static PayRequest cryptoPay(String service, String target, long amount, String txRef) {
        return new PayRequest(service, target, amount, "CRYPTO", "ETH", txRef, null);
    }

    /** Sum of all balances and of all reservations: the bank's fiat ledger. */
    private static long[] ledger(Db db) throws Exception {
        return new long[] {BankFixture.num(db, "SELECT SUM(balance_minor) FROM accounts"),
            BankFixture.num(db, "SELECT SUM(reserved_minor) FROM accounts")};
    }

    private void crypto(T t, int cityPort) {
        SimulatedCryptoApi api = new SimulatedCryptoApi(System::currentTimeMillis);
        CryptoPaymentProvider provider = new CryptoGatewayAdapter(api, System::currentTimeMillis);

        t.test("crypto: a confirmed settlement pays for the service and never touches the fiat account; a "
                + "provider failure is 502 with nothing reserved and fiat payments carry on", () -> {
            try (Bank bank = new Bank(cityPort, null, provider, Bank.IMMEDIATE)) {
                Session s = BankFixture.user(bank.db, "res020", "RESIDENT", "", 1_000);
                PaymentResult ok = bank.payments.pay(s, cryptoPay("EV_CHARGE", "charger-10", 900, "tx12345678"));
                T.eq("COMMITTED", ok.state());
                T.eq("UNLOCKED", CITY.deviceState("charger-10"));
                T.eq(1_000L, BankFixture.balance(bank.db, s));
                T.eq(0L, BankFixture.reserved(bank.db, s));
                T.eq(null, bank.payments.refundState(ok.paymentId()));
                T.eq("tx12345678", BankFixture.str(bank.db, "SELECT tx_ref FROM payments WHERE id = ?",
                        ok.paymentId()));

                T.eq(400, status(() -> bank.payments.pay(s, "EV_CHARGE", "charger-11", 900, "CRYPTO"))); // no txRef
                long rows = BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments");
                api.setFault(SimulatedCryptoApi.Fault.ERROR);
                T.eq(502, status(() -> bank.payments.pay(s, cryptoPay("EV_CHARGE", "charger-11", 900, "txfailed01"))));
                api.setFault(SimulatedCryptoApi.Fault.GARBAGE);
                T.eq(502, status(() -> bank.payments.pay(s, cryptoPay("EV_CHARGE", "charger-11", 900, "txfailed01"))));
                T.eq(rows, BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments")); // no quote: reference is free
                T.eq(1_000L, BankFixture.balance(bank.db, s));
                T.eq(0L, BankFixture.reserved(bank.db, s));
                T.eq("LOCKED", CITY.deviceState("charger-11"));
                // The provider is still broken; a fiat payment does not care.
                T.eq("COMMITTED", bank.payments.pay(s, "EV_CHARGE", "charger-11", 100, "FIAT").state());
                api.setFault(SimulatedCryptoApi.Fault.OK);
            }
            try (Bank none = new Bank(cityPort)) { // a bank without provider offers no crypto
                Session s = BankFixture.user(none.db, "res021", "RESIDENT", "", 1_000);
                T.eq(502, status(() -> none.payments.pay(s, cryptoPay("EV_CHARGE", "charger-12", 100, "tx00000001"))));
                T.eq(0L, BankFixture.num(none.db, "SELECT COUNT(*) FROM payments"));
            }
        });

        t.test("crypto: a released crypto payment leaves the balance exactly as before and a refund DUE", () -> {
            try (Bank bank = new Bank(cityPort, null, provider, Bank.IMMEDIATE)) {
                Session s = BankFixture.user(bank.db, "res022", "RESIDENT", "", 1_000);
                // charger-99 does not exist in the city: settled with the provider, then rejected by the city.
                PaymentResult r = bank.payments.pay(s, cryptoPay("EV_CHARGE", "charger-99", 900, "txreleased1"));
                T.eq("RELEASED", r.state());
                T.eq(1_000L, BankFixture.balance(bank.db, s)); // no free fiat appears
                T.eq(0L, BankFixture.reserved(bank.db, s));
                T.eq(1_000L, bank.payments.balance(s).availableMinor());
                T.eq("DUE", bank.payments.refundState(r.paymentId()));
                // The same when the rejection only arrives through reconciliation.
                bank.net.failNext(BankFixture.Fault.DROP_REQUEST);
                PaymentResult p = bank.payments.pay(s, cryptoPay("EV_CHARGE", "charger-98", 500, "txreleased2"));
                T.eq("PENDING_RECONCILE", p.state());
                T.eq(1_000L, bank.payments.balance(s).availableMinor());
                T.eq(1, bank.reconciler.runOnce());
                T.eq("RELEASED", BankFixture.state(bank.db, p.paymentId()));
                T.eq("DUE", bank.payments.refundState(p.paymentId()));
                T.eq(new PaymentService.Balance(1_000, 0, 1_000, 0), bank.payments.balance(s));
            }
        });

        t.test("crypto: a transfer reference pays once; reuse by the same or another user is 409 and changes "
                + "nothing", () -> {
            try (Bank bank = new Bank(cityPort, null, provider, Bank.IMMEDIATE)) {
                Session a = BankFixture.user(bank.db, "res023", "RESIDENT", "", 1_000);
                Session b = BankFixture.user(bank.db, "res024", "RESIDENT", "", 1_000);
                T.eq("COMMITTED", bank.payments.pay(a, cryptoPay("EV_CHARGE", "charger-13", 900, "txonce0001")).state());
                long rows = BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments");
                long sent = bank.net.requests.size();
                T.eq(409, status(() -> bank.payments.pay(a, cryptoPay("EV_CHARGE", "charger-14", 900, "txonce0001"))));
                T.eq(409, status(() -> bank.payments.pay(b, cryptoPay("EV_CHARGE", "charger-14", 900, "txonce0001"))));
                T.eq(409, status(() -> bank.payments.pay(b, cryptoPay("TRANSIT_PASS", "gate-05", 1, "txonce0001"))));
                T.eq(rows, BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments"));
                T.eq(sent, (long) bank.net.requests.size());
                T.eq("LOCKED", CITY.deviceState("charger-14"));
                T.eq(1L, CITY.actuations("charger-13"));
                T.eq(1_000L, BankFixture.balance(bank.db, a));
                T.eq(1_000L, BankFixture.balance(bank.db, b));
                // A reference whose payment was released stays used: its refund is due, not a second service.
                bank.payments.pay(a, cryptoPay("EV_CHARGE", "charger-99", 900, "txonce0002"));
                T.eq(409, status(() -> bank.payments.pay(b, cryptoPay("EV_CHARGE", "charger-14", 900, "txonce0002"))));
                // Many at once with one reference: exactly one is served.
                ExecutorService pool = Executors.newFixedThreadPool(8);
                List<Future<String>> results = new ArrayList<>();
                for (int i = 0; i < 8; i++) {
                    Session who = i % 2 == 0 ? a : b;
                    results.add(pool.submit(() -> {
                        try {
                            return bank.payments.pay(who, cryptoPay("EV_CHARGE", "charger-15", 100, "txonce0003"))
                                    .state();
                        } catch (PaymentException e) {
                            return Integer.toString(e.status());
                        }
                    }));
                }
                int served = 0;
                for (Future<String> f : results) {
                    String outcome = f.get();
                    T.check(outcome.equals("COMMITTED") || outcome.equals("409"), outcome);
                    served += outcome.equals("COMMITTED") ? 1 : 0;
                }
                pool.shutdown();
                T.eq(1, served);
                T.eq(1L, CITY.actuations("charger-15"));
            }
        });

        t.test("crypto: a settle call that fails without answer keeps the reference used and flags it", () -> {
            CryptoPaymentProvider lost = new CryptoPaymentProvider() {
                @Override
                public Quote quote(String asset, long fiatMinor) {
                    return provider.quote(asset, fiatMinor);
                }

                @Override
                public Settlement settle(String quoteId, String txRef) {
                    provider.settle(quoteId, txRef); // the provider settles, the answer is lost
                    throw new tr.smartcity.crypto.CryptoException(tr.smartcity.crypto.CryptoException.Code.TIMEOUT,
                            "injected");
                }
            };
            try (Bank bank = new Bank(cityPort, null, lost, Bank.IMMEDIATE)) {
                Session s = BankFixture.user(bank.db, "res025", "RESIDENT", "", 1_000);
                T.eq(502, status(() -> bank.payments.pay(s, cryptoPay("EV_CHARGE", "charger-16", 900, "txlost0001"))));
                String id = BankFixture.str(bank.db, "SELECT id FROM payments WHERE tx_ref = 'txlost0001'");
                T.eq("RELEASED", BankFixture.state(bank.db, id));
                T.eq("UNCONFIRMED", bank.payments.refundState(id));
                T.eq(409, status(() -> bank.payments.pay(s, cryptoPay("EV_CHARGE", "charger-16", 900, "txlost0001"))));
                T.eq(0, bank.reconciler.runOnce()); // nothing for the reconciler: no command was ever due
                T.eq("LOCKED", CITY.deviceState("charger-16"));
                T.eq(new PaymentService.Balance(1_000, 0, 1_000, 0), bank.payments.balance(s));
            }
        });

        t.test("crypto: a payment whose settlement is not yet confirmed is never sent to the city", () -> {
            try (Bank bank = new Bank(cityPort, null, provider, Bank.IMMEDIATE)) {
                Session s = BankFixture.user(bank.db, "res026", "RESIDENT", "", 1_000);
                // The bank stopped between claiming the reference and the provider's answer.
                String id = "e".repeat(32);
                BankFixture.update(bank.db, "INSERT INTO payments(id, user_id, service, target, amount_minor, "
                        + "method, state, tx_ref, refund_state, next_attempt_ts, created_ts, updated_ts) VALUES "
                        + "(?, ?, 'EV_CHARGE', 'charger-17', 300, 'CRYPTO', 'RESERVED', 'txcrash001', 'UNCONFIRMED', "
                        + "0, 1, 1)", id, s.userId());
                T.eq(null, bank.payments.prepare(id));
                T.eq(0, bank.reconciler.runOnce());
                T.eq("LOCKED", CITY.deviceState("charger-17"));
                T.eq("RESERVED", BankFixture.state(bank.db, id));
                T.eq(new PaymentService.Balance(1_000, 0, 1_000, 0), bank.payments.balance(s));
            }
        });

        t.test("crypto: a utility payment racing with another payment of the same debt leaves no stray credit", () -> {
            try (Bank bank = new Bank(cityPort, null, provider, Bank.IMMEDIATE)) {
                Session s = BankFixture.user(bank.db, "res027", "RESIDENT", "", 1_000);
                bank.payments.addUtilityDue(s.userId(), 600);
                ExecutorService pool = Executors.newFixedThreadPool(6);
                CountDownLatch go = new CountDownLatch(1);
                List<Future<String>> results = new ArrayList<>();
                for (int i = 0; i < 6; i++) { // six payments of 600 for a debt of 600: three crypto, three fiat
                    PayRequest q = i % 2 == 0 ? cryptoPay("UTILITY", "meter-027", 600, "txutility" + i)
                            : new PayRequest("UTILITY", "meter-027", 600, "FIAT", null, null, null);
                    results.add(pool.submit(() -> {
                        go.await();
                        try {
                            return q.method() + " " + bank.payments.pay(s, q).state();
                        } catch (PaymentException e) {
                            return q.method() + " " + e.status();
                        }
                    }));
                }
                go.countDown();
                List<String> outcomes = new ArrayList<>();
                for (Future<String> f : results) {
                    outcomes.add(f.get());
                }
                pool.shutdown();
                List<String> won = outcomes.stream().filter(o -> o.endsWith("COMMITTED")).toList();
                T.eq(1, won.size());
                PaymentService.Balance after = bank.payments.balance(s);
                T.eq(0L, after.utilityDueMinor());
                T.eq(0L, after.reservedMinor());
                // The balance moved only if the fiat payment won; no crypto credit exists either way.
                T.eq(won.get(0).startsWith("FIAT") ? 400L : 1_000L, after.balanceMinor());
                // Every crypto payment that settled but lost the race is recorded with its refund due.
                long settledLosers = BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments WHERE user_id = ? "
                        + "AND method = 'CRYPTO' AND state = 'RELEASED' AND refund_state = 'DUE'", s.userId());
                long cryptoRows = BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments WHERE user_id = ? "
                        + "AND method = 'CRYPTO'", s.userId());
                T.eq(cryptoRows - (won.get(0).startsWith("CRYPTO") ? 1 : 0), settledLosers);
            }
        });

        t.test("ledger: over 200 random fiat and crypto payments with city rejections and lost replies, "
                + "balances change by exactly the committed fiat payments", () -> {
            try (Bank bank = new Bank(cityPort, null, provider, Bank.IMMEDIATE)) {
                List<Session> users = new ArrayList<>();
                for (int i = 0; i < 5; i++) {
                    users.add(BankFixture.user(bank.db, "res05" + i, "RESIDENT", "", 3_000));
                }
                long[] start = ledger(bank.db);
                java.util.Random rnd = new java.util.Random(501);
                for (int i = 0; i < 200; i++) {
                    Session s = users.get(rnd.nextInt(users.size()));
                    boolean rejected = rnd.nextInt(4) == 0;                 // a charger the city does not have
                    String target = rejected ? "charger-9" + rnd.nextInt(10)
                            : String.format("charger-%02d", 1 + rnd.nextInt(20));
                    long amount = 1 + rnd.nextInt(400);
                    int fault = rnd.nextInt(10);
                    if (fault == 0) {
                        bank.net.failNext(BankFixture.Fault.DROP_RESPONSE);
                    } else if (fault == 1) {
                        bank.net.failNext(BankFixture.Fault.DROP_REQUEST);
                    }
                    try {
                        bank.payments.pay(s, rnd.nextBoolean() ? cryptoPay("EV_CHARGE", target, amount, "txledger" + i)
                                : new PayRequest("EV_CHARGE", target, amount, "FIAT", null, null, null));
                    } catch (PaymentException e) {
                        T.eq(402, e.status()); // a fiat payment the balance no longer covers
                    }
                    if (rnd.nextInt(5) == 0) {
                        bank.reconciler.runOnce();
                    }
                    long[] now = ledger(bank.db);
                    long committedFiat = BankFixture.num(bank.db, "SELECT COALESCE(SUM(amount_minor), 0) FROM "
                            + "payments WHERE method = 'FIAT' AND state = 'COMMITTED'");
                    long openFiat = BankFixture.num(bank.db, "SELECT COALESCE(SUM(amount_minor), 0) FROM payments "
                            + "WHERE method = 'FIAT' AND state IN ('RESERVED', 'SENT', 'PENDING_RECONCILE')");
                    T.eq(start[0] - committedFiat, now[0]);
                    T.eq(openFiat, now[1]);
                }
                bank.net.failNext(BankFixture.Fault.NONE);
                for (int i = 0; i < 5 && bank.reconciler.runOnce() > 0; i++) {
                    // until nothing is left to resolve
                }
                T.eq(0L, BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments WHERE state NOT IN "
                        + "('COMMITTED', 'RELEASED')"));
                T.eq(0L, ledger(bank.db)[1]);
                T.eq(start[0] - BankFixture.num(bank.db, "SELECT COALESCE(SUM(amount_minor), 0) FROM payments "
                        + "WHERE method = 'FIAT' AND state = 'COMMITTED'"), ledger(bank.db)[0]);
                // Every released crypto payment, and no other payment, has a refund due.
                T.eq(BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments WHERE method = 'CRYPTO' "
                        + "AND state = 'RELEASED'"),
                        BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments WHERE refund_state = 'DUE'"));
                T.check(BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments WHERE refund_state = 'DUE'") > 5,
                        "the mix did release crypto payments");
                T.eq(0L, BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments WHERE refund_state IS NOT NULL "
                        + "AND NOT (method = 'CRYPTO' AND state = 'RELEASED')"));
            }
        });

        t.test("crypto: at most maxPerHour crypto-funded actuations per user in any hour; the next one is 429", () -> {
            try (Bank bank = new Bank(cityPort, null, provider, Bank.IMMEDIATE)) {
                bank.payments.setCryptoActuationLimit(2);
                Session s = BankFixture.user(bank.db, "res060", "RESIDENT", "", 1_000);
                Session other = BankFixture.user(bank.db, "res061", "RESIDENT", "", 1_000);
                T.eq("COMMITTED", bank.payments.pay(s, cryptoPay("EV_CHARGE", "charger-13", 100, "txlimit0001")).state());
                T.eq("COMMITTED", bank.payments.pay(s, cryptoPay("TRANSIT_PASS", "gate-03", 100, "txlimit0002")).state());
                long rows = BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments");
                long gate = CITY.actuations("gate-04");

                PaymentException e = T.throwsEx(PaymentException.class,
                        () -> bank.payments.pay(s, cryptoPay("TRANSIT_PASS", "gate-04", 100, "txlimit0003")));
                T.eq(429, e.status());
                T.eq("crypto_limit_reached", e.getMessage());
                T.eq(gate, CITY.actuations("gate-04"));
                T.eq(rows, BankFixture.num(bank.db, "SELECT COUNT(*) FROM payments")); // nothing claimed
                // The refused reference was not used up, fiat still works, and other users have their own count.
                T.eq("COMMITTED", bank.payments.pay(s, "TRANSIT_PASS", "gate-04", 100, "FIAT").state());
                T.eq("COMMITTED",
                        bank.payments.pay(other, cryptoPay("TRANSIT_PASS", "gate-04", 100, "txlimit0003")).state());

                // The window rolls: one hour after the first two, the user may pay with crypto again.
                bank.skew.addAndGet(3_600_000 - 1000);
                T.eq(429, status(() -> bank.payments.pay(s, cryptoPay("EV_CHARGE", "charger-14", 100, "txlimit0004"))));
                bank.skew.addAndGet(2000);
                T.eq("COMMITTED", bank.payments.pay(s, cryptoPay("EV_CHARGE", "charger-14", 100, "txlimit0004")).state());

                // 0 switches the limit off; a negative limit is a configuration error.
                bank.payments.setCryptoActuationLimit(0);
                for (int i = 5; i < 9; i++) {
                    T.eq("COMMITTED",
                            bank.payments.pay(s, cryptoPay("EV_CHARGE", "charger-14", 100, "txlimit000" + i)).state());
                }
                T.throwsEx(IllegalArgumentException.class, () -> bank.payments.setCryptoActuationLimit(-1));
            }
        });

        t.test("crypto: every shipped profile sets the limit to 5, and with it the 6th actuation in an hour is 429", () -> {
            for (String profile : List.of("hardened", "baseline", "netns", "netns-baseline")) {
                Config cfg = Config.load(Path.of("config", profile + ".properties"));
                ByteArrayOutputStream warnings = new ByteArrayOutputStream();
                T.eq(5, BankingMain.cryptoLimit(cfg, new PrintStream(warnings)));
                T.eq("", warnings.toString());
            }
            try (Bank bank = new Bank(cityPort, null, provider, Bank.IMMEDIATE)) {
                bank.payments.setCryptoActuationLimit(BankingMain.cryptoLimit(
                        Config.load(Path.of("config", "hardened.properties")), System.err));
                Session s = BankFixture.user(bank.db, "res070", "RESIDENT", "", 1_000);
                for (int i = 1; i <= 5; i++) {
                    T.eq("COMMITTED",
                            bank.payments.pay(s, cryptoPay("EV_CHARGE", "charger-15", 100, "txprofile0" + i)).state());
                }
                long actuations = CITY.actuations("charger-15");
                PaymentException e = T.throwsEx(PaymentException.class,
                        () -> bank.payments.pay(s, cryptoPay("EV_CHARGE", "charger-15", 100, "txprofile06")));
                T.eq(429, e.status());
                T.eq("crypto_limit_reached", e.code());
                T.eq(actuations, CITY.actuations("charger-15"));
            }
        });

        t.test("crypto: a missing limit key means 5, 0 is honoured with a warning, anything else stops the start", () -> {
            ByteArrayOutputStream warnings = new ByteArrayOutputStream();
            PrintStream warn = new PrintStream(warnings);
            T.eq(5, BankingMain.cryptoLimit(Config.of(Map.of()), warn));
            T.eq(12, BankingMain.cryptoLimit(Config.of(Map.of("banking.crypto.maxPerHour", "12")), warn));
            T.eq("", warnings.toString());
            T.eq(0, BankingMain.cryptoLimit(Config.of(Map.of("banking.crypto.maxPerHour", "0")), warn));
            T.check(warnings.toString().contains("WARNING") && warnings.toString().contains("is OFF"),
                    warnings.toString());
            for (String bad : List.of("-1", "many", "")) {
                T.throwsEx(IllegalArgumentException.class,
                        () -> BankingMain.cryptoLimit(Config.of(Map.of("banking.crypto.maxPerHour", bad)), warn));
            }
        });
    }

    private void receiptRule(T t) {
        t.test("receipt rule: only a city-signed EXECUTED for the payment commits and only a city-signed, "
                + "definitive REJECTED of the stored command releases", () -> {
            PrivateKey cityKey = BankFixture.cityReceiptKey();
            PublicKey cityPub = BankFixture.receiptKey();
            PrivateKey otherKey = Crypto.newEd25519().getPrivate();
            String line = "{\"the\":\"command line as sent\"}";
            String hash = Crypto.hex(Crypto.sha256(line.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
            String cmd = "c".repeat(64);
            String pay = "a".repeat(32);

            T.eq(Decision.COMMIT, PaymentService.decide(pay, cmd, line,
                    Receipt.create(cmd, pay, hash, "EXECUTED", null, 7, 1, cityKey), cityPub));
            // The stored receipt of an earlier attempt carries that attempt's command id: still this payment.
            T.eq(Decision.COMMIT, PaymentService.decide(pay, cmd, line,
                    Receipt.create("d".repeat(64), pay, "e".repeat(64), "EXECUTED", null, 7, 1, cityKey), cityPub));
            T.eq(Decision.RELEASE, PaymentService.decide(pay, cmd, line,
                    Receipt.create(cmd, pay, hash, "REJECTED", "BAD_INPUT", 7, 1, cityKey), cityPub));
            for (String reason : PaymentService.FINAL_REASONS) {
                T.eq(Decision.RELEASE, PaymentService.decide(pay, cmd, line,
                        Receipt.create(cmd, pay, hash, "REJECTED", reason, 7, 1, cityKey), cityPub));
            }

            List<Receipt> keep = new ArrayList<>();
            keep.add(null);
            keep.add(Receipt.create(cmd, pay, hash, "EXECUTED", null, 7, 1, otherKey));           // not the city
            keep.add(Receipt.create(cmd, pay, hash, "REJECTED", "BAD_INPUT", 7, 1, otherKey));    // not the city
            keep.add(Receipt.create(cmd, "b".repeat(32), hash, "EXECUTED", null, 7, 1, cityKey)); // other payment
            keep.add(Receipt.create(cmd, null, hash, "EXECUTED", null, 7, 1, cityKey));           // no payment
            keep.add(Receipt.create("d".repeat(64), pay, hash, "REJECTED", "BAD_INPUT", 7, 1, cityKey)); // other cmd
            keep.add(Receipt.create(cmd, pay, "e".repeat(64), "REJECTED", "BAD_INPUT", 7, 1, cityKey));  // other line
            keep.add(Receipt.create(cmd, "b".repeat(32), hash, "REJECTED", "BAD_INPUT", 7, 1, cityKey));
            for (String reason : List.of("STALE_TIMESTAMP", "BUSY", "INTERNAL", "REPLAY_NONCE", "REPLAY_SEQUENCE",
                    "BAD_SESSION", "SOMETHING_NEW")) {
                keep.add(Receipt.create(cmd, pay, hash, "REJECTED", reason, 7, 1, cityKey));      // retryable
            }
            keep.add(Receipt.create(cmd, pay, hash, "REJECTED", null, 7, 1, cityKey));
            keep.add(Receipt.create(cmd, pay, hash, "IN_DOUBT", "INTERNAL", -1, 1, cityKey));
            keep.add(Receipt.create(cmd, null, hash, "UNKNOWN_PAYMENT", null, 7, 1, cityKey));
            // A genuine receipt whose status was changed in transit no longer verifies.
            Receipt genuine = Receipt.create(cmd, pay, hash, "REJECTED", "BUSY", 7, 1, cityKey);
            keep.add(new Receipt(cmd, pay, hash, "REJECTED", "BAD_INPUT", 7, 1, genuine.sig()));
            for (Receipt r : keep) {
                T.eq(Decision.KEEP, PaymentService.decide(pay, cmd, line, r, cityPub));
            }
            // A payment for which no command was stored yet can only be committed, never released.
            T.eq(Decision.KEEP, PaymentService.decide(pay, null, null,
                    Receipt.create(cmd, pay, hash, "REJECTED", "BAD_INPUT", 7, 1, cityKey), cityPub));
        });
    }

    private void scopesAndDelinquency(T t, Bank bank, int cityPort) {
        t.test("scopes: the payments key cannot throttle a meter; the city answers OUT_OF_SCOPE", () -> {
            Receipt r = bank.link.send("THROTTLE_METER", "meter-001", Map.of("percent", 50L));
            T.eq("REJECTED", r.status());
            T.eq("OUT_OF_SCOPE", r.reason());
            T.eq("LIMIT_100", CITY.deviceState("meter-001"));
            // A delinquency job wrongly wired to the payments link achieves nothing and records nothing.
            Session s = BankFixture.user(bank.db, "res030", "RESIDENT", "", 0);
            bank.payments.addUtilityDue(s.userId(), 500);
            DelinquencyJob wrong = new DelinquencyJob(bank.db, bank.link, bank::now, 0, 50, bank.metrics);
            T.eq(0, wrong.runOnce());
            T.eq("LIMIT_100", CITY.deviceState("meter-030"));
            T.eq(100L, BankFixture.num(bank.db, "SELECT throttle_percent FROM accounts WHERE user_id = ?",
                    s.userId()));
            BankFixture.update(bank.db, "UPDATE accounts SET utility_due_minor = 0, utility_due_since_ts = NULL "
                    + "WHERE user_id = ?", s.userId());
        });

        t.test("delinquency: an overdue account's meter is limited once and restored when the debt is paid", () -> {
            AtomicLong clock = new AtomicLong(System.currentTimeMillis());
            PaymentService payments = new PaymentService(bank.db, bank.link, null, clock::get, bank.metrics, 0);
            Session late = BankFixture.user(bank.db, "res040", "RESIDENT", "", 5_000);
            Session recent = BankFixture.user(bank.db, "res041", "RESIDENT", "", 5_000);
            Session noMeter = BankFixture.user(bank.db, "res150", "RESIDENT", "", 5_000);
            payments.addUtilityDue(late.userId(), 800);
            payments.addUtilityDue(noMeter.userId(), 800);
            clock.addAndGet(10 * 60_000);
            payments.addUtilityDue(late.userId(), 200);   // a later charge does not reset the clock of the debt
            payments.addUtilityDue(recent.userId(), 800); // still inside the grace period

            try (CityLink del = BankFixture.link("banking-delinquency", BankFixture.transport(cityPort, 1))) {
                DelinquencyJob job = new DelinquencyJob(bank.db, del, clock::get, 5 * 60_000, 40, bank.metrics);
                T.eq(1, job.runOnce());
                T.eq("LIMIT_40", CITY.deviceState("meter-040"));
                T.eq("LIMIT_100", CITY.deviceState("meter-041"));
                T.eq(40L, BankFixture.num(bank.db, "SELECT throttle_percent FROM accounts WHERE user_id = ?",
                        late.userId()));
                T.eq(0, job.runOnce()); // already limited: nothing is sent again
                T.eq(1L, CITY.actuations("meter-040"));

                payments.pay(late, "UTILITY", "meter-040", 600, "FIAT");
                T.eq(0, job.runOnce()); // part payment: debt remains, limit stays
                T.eq("LIMIT_40", CITY.deviceState("meter-040"));
                payments.pay(late, "UTILITY", "meter-040", 400, "FIAT");
                T.eq(1, job.runOnce());
                T.eq("LIMIT_100", CITY.deviceState("meter-040"));
                T.eq(0, job.runOnce());
                T.eq(2L, CITY.actuations("meter-040"));

                // The delinquency key in turn cannot unlock a charger.
                Receipt r = del.send("UNLOCK_CHARGER", "charger-20", Map.of("paymentId", "x".repeat(32)));
                T.eq("OUT_OF_SCOPE", r.reason());
                T.eq("LOCKED", CITY.deviceState("charger-20"));
            }
            T.eq("meter-001", DelinquencyJob.meterFor("res001"));
            T.eq("meter-100", DelinquencyJob.meterFor("res100"));
            for (String name : new String[] {"res000", "res101", "res1", "mer01", "res0011", null}) {
                T.eq(null, DelinquencyJob.meterFor(name));
            }
        });
    }

    private void sequenceCounter(T t, int cityPort) {
        t.test("city link: a link whose counter fell behind the city's window catches up by itself", () -> {
            try (CityLink old = BankFixture.link("banking-payments", BankFixture.transport(cityPort, 1));
                    CityLink mid = BankFixture.link("banking-payments", BankFixture.transport(cityPort, 1));
                    CityLink latest = BankFixture.link("banking-payments", BankFixture.transport(cityPort, 1))) {
                T.eq("UNKNOWN_PAYMENT", latest.queryOutcome("nobody-paid-this").status());
                T.check(mid.keyId().equals("banking-payments"), "mid only reserves a block");
                // 'old' is two blocks behind what the city has now seen: outside the 1024 window.
                Receipt refused = old.queryOutcome("nobody-paid-this");
                T.eq("REJECTED", refused.status());
                T.eq("REPLAY_SEQUENCE", refused.reason());
                T.eq("UNKNOWN_PAYMENT", old.queryOutcome("nobody-paid-this").status());
            }
        });


        t.test("city link: sequence numbers increase, survive a restart and never repeat", () -> {
            Path file = Files.createTempDirectory("smartcity-seq").resolve("k.seq");
            PrivateKey key = Crypto.newEd25519().getPrivate();
            CityLink.Transport none = new CityLink.Transport() {
                @Override
                public String request(String line) {
                    return "";
                }

                @Override
                public void close() {
                }
            };
            long last;
            try (CityLink a = new CityLink(none, key, "k", "cap", file, BankFixture.receiptKey())) {
                long first = a.command("UNLOCK_CHARGER", "charger-01", Map.of()).seq();
                last = first;
                for (int i = 0; i < 2 * CityLink.SEQ_BLOCK + 5; i++) { // crosses two block boundaries
                    long seq = a.command("UNLOCK_CHARGER", "charger-01", Map.of()).seq();
                    T.eq(last + 1, seq);
                    last = seq;
                }
                T.check(Long.parseLong(Files.readString(file)) > last, "the file is ahead of every number used");
            }
            try (CityLink b = new CityLink(none, key, "k", "cap", file, BankFixture.receiptKey())) {
                T.check(b.command("UNLOCK_CHARGER", "charger-01", Map.of()).seq() > last,
                        "a restarted link continues above");
                T.throwsEx(CityLink.UnverifiedReplyException.class,
                        () -> b.send("UNLOCK_CHARGER", "charger-01", Map.of())); // "" is no receipt
            }
            Files.writeString(file, "not a number");
            T.throwsEx(IllegalStateException.class,
                    () -> new CityLink(none, key, "k", "cap", file, BankFixture.receiptKey()));
            BankFixture.deleteTree(file.getParent());
        });
    }
}
