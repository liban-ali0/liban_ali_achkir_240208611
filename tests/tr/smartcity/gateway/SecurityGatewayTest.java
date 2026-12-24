package tr.smartcity.gateway;

import java.net.InetAddress;
import java.security.KeyPair;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import tr.smartcity.common.CapabilityToken;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.KeyRegistry;
import tr.smartcity.common.PeerInfo;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests of the SecurityGateway singleton: token checks (signature, expiry, bindings, scope) and command signatures. */
public final class SecurityGatewayTest implements Suite {
    private static final long HOUR_MS = 3_600_000;

    private final KeyPair authority = Crypto.newEd25519();
    private final KeyPair payments = Crypto.newEd25519();
    private PeerInfo banking;

    private String token(String subject, long exp, KeyPair signer, String... scopes) {
        return CapabilityToken.issue("t-1", subject, "SERVICE", List.of(scopes), exp, signer.getPrivate()).encode();
    }

    private Envelope env(String type, String target, String issuer, String keyId, String cap, KeyPair key) {
        return Envelope.create(type, target, Map.of(), issuer, keyId, cap, 1, System.currentTimeMillis(),
                key.getPrivate());
    }

    private static Reason rejected(T.ThrowingRunnable body) {
        return T.throwsEx(RejectedException.class, body).reason();
    }

    @Override
    public void run(T t) throws Exception {
        SecurityGateway gw = SecurityGateway.getInstance();
        banking = new PeerInfo(InetAddress.getByName("127.0.10.1"), "banking");
        long later = System.currentTimeMillis() + HOUR_MS;
        String good = token("banking-payments", later, authority, "UNLOCK_CHARGER:charger-*");

        t.test("gateway: getInstance is one object across 16 threads", () -> {
            Map<SecurityGateway, Boolean> seen = new ConcurrentHashMap<>();
            Thread[] threads = new Thread[16];
            for (int i = 0; i < threads.length; i++) {
                threads[i] = new Thread(() -> seen.put(SecurityGateway.getInstance(), true));
                threads[i].start();
            }
            for (Thread th : threads) {
                th.join();
            }
            T.eq(1, seen.size());
        });

        t.test("gateway: refuses everything before init (fails closed)", () -> {
            gw.resetForTests();
            Envelope e = env("UNLOCK_CHARGER", "charger-01", "banking", "banking-payments", good, payments);
            T.eq(Reason.INTERNAL, rejected(() -> gw.checkToken(e, banking, System.currentTimeMillis())));
            T.eq(Reason.INTERNAL, rejected(() -> gw.checkSignature(e)));
        });

        gw.init(KeyRegistry.of(Map.of("banking-payments", payments.getPublic())), authority.getPublic());

        t.test("gateway: a valid token in scope is returned", () -> {
            Envelope e = env("UNLOCK_CHARGER", "charger-01", "banking", "banking-payments", good, payments);
            T.eq("banking-payments", gw.checkToken(e, banking, System.currentTimeMillis()).subject());
            gw.checkSignature(e);
        });

        t.test("gateway: BAD_TOKEN for garbage, a foreign signer, another subject and an expired token", () -> {
            KeyPair other = Crypto.newEd25519();
            long now = System.currentTimeMillis();
            for (String cap : List.of("not-a-token", token("banking-payments", later, other, "UNLOCK_CHARGER:charger-*"),
                    token("banking-delinquency", later, authority, "UNLOCK_CHARGER:charger-*"),
                    token("banking-payments", now - 1, authority, "UNLOCK_CHARGER:charger-*"))) {
                Envelope e = env("UNLOCK_CHARGER", "charger-01", "banking", "banking-payments", cap, payments);
                T.eq(Reason.BAD_TOKEN, rejected(() -> gw.checkToken(e, banking, System.currentTimeMillis())));
            }
        });

        t.test("gateway: a token is valid up to, not at, its expiry on the caller's clock", () -> {
            long exp = 1_900_000_000_000L;
            String cap = token("banking-payments", exp, authority, "UNLOCK_CHARGER:charger-*");
            Envelope e = env("UNLOCK_CHARGER", "charger-01", "banking", "banking-payments", cap, payments);
            T.eq("banking-payments", gw.checkToken(e, banking, exp - 1).subject());
            T.eq("banking-payments", gw.verifyToken(e, banking, exp - 1).subject());
            T.eq(Reason.BAD_TOKEN, rejected(() -> gw.checkToken(e, banking, exp)));
            T.eq(Reason.BAD_TOKEN, rejected(() -> gw.verifyToken(e, banking, exp + 1)));
        });

        t.test("gateway: OUT_OF_SCOPE for another type or target; verifyToken alone ignores scope", () -> {
            Envelope type = env("EMERGENCY_OVERRIDE", "corridor-a", "banking", "banking-payments", good, payments);
            T.eq(Reason.OUT_OF_SCOPE, rejected(() -> gw.checkToken(type, banking, System.currentTimeMillis())));
            Envelope target = env("UNLOCK_CHARGER", "gate-01", "banking", "banking-payments", good, payments);
            T.eq(Reason.OUT_OF_SCOPE, rejected(() -> gw.checkToken(target, banking, System.currentTimeMillis())));
            T.eq("banking-payments", gw.verifyToken(type, banking, System.currentTimeMillis()).subject());
        });

        t.test("gateway: the key must belong to the TLS peer and the issuer must name it", () -> {
            Envelope e = env("UNLOCK_CHARGER", "charger-01", "banking", "banking-payments", good, payments);
            PeerInfo emergency = new PeerInfo(banking.address(), "emergency");
            T.eq(Reason.BAD_TOKEN, rejected(() -> gw.checkToken(e, emergency, System.currentTimeMillis())));
            T.eq(Reason.BAD_SESSION, rejected(() -> gw.checkToken(e, new PeerInfo(banking.address(), null), System.currentTimeMillis())));
            Envelope issuer = env("UNLOCK_CHARGER", "charger-01", "emergency", "banking-payments", good, payments);
            T.eq(Reason.BAD_TOKEN, rejected(() -> gw.checkToken(issuer, banking, System.currentTimeMillis())));
            Envelope byKeyId = env("UNLOCK_CHARGER", "charger-01", "banking-payments", "banking-payments", good,
                    payments);
            gw.checkToken(byKeyId, banking, System.currentTimeMillis());
        });

        t.test("gateway: BAD_SIGNATURE for a changed field, a wrong key and an unknown key id", () -> {
            Envelope e = env("UNLOCK_CHARGER", "charger-01", "banking", "banking-payments", good, payments);
            Envelope changed = new Envelope(e.v(), e.type(), "charger-02", e.params(), e.issuer(), e.keyId(), e.cap(),
                    e.nonce(), e.seq(), e.ts(), e.sig());
            T.eq(Reason.BAD_SIGNATURE, rejected(() -> gw.checkSignature(changed)));
            Envelope wrongKey = env("UNLOCK_CHARGER", "charger-01", "banking", "banking-payments", good,
                    Crypto.newEd25519());
            T.eq(Reason.BAD_SIGNATURE, rejected(() -> gw.checkSignature(wrongKey)));
            Envelope unknown = env("UNLOCK_CHARGER", "charger-01", "banking", "banking-other", good, payments);
            T.eq(Reason.BAD_SIGNATURE, rejected(() -> gw.checkSignature(unknown)));
        });

        gw.resetForTests();
    }
}
