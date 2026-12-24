package tr.smartcity.common;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.util.HashSet;
import java.util.Set;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Tests the crypto helpers and the key registry against known answers and tampering. */
public final class CryptoTest implements Suite {
    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public void run(T t) throws Exception {
        KeyPair kp = Crypto.newEd25519();
        t.test("Ed25519 signature verifies and fails for other data, signature or key", () -> {
            byte[] sig = Crypto.sign(kp.getPrivate(), utf8("unlock charger-07"));
            T.eq(64, sig.length);
            T.check(Crypto.verify(kp.getPublic(), utf8("unlock charger-07"), sig), "valid signature");
            T.check(!Crypto.verify(kp.getPublic(), utf8("unlock charger-08"), sig), "other data");
            T.check(!Crypto.verify(Crypto.newEd25519().getPublic(), utf8("unlock charger-07"), sig), "other key");
            for (int i = 0; i < sig.length; i++) {
                byte[] bad = sig.clone();
                bad[i] ^= 1;
                T.check(!Crypto.verify(kp.getPublic(), utf8("unlock charger-07"), bad), "flipped byte " + i);
            }
        });
        t.test("verify returns false, never throws, for malformed input", () -> {
            T.check(!Crypto.verify(kp.getPublic(), utf8("x"), new byte[0]), "empty signature");
            T.check(!Crypto.verify(kp.getPublic(), utf8("x"), new byte[200]), "long signature");
            T.check(!Crypto.verify(null, utf8("x"), new byte[64]), "unknown key");
            T.check(!Crypto.verify(kp.getPublic(), utf8("x"), null), "no signature");
        });
        t.test("sha256 and hmacSha256 match published test vectors", () -> {
            T.eq("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                    Crypto.hex(Crypto.sha256(utf8("abc"))));
            // RFC 4231 test case 2
            T.eq("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                    Crypto.hex(Crypto.hmacSha256(utf8("Jefe"), utf8("what do ya want for nothing?"))));
        });
        t.test("b64 round trips and unb64 rejects invalid text", () -> {
            byte[] data = {0, 1, 2, (byte) 0xff, (byte) 0xfe};
            T.eq("AAEC//4=", Crypto.b64(data));
            T.check(java.util.Arrays.equals(data, Crypto.unb64("AAEC//4=")), "round trip");
            T.throwsEx(IllegalArgumentException.class, () -> Crypto.unb64("not base64!"));
        });
        t.test("newNonce gives 16 random bytes in base64", () -> {
            Set<String> seen = new HashSet<>();
            for (int i = 0; i < 1000; i++) {
                String n = Crypto.newNonce();
                T.eq(16, Crypto.unb64(n).length);
                T.check(seen.add(n), "nonce repeated");
            }
        });
        t.test("constantTimeEquals compares contents", () -> {
            T.check(Crypto.constantTimeEquals(new byte[] {1, 2, 3}, new byte[] {1, 2, 3}), "equal");
            T.check(!Crypto.constantTimeEquals(new byte[] {1, 2, 3}, new byte[] {1, 2, 4}), "different");
            T.check(!Crypto.constantTimeEquals(new byte[] {1, 2, 3}, new byte[] {1, 2}), "shorter");
            T.check(!Crypto.constantTimeEquals(null, new byte[] {1}), "null");
        });

        Path dir = Files.createTempDirectory("smartcity-keys");
        try {
            Crypto.saveKeyPair(dir, "banking-1", kp);
            Crypto.saveKeyPair(dir, "city-1", Crypto.newEd25519());
            t.test("saved keys load back and still sign and verify", () -> {
                byte[] sig = Crypto.sign(Crypto.loadPrivate(dir.resolve("banking-1.key")), utf8("m"));
                T.check(Crypto.verify(Crypto.loadPublic(dir.resolve("banking-1.pub")), utf8("m"), sig), "loaded pair");
                T.eq(kp.getPublic(), Crypto.loadPublic(dir.resolve("banking-1.pub")));
            });
            t.test("the private key file is readable by its owner only", () -> {
                String perms = PosixFilePermissions.toString(Files.getPosixFilePermissions(dir.resolve("banking-1.key")));
                T.eq("rw-------", perms);
            });
            t.test("loading a missing or corrupt key file throws IllegalStateException", () -> {
                T.throwsEx(IllegalStateException.class, () -> Crypto.loadPrivate(dir.resolve("nope.key")));
                Files.writeString(dir.resolve("junk.txt"), "AAAA");
                T.throwsEx(IllegalStateException.class, () -> Crypto.loadPublic(dir.resolve("junk.txt")));
                T.throwsEx(IllegalStateException.class, () -> Crypto.loadPrivate(dir.resolve("banking-1.pub")));
            });
            t.test("KeyRegistry loads every .pub file and returns null for unknown ids", () -> {
                KeyRegistry reg = KeyRegistry.load(dir);
                T.eq(kp.getPublic(), reg.get("banking-1"));
                T.check(reg.get("city-1") != null, "city key loaded");
                T.eq(null, reg.get("banking-2"));
                T.eq(null, reg.get("junk"));
                T.eq(null, reg.get("../banking-1"));
                T.eq(null, reg.get(null));
            });
            t.test("KeyRegistry.of wraps in-memory keys", () -> {
                KeyRegistry reg = KeyRegistry.of(java.util.Map.of("k", kp.getPublic()));
                T.eq(kp.getPublic(), reg.get("k"));
                T.eq(null, reg.get("other"));
            });
        } finally {
            try (var files = Files.list(dir)) {
                for (Path p : files.toList()) {
                    Files.delete(p);
                }
            }
            Files.delete(dir);
        }
    }
}
