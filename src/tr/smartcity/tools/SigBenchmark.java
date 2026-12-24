package tr.smartcity.tools;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Random;

import tr.smartcity.common.Crypto;

/**
 * Trade-off 1: what signing and verifying a command costs with HMAC-SHA256,
 * Ed25519, ECDSA P-256 and RSA-2048, set against the 250 ms latency budget.
 *
 * <p>Each operation is timed on its own over a 300-byte message (the size of
 * a command envelope): a warm-up that is discarded, then several repeats of
 * the measured loop, whose samples are pooled for the mean, p50 and p95. A
 * fresh Signature or Mac object is made per operation, as the services do
 * (see {@link Crypto}), so the figures are those of the real code path.
 * A command round trip is counted as two signatures and two verifications:
 * the request is signed and verified once, and so is the receipt.
 *
 * <p>HMAC is the symmetric baseline: its "verify" recomputes the tag and
 * compares in constant time. It is fast but gives no non-repudiation, which
 * is why the system does not use it for commands.
 */
public final class SigBenchmark {
    /** The latency budget of one payment, in microseconds. */
    static final double BUDGET_US = 250_000;
    private static final int MESSAGE_BYTES = 300;
    private static final String DEFAULT_CSV = "evidence/phase5/sig-benchmark.csv";

    /** A signature scheme with its keys already made. */
    private interface Scheme {
        byte[] sign(byte[] msg) throws GeneralSecurityException;

        boolean verify(byte[] msg, byte[] sig) throws GeneralSecurityException;
    }

    /** Timing of one operation over all measured samples, in microseconds. */
    private record Stat(double meanUs, double p50Us, double p95Us) {
        double opsPerSecond() {
            return 1_000_000 / meanUs;
        }
    }

    /** One line of the result. */
    private record Row(String algorithm, int sigBytes, Stat sign, Stat verify) {
        /** Cost of one command: request and receipt each signed once and verified once. */
        double roundTripUs() {
            return 2 * (sign.meanUs + verify.meanUs);
        }

        double budgetPct() {
            return 100 * roundTripUs() / BUDGET_US;
        }
    }

    private SigBenchmark() {
    }

    /**
     * Command line: {@code SigBenchmark [--quick] [csvFile]}. The default is
     * 5 000 warm-up and 20 000 measured iterations in each of 5 repeats;
     * {@code --quick} does 500 and 2 000 once. The CSV goes to
     * {@code evidence/phase5/sig-benchmark.csv} unless a path is given.
     */
    public static void main(String[] args) {
        System.exit(run(args, System.out));
    }

    /** Runs the benchmark, prints the table and writes the CSV; returns the exit code (0 ok, 1 failed, 2 usage). */
    static int run(String[] args, PrintStream out) {
        boolean quick = false;
        Path csv = null;
        for (String a : args) {
            if (a.equals("--quick")) {
                quick = true;
            } else if (a.startsWith("--") || csv != null) {
                out.println("usage: SigBenchmark [--quick] [csvFile]   (default " + DEFAULT_CSV + ")");
                return 2;
            } else {
                csv = Path.of(a);
            }
        }
        csv = csv == null ? Path.of(DEFAULT_CSV) : csv;
        int warmUp = quick ? 500 : 5000;
        int iterations = quick ? 2000 : 20_000;
        int repeats = quick ? 1 : 5;
        try {
            byte[] msg = new byte[MESSAGE_BYTES];
            new Random(501).nextBytes(msg);
            List<Row> rows = new ArrayList<>();
            rows.add(measure("HMAC-SHA256", hmac(), msg, warmUp, iterations, repeats));
            rows.add(measure("Ed25519", ed25519(), msg, warmUp, iterations, repeats));
            rows.add(measure("ECDSA-P256", jca("EC", "SHA256withECDSA", 256), msg, warmUp, iterations, repeats));
            rows.add(measure("RSA-2048", jca("RSA", "SHA256withRSA", 2048), msg, warmUp, iterations, repeats));
            out.printf(Locale.ROOT, "Signature cost over a %d-byte message: %d warm-up, %d iterations x %d repeats,"
                    + " %s %s, Java %s%n", MESSAGE_BYTES, warmUp, iterations, repeats,
                    System.getProperty("os.name"), System.getProperty("os.arch"), Runtime.version());
            out.print(table(rows));
            if (csv.toAbsolutePath().getParent() != null) {
                Files.createDirectories(csv.toAbsolutePath().getParent());
            }
            Files.writeString(csv, csv(rows));
            out.println("CSV written to " + csv);
            return 0;
        } catch (GeneralSecurityException | IOException e) {
            out.println("benchmark failed: " + e);
            return 1;
        }
    }

    /** Warms both operations up, then times them; every signature made is also verified. */
    private static Row measure(String name, Scheme s, byte[] msg, int warmUp, int iterations, int repeats)
            throws GeneralSecurityException {
        byte[] sig = s.sign(msg);
        int sigBytes = sig.length;
        for (int i = 0; i < warmUp; i++) {
            sig = s.sign(msg);
            check(name, s.verify(msg, sig));
        }
        long[] sign = new long[iterations * repeats];
        long[] verify = new long[iterations * repeats];
        for (int i = 0; i < sign.length; i++) {
            long t0 = System.nanoTime();
            sig = s.sign(msg);
            long t1 = System.nanoTime();
            boolean good = s.verify(msg, sig);
            long t2 = System.nanoTime();
            sign[i] = t1 - t0;
            verify[i] = t2 - t1;
            check(name, good);
            sigBytes = Math.max(sigBytes, sig.length); // ECDSA's DER encoding varies by a byte or two
        }
        return new Row(name, sigBytes, stat(sign), stat(verify));
    }

    private static void check(String name, boolean verified) throws GeneralSecurityException {
        if (!verified) {
            throw new GeneralSecurityException(name + " did not verify its own signature");
        }
    }

    private static Stat stat(long[] nanos) {
        long[] sorted = nanos.clone();
        Arrays.sort(sorted);
        double mean = Arrays.stream(sorted).average().orElse(0) / 1000;
        return new Stat(mean, percentile(sorted, 50) / 1000.0, percentile(sorted, 95) / 1000.0);
    }

    /** Nearest-rank percentile of a sorted array. */
    private static long percentile(long[] sorted, int p) {
        return sorted[Math.max(0, (int) Math.ceil(p / 100.0 * sorted.length) - 1)];
    }

    private static Scheme hmac() {
        byte[] key = new byte[32];
        new Random(502).nextBytes(key);
        return new Scheme() {
            @Override
            public byte[] sign(byte[] msg) {
                return Crypto.hmacSha256(key, msg);
            }

            @Override
            public boolean verify(byte[] msg, byte[] sig) {
                return Crypto.constantTimeEquals(Crypto.hmacSha256(key, msg), sig);
            }
        };
    }

    private static Scheme ed25519() {
        KeyPair pair = Crypto.newEd25519();
        return new Scheme() {
            @Override
            public byte[] sign(byte[] msg) {
                return Crypto.sign(pair.getPrivate(), msg);
            }

            @Override
            public boolean verify(byte[] msg, byte[] sig) {
                return Crypto.verify(pair.getPublic(), msg, sig);
            }
        };
    }

    /** A scheme from the JDK providers: EC over P-256 or RSA of the given size. */
    private static Scheme jca(String keyAlgorithm, String sigAlgorithm, int bits) throws GeneralSecurityException {
        KeyPairGenerator gen = KeyPairGenerator.getInstance(keyAlgorithm);
        if (keyAlgorithm.equals("EC")) {
            gen.initialize(new ECGenParameterSpec("secp256r1"));
        } else {
            gen.initialize(bits);
        }
        KeyPair pair = gen.generateKeyPair();
        return new Scheme() {
            @Override
            public byte[] sign(byte[] msg) throws GeneralSecurityException {
                Signature s = Signature.getInstance(sigAlgorithm);
                s.initSign(pair.getPrivate());
                s.update(msg);
                return s.sign();
            }

            @Override
            public boolean verify(byte[] msg, byte[] sig) throws GeneralSecurityException {
                Signature s = Signature.getInstance(sigAlgorithm);
                s.initVerify(pair.getPublic());
                s.update(msg);
                return s.verify(sig);
            }
        };
    }

    private static String table(List<Row> rows) {
        StringBuilder sb = new StringBuilder();
        sb.append(String.format(Locale.ROOT, "%-12s %5s | %9s %9s %9s %9s | %9s %9s %9s %9s | %10s %8s%n",
                "algorithm", "bytes", "sign mean", "p50", "p95", "ops/s", "vrfy mean", "p50", "p95", "ops/s",
                "round trip", "% budget"));
        for (Row r : rows) {
            sb.append(String.format(Locale.ROOT,
                    "%-12s %5d | %9.2f %9.2f %9.2f %9.0f | %9.2f %9.2f %9.2f %9.0f | %10.2f %8.4f%n",
                    r.algorithm, r.sigBytes, r.sign.meanUs, r.sign.p50Us, r.sign.p95Us, r.sign.opsPerSecond(),
                    r.verify.meanUs, r.verify.p50Us, r.verify.p95Us, r.verify.opsPerSecond(),
                    r.roundTripUs(), r.budgetPct()));
        }
        sb.append("Times in microseconds. Round trip = 2 x (sign + verify): request and receipt each signed and"
                + " verified once; % budget is its share of the 250 ms budget.\n");
        return sb.toString();
    }

    private static String csv(List<Row> rows) {
        StringBuilder sb = new StringBuilder("algorithm,sig_bytes,sign_mean_us,sign_p50_us,sign_p95_us,sign_ops_s,"
                + "verify_mean_us,verify_p50_us,verify_p95_us,verify_ops_s,round_trip_us,budget_pct\n");
        for (Row r : rows) {
            sb.append(String.format(Locale.ROOT, "%s,%d,%.3f,%.3f,%.3f,%.0f,%.3f,%.3f,%.3f,%.0f,%.3f,%.5f%n",
                    r.algorithm, r.sigBytes, r.sign.meanUs, r.sign.p50Us, r.sign.p95Us, r.sign.opsPerSecond(),
                    r.verify.meanUs, r.verify.p50Us, r.verify.p95Us, r.verify.opsPerSecond(),
                    r.roundTripUs(), r.budgetPct()));
        }
        return sb.toString();
    }
}
