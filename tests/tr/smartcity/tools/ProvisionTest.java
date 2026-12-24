package tr.smartcity.tools;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

import tr.smartcity.common.CapabilityToken;
import tr.smartcity.common.Crypto;
import tr.smartcity.common.KeyRegistry;
import tr.smartcity.common.TlsContexts;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * Tests of the provisioning tool: the run directory layout and file modes,
 * key separation between services, capability tokens, TLS material, and the
 * two profile configuration files that ship with it.
 */
public final class ProvisionTest implements Suite {
    private static final long DAY_MS = 24L * 60 * 60 * 1000;
    private static final List<String> SERVICES = List.of("banking", "crypto", "city", "emergency", "monitor");

    /** Token file name to the scopes it must carry, exactly. */
    private static final Map<String, List<String>> TOKENS = Map.of(
            "banking/cap-banking-payments.token", List.of("UNLOCK_CHARGER:charger-*", "OPEN_TRANSIT_GATE:gate-*"),
            "banking/cap-banking-delinquency.token", List.of("THROTTLE_METER:meter-*"),
            "emergency/cap-emergency.token", List.of("EMERGENCY_OVERRIDE:corridor-*", "TOGGLE_STREETLIGHT:light-*"),
            "monitor/cap-monitor.token", List.of("GET_TELEMETRY:grid-*"));

    /** Private key file (relative, without .key) for every Ed25519 identity outside the CA. */
    private static final List<String> KEYS = List.of("banking/banking-payments", "banking/banking-delinquency",
            "emergency/emergency", "monitor/monitor", "monitor/witness", "city/city-receipt", "city/city-audit");

    @Override
    public void run(T t) throws Exception {
        Path run = Files.createTempDirectory("smartcity-prov").resolve("run");
        Runtime.getRuntime().addShutdownHook(new Thread(() -> deleteTree(run.getParent())));
        long before = System.currentTimeMillis();
        Provision.provision(run);
        long after = System.currentTimeMillis();

        t.test("provision: directories are private, pub is the only shared one", () -> {
            for (String d : List.of("ca", "officer", "banking", "crypto", "city", "emergency", "monitor",
                    "monitor/metrics-keys")) {
                T.eq("rwx------", mode(run.resolve(d)));
            }
            T.check(Files.isDirectory(run.resolve("pub")), "pub directory missing");
        });

        t.test("provision: each directory holds exactly its files, all mode 0600", () -> {
            Set<String> tls = Set.of("tls.p12", "tls.pass", "trust.p12");
            expectFiles(run.resolve("ca"), Set.of("ca.p12", "ca.pass", "authority.key"));
            expectFiles(run.resolve("officer"), with(tls, "metrics.key"));
            expectFiles(run.resolve("crypto"), with(tls, "metrics.key"));
            expectFiles(run.resolve("banking"), with(tls, "metrics.key", "banking-payments.key",
                    "banking-delinquency.key", "cap-banking-payments.token", "cap-banking-delinquency.token"));
            expectFiles(run.resolve("emergency"), with(tls, "metrics.key", "emergency.key", "cap-emergency.token"));
            expectFiles(run.resolve("city"), with(tls, "metrics.key", "city-receipt.key", "city-audit.key"));
            expectFiles(run.resolve("monitor"), with(tls, "metrics.key", "monitor.key", "witness.key",
                    "cap-monitor.token", "metrics-keys"));
            expectFiles(run.resolve("monitor/metrics-keys"), Stream.concat(SERVICES.stream(), Stream.of("probe"))
                    .map(s -> s + ".key").collect(Collectors.toSet()));
            T.eq(new TreeSet<>(Set.of("authority.pub", "banking-payments.pub", "banking-delinquency.pub",
                    "emergency.pub", "monitor.pub", "witness.pub", "city-receipt.pub", "city-audit.pub")),
                    names(run.resolve("pub")));
        });

        t.test("provision: crypto sandbox holds no signing key and no token", () -> {
            for (String name : names(run.resolve("crypto"))) {
                T.check(!name.endsWith(".token"), "crypto holds a token: " + name);
                T.check(!name.endsWith(".key") || name.equals("metrics.key"), "crypto holds a key: " + name);
            }
        });

        t.test("provision: authority private key exists only under ca", () -> {
            try (Stream<Path> s = Files.walk(run)) {
                List<Path> found = s.filter(p -> p.getFileName().toString().equals("authority.key")).toList();
                T.eq(List.of(run.resolve("ca/authority.key")), found);
            }
        });

        t.test("provision: every private key matches its published public key", () -> {
            KeyRegistry pub = KeyRegistry.load(run.resolve("pub"));
            byte[] msg = "probe".getBytes(StandardCharsets.UTF_8);
            Set<String> distinct = new HashSet<>();
            for (String k : KEYS) {
                Path file = run.resolve(k + ".key");
                String keyId = file.getFileName().toString().replace(".key", "");
                T.check(Crypto.verify(pub.get(keyId), msg, Crypto.sign(Crypto.loadPrivate(file), msg)),
                        "key pair mismatch for " + keyId);
                distinct.add(Files.readString(file));
            }
            T.eq(KEYS.size(), distinct.size());
            T.check(Crypto.verify(pub.get("authority"), msg,
                    Crypto.sign(Crypto.loadPrivate(run.resolve("ca/authority.key")), msg)), "authority mismatch");
        });

        t.test("provision: every token verifies against authority.pub with the planned content", () -> {
            PublicKey authority = Crypto.loadPublic(run.resolve("pub/authority.pub"));
            Set<String> ids = new HashSet<>();
            for (Map.Entry<String, List<String>> e : TOKENS.entrySet()) {
                CapabilityToken tok = token(run, e.getKey());
                String file = Path.of(e.getKey()).getFileName().toString();
                T.check(tok.verify(authority), "bad signature on " + e.getKey());
                T.eq(file.substring("cap-".length(), file.length() - ".token".length()), tok.subject());
                T.eq("SERVICE", tok.role());
                T.eq(e.getValue(), tok.scopes());
                T.check(tok.exp() >= before + 30 * DAY_MS && tok.exp() <= after + 30 * DAY_MS,
                        "expiry is not now + 30 days: " + tok.exp());
                ids.add(tok.id());
            }
            T.eq(TOKENS.size(), ids.size());
            T.check(!token(run, "monitor/cap-monitor.token").verify(Crypto.newEd25519().getPublic()),
                    "token verified against a foreign key");
        });

        t.test("provision: banking tokens cannot reach emergency or each other's commands", () -> {
            CapabilityToken pay = token(run, "banking/cap-banking-payments.token");
            CapabilityToken delinq = token(run, "banking/cap-banking-delinquency.token");
            T.check(pay.permits("UNLOCK_CHARGER", "charger-07"), "payments must unlock chargers");
            T.check(pay.permits("OPEN_TRANSIT_GATE", "gate-01"), "payments must open gates");
            T.check(!pay.permits("EMERGENCY_OVERRIDE", "corridor-a"), "payments permits EMERGENCY_OVERRIDE");
            T.check(!pay.permits("THROTTLE_METER", "meter-001"), "payments permits THROTTLE_METER");
            T.check(!pay.permits("TOGGLE_STREETLIGHT", "light-01"), "payments permits TOGGLE_STREETLIGHT");
            T.check(delinq.permits("THROTTLE_METER", "meter-001"), "delinquency must throttle meters");
            T.check(!delinq.permits("EMERGENCY_OVERRIDE", "corridor-a"), "delinquency permits EMERGENCY_OVERRIDE");
            T.check(!delinq.permits("UNLOCK_CHARGER", "charger-07"), "delinquency permits UNLOCK_CHARGER");
            T.check(!token(run, "monitor/cap-monitor.token").permits("EMERGENCY_OVERRIDE", "corridor-a"),
                    "monitor permits EMERGENCY_OVERRIDE");
        });

        t.test("provision: service certificates carry CN and the dev, loopback and netns addresses", () -> {
            Map<String, String> addr = Map.of("banking", "127.0.10.1/10.50.10.2", "emergency", "127.0.20.1/10.50.20.2",
                    "crypto", "127.0.30.1/10.50.30.2", "city", "127.0.40.1/10.50.40.2",
                    "monitor", "127.0.50.1/10.50.50.2");
            Set<String> passwords = new HashSet<>();
            for (String svc : SERVICES) {
                X509Certificate cert = leaf(run.resolve(svc));
                T.eq("CN=" + svc, cert.getSubjectX500Principal().getName());
                String[] a = addr.get(svc).split("/");
                T.eq(new TreeSet<>(Set.of(a[0], a[1], "127.0.0.1", "localhost")), sans(cert));
                cert.verify(caCert(run.resolve(svc)).getPublicKey());
                passwords.add(Files.readString(run.resolve(svc).resolve("tls.pass")));
            }
            X509Certificate officer = leaf(run.resolve("officer"));
            T.eq("CN=officer-01", officer.getSubjectX500Principal().getName());
            officer.verify(caCert(run.resolve("officer")).getPublicKey());
            T.eq(List.of("1.3.6.1.5.5.7.3.2"), officer.getExtendedKeyUsage()); // clientAuth only
            passwords.add(Files.readString(run.resolve("officer/tls.pass")));
            passwords.add(Files.readString(run.resolve("ca/ca.pass")));
            T.eq(SERVICES.size() + 2, passwords.size());
        });

        t.test("provision: stores hold one entry each and the CA store holds only the CA", () -> {
            for (String d : List.of("banking", "crypto", "city", "emergency", "monitor", "officer")) {
                KeyStore tls = store(run.resolve(d), "tls.p12");
                T.eq(1, tls.size());
                T.check(tls.isKeyEntry("key"), d + "/tls.p12 has no key entry");
                T.eq(2, tls.getCertificateChain("key").length);
                KeyStore trust = store(run.resolve(d), "trust.p12");
                T.eq(1, trust.size());
                T.check(trust.isCertificateEntry("ca"), d + "/trust.p12 must hold only the CA certificate");
            }
            KeyStore ca = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(run.resolve("ca/ca.p12"))) {
                ca.load(in, Files.readString(run.resolve("ca/ca.pass")).toCharArray());
            }
            T.eq(1, ca.size());
            T.check(ca.isKeyEntry("ca"), "CA key missing");
            T.check(((X509Certificate) ca.getCertificate("ca")).getBasicConstraints() >= 0, "not a CA certificate");
        });

        t.test("provision: mTLS handshake works with provisioned stores, hostname checked", () -> {
            T.eq("pong", handshake(run, "city", "banking", "127.0.0.1"));
            T.eq("pong", handshake(run, "emergency", "officer", "127.0.0.1"));
        });

        t.test("provision: a client without a certificate from this CA is refused", () -> {
            Path other = run.getParent().resolve("other");
            Provision.provision(other);
            SSLContext server = context(run.resolve("city"), true);
            // Trusts the right CA (so it accepts the server) but presents a certificate of a foreign CA.
            char[] pw = Files.readString(other.resolve("banking/tls.pass")).toCharArray();
            SSLContext client = TlsContexts.client(other.resolve("banking/tls.p12"), pw,
                    run.resolve("banking/trust.p12"), Files.readString(run.resolve("banking/tls.pass")).toCharArray());
            T.throwsEx(java.io.IOException.class, () -> exchange(server, client, "127.0.0.1"));
            // And a client trusting a foreign CA does not accept this server.
            SSLContext stranger = context(other.resolve("banking"), false);
            T.throwsEx(SSLHandshakeException.class, () -> exchange(server, stranger, "127.0.0.1"));
        });

        t.test("provision: metrics keys are 32 random bytes and the monitor has a copy of each", () -> {
            Set<String> distinct = new HashSet<>();
            for (String svc : SERVICES) {
                String key = Files.readString(run.resolve(svc).resolve("metrics.key"));
                T.eq(32, Crypto.unb64(key.trim()).length);
                T.eq(key, Files.readString(run.resolve("monitor/metrics-keys").resolve(svc + ".key")));
                distinct.add(key);
            }
            // The availability probe reports as "probe" with the key kept at the officer's station.
            String probe = Files.readString(run.resolve("officer/metrics.key"));
            T.eq(32, Crypto.unb64(probe.trim()).length);
            T.eq(probe, Files.readString(run.resolve("monitor/metrics-keys/probe.key")));
            distinct.add(probe);
            T.eq(SERVICES.size() + 1, distinct.size());
        });

        t.test("run.sh cacert: exports the CA certificate that signed the bank's certificate, as PEM", () -> {
            Path tmp = Files.createTempDirectory("smartcity-cacert");
            try {
                Path cfg = tmp.resolve("p.properties");
                Files.writeString(cfg, "runDir=" + run + "\nlimit.heapMb=64\n");
                Path pem = tmp.resolve("ca.pem");
                Process p = new ProcessBuilder("bash", "run.sh", "cacert", cfg.toString(), pem.toString())
                        .redirectErrorStream(true).redirectOutput(tmp.resolve("out.txt").toFile()).start();
                T.check(p.waitFor(60, TimeUnit.SECONDS), "run.sh cacert did not finish");
                T.eq("exit 0", "exit " + p.exitValue());
                T.check(Files.readString(pem).startsWith("-----BEGIN CERTIFICATE-----"), "not a PEM file");
                X509Certificate exported;
                try (InputStream in = Files.newInputStream(pem)) {
                    exported = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
                }
                T.eq(caCert(run.resolve("banking")), exported);
                leaf(run.resolve("banking")).verify(exported.getPublicKey()); // throws unless it signed the leaf
                // Without a provisioned run directory the helper says so and writes nothing.
                Files.writeString(cfg, "runDir=" + tmp.resolve("none") + "\nlimit.heapMb=64\n");
                Path none = tmp.resolve("none.pem");
                p = new ProcessBuilder("bash", "run.sh", "cacert", cfg.toString(), none.toString())
                        .redirectErrorStream(true).redirectOutput(tmp.resolve("out2.txt").toFile()).start();
                T.check(p.waitFor(60, TimeUnit.SECONDS), "run.sh cacert did not finish");
                T.eq("exit 1", "exit " + p.exitValue());
                T.check(!Files.exists(none), "a file was written without keys");
            } finally {
                deleteTree(tmp);
            }
        });

        t.test("provision: refuses to overwrite an existing run directory", () -> {
            String key = Files.readString(run.resolve("banking/banking-payments.key"));
            IllegalStateException e = T.throwsEx(IllegalStateException.class, () -> Provision.provision(run));
            T.check(e.getMessage().contains("--force"), "message should name --force: " + e.getMessage());
            T.eq(key, Files.readString(run.resolve("banking/banking-payments.key")));
        });

        t.test("provision: --force replaces the material and keeps other files", () -> {
            Path forced = run.getParent().resolve("forced");
            Provision.provision(forced);
            Path data = Files.writeString(forced.resolve("city/audit.log"), "keep me");
            String key = Files.readString(forced.resolve("city/city-audit.key"));
            String pass = Files.readString(forced.resolve("city/tls.pass"));
            Provision.provision(forced, true);
            T.check(!key.equals(Files.readString(forced.resolve("city/city-audit.key"))), "key not replaced");
            T.check(!pass.equals(Files.readString(forced.resolve("city/tls.pass"))), "password not replaced");
            T.eq("keep me", Files.readString(data));
            T.eq("rw-------", mode(forced.resolve("city/city-audit.key")));
            T.eq("pong", handshake(forced, "city", "banking", "127.0.0.1"));
            T.check(token(forced, "monitor/cap-monitor.token")
                    .verify(Crypto.loadPublic(forced.resolve("pub/authority.pub"))), "token after --force");
        });

        t.test("config: both profiles define the same keys and differ only in DoS defences", () -> {
            Properties hard = props("config/hardened.properties");
            Properties base = props("config/baseline.properties");
            T.eq(new TreeSet<>(hard.stringPropertyNames()), new TreeSet<>(base.stringPropertyNames()));
            int defences = 0;
            for (String k : hard.stringPropertyNames()) {
                if (k.startsWith("defence.")) {
                    defences++;
                    T.eq("true", hard.getProperty(k));
                    T.eq("false", base.getProperty(k));
                } else if (!k.equals("profile")) {
                    T.eq(k + "=" + hard.getProperty(k), k + "=" + base.getProperty(k));
                }
            }
            T.check(defences >= 2, "defence switches missing");
            T.eq("hardened", hard.getProperty("profile"));
            T.eq("baseline", base.getProperty("profile"));
        });

        t.test("config: defaults match the plan", () -> {
            Properties p = props("config/hardened.properties");
            Map<String, String> want = Map.ofEntries(
                    Map.entry("runDir", "run"),
                    Map.entry("banking.host", "127.0.10.1"), Map.entry("banking.port", "8443"),
                    Map.entry("crypto.host", "127.0.30.1"), Map.entry("crypto.port", "9100"),
                    Map.entry("city.host", "127.0.40.1"), Map.entry("city.normal.port", "9443"),
                    Map.entry("city.priority.port", "9444"),
                    Map.entry("emergency.host", "127.0.20.1"), Map.entry("emergency.port", "9543"),
                    Map.entry("monitor.host", "127.0.50.1"), Map.entry("monitor.metrics.port", "9700"),
                    Map.entry("monitor.checkpoint.port", "9701"), Map.entry("probe.host", "127.0.20.9"),
                    Map.entry("city.normal.workers", "32"), Map.entry("city.normal.queue", "64"),
                    Map.entry("city.priority.workers", "4"), Map.entry("city.priority.queue", "32"),
                    Map.entry("banking.workers", "32"), Map.entry("banking.queue", "128"),
                    Map.entry("ratelimit.perIp.rate", "20"), Map.entry("ratelimit.perIp.burst", "40"),
                    Map.entry("ratelimit.global.rate", "400"),
                    Map.entry("replay.windowMs", "5000"), Map.entry("replay.seqWindow", "1024"),
                    Map.entry("audit.checkpointRecords", "50"), Map.entry("audit.checkpointMs", "2000"),
                    Map.entry("session.lifetimeMin", "15"), Map.entry("crypto.timeoutMs", "100"),
                    Map.entry("probe.hz", "10"), Map.entry("probe.deadlineMs", "250"),
                    Map.entry("defence.rateLimit", "true"), Map.entry("defence.prioritySplit", "true"));
            for (Map.Entry<String, String> e : want.entrySet()) {
                T.eq(e.getKey() + "=" + e.getValue(), e.getKey() + "=" + p.getProperty(e.getKey()));
            }
            T.check(!p.getProperty("banking.allowedOrigins").isBlank(), "allowedOrigins missing");
            for (String k : p.stringPropertyNames()) {
                String lower = k.toLowerCase();
                T.check(!lower.contains("password") && !lower.contains("secret"), "secret in config: " + k);
            }
        });
    }

    // ---- helpers ----

    private static CapabilityToken token(Path run, String file) throws Exception {
        return CapabilityToken.decode(Files.readString(run.resolve(file)).trim());
    }

    private static Set<String> with(Set<String> base, String... more) {
        Set<String> all = new HashSet<>(base);
        all.addAll(List.of(more));
        return all;
    }

    private static String mode(Path p) throws Exception {
        return PosixFilePermissions.toString(Files.getPosixFilePermissions(p));
    }

    private static TreeSet<String> names(Path dir) throws Exception {
        try (Stream<Path> s = Files.list(dir)) {
            return s.map(p -> p.getFileName().toString()).collect(Collectors.toCollection(TreeSet::new));
        }
    }

    /** The directory holds exactly these names, and every regular file in it has mode 0600. */
    private static void expectFiles(Path dir, Set<String> expected) throws Exception {
        T.eq(new TreeSet<>(expected), names(dir));
        for (String name : expected) {
            Path f = dir.resolve(name);
            if (Files.isRegularFile(f)) {
                T.eq(name + " rw-------", name + " " + mode(f));
            }
        }
    }

    private static KeyStore store(Path dir, String file) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(dir.resolve(file))) {
            ks.load(in, Files.readString(dir.resolve("tls.pass")).toCharArray());
        }
        return ks;
    }

    private static X509Certificate leaf(Path dir) throws Exception {
        return (X509Certificate) store(dir, "tls.p12").getCertificateChain("key")[0];
    }

    private static X509Certificate caCert(Path dir) throws Exception {
        return (X509Certificate) store(dir, "trust.p12").getCertificate("ca");
    }

    private static TreeSet<String> sans(X509Certificate cert) throws Exception {
        TreeSet<String> out = new TreeSet<>();
        for (List<?> san : cert.getSubjectAlternativeNames()) {
            out.add(san.get(1).toString());
        }
        return out;
    }

    private static SSLContext context(Path dir, boolean server) throws Exception {
        char[] pw = Files.readString(dir.resolve("tls.pass")).toCharArray();
        return server ? TlsContexts.server(dir.resolve("tls.p12"), pw, dir.resolve("trust.p12"), pw)
                : TlsContexts.client(dir.resolve("tls.p12"), pw, dir.resolve("trust.p12"), pw);
    }

    private static String handshake(Path run, String server, String client, String host) throws Exception {
        return exchange(context(run.resolve(server), true), context(run.resolve(client), false), host);
    }

    /** One mTLS round trip over loopback with HTTPS-style host name checking; returns the server's reply. */
    private static String exchange(SSLContext serverCtx, SSLContext clientCtx, String host) throws Exception {
        try (SSLServerSocket listener = (SSLServerSocket) serverCtx.getServerSocketFactory()
                .createServerSocket(0, 1, InetAddress.getByName(host))) {
            listener.setSSLParameters(TlsContexts.restrict(listener.getSSLParameters()));
            listener.setNeedClientAuth(true); // after setSSLParameters, which would reset it
            Thread serverSide = new Thread(() -> {
                try (SSLSocket s = (SSLSocket) listener.accept()) {
                    s.setSoTimeout(5000);
                    new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8)).readLine();
                    s.getOutputStream().write("pong\n".getBytes(StandardCharsets.UTF_8));
                    s.getOutputStream().flush();
                } catch (Exception e) {
                    // A refused handshake ends here; the client side reports it.
                }
            });
            serverSide.setDaemon(true);
            serverSide.start();
            try (SSLSocket c = (SSLSocket) clientCtx.getSocketFactory().createSocket(host, listener.getLocalPort())) {
                SSLParameters params = TlsContexts.restrict(c.getSSLParameters());
                params.setEndpointIdentificationAlgorithm("HTTPS");
                c.setSSLParameters(params);
                c.setSoTimeout(5000);
                c.getOutputStream().write("ping\n".getBytes(StandardCharsets.UTF_8));
                c.getOutputStream().flush();
                String reply = new BufferedReader(new InputStreamReader(c.getInputStream(), StandardCharsets.UTF_8))
                        .readLine();
                if (reply == null) {
                    throw new java.io.IOException("connection closed by server");
                }
                return reply;
            } finally {
                serverSide.join(5000);
            }
        }
    }

    private static Properties props(String file) throws Exception {
        Properties p = new Properties();
        try (Reader in = Files.newBufferedReader(Path.of(file), StandardCharsets.UTF_8)) {
            p.load(in);
        }
        return p;
    }

    private static void deleteTree(Path dir) {
        try (Stream<Path> s = Files.walk(dir)) {
            s.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (java.io.IOException e) {
            // Best effort: the directory is in the system temp area anyway.
        }
    }
}
