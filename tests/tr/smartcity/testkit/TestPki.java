package tr.smartcity.testkit;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * Throw-away test PKI: one CA plus CA-signed server and client certificates,
 * written as PKCS#12 files into a temp directory. Key pairs are made with the
 * JDK {@code keytool} (one process per certificate); stores are cached, so each
 * certificate is generated only once. Test code only: services never spawn processes.
 */
public final class TestPki {
    private static final String PW = "changeit";
    private static final String SERVER_SAN = "ip:127.0.0.1,dns:localhost";
    private static TestPki shared;

    private final Path dir;
    private final Path caStore;
    private final Map<String, Path> stores = new HashMap<>();
    private Path trustStore;

    private TestPki(Path dir) throws Exception {
        this.dir = dir;
        this.caStore = dir.resolve("ca.p12");
        keytool("-genkeypair", "-alias", "ca", "-dname", "CN=SmartCity Test CA",
                "-ext", "bc:c=ca:true", "-ext", "ku:c=keyCertSign,cRLSign");
    }

    /** The PKI shared by all suites of one test run (created on first use). */
    public static synchronized TestPki shared() throws Exception {
        if (shared == null) {
            shared = create();
        }
        return shared;
    }

    /** Creates a separate PKI with its own CA, e.g. to play an untrusted party. */
    public static TestPki create() throws Exception {
        Path dir = Files.createTempDirectory("smartcity-pki");
        Runtime.getRuntime().addShutdownHook(new Thread(() -> deleteTree(dir)));
        return new TestPki(dir);
    }

    /** Password of every store and key made by this class. */
    public char[] password() {
        return PW.toCharArray();
    }

    /** Trust store holding only the CA certificate. */
    public synchronized Path trustStore() throws Exception {
        if (trustStore == null) {
            KeyStore ts = KeyStore.getInstance("PKCS12");
            ts.load(null, null);
            ts.setCertificateEntry("ca", loadCa().getCertificate("ca"));
            trustStore = save(ts, "trust.p12");
        }
        return trustStore;
    }

    /** Server key store: CN=localhost, SAN 127.0.0.1 and localhost, CA-signed. */
    public Path serverStore() throws Exception {
        return serverStore("localhost", SERVER_SAN);
    }

    /** Server key store with a chosen CN and keytool SAN list, e.g. "ip:127.0.40.1". */
    public Path serverStore(String cn, String san) throws Exception {
        return leaf("server", cn, san, "serverAuth");
    }

    /** Client key store whose certificate has the given CN, CA-signed. */
    public Path clientStore(String cn) throws Exception {
        return leaf("client", cn, null, "clientAuth");
    }

    /** Generates (once) a CA-signed key pair and copies it into its own store. */
    private synchronized Path leaf(String kind, String cn, String san, String eku) throws Exception {
        if (!cn.matches("[A-Za-z0-9._-]+")) {
            throw new IllegalArgumentException("unsupported CN: " + cn);
        }
        String id = kind + "-" + cn + (san == null ? "" : "-" + san.replaceAll("[^A-Za-z0-9.]", "_"));
        Path done = stores.get(id);
        if (done != null) {
            return done;
        }
        String alias = "e" + stores.size();
        List<String> args = new ArrayList<>(List.of("-genkeypair", "-alias", alias, "-dname", "CN=" + cn,
                "-signer", "ca", "-ext", "eku=" + eku));
        if (san != null) {
            args.addAll(List.of("-ext", "san=" + san));
        }
        keytool(args.toArray(String[]::new));

        // Copy only this entry (key plus chain) out of the CA store.
        KeyStore ca = loadCa();
        Key key = ca.getKey(alias, password());
        Certificate[] chain = ca.getCertificateChain(alias);
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("key", key, password(), chain);
        Path file = save(ks, id + ".p12");
        stores.put(id, file);
        return file;
    }

    private KeyStore loadCa() throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(caStore)) {
            ks.load(in, password());
        }
        return ks;
    }

    private Path save(KeyStore ks, String fileName) throws Exception {
        Path file = dir.resolve(fileName);
        try (OutputStream out = Files.newOutputStream(file)) {
            ks.store(out, password());
        }
        return file;
    }

    /** Runs keytool against the CA store with EC keys; throws if it fails. */
    private void keytool(String... args) throws IOException, InterruptedException {
        List<String> cmd = new ArrayList<>();
        cmd.add(Path.of(System.getProperty("java.home"), "bin", "keytool").toString());
        cmd.addAll(List.of(args));
        cmd.addAll(List.of("-keyalg", "EC", "-groupname", "secp256r1", "-validity", "2",
                "-keystore", caStore.toString(), "-storetype", "PKCS12",
                "-storepass", PW, "-keypass", PW));
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String output = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (p.waitFor() != 0) {
            throw new IOException("keytool failed: " + output);
        }
    }

    private static void deleteTree(Path dir) {
        try (Stream<Path> s = Files.walk(dir)) {
            s.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException e) {
            // Best effort: the directory is in the system temp area anyway.
        }
    }
}
