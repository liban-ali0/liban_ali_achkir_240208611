package tr.smartcity.tools;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import tr.smartcity.common.CapabilityToken;
import tr.smartcity.common.Crypto;

/**
 * Set-up tool that creates all key material of one deployment under a run
 * directory: the project CA, one TLS certificate per service, the officer's
 * client certificate, the Ed25519 command keys, the capability tokens signed
 * by the offline authority key, and the per-process metrics keys.
 *
 * Layout (directories 0700, files 0600, except the public {@code pub/}):
 * <pre>
 * ca/        ca.p12 ca.pass authority.key            (never read by a service)
 * pub/       authority.pub and one keyId.pub per Ed25519 identity
 * SERVICE/   tls.p12 tls.pass trust.p12 metrics.key, plus for each of its
 *            identities keyId.key and, if it has scopes, cap-keyId.token
 * monitor/metrics-keys/   SERVICE.key, a copy of every service's metrics key, and probe.key
 * officer/   tls.p12 tls.pass trust.p12 metrics.key  (client certificate officer-01; the
 *            metrics key is the one the availability probe reports with, as process "probe")
 * </pre>
 * {@code tls.pass} is the random password of both stores in its directory;
 * {@code trust.p12} holds only the CA certificate. The crypto sandbox gets
 * TLS material and a metrics key only: no signing key and no token.
 *
 * This is the one place that starts a process ({@code keytool}); running
 * services never do.
 */
public final class Provision {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final long TOKEN_LIFETIME_MS = 30L * 24 * 60 * 60 * 1000;
    private static final String CERT_VALIDITY_DAYS = "365";
    private static final String DIR_MODE = "rwx------";
    private static final String FILE_MODE = "rw-------";

    /** A process with its dev-profile address and its zone number (netns address 10.50.zone.2). */
    private record Service(String name, String devAddress, int zone) {
        String san() {
            return "ip:" + devAddress + ",ip:127.0.0.1,dns:localhost,ip:10.50." + zone + ".2";
        }
    }

    /** An Ed25519 identity, the service that holds its private key, and its token scopes (none: no token). */
    private record Identity(String keyId, String service, List<String> scopes) {
    }

    private static final List<Service> SERVICES = List.of(
            new Service("banking", "127.0.10.1", 10),
            new Service("emergency", "127.0.20.1", 20),
            new Service("crypto", "127.0.30.1", 30),
            new Service("city", "127.0.40.1", 40),
            new Service("monitor", "127.0.50.1", 50));

    private static final List<Identity> IDENTITIES = List.of(
            new Identity("banking-payments", "banking", List.of("UNLOCK_CHARGER:charger-*", "OPEN_TRANSIT_GATE:gate-*")),
            new Identity("banking-delinquency", "banking", List.of("THROTTLE_METER:meter-*")),
            new Identity("emergency", "emergency", List.of("EMERGENCY_OVERRIDE:corridor-*", "TOGGLE_STREETLIGHT:light-*")),
            new Identity("monitor", "monitor", List.of("GET_TELEMETRY:grid-*")),
            new Identity("witness", "monitor", List.of()),
            new Identity("city-receipt", "city", List.of()),
            new Identity("city-audit", "city", List.of()));

    private static final String OFFICER = "officer-01";
    /** Process name under which the availability probe reports its metrics. */
    private static final String PROBE = "probe";

    private Provision() {
    }

    /** Command line: {@code Provision <runDir> [--force]}. Exits 2 on bad usage, 1 if it refuses to overwrite. */
    public static void main(String[] args) throws Exception {
        List<String> rest = new ArrayList<>(List.of(args));
        boolean force = rest.remove("--force");
        if (rest.size() != 1 || rest.get(0).startsWith("-")) {
            System.err.println("usage: Provision <runDir> [--force]");
            System.exit(2);
        }
        try {
            provision(Path.of(rest.get(0)), force);
            System.out.println("Provisioned " + Path.of(rest.get(0)).toAbsolutePath());
        } catch (IllegalStateException e) {
            System.err.println(e.getMessage());
            System.exit(1);
        }
    }

    /** Provisions a new run directory; throws IllegalStateException if it already holds a CA. */
    public static void provision(Path runDir) throws IOException, GeneralSecurityException {
        provision(runDir, false);
    }

    /**
     * Provisions the run directory. With force, existing key material is
     * replaced by a completely new set (old certificates, keys and tokens stop
     * working); files this tool does not create, such as service data, are kept.
     */
    public static void provision(Path runDir, boolean force) throws IOException, GeneralSecurityException {
        Path ca = runDir.resolve("ca");
        if (Files.exists(ca) && !force) {
            throw new IllegalStateException(ca + " already exists; pass --force to replace all key material");
        }
        privateDir(ca);
        Path pub = Files.createDirectories(runDir.resolve("pub"));
        for (Service s : SERVICES) {
            privateDir(runDir.resolve(s.name()));
        }
        tls(runDir, ca);
        commandKeys(runDir, ca, pub);
        metricsKeys(runDir);
    }

    // ---- TLS: CA, service certificates, officer client certificate ----

    private static void tls(Path runDir, Path ca) throws IOException, GeneralSecurityException {
        Path caStore = ca.resolve("ca.p12");
        Path caPass = ca.resolve("ca.pass");
        Files.deleteIfExists(caStore);
        char[] caPw = newPassword();
        writeSecret(caPass, new String(caPw));
        keytool(caStore, caPass, "-genkeypair", "-alias", "ca", "-dname", "CN=SmartCity Project CA",
                "-ext", "bc:c=ca:true,pathlen:0", "-ext", "ku:c=keyCertSign,cRLSign");
        // Leaf key pairs are made inside the CA store (keytool signs them there) and moved out below.
        for (Service s : SERVICES) {
            keytool(caStore, caPass, "-genkeypair", "-alias", s.name(), "-dname", "CN=" + s.name(), "-signer", "ca",
                    "-ext", "ku:c=digitalSignature", "-ext", "eku=serverAuth,clientAuth", "-ext", "san=" + s.san());
        }
        keytool(caStore, caPass, "-genkeypair", "-alias", OFFICER, "-dname", "CN=" + OFFICER, "-signer", "ca",
                "-ext", "ku:c=digitalSignature", "-ext", "eku=clientAuth");

        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(caStore)) {
            store.load(in, caPw);
        }
        Certificate caCert = store.getCertificate("ca");
        List<String> leaves = new ArrayList<>(SERVICES.stream().map(Service::name).toList());
        leaves.add(OFFICER);
        for (String alias : leaves) {
            Path dir = privateDir(runDir.resolve(alias.equals(OFFICER) ? "officer" : alias));
            char[] pw = newPassword();
            writeSecret(dir.resolve("tls.pass"), new String(pw));
            KeyStore tls = emptyStore();
            tls.setKeyEntry("key", store.getKey(alias, caPw), pw, store.getCertificateChain(alias));
            save(tls, dir.resolve("tls.p12"), pw);
            KeyStore trust = emptyStore();
            trust.setCertificateEntry("ca", caCert);
            save(trust, dir.resolve("trust.p12"), pw);
            store.deleteEntry(alias);
        }
        save(store, caStore, caPw); // now holds the CA entry only
    }

    /** Runs keytool on the CA store; the password is passed by file so it never shows in the process list. */
    private static void keytool(Path caStore, Path passFile, String... args) throws IOException {
        List<String> cmd = new ArrayList<>();
        cmd.add(Path.of(System.getProperty("java.home"), "bin", "keytool").toString());
        cmd.addAll(List.of(args));
        cmd.addAll(List.of("-keyalg", "EC", "-groupname", "secp256r1", "-validity", CERT_VALIDITY_DAYS,
                "-keystore", caStore.toString(), "-storetype", "PKCS12", "-storepass:file", passFile.toString()));
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String output = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        try {
            if (p.waitFor() != 0) {
                throw new IOException("keytool failed: " + output);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted while waiting for keytool", e);
        }
    }

    private static KeyStore emptyStore() throws IOException, GeneralSecurityException {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        return ks;
    }

    private static void save(KeyStore ks, Path file, char[] pw) throws IOException, GeneralSecurityException {
        try (OutputStream out = Files.newOutputStream(privateFile(file))) {
            ks.store(out, pw);
        }
    }

    // ---- Ed25519 command keys and capability tokens ----

    private static void commandKeys(Path runDir, Path ca, Path pub) throws IOException {
        KeyPair authority = Crypto.newEd25519();
        savePair(ca, pub, "authority", authority);
        long exp = System.currentTimeMillis() + TOKEN_LIFETIME_MS;
        for (Identity id : IDENTITIES) {
            Path dir = runDir.resolve(id.service());
            savePair(dir, pub, id.keyId(), Crypto.newEd25519());
            if (!id.scopes().isEmpty()) {
                CapabilityToken token = CapabilityToken.issue(Crypto.newNonce(), id.keyId(), "SERVICE", id.scopes(),
                        exp, authority.getPrivate());
                writeSecret(dir.resolve("cap-" + id.keyId() + ".token"), token.encode() + "\n");
            }
        }
    }

    /** Writes the private key into its owner's directory and moves the public half to pub/. */
    private static void savePair(Path dir, Path pub, String keyId, KeyPair pair) throws IOException {
        Crypto.saveKeyPair(dir, keyId, pair);
        Files.move(dir.resolve(keyId + ".pub"), pub.resolve(keyId + ".pub"), StandardCopyOption.REPLACE_EXISTING);
    }

    // ---- metrics keys ----

    private static void metricsKeys(Path runDir) throws IOException {
        Path copies = privateDir(runDir.resolve("monitor").resolve("metrics-keys"));
        for (Service s : SERVICES) {
            metricsKey(runDir.resolve(s.name()), copies, s.name());
        }
        // The availability probe runs at the officer's station and reports as the process "probe".
        metricsKey(runDir.resolve("officer"), copies, PROBE);
    }

    /** Writes a fresh HMAC key to {@code owner/metrics.key} and its copy for the collector. */
    private static void metricsKey(Path owner, Path copies, String proc) throws IOException {
        byte[] key = new byte[32];
        RANDOM.nextBytes(key);
        String line = Crypto.b64(key) + "\n";
        writeSecret(owner.resolve("metrics.key"), line);
        writeSecret(copies.resolve(proc + ".key"), line);
    }

    // ---- files ----

    private static char[] newPassword() {
        byte[] raw = new byte[24];
        RANDOM.nextBytes(raw);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw).toCharArray();
    }

    private static Path privateDir(Path dir) throws IOException {
        Files.createDirectories(dir);
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString(DIR_MODE));
        return dir;
    }

    /** Creates the file empty with mode 0600 (replacing an old one), so its content is never world-readable. */
    private static Path privateFile(Path file) throws IOException {
        Files.deleteIfExists(file);
        return Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(FILE_MODE)));
    }

    private static void writeSecret(Path file, String content) throws IOException {
        Files.writeString(privateFile(file), content);
    }
}
