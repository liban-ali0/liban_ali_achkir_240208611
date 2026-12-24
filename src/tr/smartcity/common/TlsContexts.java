package tr.smartcity.common;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;

/**
 * Factory for the TLS contexts of every link in the system. Keys and trusted
 * CA certificates come from PKCS#12 files; only TLS 1.3 is offered.
 */
public final class TlsContexts {
    private static final String TLS13 = "TLSv1.3";

    private TlsContexts() {
    }

    /**
     * Context for a listener: its own key store plus the CAs it accepts client
     * certificates from. trustP12 may be null if no client certificates are used.
     */
    public static SSLContext server(Path p12, char[] pw, Path trustP12, char[] trustPw)
            throws IOException, GeneralSecurityException {
        if (p12 == null) {
            throw new IllegalArgumentException("a server needs a key store");
        }
        return build(p12, pw, trustP12, trustPw);
    }

    /**
     * Context for an outgoing link: the CAs trusted to sign server certificates
     * plus, for mTLS links, the client's own key store (p12 may be null otherwise).
     */
    public static SSLContext client(Path p12, char[] pw, Path trustP12, char[] trustPw)
            throws IOException, GeneralSecurityException {
        if (trustP12 == null) {
            throw new IllegalArgumentException("a client needs a trust store");
        }
        return build(p12, pw, trustP12, trustPw);
    }

    /**
     * Limits the given parameters to TLS 1.3 and returns them. Every socket and
     * HTTPS configurator applies this, because an SSLContext alone still
     * enables older protocol versions.
     */
    public static SSLParameters restrict(SSLParameters params) {
        params.setProtocols(new String[] {TLS13});
        return params;
    }

    private static SSLContext build(Path p12, char[] pw, Path trustP12, char[] trustPw)
            throws IOException, GeneralSecurityException {
        KeyManager[] keys = null;
        if (p12 != null) {
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(load(p12, pw), pw);
            keys = kmf.getKeyManagers();
        }
        // A missing trust store means "trust nobody", never the JDK default CAs.
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(load(trustP12, trustPw));
        SSLContext ctx = SSLContext.getInstance(TLS13);
        ctx.init(keys, tmf.getTrustManagers(), null);
        return ctx;
    }

    /** Loads a PKCS#12 store; a null path gives an empty store. */
    private static KeyStore load(Path file, char[] pw) throws IOException, GeneralSecurityException {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        if (file == null) {
            ks.load(null, null);
            return ks;
        }
        try (InputStream in = Files.newInputStream(file)) {
            ks.load(in, pw);
        }
        return ks;
    }
}
