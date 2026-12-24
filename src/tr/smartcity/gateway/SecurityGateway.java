package tr.smartcity.gateway;

import java.security.PublicKey;

import tr.smartcity.common.CapabilityToken;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.JsonException;
import tr.smartcity.common.KeyRegistry;
import tr.smartcity.common.PeerInfo;

/**
 * The one place that decides whether a command is authentic and authorised.
 *
 * <p>Singleton pattern: the single instance, reached through
 * {@link #getInstance()}, so every listener applies the same keys and rules.
 * It holds public keys only and therefore can check commands but never forge
 * one. Until {@link #init} is called it refuses everything (fails closed).
 *
 * <p>Thread safety: the trust material is one immutable object behind a
 * volatile reference; the checks themselves keep no state.
 */
public final class SecurityGateway {
    /** The keys trusted at one moment; replaced as a whole by init. */
    private record Trust(KeyRegistry keys, PublicKey authority) {
    }

    /** Initialization-on-demand holder: the JVM creates the instance once, lazily and thread-safely. */
    private static final class Holder {
        static final SecurityGateway INSTANCE = new SecurityGateway();
    }

    private volatile Trust trust;

    private SecurityGateway() {
    }

    /** Returns the single gateway instance. */
    public static SecurityGateway getInstance() {
        return Holder.INSTANCE;
    }

    /** Sets the issuers' public keys and the authority key that signs capability tokens. */
    public void init(KeyRegistry keys, PublicKey authority) {
        if (keys == null || authority == null) {
            throw new IllegalArgumentException("the gateway needs a key registry and the authority key");
        }
        trust = new Trust(keys, authority);
    }

    /** TEST SUPPORT ONLY: forgets all keys, so the gateway refuses everything until the next init. */
    public void resetForTests() {
        trust = null;
    }

    /**
     * Checks that the envelope carries a genuine capability token of its
     * sender, without looking at the scopes: the token is signed by the
     * authority, not expired, and bound to the envelope's key id; that key
     * belongs to the TLS peer (key id equal to the certificate CN or starting
     * with {@code CN-}); and the issuer field names the peer or the key.
     * Throws BAD_TOKEN, or BAD_SESSION for a peer without certificate.
     * {@code nowMs} is the caller's clock in epoch milliseconds, the one it
     * also uses for the replay check; the gateway reads no clock of its own,
     * so expiry is decided by one clock per command and can be tested.
     */
    public CapabilityToken verifyToken(Envelope e, PeerInfo peer, long nowMs) throws RejectedException {
        Trust t = trust();
        if (peer == null || peer.certCn() == null) {
            throw new RejectedException(Reason.BAD_SESSION, "no client certificate");
        }
        CapabilityToken token;
        try {
            token = CapabilityToken.decode(e.cap());
        } catch (JsonException x) {
            throw new RejectedException(Reason.BAD_TOKEN, "token is malformed");
        }
        if (!token.verify(t.authority())) {
            throw new RejectedException(Reason.BAD_TOKEN, "token is not signed by the authority");
        }
        if (token.exp() <= nowMs) {
            throw new RejectedException(Reason.BAD_TOKEN, "token has expired");
        }
        if (!token.subject().equals(e.keyId())) {
            throw new RejectedException(Reason.BAD_TOKEN, "token belongs to another key");
        }
        String cn = peer.certCn();
        if (!e.keyId().equals(cn) && !e.keyId().startsWith(cn + "-")) {
            throw new RejectedException(Reason.BAD_TOKEN, "key does not belong to the connected service");
        }
        if (!e.issuer().equals(cn) && !e.issuer().equals(e.keyId())) {
            throw new RejectedException(Reason.BAD_TOKEN, "issuer does not name the connected service");
        }
        return token;
    }

    /**
     * Everything {@link #verifyToken} checks, plus that a scope of the token
     * grants the envelope's {@code type} on its {@code target}; throws
     * OUT_OF_SCOPE if none does. Returns the verified token.
     */
    public CapabilityToken checkToken(Envelope e, PeerInfo peer, long nowMs) throws RejectedException {
        CapabilityToken token = verifyToken(e, peer, nowMs);
        if (!token.permits(e.type(), e.target())) {
            throw new RejectedException(Reason.OUT_OF_SCOPE, e.type() + " on " + e.target() + " is not granted");
        }
        return token;
    }

    /** Checks the envelope's Ed25519 signature under its key id; throws BAD_SIGNATURE (also for an unknown key). */
    public void checkSignature(Envelope e) throws RejectedException {
        if (!e.verify(trust().keys().get(e.keyId()))) {
            throw new RejectedException(Reason.BAD_SIGNATURE);
        }
    }

    private Trust trust() throws RejectedException {
        Trust t = trust;
        if (t == null) {
            throw new RejectedException(Reason.INTERNAL, "security gateway is not initialised");
        }
        return t;
    }
}
