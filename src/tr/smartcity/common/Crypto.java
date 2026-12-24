package tr.smartcity.common;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Small wrappers around the JDK crypto primitives used by every service:
 * Ed25519 signatures, SHA-256, HMAC-SHA256, base64 and random nonces.
 *
 * Key file format: one line of standard base64 holding the key's standard
 * encoded form. A private key is PKCS#8 in {@code <keyId>.key} (mode 0600),
 * a public key is X.509 SubjectPublicKeyInfo in {@code <keyId>.pub}.
 *
 * Failures of the platform or of key files are programming or set-up errors,
 * so they surface as unchecked IllegalStateException.
 */
public final class Crypto {
    private static final SecureRandom RANDOM = new SecureRandom();

    private Crypto() {
    }

    /** Generates a fresh Ed25519 key pair. */
    public static KeyPair newEd25519() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Ed25519 is not available", e);
        }
    }

    /** Signs data with an Ed25519 private key; the signature is 64 bytes. */
    public static byte[] sign(PrivateKey key, byte[] data) {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(key);
            s.update(data);
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("signing failed", e);
        }
    }

    /** Checks an Ed25519 signature. Any malformed input or a null key gives false, never an exception. */
    public static boolean verify(PublicKey key, byte[] data, byte[] sig) {
        if (key == null || data == null || sig == null) {
            return false;
        }
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(key);
            s.update(data);
            return s.verify(sig);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** Returns the SHA-256 digest of the data. */
    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    /** Returns the HMAC-SHA256 tag of the data under the given key. */
    public static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 failed", e);
        }
    }

    /** Encodes bytes as standard base64 with padding. */
    public static String b64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    /** Decodes standard base64; throws IllegalArgumentException if the text is not valid. */
    public static byte[] unb64(String text) {
        return Base64.getDecoder().decode(text);
    }

    /** Encodes bytes as lower-case hex (used for hashes and command ids). */
    public static String hex(byte[] data) {
        return HexFormat.of().formatHex(data);
    }

    /** Returns a fresh nonce: 16 random bytes in base64. */
    public static String newNonce() {
        byte[] nonce = new byte[16];
        RANDOM.nextBytes(nonce);
        return b64(nonce);
    }

    /** Compares two byte arrays without leaking where they differ; null equals nothing. */
    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        return a != null && b != null && MessageDigest.isEqual(a, b);
    }

    /** Loads an Ed25519 private key from a {@code .key} file (base64 of PKCS#8). */
    public static PrivateKey loadPrivate(Path file) {
        try {
            return KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(readKeyFile(file)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("not an Ed25519 private key: " + file, e);
        }
    }

    /** Loads an Ed25519 public key from a {@code .pub} file (base64 of X.509). */
    public static PublicKey loadPublic(Path file) {
        try {
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(readKeyFile(file)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("not an Ed25519 public key: " + file, e);
        }
    }

    /**
     * Writes {@code <keyId>.key} and {@code <keyId>.pub} into the directory in
     * the format the load methods read. The private file is created with mode
     * 0600 so it is never readable by other users.
     */
    public static void saveKeyPair(Path dir, String keyId, KeyPair pair) {
        try {
            Path priv = dir.resolve(keyId + ".key");
            Files.deleteIfExists(priv);
            Files.createFile(priv, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            Files.writeString(priv, b64(pair.getPrivate().getEncoded()) + "\n");
            Files.writeString(dir.resolve(keyId + ".pub"), b64(pair.getPublic().getEncoded()) + "\n");
        } catch (IOException e) {
            throw new IllegalStateException("cannot write key files for " + keyId, e);
        }
    }

    private static byte[] readKeyFile(Path file) {
        try {
            return unb64(Files.readString(file).trim());
        } catch (IOException | IllegalArgumentException e) {
            throw new IllegalStateException("cannot read key file " + file, e);
        }
    }
}
