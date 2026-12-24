package tr.smartcity.common;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.HashMap;
import java.util.Map;

/**
 * The public keys a service trusts, by key id. A verifier holds only public
 * keys, so it can check commands but can never forge one.
 */
public final class KeyRegistry {
    private final Map<String, PublicKey> keys;

    private KeyRegistry(Map<String, PublicKey> keys) {
        this.keys = keys;
    }

    /**
     * Loads every {@code <keyId>.pub} file of a directory. Keys are read once
     * at start-up, so a key id from the network is never used as a file name.
     */
    public static KeyRegistry load(Path dir) {
        Map<String, PublicKey> keys = new HashMap<>();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(dir, "*.pub")) {
            for (Path f : files) {
                String name = f.getFileName().toString();
                keys.put(name.substring(0, name.length() - ".pub".length()), Crypto.loadPublic(f));
            }
        } catch (IOException e) {
            throw new IllegalStateException("cannot read key directory " + dir, e);
        }
        return new KeyRegistry(keys);
    }

    /** Builds a registry from in-memory keys (used by tests and tools). */
    public static KeyRegistry of(Map<String, PublicKey> keys) {
        return new KeyRegistry(new HashMap<>(keys));
    }

    /** Returns the public key for a key id, or null if the id is unknown. */
    public PublicKey get(String keyId) {
        return keys.get(keyId);
    }
}
