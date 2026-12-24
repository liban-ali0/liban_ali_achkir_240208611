package tr.smartcity.crypto;

/**
 * Adapter pattern, role Adaptee: the foreign provider API as its vendor ships
 * it. Everything is a string and replies use the vendor's own format
 * ({@code OK;key=value;...} or {@code ERR;reason}). Its output is untrusted.
 */
public interface ThirdPartyCryptoApi {
    /**
     * Calls a provider method ("quote" or "settle") with arguments written as
     * {@code key=value;key=value} and returns the raw reply.
     */
    String call(String method, String rawArgs);
}
