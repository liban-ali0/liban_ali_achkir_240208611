package tr.smartcity.common;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.net.spi.InetAddressResolver;
import java.net.spi.InetAddressResolverProvider;
import java.util.stream.Stream;

/**
 * Switches reverse name lookups off for every JVM of the project: an address
 * is never turned into a host name. Forward lookups (a name to its addresses)
 * are passed to the JDK's own resolver unchanged.
 *
 * <p>Why: the project identifies peers by address and certificate only, but
 * the JDK asks for names behind its back. Its HTTPS server calls
 * {@code getHostName()} on the address of every new client to label the TLS
 * engine, which is a reverse DNS query per connection. In a network without
 * a resolver (the namespace lab, an isolated OT segment) each query waits
 * for its timeout and the bank's API stalls; with a resolver, whoever
 * controls the reverse zone of a client address controls how long the bank's
 * intake thread waits. With this provider {@code getHostName()} returns the
 * literal address at once, so the code no longer needs the JVM option
 * {@code -Djdk.net.hosts.file}.
 *
 * <p>The JDK finds the class through
 * {@code META-INF/services/java.net.spi.InetAddressResolverProvider}, which
 * {@code build.sh} copies next to the compiled classes.
 */
public final class NoReverseLookup extends InetAddressResolverProvider {
    /** Text of the exception that answers every reverse lookup. */
    public static final String REFUSAL = "reverse lookups are switched off (tr.smartcity.common.NoReverseLookup)";

    /** Called by the JDK's service loader. */
    public NoReverseLookup() {
    }

    /** Returns the resolver: the built-in one for names, a refusal for addresses. */
    @Override
    public InetAddressResolver get(Configuration configuration) {
        InetAddressResolver builtin = configuration.builtinResolver();
        return new InetAddressResolver() {
            @Override
            public Stream<InetAddress> lookupByName(String host, LookupPolicy policy) throws UnknownHostException {
                return builtin.lookupByName(host, policy);
            }

            @Override
            public String lookupByAddress(byte[] address) throws UnknownHostException {
                throw new UnknownHostException(REFUSAL); // InetAddress then uses the literal address
            }
        };
    }

    /** The provider's name, shown by the JDK in diagnostics. */
    @Override
    public String name() {
        return "smartcity-no-reverse-lookup";
    }
}
