package tr.smartcity.common;

import java.net.InetAddress;

/**
 * Who is on the other end of a connection: the remote address and, on mTLS
 * listeners, the CN of the verified client certificate (null without client auth).
 */
public record PeerInfo(InetAddress address, String certCn) {
}
