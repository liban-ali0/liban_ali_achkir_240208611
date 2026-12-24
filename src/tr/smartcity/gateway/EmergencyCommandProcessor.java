package tr.smartcity.gateway;

import java.net.InetAddress;
import java.security.PrivateKey;
import java.util.Map;
import java.util.Set;

import tr.smartcity.audit.AuditLog;
import tr.smartcity.city.CityController;
import tr.smartcity.common.Envelope;
import tr.smartcity.common.PeerInfo;

/**
 * Processor of the priority listener (9444): emergency commands and telemetry reads.
 *
 * <p>Template Method pattern: a ConcreteClass of {@link SecureCommandProcessor}.
 * It serves peers with CN {@code emergency} or {@code monitor} and the types
 * EMERGENCY_OVERRIDE, TOGGLE_STREETLIGHT and GET_TELEMETRY, and its audit
 * records overtake those of the normal listener.
 *
 * <p>{@code GET_TELEMETRY} is a normally signed envelope whose target is the
 * grid segment ({@code grid-north} or {@code grid-south}); params are
 * ignored. It needs the token scope {@code GET_TELEMETRY:grid-*}, which only
 * the monitor holds. The reply is a {@link TelemetryReply}.
 */
public final class EmergencyCommandProcessor extends SecureCommandProcessor {
    /** Type of the read-only request for grid readings. */
    public static final String GET_TELEMETRY = "GET_TELEMETRY";

    private static final Set<String> PEER_CNS = Set.of("emergency", "monitor");
    private static final Set<String> TYPES = Set.of("EMERGENCY_OVERRIDE", "TOGGLE_STREETLIGHT", GET_TELEMETRY);

    private volatile boolean auditPriority = true;

    /** Creates the processor of the priority listener. */
    public EmergencyCommandProcessor(ReplayGuard replay, AuditLog audit, PrivateKey receiptKey,
            Set<InetAddress> allowedPeers) {
        super("emergency", replay, audit, receiptKey, allowedPeers);
    }

    /** The certificate CNs served on this listener. */
    @Override
    protected Set<String> allowedPeerCns() {
        return PEER_CNS;
    }

    /** The command types served on this listener. */
    @Override
    protected Set<String> allowedTypes() {
        return TYPES;
    }

    /**
     * Chooses whether this listener's audit records overtake normal ones
     * (default true). The baseline profile, which has no priority split,
     * turns it off so that they queue like every other record.
     */
    public void setAuditPriority(boolean on) {
        this.auditPriority = on;
    }

    /** Safety-critical records go to the audit writer's priority queue, unless the split is off. */
    @Override
    protected boolean auditPriority() {
        return auditPriority;
    }

    /** GET_TELEMETRY only reads the device table; {@link #answerWithoutActuation} answers every one of them. */
    @Override
    protected boolean readOnly(Envelope e) {
        return GET_TELEMETRY.equals(e.type());
    }

    /** Answers GET_TELEMETRY with signed readings; every other type is an actuation. */
    @Override
    protected String answerWithoutActuation(Envelope e, String cmdHash, PeerInfo peer) throws RejectedException {
        if (!GET_TELEMETRY.equals(e.type())) {
            return null;
        }
        Map<String, Object> readings;
        try {
            readings = CityController.getInstance().telemetry(e.target());
        } catch (IllegalArgumentException x) {
            throw new RejectedException(Reason.BAD_INPUT, "no such grid segment: " + e.target());
        }
        long idx = audit("TELEMETRY", e, cmdHash, peer, null, null);
        return TelemetryReply.create(cmdId(e, cmdHash), cmdHash, EXECUTED, readings, idx, now(), receiptKey())
                .toJson();
    }
}
