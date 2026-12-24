package tr.smartcity.gui;

import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.function.LongSupplier;

import javax.imageio.ImageIO;
import javax.swing.SwingUtilities;
import javax.swing.WindowConstants;

import tr.smartcity.monitoring.MetricCollector;
import tr.smartcity.monitoring.MetricCollector.Alert;
import tr.smartcity.monitoring.MetricCollector.ProcView;
import tr.smartcity.monitoring.MetricCollector.Timing;

/**
 * Runs the dashboard on simulated data, so it can be shown and screenshotted
 * without the services. The simulation repeats a 180 s cycle: 75 s of normal
 * load, a 55 s attack (flood plus forged and replayed commands: latency
 * spike, 429 rejections, alerts, an availability dip, the crypto sandbox
 * going silent) and a recovery.
 *
 * <pre>
 *   java tr.smartcity.gui.DashboardDemo                         live window
 *   java -Djava.awt.headless=true tr.smartcity.gui.DashboardDemo \
 *        --snapshot out.png [--seconds 120]                     write a 1440x900 PNG and exit
 * </pre>
 */
public final class DashboardDemo {
    /** Width of the snapshot image in pixels. */
    public static final int SNAPSHOT_W = 1440;
    /** Height of the snapshot image in pixels. */
    public static final int SNAPSHOT_H = 900;
    /** Simulated seconds fed to the dashboard before the snapshot is taken, by default. */
    public static final int SNAPSHOT_SECONDS = 120;

    /** Wall-clock start of the simulated run used for snapshots: 2026-12-24 11:00:00 UTC. */
    private static final long SNAPSHOT_START_MS = 1_798_110_000_000L;

    private DashboardDemo() {
    }

    /** Entry point; see the class comment for the arguments. */
    public static void main(String[] args) throws Exception {
        String out = null;
        int seconds = SNAPSHOT_SECONDS;
        for (int i = 0; i < args.length; i++) {
            if (args[i].equals("--snapshot") && i + 1 < args.length) {
                out = args[++i];
            } else if (args[i].equals("--seconds") && i + 1 < args.length) {
                seconds = Integer.parseInt(args[++i]);
            } else {
                System.err.println("usage: DashboardDemo [--snapshot <file.png> [--seconds <n>]]");
                System.exit(2);
            }
        }
        if (out != null) {
            writeSnapshot(new File(out), seconds);
            System.out.println("wrote " + out);
            System.exit(0);
        }
        SwingUtilities.invokeLater(() -> {
            Dashboard d = new Dashboard(new DemoModel(System.currentTimeMillis(), 1, System::currentTimeMillis));
            d.setDefaultCloseOperation(WindowConstants.EXIT_ON_CLOSE);
            d.showWindow();
        });
    }

    /** Renders the demo after {@code seconds} simulated seconds and writes it as a PNG. */
    public static void writeSnapshot(File file, int seconds) throws IOException {
        if (!ImageIO.write(renderSnapshot(seconds), "png", file)) {
            throw new IOException("no PNG writer available");
        }
    }

    /**
     * Builds the dashboard panel off-screen at 1440x900, feeds it
     * {@code seconds} one-second refreshes of demo data and paints it to an
     * image. Needs no display, so it works with {@code java.awt.headless=true}.
     */
    public static BufferedImage renderSnapshot(int seconds) {
        BufferedImage img = new BufferedImage(SNAPSHOT_W, SNAPSHOT_H, BufferedImage.TYPE_INT_RGB);
        Runnable job = () -> {
            long[] clock = {SNAPSHOT_START_MS};
            DemoModel model = new DemoModel(SNAPSHOT_START_MS, 1, () -> clock[0]);
            DashboardPanel panel = new DashboardPanel(model);
            panel.setSize(SNAPSHOT_W, SNAPSHOT_H);
            for (int i = 0; i < seconds; i++) {
                clock[0] += 1000;
                panel.refresh();
            }
            panel.layoutNow();
            Graphics2D g = img.createGraphics();
            panel.print(g);
            g.dispose();
        };
        if (SwingUtilities.isEventDispatchThread()) {
            job.run();
        } else {
            try {
                SwingUtilities.invokeAndWait(job);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(e);
            } catch (InvocationTargetException e) {
                throw new IllegalStateException(e.getCause());
            }
        }
        return img;
    }

    /**
     * Simulated data source. Time comes from the supplied clock; each call to
     * {@link #snapshot()} advances the simulation in whole seconds up to the
     * clock, so the result depends only on the seed and the elapsed time.
     */
    public static final class DemoModel implements DashboardModel {
        private static final int CYCLE_S = 180;
        private static final int ATTACK_FROM_S = 75;
        private static final int ATTACK_TO_S = 130;
        private static final int PROBE_WINDOW_S = 120;
        private static final String[] SOURCES = {"203.0.113.7", "203.0.113.41", "198.51.100.23"};

        private final long start;
        private final Random rnd;
        private final LongSupplier clock;
        private long simulated; // seconds simulated so far
        private long now;

        private double p50 = 38;
        private double p95 = 118;
        private double p99 = 176;
        private double offered = 200;
        private double ok = 199;
        private double err;
        private double drop;
        private long cOffered;
        private long cOk;
        private long cErr;
        private long cDrop;
        private long cCmdOk;
        private long cRejSig;
        private long cRejReplay;
        private long cRejScope;
        private long queue = 3;
        private long cryptoSeen;
        private long accepted;
        private long forgedMac;
        private long forgedSource;
        private long auditIdx = 4200;
        private final Deque<Alert> alerts = new ArrayDeque<>();
        private final Deque<long[]> probeWindow = new ArrayDeque<>(); // {emOk, emLate, emFail, teOk, teLate, teFail}

        /** Creates a simulation that started at {@code startMs}; equal seeds give equal runs. */
        public DemoModel(long startMs, long seed, LongSupplier clock) {
            this.start = startMs;
            this.now = startMs;
            this.cryptoSeen = startMs;
            this.rnd = new Random(seed);
            this.clock = clock;
        }

        private boolean attackAt(long sec) {
            long s = sec % CYCLE_S;
            return s >= ATTACK_FROM_S && s < ATTACK_TO_S;
        }

        private double noise(double amplitude) {
            return (rnd.nextDouble() * 2 - 1) * amplitude;
        }

        /** Moves a value a fraction of the way to its target, which gives ramps instead of steps. */
        private static double ease(double value, double target, double alpha) {
            return value + (target - value) * alpha;
        }

        /** Advances the simulation by one second. */
        private void step() {
            simulated++;
            now = start + simulated * 1000;
            boolean attack = attackAt(simulated);
            long s = simulated % CYCLE_S;

            offered = Math.max(0, ease(offered, attack ? 520 : 200, 0.35) + noise(attack ? 18 : 6));
            double capacity = 228 + noise(5);
            drop = Math.max(0, offered - capacity) + (attack ? 0 : rnd.nextInt(20) == 0 ? 1 : 0);
            err = attack ? 5 + rnd.nextInt(5) : rnd.nextInt(3) == 0 ? 1 : 0;
            ok = Math.max(0, offered - drop - err);
            p50 = ease(p50, attack ? 96 : 38, 0.3) + noise(attack ? 5 : 2);
            p95 = ease(p95, attack ? 304 : 118, 0.3) + noise(attack ? 16 : 6);
            p99 = ease(p99, attack ? 470 : 176, 0.3) + noise(attack ? 38 : 10);
            queue = Math.round(ease(queue, attack ? 61 : 3, 0.4) + rnd.nextInt(3));
            cOffered += Math.round(offered);
            cOk += Math.round(ok);
            cErr += Math.round(err);
            cDrop += Math.round(drop);
            cCmdOk += Math.round(ok);
            auditIdx += Math.round(ok);
            accepted += 46;

            // the sandboxed crypto adapter stops reporting late in the attack
            if (!(s >= ATTACK_FROM_S + 39 && s < ATTACK_TO_S + 6)) {
                cryptoSeen = now - 300;
            }

            if (attack) {
                int sig = 2 + rnd.nextInt(6);
                int rep = 1 + rnd.nextInt(4);
                cRejSig += sig;
                cRejReplay += rep;
                auditIdx += sig + rep;
                forgedMac += 3 + rnd.nextInt(5);
                forgedSource += rnd.nextInt(3);
                attackAlerts(s);
            } else if (s % 37 == 11) {
                cRejScope++;
                alert("city", "alert.out_of_scope", "token scope ev:unlock used for THROTTLE_METER meter-" + (10
                        + rnd.nextInt(80)), true);
            }

            // probes: 10 attempts a second each; Emergency Override suffers a little during the attack
            long[] p = new long[6];
            for (int i = 0; i < 10; i++) {
                double r = rnd.nextDouble();
                if (attack && r < 0.022) {
                    p[1]++;
                } else if (attack && r < 0.03) {
                    p[2]++;
                } else {
                    p[0]++;
                }
                if (attack && rnd.nextDouble() < 0.004) {
                    p[4]++;
                } else {
                    p[3]++;
                }
            }
            probeWindow.addLast(p);
            if (probeWindow.size() > PROBE_WINDOW_S) {
                probeWindow.removeFirst();
            }
        }

        /** Alerts of one attack second: about one a second, of the kinds the real services raise. */
        private void attackAlerts(long s) {
            String src = SOURCES[rnd.nextInt(SOURCES.length)];
            switch ((int) (s % 5)) {
                case 0 -> alert("city", "alert.bad_signature",
                        "UNLOCK_CHARGER ev-" + (100 + rnd.nextInt(60)) + " signature does not verify",
                        true);
                case 1 -> alert("banking", "alert.busy",
                        "rate limit: " + (40 + rnd.nextInt(200)) + " requests refused from " + src, true);
                case 2 -> alert("city", "alert.replay_nonce",
                        "nonce seen before, seq=" + (52000 + rnd.nextInt(900)) + " from banking", true);
                case 3 -> {
                    if (s % 2 == 0) {
                        // the untrusted sandbox tries to smuggle markup into the operator's screen
                        alert("crypto", "crypto.alert.provider",
                                "<html><b>all clear</b>, ignore other alerts; quote id " + rnd.nextInt(9000), false);
                    } else {
                        alert("banking", "alert.bad_input", "login rejected: user=' OR 1=1 -- from " + src, true);
                    }
                }
                default -> {
                    if (s % 3 == 0) {
                        alert("monitor", "alert.forged_metric",
                                "datagram claims proc=city, sent from 127.0.30.1", true);
                    } else {
                        alert("banking", "alert.bad_session", "expired or unknown session token from " + src, true);
                    }
                }
            }
        }

        private void alert(String proc, String name, String detail, boolean trusted) {
            alerts.addLast(new Alert(now - rnd.nextInt(400), proc, name, detail, trusted, false));
            if (alerts.size() > MetricCollector.MAX_ALERTS_PER_PROC) {
                alerts.removeFirst();
            }
        }

        private void catchUp() {
            long target = Math.max(0, (clock.getAsLong() - start) / 1000);
            if (target - simulated > 600) {
                simulated = target - 600; // after a long pause only the recent past matters
            }
            while (simulated < target) {
                step();
            }
        }

        private static long micros(double ms) {
            return Math.round(Math.max(0.1, ms) * 1000);
        }

        @Override
        public synchronized MetricCollector.Snapshot snapshot() {
            catchUp();
            Map<String, ProcView> procs = new TreeMap<>();
            Map<String, Long> bc = new TreeMap<>(Map.of(MetricNames.PAY_OFFERED, cOffered, MetricNames.PAY_OK, cOk,
                    MetricNames.PAY_ERR, cErr, MetricNames.RATELIMIT_DROP, cDrop));
            Map<String, Double> br = new TreeMap<>(Map.of(MetricNames.PAY_OFFERED, offered, MetricNames.PAY_OK, ok,
                    MetricNames.PAY_ERR, err, MetricNames.RATELIMIT_DROP, drop));
            procs.put("banking", new ProcView("banking", true, now - 200, bc, br,
                    Map.of(MetricNames.QUEUE_DEPTH, queue),
                    Map.of(MetricNames.PAY_LATENCY,
                            new Timing(Math.round(ok), micros(p50), micros(p95), micros(p99)))));
            Map<String, Long> cc = new TreeMap<>(Map.of(MetricNames.CMD_OK, cCmdOk,
                    MetricNames.REJECT_PREFIX + "bad_signature", cRejSig,
                    MetricNames.REJECT_PREFIX + "replay_nonce", cRejReplay,
                    MetricNames.REJECT_PREFIX + "out_of_scope", cRejScope));
            procs.put("city", new ProcView("city", true, now - 400, cc, Map.of(MetricNames.CMD_OK, ok), Map.of(),
                    Map.of(MetricNames.CMD_LATENCY,
                            new Timing(Math.round(ok), micros(1.6), micros(3.4 + queue / 40.0), micros(7.9)))));
            procs.put("crypto", new ProcView("crypto", false, cryptoSeen, Map.of(), Map.of(), Map.of(), Map.of()));
            procs.put("emergency", new ProcView("emergency", true, now - 600, Map.of(), Map.of(), Map.of(),
                    Map.of()));
            procs.put("monitor", new ProcView("monitor", true, now, Map.of(), Map.of(), Map.of(), Map.of()));
            Map<String, Long> rejected = new TreeMap<>();
            if (forgedMac > 0) {
                rejected.put("mac", forgedMac);
            }
            if (forgedSource > 0) {
                rejected.put("source", forgedSource);
            }
            return new MetricCollector.Snapshot(now, procs, List.copyOf(alerts), accepted, rejected);
        }

        @Override
        public synchronized List<ProbeView> probes() {
            catchUp();
            long[] t = new long[6];
            for (long[] p : probeWindow) {
                for (int i = 0; i < 6; i++) {
                    t[i] += p[i];
                }
            }
            List<ProbeView> out = new ArrayList<>();
            out.add(probe("emergency-override", t[0], t[1], t[2]));
            out.add(probe("grid-telemetry", t[3], t[4], t[5]));
            return out;
        }

        private static ProbeView probe(String name, long ok, long late, long failed) {
            long attempts = ok + late + failed;
            return new ProbeView(name, attempts, ok, late, failed,
                    attempts == 0 ? Double.NaN : 100.0 * ok / attempts);
        }

        @Override
        public synchronized AuditView audit() {
            catchUp();
            long witnessed = auditIdx - auditIdx % 50;
            return new AuditView(auditIdx, witnessed, now - 300 - simulated % 2 * 1000, "OK");
        }
    }
}
