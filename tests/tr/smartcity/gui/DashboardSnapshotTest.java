package tr.smartcity.gui;

import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.File;
import java.nio.file.Files;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.imageio.ImageIO;
import javax.swing.SwingUtilities;

import tr.smartcity.monitoring.MetricCollector;
import tr.smartcity.monitoring.MetricCollector.Alert;
import tr.smartcity.monitoring.MetricCollector.ProcView;
import tr.smartcity.monitoring.MetricCollector.Timing;
import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * Headless checks of the dashboard: the demo snapshot is a real, non-blank
 * 1440x900 image; alerts are listed newest first as plain text; missing
 * metrics read "n/a" and never 0; zone states change at the 3 s and 10 s
 * thresholds.
 */
public final class DashboardSnapshotTest implements Suite {
    @Override
    public void run(T t) {
        // no display is needed, and none must be opened even if one is available
        System.setProperty("java.awt.headless", "true");

        t.test("demo snapshot is a 1440x900 PNG that is not blank", () -> {
            File f = Files.createTempFile("dashboard", ".png").toFile();
            try {
                DashboardDemo.writeSnapshot(f, DashboardDemo.SNAPSHOT_SECONDS);
                BufferedImage img = ImageIO.read(f);
                T.check(img != null, "file is not an image");
                T.eq(1440, img.getWidth());
                T.eq(900, img.getHeight());
                int colours = distinctColours(img);
                T.check(colours > 20, "only " + colours + " distinct colours");
            } finally {
                Files.deleteIfExists(f.toPath());
            }
        });

        t.test("a model without data paints without errors and adds chart gaps", () -> {
            BufferedImage img = new BufferedImage(1440, 900, BufferedImage.TYPE_INT_RGB);
            int[] samples = new int[1];
            SwingUtilities.invokeAndWait(() -> {
                DashboardPanel p = new DashboardPanel(new EmptyModel());
                p.setSize(1440, 900);
                p.refresh();
                p.layoutNow();
                Graphics2D g = img.createGraphics();
                p.print(g);
                g.dispose();
                samples[0] = p.alertModel().getRowCount();
            });
            T.eq(0, samples[0]);
            T.check(distinctColours(img) > 20, "empty dashboard painted blank");
        });

        t.test("alert table lists newest first with plain-text cells", () -> {
            AlertTableModel m = new AlertTableModel(java.time.ZoneOffset.UTC);
            m.setAlerts(List.of(
                    new Alert(1000, "city", "alert.replay_nonce", "first", true, false),
                    new Alert(2000, "banking", "alert.busy", "second", true, false),
                    new Alert(3_723_000, "crypto", "crypto.alert.provider", "<html><b>x</b>\nline2", false, false)));
            T.eq(3, m.getRowCount());
            T.eq(5, m.getColumnCount());
            T.eq("01:02:03", m.getValueAt(0, AlertTableModel.COL_TIME));
            T.eq("crypto", m.getValueAt(0, AlertTableModel.COL_PROC));
            T.eq("crypto.provider", m.getValueAt(0, AlertTableModel.COL_NAME));
            T.eq("<html><b>x</b> line2", m.getValueAt(0, AlertTableModel.COL_DETAIL));
            T.eq(AlertTableModel.UNTRUSTED, m.getValueAt(0, AlertTableModel.COL_TRUST));
            T.eq("second", m.getValueAt(1, AlertTableModel.COL_DETAIL));
            T.eq("first", m.getValueAt(2, AlertTableModel.COL_DETAIL));
            T.eq("replay_nonce", m.getValueAt(2, AlertTableModel.COL_NAME));
            T.eq(AlertTableModel.TRUSTED, m.getValueAt(2, AlertTableModel.COL_TRUST));
            T.eq(AlertTableModel.Severity.CRITICAL, AlertTableModel.severity(m.alertAt(2)));
            T.eq(AlertTableModel.Severity.WARNING, AlertTableModel.severity(m.alertAt(1)));
            m.setAlerts(null);
            T.eq(0, m.getRowCount());
        });

        t.test("missing metrics render as n/a, never as 0", () -> {
            Figures none = Figures.of(null, null);
            T.eq("n/a", Figures.fmtMs(none.p50Ms()));
            T.eq("n/a", Figures.fmtMs(none.p95Ms()));
            T.eq("n/a", Figures.fmtMs(none.p99Ms()));
            T.eq("n/a", Figures.fmtRate(none.offered()));
            T.eq("n/a", Figures.fmtRate(none.successful()));
            T.eq("n/a", Figures.fmtPct(none.errorPct(), 2));
            T.eq("n/a", Figures.fmtPct(none.rejectPct(), 1));
            T.eq("n/a", Figures.fmtPct(none.emergencyAvail(), 2));
            T.eq("n/a", Figures.fmtPct(none.telemetryAvail(), 2));
            T.eq("n/a", Figures.fmtCount(none.queueDepth()));
            T.eq("n/a", Figures.fmtCount(none.gatewayRejects()));
            T.eq("n/a", Figures.fmtAge(0, 5000));

            // banking is known but has reported nothing; a probe exists but has not fired yet
            Figures quiet = Figures.of(snapshot(Map.of(), Map.of(), Map.of()),
                    List.of(new DashboardModel.ProbeView("emergency-override", 0, 0, 0, 0, 0.0)));
            T.eq("n/a", Figures.fmtMs(quiet.p95Ms()));
            T.eq("n/a", Figures.fmtRate(quiet.offered()));
            T.eq("n/a", Figures.fmtPct(quiet.errorPct(), 2));
            T.eq("n/a", Figures.fmtPct(quiet.emergencyAvail(), 2));

            // an interval with no payments has no latency; a share of nothing is unknown, not 0%
            Figures idle = Figures.of(snapshot(Map.of(MetricNames.PAY_OFFERED, 0.0, MetricNames.PAY_ERR, 0.0),
                    Map.of(), Map.of(MetricNames.PAY_LATENCY, new Timing(0, 0, 0, 0))), List.of());
            T.eq("n/a", Figures.fmtMs(idle.p95Ms()));
            T.eq("0", Figures.fmtRate(idle.offered()));
            T.eq("n/a", Figures.fmtPct(idle.errorPct(), 2));
        });

        t.test("present metrics are converted and formatted", () -> {
            Figures f = Figures.of(
                    snapshot(Map.of(MetricNames.PAY_OFFERED, 200.0, MetricNames.PAY_OK, 190.0, MetricNames.PAY_ERR,
                            2.0, MetricNames.RATELIMIT_DROP, 8.0), Map.of(MetricNames.QUEUE_DEPTH, 7L),
                            Map.of(MetricNames.PAY_LATENCY, new Timing(190, 4200, 251_000, 1_300_400))),
                    List.of(new DashboardModel.ProbeView("Grid-Telemetry", 1200, 1195, 3, 2, 99.58),
                            new DashboardModel.ProbeView("emergency-override", 1200, 1200, 0, 0, 100.0)));
            T.eq("4.2", Figures.fmtMs(f.p50Ms()));
            T.eq("251", Figures.fmtMs(f.p95Ms()));
            T.eq("1,300", Figures.fmtMs(f.p99Ms()));
            T.check(f.p95Ms() > Figures.LATENCY_TARGET_MS, "251 ms is above the target");
            T.eq("200", Figures.fmtRate(f.offered()));
            T.eq("1.00", Figures.fmtPct(f.errorPct(), 2));
            T.eq("4.0", Figures.fmtPct(f.rejectPct(), 1));
            T.eq("99.58", Figures.fmtPct(f.telemetryAvail(), 2));
            T.eq("100.00", Figures.fmtPct(f.emergencyAvail(), 2));
            T.eq("7", Figures.fmtCount(f.queueDepth()));
        });

        t.test("zone state changes after 3 s and after 10 s", () -> {
            long now = 1_000_000;
            T.eq(ZoneState.UP, ZoneState.derive(now, now));
            T.eq(ZoneState.UP, ZoneState.derive(now - 3000, now));
            T.eq(ZoneState.STALE, ZoneState.derive(now - 3001, now));
            T.eq(ZoneState.STALE, ZoneState.derive(now - 10_000, now));
            T.eq(ZoneState.DOWN, ZoneState.derive(now - 10_001, now));
            T.eq(ZoneState.DOWN, ZoneState.derive(0, now));
            T.eq(ZoneState.UP, ZoneState.derive(now + 500, now));
        });

        t.test("verifier status maps to a level and unsafe text is cleaned", () -> {
            T.eq(Theme.Level.OK, DashboardPanel.verifierLevel("OK"));
            T.eq(Theme.Level.CRIT, DashboardPanel.verifierLevel("chain MISMATCH at 41"));
            T.eq(Theme.Level.WARN, DashboardPanel.verifierLevel("pending"));
            T.eq(Theme.Level.NONE, DashboardPanel.verifierLevel(null));
            T.eq("a b", Theme.clean("a\u0000b"));
            T.eq(200, Theme.clean("x".repeat(500)).length());
        });
    }

    private static int distinctColours(BufferedImage img) {
        Set<Integer> seen = new HashSet<>();
        for (int y = 0; y < img.getHeight(); y++) {
            for (int x = 0; x < img.getWidth(); x++) {
                seen.add(img.getRGB(x, y));
            }
        }
        return seen.size();
    }

    /** A snapshot in which only banking has the given rates, gauges and timings. */
    private static MetricCollector.Snapshot snapshot(Map<String, Double> rates, Map<String, Long> gauges,
            Map<String, Timing> timings) {
        ProcView bank = new ProcView("banking", true, 1000, Map.of(), rates, gauges, timings);
        return new MetricCollector.Snapshot(1000, Map.of("banking", bank), List.of(), 0, Map.of());
    }

    /** A data source that knows nothing yet. */
    private static final class EmptyModel implements DashboardModel {
        @Override
        public MetricCollector.Snapshot snapshot() {
            return null;
        }

        @Override
        public List<ProbeView> probes() {
            return List.of();
        }

        @Override
        public AuditView audit() {
            return null;
        }
    }
}
