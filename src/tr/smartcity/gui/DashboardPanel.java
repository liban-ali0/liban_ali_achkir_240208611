package tr.smartcity.gui;

import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Rectangle;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import javax.swing.BorderFactory;
import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ScrollPaneConstants;
import javax.swing.SwingConstants;
import javax.swing.plaf.basic.BasicScrollBarUI;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.JTableHeader;
import javax.swing.table.TableColumn;

import tr.smartcity.gui.DashboardModel.AuditView;
import tr.smartcity.gui.Theme.Level;
import tr.smartcity.monitoring.MetricCollector;

/**
 * The whole dashboard as one lightweight panel: a title bar, a row of metric
 * tiles, the latency and throughput charts, the zone panel, the audit panel
 * and the intrusion alert table. It is a panel rather than a window so that it
 * can also be painted to an image without a display. Tiles, zones and audit
 * are painted directly; the charts and the alert table are child components
 * placed on the same 8 px grid by {@link #doLayout()}.
 *
 * Alert text, process names and the verifier status come from the network.
 * They are painted as literal text, and HTML rendering is switched off on the
 * table, its header and its cell renderers.
 */
public final class DashboardPanel extends JPanel {
    private static final long serialVersionUID = 1L;

    /** One row of the zone panel: process name, zone and where it listens (spec section 5.1). */
    private record Zone(String proc, String zone, String address) {
    }

    /** One metric tile; {@code icon} says whether the note carries a status icon. */
    private record Tile(String label, String unit, String value, Level level, String note, boolean icon) {
    }

    private static final List<Zone> ZONES = List.of(
            new Zone(MetricNames.PROC_BANKING, "DMZ", "127.0.10.1:8443"),
            new Zone(MetricNames.PROC_CRYPTO, "Sandbox", "127.0.30.1:9100"),
            new Zone(MetricNames.PROC_CITY, "OT", "127.0.40.1:9443, 9444"),
            new Zone(MetricNames.PROC_EMERGENCY, "Safety", "127.0.20.1:9543"),
            new Zone(MetricNames.PROC_MONITOR, "Management", "127.0.50.1:9700, 9701"));

    private static final int HEADER_H = 40;
    private static final int TILE_H = 120;
    private static final int TILE_IN = 12;
    private static final int BOTTOM_H = 372;
    private static final int LEFT_W = 480;
    private static final int AUDIT_H = 104;
    private static final int ALERT_HEAD_H = 44;
    private static final DateTimeFormatter CLOCK = DateTimeFormatter.ofPattern("yyyy-MM-dd  HH:mm:ss", Locale.ROOT);

    private final transient DashboardModel model;
    private final ChartPanel latencyChart;
    private final ChartPanel throughputChart;
    private final AlertTableModel alertModel = new AlertTableModel();
    private final JScrollPane alertScroll;

    private transient MetricCollector.Snapshot snapshot;
    private transient AuditView audit;
    private transient Figures figures = Figures.of(null, null);
    private long now;

    private final Rectangle[] tileRects = new Rectangle[9];
    private Rectangle zonesRect = new Rectangle();
    private Rectangle auditRect = new Rectangle();
    private Rectangle alertRect = new Rectangle();

    /** Builds the panel around a data source; nothing is read until {@link #refresh()}. */
    public DashboardPanel(DashboardModel model) {
        this.model = model;
        setLayout(null);
        setOpaque(true);
        setBackground(Theme.PAGE);
        setPreferredSize(new Dimension(1440, 900));
        setMinimumSize(new Dimension(1200, 780));

        float[] dashed = {7f, 5f};
        latencyChart = new ChartPanel("Payment latency", "ms", List.of(
                new ChartPanel.Series("p50", Theme.SERIES_2, 1.75f, null),
                new ChartPanel.Series("p95", Theme.ACCENT, 3.25f, null),
                new ChartPanel.Series("p99", Theme.SERIES_3, 2f, dashed)));
        latencyChart.setThreshold(Figures.LATENCY_TARGET_MS, "250 ms target (p95)");
        throughputChart = new ChartPanel("Throughput", "requests/s", List.of(
                new ChartPanel.Series("offered", Theme.ACCENT, 3.25f, null),
                new ChartPanel.Series("successful", Theme.SERIES_2, 1.75f, null),
                new ChartPanel.Series("rejected", Theme.SERIES_3, 2f, dashed)));
        add(latencyChart);
        add(throughputChart);

        alertScroll = buildAlertTable();
        add(alertScroll);
    }

    /** The table model behind the alert list. */
    public AlertTableModel alertModel() {
        return alertModel;
    }

    /**
     * Polls the model once and updates every figure, chart and table. Must be
     * called on the event dispatch thread. A model that throws or returns
     * null leaves the affected figures at "n/a".
     */
    public void refresh() {
        MetricCollector.Snapshot s = null;
        List<DashboardModel.ProbeView> probes = List.of();
        AuditView a = null;
        try {
            s = model.snapshot();
            probes = model.probes();
            a = model.audit();
        } catch (RuntimeException e) {
            // a broken data source must not take the window down; missing values show as n/a
        }
        snapshot = s;
        audit = a;
        now = s != null ? s.takenAt() : System.currentTimeMillis();
        figures = Figures.of(s, probes);
        latencyChart.addSample(now, figures.p50Ms(), figures.p95Ms(), figures.p99Ms());
        throughputChart.addSample(now, figures.offered(), figures.successful(), figures.rejected());
        alertModel.setAlerts(s == null ? List.of() : s.alerts());
        repaint();
    }

    /** Lays out this panel and every descendant; needed when painting without a window. */
    public void layoutNow() {
        layoutTree(this);
    }

    private static void layoutTree(Component c) {
        c.doLayout();
        if (c instanceof java.awt.Container k) {
            for (Component child : k.getComponents()) {
                layoutTree(child);
            }
        }
    }

    @Override
    public void doLayout() {
        int p = Theme.PAD;
        int gap = Theme.GRID;
        int w = getWidth();
        int h = getHeight();
        int tilesY = p + HEADER_H + gap;
        // nine tiles in four groups (latency, throughput, rates, availability); wider gap between groups
        int[] groupOf = {0, 0, 0, 1, 1, 2, 2, 3, 3};
        double tileW = (w - 2 * p - 5 * gap - 3 * 2 * gap) / 9.0;
        double x = p;
        for (int i = 0; i < 9; i++) {
            if (i > 0) {
                x += groupOf[i] != groupOf[i - 1] ? 2 * gap : gap;
            }
            int x0 = (int) Math.round(x);
            x += tileW;
            tileRects[i] = new Rectangle(x0, tilesY, (int) Math.round(x) - x0, TILE_H);
        }
        int chartsY = tilesY + TILE_H + gap;
        int rest = h - chartsY - p;
        int bottomH = BOTTOM_H + Math.max(0, (int) ((rest - gap - BOTTOM_H - 312) * 0.4));
        int chartsH = Math.max(120, rest - gap - bottomH);
        int chartW = (w - 2 * p - gap) / 2;
        latencyChart.setBounds(p, chartsY, chartW, chartsH);
        throughputChart.setBounds(p + chartW + gap, chartsY, w - 2 * p - gap - chartW, chartsH);
        int bottomY = chartsY + chartsH + gap;
        zonesRect = new Rectangle(p, bottomY, LEFT_W, bottomH - gap - AUDIT_H);
        auditRect = new Rectangle(p, bottomY + bottomH - AUDIT_H, LEFT_W, AUDIT_H);
        alertRect = new Rectangle(p + LEFT_W + gap, bottomY, w - 2 * p - LEFT_W - gap, bottomH);
        alertScroll.setBounds(alertRect.x + 1, alertRect.y + ALERT_HEAD_H, alertRect.width - 2,
                alertRect.height - ALERT_HEAD_H - 1);
    }

    @Override
    protected void paintComponent(Graphics g0) {
        Graphics2D g = (Graphics2D) g0.create();
        Theme.hints(g);
        g.setColor(Theme.PAGE);
        g.fillRect(0, 0, getWidth(), getHeight());
        if (tileRects[0] == null) {
            doLayout();
        }
        paintHeader(g);
        List<Tile> tiles = tiles();
        // one value size for the whole row: the largest at which every tile's value still fits
        float size = 40f;
        for (int i = 0; i < tileRects.length; i++) {
            size = Math.min(size, valueSize(g, tileRects[i], tiles.get(i)));
        }
        for (int i = 0; i < tileRects.length; i++) {
            paintTile(g, tileRects[i], tiles.get(i), size);
        }
        paintZones(g, zonesRect);
        paintAudit(g, auditRect);
        paintAlertHead(g, alertRect);
        g.dispose();
    }

    // ---- header ---------------------------------------------------------

    private void paintHeader(Graphics2D g) {
        int p = Theme.PAD;
        int base = p + 27;
        g.setFont(Theme.font(Font.BOLD, 22f));
        g.setColor(Theme.INK);
        String title = "DigiBank / SmartCity bridge";
        g.drawString(title, p, base);
        int tw = g.getFontMetrics().stringWidth(title);
        g.setFont(Theme.font(Font.PLAIN, 16f));
        g.setColor(Theme.INK_2);
        g.drawString("Network security and performance monitor", p + tw + 16, base);

        // right side: clock, then the overall verdict
        String clock = snapshot == null ? "" : CLOCK.format(Instant.ofEpochMilli(now).atZone(ZoneId.systemDefault()));
        g.setFont(Theme.font(Font.PLAIN, 15f));
        int x = getWidth() - p - g.getFontMetrics().stringWidth(clock);
        g.drawString(clock, x, base);

        List<String> issues = issues();
        Level level;
        String text;
        if (snapshot == null) {
            level = Level.NONE;
            text = "Waiting for data";
        } else if (issues.isEmpty()) {
            level = Level.OK;
            text = "All targets met";
        } else {
            level = issues.stream().anyMatch(s -> s.endsWith("down")) ? Level.CRIT : Level.WARN;
            text = issues.size() == 1 ? "Attention: " + issues.get(0)
                    : issues.size() + " conditions need attention";
        }
        g.setFont(Theme.font(Font.BOLD, 15f));
        FontMetrics fm = g.getFontMetrics();
        int maxText = Math.max(60, x - (p + tw + 16 + 330) - 70);
        text = Theme.fit(fm, text, maxText);
        int textW = fm.stringWidth(text);
        int pillW = textW + 46;
        int pillX = x - 24 - pillW;
        Color fill = level == Level.WARN ? Theme.WARN_TINT : level == Level.CRIT ? Theme.CRIT_TINT : Theme.CARD;
        Theme.card(g, pillX, p + 4, pillW, 32, fill);
        Theme.icon(g, level, pillX + 10, p + 12, 16);
        g.setColor(level == Level.OK ? Theme.INK : Theme.ink(level));
        g.setFont(Theme.font(Font.BOLD, 15f));
        g.drawString(text, pillX + 34, base - 1);
    }

    /** Short names of everything currently off target, for the header verdict. */
    private List<String> issues() {
        List<String> out = new ArrayList<>();
        if (figures.p95Ms() > Figures.LATENCY_TARGET_MS) {
            out.add("p95 latency");
        }
        if (figures.emergencyAvail() < Figures.AVAILABILITY_TARGET) {
            out.add("emergency availability");
        }
        if (figures.telemetryAvail() < Figures.AVAILABILITY_TARGET) {
            out.add("telemetry availability");
        }
        if (snapshot != null) {
            for (Zone z : ZONES) {
                MetricCollector.ProcView v = snapshot.proc(z.proc());
                ZoneState st = v == null ? null : ZoneState.derive(v.lastSeen(), now);
                if (st == ZoneState.STALE) {
                    out.add(z.proc() + " stale");
                } else if (st == ZoneState.DOWN) {
                    out.add(z.proc() + " down");
                }
            }
        }
        return out;
    }

    // ---- tiles ----------------------------------------------------------

    private List<Tile> tiles() {
        Figures f = figures;
        List<Tile> t = new ArrayList<>();
        t.add(new Tile("Latency p50", "ms", Figures.fmtMs(f.p50Ms()), Level.NONE, "median", false));
        if (Double.isNaN(f.p95Ms())) {
            t.add(new Tile("Latency p95", "ms", Figures.NA, Level.NONE, "target 250 ms", false));
        } else if (f.p95Ms() > Figures.LATENCY_TARGET_MS) {
            t.add(new Tile("Latency p95", "ms", Figures.fmtMs(f.p95Ms()), Level.WARN, "above 250 ms", true));
        } else {
            t.add(new Tile("Latency p95", "ms", Figures.fmtMs(f.p95Ms()), Level.OK, "within 250 ms", true));
        }
        t.add(new Tile("Latency p99", "ms", Figures.fmtMs(f.p99Ms()), Level.NONE, "tail", false));
        t.add(new Tile("Offered", "req/s", Figures.fmtRate(f.offered()), Level.NONE, "at the public API", false));
        String share = f.offered() > 0 && !Double.isNaN(f.successful())
                ? Math.round(100 * f.successful() / f.offered()) + "% of offered" : "signed receipts";
        t.add(new Tile("Successful", "req/s", Figures.fmtRate(f.successful()), Level.NONE, share, false));
        t.add(new Tile("Error rate", "%", Figures.fmtPct(f.errorPct(), 2), Level.NONE, "failed / offered", false));
        t.add(new Tile("Legit. rejected", "%", Figures.fmtPct(f.rejectPct(), 1), Level.NONE, "429 and 503",
                false));
        t.add(availabilityTile("Emergency avail.", f.emergencyAvail()));
        t.add(availabilityTile("Telemetry avail.", f.telemetryAvail()));
        return t;
    }

    private static Tile availabilityTile(String label, double v) {
        if (Double.isNaN(v)) {
            return new Tile(label, "%", Figures.NA, Level.NONE, "target 99.5%", false);
        }
        boolean ok = v >= Figures.AVAILABILITY_TARGET;
        return new Tile(label, "%", Figures.fmtPct(v, 2), ok ? Level.OK : Level.WARN,
                ok ? "meets 99.5%" : "below 99.5%", true);
    }

    /** Largest value font size, at most 40, at which the tile's value and unit fit side by side. */
    private static float valueSize(Graphics2D g, Rectangle r, Tile t) {
        int room = r.width - 2 * TILE_IN - g.getFontMetrics(Theme.font(Font.PLAIN, 15f)).stringWidth(t.unit()) - 5;
        float size = 40f;
        while (size > 20f && g.getFontMetrics(Theme.font(Font.BOLD, size)).stringWidth(t.value()) > room) {
            size -= 1f;
        }
        return size;
    }

    private static void paintTile(Graphics2D g, Rectangle r, Tile t, float size) {
        boolean warn = t.level() == Level.WARN;
        boolean crit = t.level() == Level.CRIT;
        Theme.card(g, r.x, r.y, r.width, r.height, warn ? Theme.WARN_TINT : crit ? Theme.CRIT_TINT : Theme.CARD);
        if (warn || crit) {
            g.setColor(warn ? Theme.WARN : Theme.CRIT);
            g.fillRect(r.x, r.y, r.width, 4);
        }
        int in = TILE_IN;
        int inner = r.width - 2 * in;
        g.setFont(Theme.font(Font.PLAIN, 14f));
        FontMetrics fm = g.getFontMetrics();
        g.setColor(Theme.INK);
        g.drawString(Theme.fit(fm, t.label(), inner), r.x + in, r.y + 28);

        // large value with its unit small beside it
        Font unitFont = Theme.font(Font.PLAIN, 15f);
        g.setFont(Theme.font(Font.BOLD, size));
        boolean missing = Figures.NA.equals(t.value());
        g.setColor(missing ? Theme.INK_2 : Theme.INK);
        g.drawString(t.value(), r.x + in, r.y + 76);
        if (!missing) {
            int vw = g.getFontMetrics().stringWidth(t.value());
            g.setFont(unitFont);
            g.setColor(Theme.INK_2);
            g.drawString(t.unit(), r.x + in + vw + 5, r.y + 76);
        }

        int nx = r.x + in;
        if (t.icon()) {
            Theme.icon(g, t.level(), nx, r.y + 90, 15);
            nx += 21;
        }
        g.setFont(Theme.font(t.icon() ? Font.BOLD : Font.PLAIN, 14f));
        g.setColor(Theme.ink(t.level()));
        g.drawString(Theme.fit(g.getFontMetrics(), t.note(), r.x + r.width - in - nx), nx, r.y + 103);
    }

    // ---- zones ----------------------------------------------------------

    private void paintZones(Graphics2D g, Rectangle r) {
        Theme.card(g, r.x, r.y, r.width, r.height, Theme.CARD);
        int p = Theme.PAD;
        g.setFont(Theme.font(Font.BOLD, 17f));
        g.setColor(Theme.INK);
        g.drawString("Zones", r.x + p, r.y + 27);
        g.setFont(Theme.font(Font.PLAIN, 13f));
        g.setColor(Theme.INK_2);
        String rule = "stale after 3 s, down after 10 s";
        g.drawString(rule, r.x + r.width - p - g.getFontMetrics().stringWidth(rule), r.y + 27);

        int head = 40;
        double rowH = (r.height - head - 4) / (double) ZONES.size();
        int cName = r.x + 42;
        int cAddr = r.x + 142;
        int cState = r.x + 310;
        int cTrust = r.x + 392;
        for (int i = 0; i < ZONES.size(); i++) {
            Zone z = ZONES.get(i);
            int y = r.y + head + (int) Math.round(i * rowH);
            g.setColor(Theme.GRIDLINE);
            g.fillRect(r.x + 1, y, r.width - 2, 1);
            int b1 = y + (int) (rowH / 2) - 3;
            int b2 = b1 + 16;
            MetricCollector.ProcView v = snapshot == null ? null : snapshot.proc(z.proc());
            ZoneState st = v == null ? null : ZoneState.derive(v.lastSeen(), now);
            Level level = st == null ? Level.NONE
                    : st == ZoneState.UP ? Level.OK : st == ZoneState.STALE ? Level.WARN : Level.CRIT;
            if (level == Level.WARN || level == Level.CRIT) {
                g.setColor(level == Level.WARN ? Theme.WARN_TINT : Theme.CRIT_TINT);
                g.fillRect(r.x + 1, y + 1, r.width - 2, (int) rowH - 1);
            }
            Theme.icon(g, level, r.x + p, y + rowH / 2 - 9, 18);

            g.setFont(Theme.font(Font.BOLD, 15f));
            g.setColor(Theme.INK);
            g.drawString(z.proc(), cName, b1);
            g.setFont(Theme.font(Font.PLAIN, 13f));
            g.setColor(Theme.INK_2);
            g.drawString(z.zone(), cName, b2);

            g.setFont(Theme.font(Font.PLAIN, 14f));
            g.setColor(Theme.INK);
            g.drawString(z.address(), cAddr, b1);
            g.setFont(Theme.font(Font.PLAIN, 13f));
            g.setColor(Theme.INK_2);
            g.drawString(zoneDetail(z.proc()), cAddr, b2);

            g.setFont(Theme.font(Font.BOLD, 15f));
            g.setColor(Theme.ink(level));
            g.drawString(st == null ? Figures.NA : st.name(), cState, b1);
            g.setFont(Theme.font(Font.PLAIN, 13f));
            g.setColor(Theme.INK_2);
            String seen = v == null ? "not configured"
                    : v.lastSeen() <= 0 ? "never seen" : Figures.fmtAge(v.lastSeen(), now) + " ago";
            g.drawString(seen, cState, b2);

            if (v != null) {
                boolean trusted = v.trusted();
                g.setFont(Theme.font(trusted ? Font.PLAIN : Font.BOLD, 13f));
                g.setColor(trusted ? Theme.INK_2 : Theme.WARN_INK);
                g.drawString("data", cTrust, b1);
                g.drawString(trusted ? "trusted" : "UNTRUSTED", cTrust, b2);
            }
        }
    }

    /** Second line under a zone's address: the one extra figure worth showing for that process. */
    private String zoneDetail(String proc) {
        if (proc.equals(MetricNames.PROC_BANKING)) {
            return "queue depth " + Figures.fmtCount(figures.queueDepth());
        }
        if (proc.equals(MetricNames.PROC_CITY)) {
            return "command p95 " + Figures.fmtMs(figures.cmdP95Ms())
                    + (Double.isNaN(figures.cmdP95Ms()) ? "" : " ms");
        }
        if (proc.equals(MetricNames.PROC_MONITOR)) {
            return "datagrams " + (snapshot == null ? Figures.NA : Figures.fmtCount(snapshot.accepted()));
        }
        if (proc.equals(MetricNames.PROC_CRYPTO)) {
            return "third-party code";
        }
        return "priority path";
    }

    // ---- audit ----------------------------------------------------------

    private void paintAudit(Graphics2D g, Rectangle r) {
        Theme.card(g, r.x, r.y, r.width, r.height, Theme.CARD);
        int p = Theme.PAD;
        g.setFont(Theme.font(Font.BOLD, 17f));
        g.setColor(Theme.INK);
        g.drawString("Audit trail", r.x + p, r.y + 27);

        int labelY = r.y + 54;
        int valueY = r.y + 84;
        int c1 = r.x + p;
        int c2 = r.x + 136;
        int c3 = r.x + 304;
        AuditView a = audit;
        g.setFont(Theme.font(Font.PLAIN, 13f));
        g.setColor(Theme.INK_2);
        g.drawString("Last record", c1, labelY);
        g.drawString("Witnessed checkpoint", c2, labelY);
        g.drawString("Verifier", c3, labelY);

        g.setFont(Theme.font(Font.BOLD, 22f));
        g.setColor(Theme.INK);
        g.drawString(a == null || a.lastIdx() < 0 ? Figures.NA : "#" + Figures.fmtCount(a.lastIdx()), c1, valueY);
        String w = a == null || a.lastWitnessedIdx() < 0 ? Figures.NA : "#" + Figures.fmtCount(a.lastWitnessedIdx());
        g.drawString(w, c2, valueY);
        int ww = g.getFontMetrics().stringWidth(w);
        if (a != null && a.lastWitnessedTs() > 0) {
            g.setFont(Theme.font(Font.PLAIN, 13f));
            g.setColor(Theme.INK_2);
            g.drawString(Figures.fmtAge(a.lastWitnessedTs(), now) + " ago", c2 + ww + 8, valueY);
        }

        String status = a == null ? "" : Theme.clean(a.verifierStatus()).strip();
        Level level = verifierLevel(status);
        if (status.isEmpty()) {
            status = Figures.NA;
        }
        Theme.icon(g, level, c3, valueY - 17, 18);
        g.setFont(Theme.font(Font.BOLD, 16f));
        g.setColor(level == Level.OK ? Theme.INK : Theme.ink(level));
        g.drawString(Theme.fit(g.getFontMetrics(), status, r.x + r.width - p - c3 - 26), c3 + 26, valueY - 1);
    }

    /** OK for "OK"/"VERIFIED", critical for anything that reports a failure, warning otherwise. */
    static Level verifierLevel(String status) {
        String s = status == null ? "" : status.strip().toUpperCase(Locale.ROOT);
        if (s.isEmpty()) {
            return Level.NONE;
        }
        if (s.startsWith("OK") || s.startsWith("VERIFIED")) {
            return Level.OK;
        }
        for (String bad : new String[] {"FAIL", "TAMPER", "MISMATCH", "BROKEN", "INVALID", "ERROR"}) {
            if (s.contains(bad)) {
                return Level.CRIT;
            }
        }
        return Level.WARN;
    }

    // ---- alerts ---------------------------------------------------------

    private void paintAlertHead(Graphics2D g, Rectangle r) {
        Theme.card(g, r.x, r.y, r.width, r.height, Theme.CARD);
        int p = Theme.PAD;
        g.setFont(Theme.font(Font.BOLD, 17f));
        g.setColor(Theme.INK);
        String title = "Intrusion alerts";
        g.drawString(title, r.x + p, r.y + 28);
        int tw = g.getFontMetrics().stringWidth(title);
        g.setFont(Theme.font(Font.PLAIN, 14f));
        g.setColor(Theme.INK_2);
        g.drawString("newest first, " + alertModel.getRowCount() + " kept", r.x + p + tw + 10, r.y + 28);

        // right side: two counters that put the alert list in proportion
        String forged = snapshot == null ? Figures.NA : Figures.fmtCount(snapshot.rejectedTotal());
        String rejects = Figures.fmtCount(figures.gatewayRejects());
        int x = r.x + r.width - p;
        x = counter(g, x, r.y + 28, "forged metric datagrams dropped", forged);
        counter(g, x - 24, r.y + 28, "gateway rejections", rejects);
    }

    /** Paints "label value" right-aligned at x and returns the left edge. */
    private static int counter(Graphics2D g, int x, int baseline, String label, String value) {
        g.setFont(Theme.font(Font.BOLD, 15f));
        x -= g.getFontMetrics().stringWidth(value);
        g.setColor(Theme.INK);
        g.drawString(value, x, baseline);
        g.setFont(Theme.font(Font.PLAIN, 14f));
        x -= g.getFontMetrics().stringWidth(label) + 8;
        g.setColor(Theme.INK_2);
        g.drawString(label, x, baseline);
        return x;
    }

    private JScrollPane buildAlertTable() {
        JTable table = new JTable(alertModel);
        table.putClientProperty("html.disable", Boolean.TRUE);
        table.setRowHeight(33);
        table.setShowGrid(false);
        table.setIntercellSpacing(new Dimension(0, 0));
        table.setFillsViewportHeight(true);
        table.setBackground(Theme.CARD);
        table.setRowSelectionAllowed(false);
        table.setCellSelectionEnabled(false);
        table.setFocusable(false);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_ALL_COLUMNS);
        table.setDefaultRenderer(String.class, new AlertCell(false));
        int[] fixed = {92, 96, 172, -1, 112};
        for (int i = 0; i < fixed.length; i++) {
            TableColumn c = table.getColumnModel().getColumn(i);
            if (fixed[i] > 0) {
                c.setMinWidth(fixed[i]);
                c.setMaxWidth(fixed[i]);
            }
            c.setPreferredWidth(fixed[i] > 0 ? fixed[i] : 400);
        }
        JTableHeader header = table.getTableHeader();
        header.putClientProperty("html.disable", Boolean.TRUE);
        header.setReorderingAllowed(false);
        header.setResizingAllowed(false);
        header.setDefaultRenderer(new AlertCell(true));
        header.setPreferredSize(new Dimension(100, 30));
        header.setBackground(Theme.CARD);
        header.setBorder(BorderFactory.createEmptyBorder());

        JScrollPane scroll = new JScrollPane(table, ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
                ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        scroll.setColumnHeaderView(header);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        scroll.setViewportBorder(BorderFactory.createEmptyBorder());
        scroll.getViewport().setBackground(Theme.CARD);
        scroll.setBackground(Theme.CARD);
        scroll.getVerticalScrollBar().setUI(new FlatScrollBarUI());
        scroll.getVerticalScrollBar().setPreferredSize(new Dimension(10, 10));
        scroll.getVerticalScrollBar().setUnitIncrement(30);
        JPanel corner = new JPanel();
        corner.setBackground(Theme.CARD);
        scroll.setCorner(ScrollPaneConstants.UPPER_RIGHT_CORNER, corner);
        return scroll;
    }

    /**
     * Renderer of the alert table's cells and header. HTML is disabled, so a
     * detail such as {@code <html><b>x</b>} is shown character for character.
     * Severity is a small shape in the alert column (square with a cross for
     * critical, triangle for warning); an untrusted row gets a tinted
     * background, an edge stripe and the word UNTRUSTED.
     */
    private static final class AlertCell extends DefaultTableCellRenderer {
        private static final long serialVersionUID = 1L;
        private final boolean header;

        AlertCell(boolean header) {
            this.header = header;
            putClientProperty("html.disable", Boolean.TRUE);
            setHorizontalAlignment(SwingConstants.LEFT);
            setIconTextGap(8);
        }

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean selected,
                boolean focused, int row, int column) {
            super.getTableCellRendererComponent(table, value, false, false, row, column);
            setIcon(null);
            setOpaque(true);
            int leftPad = column == 0 ? Theme.PAD : 8;
            if (header) {
                setFont(Theme.font(Font.PLAIN, 13f));
                setForeground(Theme.INK_2);
                setBackground(Theme.CARD);
                setBorder(BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(1, 0, 1, 0, Theme.HAIRLINE),
                        BorderFactory.createEmptyBorder(0, leftPad, 0, 8)));
                return this;
            }
            int col = table.convertColumnIndexToModel(column);
            AlertTableModel m = (AlertTableModel) table.getModel();
            MetricCollector.Alert a = m.alertAt(row);
            boolean untrusted = !a.trusted();
            setBackground(untrusted ? Theme.WARN_TINT : Theme.CARD);
            setForeground(col == AlertTableModel.COL_TIME || col == AlertTableModel.COL_DETAIL ? Theme.INK
                    : Theme.INK);
            int style = Font.PLAIN;
            if (col == AlertTableModel.COL_NAME) {
                style = Font.BOLD;
                setIcon(new LevelIcon(AlertTableModel.severity(a) == AlertTableModel.Severity.CRITICAL
                        ? Level.CRIT : Level.WARN, 14));
            } else if (col == AlertTableModel.COL_TRUST) {
                style = untrusted ? Font.BOLD : Font.PLAIN;
                setForeground(untrusted ? Theme.WARN_INK : Theme.INK_2);
            } else if (col == AlertTableModel.COL_DETAIL && untrusted) {
                style = Font.ITALIC;
            }
            setFont(Theme.font(style, 15f));
            int stripe = column == 0 && untrusted ? 4 : 0;
            setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createCompoundBorder(
                            BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.GRIDLINE),
                            BorderFactory.createMatteBorder(0, stripe, 0, 0, Theme.WARN)),
                    BorderFactory.createEmptyBorder(0, leftPad - stripe, 0, 8)));
            return this;
        }

        @Override
        protected void paintComponent(Graphics g) {
            Theme.hints((Graphics2D) g);
            super.paintComponent(g);
        }
    }

    /** A status shape from {@link Theme#icon} usable wherever Swing expects an Icon. */
    private record LevelIcon(Level level, int size) implements Icon {
        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Theme.icon((Graphics2D) g, level, x, y, size);
        }

        @Override
        public int getIconWidth() {
            return size;
        }

        @Override
        public int getIconHeight() {
            return size;
        }
    }

    /** Scroll bar without arrow buttons or bevels: a flat grey thumb on the card colour. */
    private static final class FlatScrollBarUI extends BasicScrollBarUI {
        @Override
        protected JButton createDecreaseButton(int orientation) {
            return none();
        }

        @Override
        protected JButton createIncreaseButton(int orientation) {
            return none();
        }

        private static JButton none() {
            JButton b = new JButton();
            Dimension zero = new Dimension(0, 0);
            b.setPreferredSize(zero);
            b.setMinimumSize(zero);
            b.setMaximumSize(zero);
            return b;
        }

        @Override
        protected void paintTrack(Graphics g, JComponent c, Rectangle r) {
            g.setColor(Theme.CARD);
            g.fillRect(r.x, r.y, r.width, r.height);
        }

        @Override
        protected void paintThumb(Graphics g, JComponent c, Rectangle r) {
            g.setColor(Theme.AXIS);
            g.fillRect(r.x + 3, r.y + 2, r.width - 5, r.height - 4);
        }
    }
}
