package tr.smartcity.gui;

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Line2D;
import java.awt.geom.Path2D;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Locale;

import javax.swing.JPanel;

/**
 * Rolling line chart of the last 120 seconds, painted with Java2D. One y
 * axis starting at zero, hairline gridlines, a legend, an optional dashed
 * threshold line, and a label with the latest value at the end of each line.
 * Series differ in line weight and dash pattern as well as colour, so the
 * chart still reads in greyscale print. A missing sample (NaN) leaves a gap.
 */
public final class ChartPanel extends JPanel {
    private static final long serialVersionUID = 1L;

    /** Length of the time axis in milliseconds. */
    public static final long WINDOW_MS = 120_000;

    /** Look of one line: legend name, colour, stroke width and dash pattern (null for solid). */
    public record Series(String name, Color color, float width, float[] dash) {
        /** Copies the dash pattern, so a caller that changes its array later cannot change the series. */
        public Series {
            dash = dash == null ? null : dash.clone();
        }

        /** The dash pattern (a copy), or null for a solid line. */
        @Override
        public float[] dash() {
            return dash == null ? null : dash.clone();
        }
    }

    /** One point in time with a value per series. */
    private record Sample(long time, double[] values) {
    }

    private final String title;
    private final String unit;
    private final transient List<Series> series;
    private final transient Deque<Sample> samples = new ArrayDeque<>();
    private double threshold = Double.NaN;
    private String thresholdLabel = "";

    /** Creates an empty chart; {@code unit} is appended to the axis and end labels. */
    public ChartPanel(String title, String unit, List<Series> series) {
        this.title = title;
        this.unit = unit;
        this.series = List.copyOf(series);
        setOpaque(true);
        setBackground(Theme.CARD);
    }

    /** Shows a dashed horizontal line at {@code value} with the given label. */
    public void setThreshold(double value, String label) {
        threshold = value;
        thresholdLabel = label;
        repaint();
    }

    /**
     * Appends one sample taken at {@code timeMs} (one value per series, NaN
     * for missing) and forgets samples older than the window. EDT only.
     */
    public void addSample(long timeMs, double... values) {
        if (values.length != series.size()) {
            throw new IllegalArgumentException("expected " + series.size() + " values");
        }
        samples.addLast(new Sample(timeMs, values.clone()));
        while (!samples.isEmpty() && timeMs - samples.peekFirst().time() > WINDOW_MS) {
            samples.removeFirst();
        }
        repaint();
    }

    /** Number of samples currently inside the window. */
    public int sampleCount() {
        return samples.size();
    }

    @Override
    protected void paintComponent(Graphics g0) {
        Graphics2D g = (Graphics2D) g0.create();
        Theme.hints(g);
        int w = getWidth();
        int h = getHeight();
        Theme.card(g, 0, 0, w, h, Theme.CARD);

        // title and legend
        g.setFont(Theme.font(java.awt.Font.BOLD, 17f));
        g.setColor(Theme.INK);
        g.drawString(title, Theme.PAD, 30);
        int tw = g.getFontMetrics().stringWidth(title);
        g.setFont(Theme.font(java.awt.Font.PLAIN, 14f));
        g.setColor(Theme.INK_2);
        g.drawString(unit + ", last 120 s", Theme.PAD + tw + 10, 30);
        paintLegend(g, w - Theme.PAD, 30);

        int left = 64;
        int right = w - 140;
        int top = 56;
        int bottom = h - 40;
        if (right - left < 40 || bottom - top < 40) {
            g.dispose();
            return;
        }
        double max = Double.isNaN(threshold) ? 0 : threshold * 1.2;
        for (Sample s : samples) {
            for (double v : s.values()) {
                if (!Double.isNaN(v)) {
                    max = Math.max(max, v * 1.02);
                }
            }
        }
        double step = niceStep(max <= 0 ? 1 : max / 4.0);
        double yMax = Math.max(step, Math.ceil(max / step) * step);

        // horizontal gridlines and y labels
        g.setFont(Theme.font(java.awt.Font.PLAIN, 14f));
        FontMetrics fm = g.getFontMetrics();
        g.setStroke(new BasicStroke(1f));
        for (double v = 0; v <= yMax + step / 2; v += step) {
            double y = bottom - (bottom - top) * v / yMax;
            g.setColor(v == 0 ? Theme.AXIS : Theme.GRIDLINE);
            g.draw(new Line2D.Double(left, y, right, y));
            String label = String.format(Locale.ROOT, "%,d", Math.round(v));
            g.setColor(Theme.INK_2);
            g.drawString(label, left - 10 - fm.stringWidth(label), (float) y + 4.5f);
        }
        // time axis
        for (int sec = 0; sec <= 120; sec += 30) {
            double x = right - (right - left) * sec / 120.0;
            g.setColor(Theme.AXIS);
            g.draw(new Line2D.Double(x, bottom, x, bottom + 5));
            String label = sec == 0 ? "now" : "-" + sec + " s";
            int lw = fm.stringWidth(label);
            g.setColor(Theme.INK_2);
            g.drawString(label, (float) Math.min(x - lw / 2.0, right - lw), bottom + 22);
        }

        // threshold
        if (!Double.isNaN(threshold) && threshold <= yMax) {
            double y = bottom - (bottom - top) * threshold / yMax;
            g.setColor(Theme.INK);
            g.setStroke(new BasicStroke(1.5f, BasicStroke.CAP_BUTT, BasicStroke.JOIN_MITER, 10f,
                    new float[] {3f, 4f}, 0f));
            g.draw(new Line2D.Double(left, y, right, y));
            g.setFont(Theme.font(java.awt.Font.BOLD, 14f));
            int lw = g.getFontMetrics().stringWidth(thresholdLabel);
            g.setColor(Theme.CARD);
            g.fillRect(left + 6, (int) y - 20, lw + 8, 16);
            g.setColor(Theme.INK);
            g.drawString(thresholdLabel, left + 10, (float) y - 7);
        }

        if (samples.isEmpty()) {
            g.setFont(Theme.font(java.awt.Font.PLAIN, 15f));
            g.setColor(Theme.INK_2);
            String msg = "no data yet";
            g.drawString(msg, (left + right - g.getFontMetrics().stringWidth(msg)) / 2f, (top + bottom) / 2f);
            g.dispose();
            return;
        }

        // lines, widest first, so a thin line that coincides with a thick one stays visible on top of it
        long now = samples.peekLast().time();
        java.awt.Shape oldClip = g.getClip();
        g.clipRect(left, top - 4, right - left + 6, bottom - top + 5);
        List<Integer> order = new ArrayList<>();
        for (int i = 0; i < series.size(); i++) {
            order.add(i);
        }
        order.sort((a, b) -> Float.compare(series.get(b).width(), series.get(a).width()));
        for (int i : order) {
            Series s = series.get(i);
            Path2D path = new Path2D.Double();
            boolean pen = false;
            for (Sample sm : samples) {
                double v = sm.values()[i];
                if (Double.isNaN(v)) {
                    pen = false;
                    continue;
                }
                double x = right - (right - left) * (now - sm.time()) / (double) WINDOW_MS;
                double y = bottom - (bottom - top) * Math.min(v, yMax) / yMax;
                if (pen) {
                    path.lineTo(x, y);
                } else {
                    path.moveTo(x, y);
                    pen = true;
                }
            }
            g.setColor(s.color());
            g.setStroke(stroke(s));
            g.draw(path);
        }
        g.setClip(oldClip);

        paintEndLabels(g, right, top, bottom, yMax);
        g.dispose();
    }

    /** Legend, right-aligned at {@code rightX}: a sample of each line's stroke and its name. */
    private void paintLegend(Graphics2D g, int rightX, int baseline) {
        g.setFont(Theme.font(java.awt.Font.PLAIN, 14f));
        FontMetrics fm = g.getFontMetrics();
        int x = rightX;
        for (int i = series.size() - 1; i >= 0; i--) {
            Series s = series.get(i);
            x -= fm.stringWidth(s.name());
            g.setColor(Theme.INK_2);
            g.drawString(s.name(), x, baseline);
            x -= 36;
            g.setColor(s.color());
            g.setStroke(stroke(s));
            g.draw(new Line2D.Double(x, baseline - 5, x + 28, baseline - 5));
            x -= 20;
        }
    }

    /** Labels at the right edge with each series' name and latest value, nudged apart so none overlap. */
    private void paintEndLabels(Graphics2D g, int right, int top, int bottom, double yMax) {
        double[] last = samples.peekLast().values();
        int n = series.size();
        double[] dotY = new double[n];
        double[] labelY = new double[n];
        Integer[] idx = new Integer[n];
        for (int i = 0; i < n; i++) {
            idx[i] = i;
            dotY[i] = Double.isNaN(last[i]) ? bottom : bottom - (bottom - top) * Math.min(last[i], yMax) / yMax;
            labelY[i] = dotY[i];
        }
        java.util.Arrays.sort(idx, (a, b) -> Double.compare(dotY[a], dotY[b]));
        double gap = 22;
        for (int k = 1; k < n; k++) {
            labelY[idx[k]] = Math.max(labelY[idx[k]], labelY[idx[k - 1]] + gap);
        }
        double over = labelY[idx[n - 1]] - bottom;
        if (over > 0) {
            labelY[idx[n - 1]] = bottom;
            for (int k = n - 2; k >= 0; k--) {
                labelY[idx[k]] = Math.min(labelY[idx[k]], labelY[idx[k + 1]] - gap);
            }
        }
        for (int i = 0; i < n; i++) {
            Series s = series.get(i);
            boolean has = !Double.isNaN(last[i]);
            if (has) {
                g.setColor(Theme.CARD);
                g.fill(new Ellipse2D.Double(right - 6, dotY[i] - 6, 12, 12));
                g.setColor(s.color());
                g.fill(new Ellipse2D.Double(right - 4, dotY[i] - 4, 8, 8));
                if (Math.abs(labelY[i] - dotY[i]) > 3) {
                    g.setStroke(new BasicStroke(1f));
                    g.setColor(Theme.AXIS);
                    g.draw(new Line2D.Double(right + 6, dotY[i], right + 12, labelY[i]));
                }
            }
            float x = right + 14;
            float y = (float) labelY[i] + 5f;
            g.setFont(Theme.font(java.awt.Font.PLAIN, 15f));
            g.setColor(Theme.INK_2);
            g.drawString(s.name(), x, y);
            x += g.getFontMetrics().stringWidth(s.name()) + 6;
            g.setFont(Theme.font(java.awt.Font.BOLD, 15f));
            g.setColor(Theme.INK);
            g.drawString(has ? String.format(Locale.ROOT, "%,d", Math.round(last[i])) : Figures.NA, x, y);
        }
    }

    private static BasicStroke stroke(Series s) {
        if (s.dash() == null) {
            return new BasicStroke(s.width(), BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND);
        }
        return new BasicStroke(s.width(), BasicStroke.CAP_BUTT, BasicStroke.JOIN_ROUND, 10f, s.dash(), 0f);
    }

    /** Rounds a raw tick distance up to 1, 2 or 5 times a power of ten. */
    static double niceStep(double raw) {
        double pow = Math.pow(10, Math.floor(Math.log10(raw)));
        double f = raw / pow;
        double nice = f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10;
        return Math.max(1, nice * pow);
    }
}
