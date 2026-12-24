package tr.smartcity.gui;

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Line2D;
import java.awt.geom.Path2D;
import java.awt.geom.RoundRectangle2D;

/**
 * The dashboard's visual system: one light neutral surface, one accent, and
 * three status colours that are always paired with a distinct shape (circle
 * with tick, triangle, square with cross) and a text label so that they do not
 * depend on colour vision. Spacing follows an 8 px grid.
 */
final class Theme {
    /** Status of a figure; each level has its own colour and its own icon shape. */
    enum Level {
        OK, WARN, CRIT, NONE
    }

    static final int GRID = 8;
    static final int PAD = 16;

    static final Color PAGE = new Color(0xF3F4F6);
    static final Color CARD = Color.WHITE;
    static final Color HAIRLINE = new Color(0xDCDFE4);
    static final Color GRIDLINE = new Color(0xE7E9EC);
    static final Color AXIS = new Color(0xB9BEC6);
    static final Color INK = new Color(0x15181D);
    static final Color INK_2 = new Color(0x59616C);
    static final Color ACCENT = new Color(0x257DE0);
    static final Color SERIES_2 = new Color(0x00A888);
    static final Color SERIES_3 = new Color(0xE76624);
    static final Color OK = new Color(0x0A8A2A);
    static final Color WARN = new Color(0xF2A600);
    static final Color WARN_INK = new Color(0x7A4E00);
    static final Color WARN_TINT = new Color(0xFFF6DD);
    static final Color CRIT = new Color(0xC62F30);
    static final Color CRIT_TINT = new Color(0xFDECEC);

    private Theme() {
    }

    /** The system sans-serif face at the given size. */
    static Font font(int style, float size) {
        return new Font(Font.SANS_SERIF, style, 12).deriveFont(size);
    }

    /** Turns on antialiasing and high-quality text for custom painting. */
    static void hints(Graphics2D g) {
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_FRACTIONALMETRICS, RenderingHints.VALUE_FRACTIONALMETRICS_ON);
        g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
        g.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
    }

    /** Fills a flat card with a 1 px hairline border. */
    static void card(Graphics2D g, int x, int y, int w, int h, Color fill) {
        g.setColor(fill);
        g.fillRect(x, y, w, h);
        g.setColor(HAIRLINE);
        g.setStroke(new BasicStroke(1f));
        g.drawRect(x, y, w - 1, h - 1);
    }

    /** Colour used for text that states a status. */
    static Color ink(Level level) {
        return switch (level) {
            case OK -> OK;
            case WARN -> WARN_INK;
            case CRIT -> CRIT;
            case NONE -> INK_2;
        };
    }

    /**
     * Draws the status icon with its top-left corner at (x, y): a circle with
     * a tick, a triangle with an exclamation mark, a square with a cross, or
     * a hollow circle for "unknown".
     */
    static void icon(Graphics2D g0, Level level, double x, double y, double size) {
        Graphics2D g = (Graphics2D) g0.create();
        hints(g);
        g.translate(x, y);
        double s = size;
        float sw = (float) Math.max(1.5, s / 8);
        g.setStroke(new BasicStroke(sw, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        switch (level) {
            case OK -> {
                g.setColor(OK);
                g.fill(new Ellipse2D.Double(0, 0, s, s));
                g.setColor(Color.WHITE);
                Path2D p = new Path2D.Double();
                p.moveTo(s * 0.27, s * 0.52);
                p.lineTo(s * 0.44, s * 0.69);
                p.lineTo(s * 0.74, s * 0.34);
                g.draw(p);
            }
            case WARN -> {
                g.setColor(WARN);
                Path2D p = new Path2D.Double();
                p.moveTo(s / 2, 0);
                p.lineTo(s, s * 0.94);
                p.lineTo(0, s * 0.94);
                p.closePath();
                g.fill(p);
                g.draw(p);
                g.setColor(INK);
                g.draw(new Line2D.Double(s / 2, s * 0.36, s / 2, s * 0.62));
                g.fill(new Ellipse2D.Double(s / 2 - sw * 0.6, s * 0.74, sw * 1.2, sw * 1.2));
            }
            case CRIT -> {
                g.setColor(CRIT);
                g.fill(new RoundRectangle2D.Double(0, 0, s, s, 3, 3));
                g.setColor(Color.WHITE);
                g.draw(new Line2D.Double(s * 0.3, s * 0.3, s * 0.7, s * 0.7));
                g.draw(new Line2D.Double(s * 0.7, s * 0.3, s * 0.3, s * 0.7));
            }
            case NONE -> {
                g.setColor(INK_2);
                g.draw(new Ellipse2D.Double(sw / 2, sw / 2, s - sw, s - sw));
            }
        }
        g.dispose();
    }

    /**
     * Makes data safe and short enough to paint: control characters become
     * spaces and the text is cut to 200 characters. Text is always painted
     * literally; nothing here or elsewhere interprets it as markup.
     */
    static String clean(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder b = new StringBuilder(Math.min(s.length(), 200));
        for (int i = 0; i < s.length() && b.length() < 200; i++) {
            char c = s.charAt(i);
            b.append(Character.isISOControl(c) || c == ' ' || c == ' ' ? ' ' : c);
        }
        return b.toString();
    }

    /** Returns the text, shortened with an ellipsis if it is wider than {@code maxWidth}. */
    static String fit(FontMetrics fm, String text, int maxWidth) {
        if (fm.stringWidth(text) <= maxWidth) {
            return text;
        }
        String dots = "…";
        int n = text.length();
        while (n > 0 && fm.stringWidth(text.substring(0, n) + dots) > maxWidth) {
            n--;
        }
        return text.substring(0, n).stripTrailing() + dots;
    }
}
