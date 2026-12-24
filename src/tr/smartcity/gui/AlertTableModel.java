package tr.smartcity.gui;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import javax.swing.table.AbstractTableModel;

import tr.smartcity.monitoring.MetricCollector.Alert;

/**
 * Table model of the intrusion alert list, newest alert in row 0. Cell values
 * are plain strings with control characters removed; alert text comes from
 * the network and may be chosen by an attacker, so it is never turned into
 * markup.
 */
public final class AlertTableModel extends AbstractTableModel {
    private static final long serialVersionUID = 1L;

    /** Column index of the receive time. */
    public static final int COL_TIME = 0;
    /** Column index of the reporting process. */
    public static final int COL_PROC = 1;
    /** Column index of the alert name (the rejection reason). */
    public static final int COL_NAME = 2;
    /** Column index of the free-text detail. */
    public static final int COL_DETAIL = 3;
    /** Column index of the trust flag. */
    public static final int COL_TRUST = 4;
    /** Text of the trust column for a process whose reports are believed. */
    public static final String TRUSTED = "trusted";
    /** Text of the trust column for the sandboxed process. */
    public static final String UNTRUSTED = "UNTRUSTED";

    /** How serious an alert is; decides the shape and colour of its marker. */
    public enum Severity {
        /** A forged, replayed or unauthorised command, or tampering. */
        CRITICAL,
        /** Anything else that was refused. */
        WARNING
    }

    private static final String[] COLUMNS = {"Time", "Process", "Alert", "Detail", "Source"};
    private static final String[] CRITICAL_WORDS = {"signature", "replay", "token", "session", "scope", "tamper",
        "audit", "forged", "mac"};
    private static final DateTimeFormatter CLOCK = DateTimeFormatter.ofPattern("HH:mm:ss", Locale.ROOT);

    private final transient ZoneId zone;
    private transient List<Alert> rows = List.of();

    /** Creates an empty model that shows times in the system time zone. */
    public AlertTableModel() {
        this(ZoneId.systemDefault());
    }

    /** Creates an empty model that shows times in the given zone. */
    public AlertTableModel(ZoneId zone) {
        this.zone = zone;
    }

    /**
     * Replaces the content. {@code oldestFirst} is in collector order; the
     * table shows it reversed. Does nothing if the alerts are unchanged, so
     * the user's scroll position survives a refresh.
     */
    public void setAlerts(List<Alert> oldestFirst) {
        List<Alert> next = new ArrayList<>(oldestFirst == null ? List.of() : oldestFirst);
        java.util.Collections.reverse(next);
        if (!next.equals(rows)) {
            rows = next;
            fireTableDataChanged();
        }
    }

    /** The alert shown in the given row. */
    public Alert alertAt(int row) {
        return rows.get(row);
    }

    /** Severity of an alert, judged from its name. */
    public static Severity severity(Alert a) {
        String n = a.name() == null ? "" : a.name().toLowerCase(Locale.ROOT);
        for (String w : CRITICAL_WORDS) {
            if (n.contains(w)) {
                return Severity.CRITICAL;
            }
        }
        return Severity.WARNING;
    }

    @Override
    public int getRowCount() {
        return rows.size();
    }

    @Override
    public int getColumnCount() {
        return COLUMNS.length;
    }

    @Override
    public String getColumnName(int column) {
        return COLUMNS[column];
    }

    @Override
    public Class<?> getColumnClass(int column) {
        return String.class;
    }

    @Override
    public Object getValueAt(int row, int column) {
        Alert a = rows.get(row);
        return switch (column) {
            case COL_TIME -> CLOCK.format(Instant.ofEpochMilli(a.time()).atZone(zone));
            case COL_PROC -> Theme.clean(a.proc());
            case COL_NAME -> shortName(Theme.clean(a.name()));
            case COL_DETAIL -> Theme.clean(a.detail());
            case COL_TRUST -> a.trusted() ? TRUSTED : UNTRUSTED;
            default -> "";
        };
    }

    /** Drops the "alert." prefix every alert name carries; the column header already says it. */
    private static String shortName(String name) {
        int i = name.indexOf("alert.");
        return i >= 0 ? name.substring(0, i) + name.substring(i + "alert.".length()) : name;
    }
}
