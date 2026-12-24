package tr.smartcity.gui;

import java.awt.Dimension;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;

import javax.swing.JFrame;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.WindowConstants;

/**
 * The monitoring window: a frame around a {@link DashboardPanel} that polls
 * its {@link DashboardModel} once a second with a Swing timer, so every
 * update runs on the event dispatch thread. Closing the window stops the
 * timer and disposes the frame; it does not end the process.
 */
public final class Dashboard extends JFrame {
    private static final long serialVersionUID = 1L;
    /** Milliseconds between two refreshes. */
    public static final int REFRESH_MS = 1000;

    private final DashboardPanel panel;
    private final Timer timer;

    /** Builds the window (not yet visible) around the given data source. */
    public Dashboard(DashboardModel model) {
        super("DigiBank / SmartCity monitor");
        panel = new DashboardPanel(model);
        timer = new Timer(REFRESH_MS, e -> panel.refresh());
        timer.setInitialDelay(0);
        setContentPane(panel);
        setMinimumSize(new Dimension(1216, 820));
        setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosed(WindowEvent e) {
                timer.stop();
            }
        });
        pack();
        setLocationRelativeTo(null);
    }

    /** Shows the window and starts the one-second refresh; safe to call from any thread. */
    public void showWindow() {
        SwingUtilities.invokeLater(() -> {
            setVisible(true);
            timer.start();
        });
    }

    /** Stops refreshing and closes the window; safe to call from any thread. */
    public void close() {
        SwingUtilities.invokeLater(() -> {
            timer.stop();
            dispose();
        });
    }
}
