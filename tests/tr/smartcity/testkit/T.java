package tr.smartcity.testkit;

import java.io.PrintStream;
import java.util.Objects;

/**
 * Minimal in-house test recorder and assertion helper (the project uses no
 * third-party test library). One instance records the results of a run.
 */
public final class T {
    /** A test body or code block that may throw anything. */
    @FunctionalInterface
    public interface ThrowingRunnable {
        void run() throws Throwable;
    }

    private final PrintStream out;
    private int passed;
    private int failed;

    /** Creates a recorder printing PASS/FAIL lines to the given stream. */
    public T(PrintStream out) {
        this.out = out;
    }

    /** Runs one named test; any Throwable marks it failed. */
    public void test(String name, ThrowingRunnable body) {
        try {
            body.run();
            passed++;
            out.println("PASS  " + name);
        } catch (Throwable e) {
            failed++;
            out.println("FAIL  " + name + "  -> " + e);
            StackTraceElement[] st = e.getStackTrace();
            for (int i = 0; i < Math.min(4, st.length); i++) {
                out.println("        at " + st[i]);
            }
        }
    }

    /** Number of tests that passed so far. */
    public int passed() {
        return passed;
    }

    /** Number of tests that failed so far. */
    public int failed() {
        return failed;
    }

    /** Fails unless expected equals actual. */
    public static void eq(Object expected, Object actual) {
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError("expected <" + expected + "> but was <" + actual + ">");
        }
    }

    /** Fails with the message unless the condition holds. */
    public static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    /** Fails unless the body throws the given type; returns the exception. */
    public static <X extends Throwable> X throwsEx(Class<X> type, ThrowingRunnable body) {
        try {
            body.run();
        } catch (Throwable e) {
            if (type.isInstance(e)) {
                return type.cast(e);
            }
            throw new AssertionError("expected " + type.getSimpleName() + " but got " + e, e);
        }
        throw new AssertionError("expected " + type.getSimpleName() + " but nothing was thrown");
    }
}
