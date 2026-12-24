package tr.smartcity.testkit;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;

/** Checks that the test recorder itself reports passes and failures correctly. */
public final class SelfTest implements Suite {
    @Override
    public void run(T t) {
        t.test("eq accepts equal values and nulls", () -> {
            T.eq(3L, 3L);
            T.eq(null, null);
            T.eq("a", "a");
        });
        t.test("eq rejects different values", () -> {
            AssertionError e = T.throwsEx(AssertionError.class, () -> T.eq(1, 2));
            T.check(e.getMessage().contains("expected <1> but was <2>"), e.getMessage());
        });
        t.test("check throws with its message", () -> {
            AssertionError e = T.throwsEx(AssertionError.class, () -> T.check(false, "boom"));
            T.eq("boom", e.getMessage());
        });
        t.test("throwsEx fails when nothing is thrown or the type is wrong", () -> {
            T.throwsEx(AssertionError.class, () -> T.throwsEx(IllegalStateException.class, () -> { }));
            T.throwsEx(AssertionError.class, () -> T.throwsEx(IllegalStateException.class, () -> {
                throw new IllegalArgumentException("x");
            }));
        });
        t.test("a failing test is recorded as FAIL, a passing one as PASS", () -> {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            T nested = new T(new PrintStream(buf, true, StandardCharsets.UTF_8));
            nested.test("good", () -> T.eq(1, 1));
            nested.test("bad", () -> T.eq(1, 2));
            T.eq(1, nested.passed());
            T.eq(1, nested.failed());
            String out = buf.toString(StandardCharsets.UTF_8);
            T.check(out.contains("PASS  good"), out);
            T.check(out.contains("FAIL  bad"), out);
        });
    }
}
