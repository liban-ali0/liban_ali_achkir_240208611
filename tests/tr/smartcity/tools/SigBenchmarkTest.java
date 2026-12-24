package tr.smartcity.tools;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/** Smoke test of the signature benchmark in its quick mode: the CSV and the table have sane content. */
public final class SigBenchmarkTest implements Suite {
    @Override
    public void run(T t) throws Exception {
        t.test("quick run writes a CSV with four algorithm rows of positive numbers", () -> {
            Path csv = Files.createTempDirectory("sigbench").resolve("out").resolve("sig.csv");
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            int code = SigBenchmark.run(new String[] {"--quick", csv.toString()},
                    new PrintStream(buf, true, StandardCharsets.UTF_8));
            T.eq(0, code);
            List<String> lines = Files.readAllLines(csv);
            T.eq(5, lines.size());
            String[] header = lines.get(0).split(",");
            T.eq("algorithm", header[0]);
            String out = buf.toString(StandardCharsets.UTF_8);
            List<String> names = List.of("HMAC-SHA256", "Ed25519", "ECDSA-P256", "RSA-2048");
            for (int i = 0; i < 4; i++) {
                String[] f = lines.get(i + 1).split(",");
                T.eq(header.length, f.length);
                T.eq(names.get(i), f[0]);
                for (int col = 1; col < f.length; col++) {
                    T.check(Double.parseDouble(f[col]) > 0, header[col] + " of " + f[0] + " is " + f[col]);
                }
                T.check(out.contains(f[0]), "table lacks " + f[0]);
            }
            T.eq("32", lines.get(1).split(",")[1]);
            T.eq("64", lines.get(2).split(",")[1]);
            T.eq("256", lines.get(4).split(",")[1]);
            T.check(out.contains("250 ms"), out);
        });

        t.test("unknown options are refused with a usage line", () -> {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            T.eq(2, SigBenchmark.run(new String[] {"--fast"}, new PrintStream(buf, true, StandardCharsets.UTF_8)));
            T.check(buf.toString(StandardCharsets.UTF_8).contains("usage"), buf.toString(StandardCharsets.UTF_8));
        });
    }
}
