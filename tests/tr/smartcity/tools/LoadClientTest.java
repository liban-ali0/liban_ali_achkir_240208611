package tr.smartcity.tools;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import tr.smartcity.testkit.Suite;
import tr.smartcity.testkit.T;

/**
 * The load generator and the experiment summary against the five services
 * started in-process: the open-loop workload with all four flows, and the
 * HTTP flood that the hardened bank must survive (the reproducing test of
 * the "limiter runs after the queue" weakness).
 */
public final class LoadClientTest implements Suite {
    @Override
    public void run(T t) throws Exception {
        Deployment d = Deployment.shared();
        Path tmp = Files.createTempDirectory("smartcity-load");
        tmp.toFile().deleteOnExit();

        t.test("load: percentiles are nearest-rank over the sorted samples, NaN without samples", () -> {
            long[] ms = new long[100];
            for (int i = 0; i < 100; i++) {
                ms[i] = (i + 1) * 1_000_000L;
            }
            T.eq(50.0, LoadClient.percentile(ms, 50));
            T.eq(95.0, LoadClient.percentile(ms, 95));
            T.eq(99.0, LoadClient.percentile(ms, 99));
            T.eq(7.0, LoadClient.percentile(new long[] {7_000_000L}, 99));
            T.check(Double.isNaN(LoadClient.percentile(new long[0], 95)), "no samples");
        });

        t.test("load: source addresses count upwards from the given one and stay inside its network", () -> {
            T.eq("127.0.98.1", LoadClient.sourceAddress("127.0.98.1", 0).getHostAddress());
            T.eq("127.0.98.50", LoadClient.sourceAddress("127.0.98.1", 49).getHostAddress());
            T.eq("10.50.0.101", LoadClient.sourceAddress("10.50.0.101", 0).getHostAddress());
            T.eq("10.50.0.150", LoadClient.sourceAddress("10.50.0.101", 49).getHostAddress());
            T.eq("10.50.0.254", LoadClient.sourceAddress("10.50.0.101", 153).getHostAddress());
            T.throwsEx(IllegalArgumentException.class, () -> LoadClient.sourceAddress("10.50.0.101", 154)); // .255
            T.eq("10.50.1.4", LoadClient.sourceAddress("10.50.0.250/16", 10).getHostAddress());
            T.eq("10.50.0.126", LoadClient.sourceAddress("10.50.0.101/25", 25).getHostAddress());
            T.throwsEx(IllegalArgumentException.class, () -> LoadClient.sourceAddress("10.50.0.101/25", 26));
            for (String bad : List.of("", "10.50.0", "10.50.0.256", "10.50.0.1/33", "10.50.0.1/x", "localhost",
                    "10.50.0.1/24/1", "::1")) {
                T.throwsEx(IllegalArgumentException.class, () -> LoadClient.sourceAddress(bad, 0));
            }
        });

        t.test("load: the command line is parsed; unknown options and bad values are refused", () -> {
            Path cfg = tmp.resolve("p.properties");
            Files.writeString(cfg, "runDir=" + d.run + "\n");
            LoadClient.Options o = LoadClient.parse(new String[] {"--config", cfg.toString(), "--rate", "150",
                "--users", "20", "--seconds", "30", "--warmup", "5", "--mix", "ev=1,crypto=1", "--seed", "9",
                "--flood", "64", "--flood-sources", "4", "--out", "x.csv"});
            T.eq(150.0, o.rate());
            T.eq(20, o.users());
            T.eq(Map.of("ev", 1, "crypto", 1), o.mix());
            T.eq(9L, o.seed());
            T.eq(64, o.flood());
            T.eq(4, o.floodSources());
            T.eq(Path.of("x.csv"), o.out());
            LoadClient.Options dflt = LoadClient.parse(new String[] {"--config", cfg.toString()});
            T.eq(200.0, dflt.rate());
            T.eq(50, dflt.users());
            T.eq(120, dflt.seconds());
            T.eq(20, dflt.warmup());
            T.eq(List.of("ev", "transit", "utility", "crypto"), List.copyOf(dflt.mix().keySet()));
            T.eq("127.0.98.1", dflt.legitSource());
            T.eq("127.0.99.1", dflt.floodSource());
            LoadClient.Options lab = LoadClient.parse(new String[] {"--config", cfg.toString(),
                "--legit-source", "10.50.0.101", "--flood-source", "10.50.0.200/24"});
            T.eq("10.50.0.101", lab.legitSource());
            T.eq("10.50.0.200/24", lab.floodSource());
            T.eq("10.50.0.5", dflt.sources("10.50.0.5", "10.50.0.6").legitSource());
            T.throwsEx(IllegalArgumentException.class,
                    () -> LoadClient.parse(new String[] {"--config", cfg.toString(), "--bogus", "1"}));
            // 50 users from .230 would run past the end of the /24: refused before anything is sent.
            T.throwsEx(IllegalArgumentException.class,
                    () -> LoadClient.run(dflt.sources("10.50.0.230", "127.0.99.1"), System.out));
            T.throwsEx(IllegalArgumentException.class,
                    () -> LoadClient.run(dflt.sources("bank.example", "127.0.99.1"), System.out));
            T.throwsEx(IllegalArgumentException.class, () -> LoadClient.run(
                    dflt.load(200, 500, 1, 0), System.out)); // more users than residents with a meter
        });

        t.test("load: open-loop workload, every flow is served with a verified receipt, rows and summary agree",
                () -> {
            Path rows = tmp.resolve("requests.csv");
            Path summary = tmp.resolve("summary.txt");
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            LoadClient.Summary s = LoadClient.run(LoadClient.Options.defaults(d.config(Map.of()))
                    .load(60, 10, 3, 1).files(rows, summary), new PrintStream(buf, true, StandardCharsets.UTF_8));
            String out = buf.toString(StandardCharsets.UTF_8);
            T.check(out.contains("MEASURE_START "), out);
            T.check(s.offeredRps() > 40 && s.offeredRps() < 80, "offered " + s.offeredRps() + "\n" + out);
            LoadClient.FlowStats ev = s.flows().get("ev");
            T.check(ev.sent() > 60 && ev.ok() == ev.sent(), out);
            T.check(ev.p50Ms() > 0 && ev.p50Ms() <= ev.p95Ms() && ev.p95Ms() <= ev.p99Ms(), out);
            T.check(ev.p95Ms() < 250, "EV p95 inside the budget on an idle bank: " + out);
            for (String flow : List.of("transit", "utility")) {
                T.check(s.flows().get(flow).ok() == s.flows().get(flow).sent(), out);
            }
            T.check(s.flows().get("crypto").ok() > 0, out);
            T.eq(0.0, s.rejectedShare());
            T.eq(0L, s.floodSent());
            List<String> lines = Files.readAllLines(rows);
            T.eq("t_ms,flow,user,status,latency_us,outcome", lines.get(0));
            long measured = lines.stream().skip(1).filter(l -> !l.startsWith("-")).count();
            T.eq(s.flows().get("all").sent(), measured);
            T.check(lines.size() - 1 > measured, "warm-up rows are kept, with negative times");
            Map<String, String> v = s.values();
            T.eq(Files.readAllLines(summary).size(), v.size());
            T.eq(Long.toString(ev.sent()), v.get("ev_sent"));
            T.check(Files.readString(summary).contains("legit_rejected_pct=0.000"), Files.readString(summary));
        });

        t.test("load: an HTTP flood of 300 connections from one address does not push legitimate users out", () -> {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            LoadClient.Summary s = LoadClient.run(LoadClient.Options.defaults(d.config(Map.of()))
                    .load(60, 10, 4, 1).flood(300, 1), new PrintStream(buf, true, StandardCharsets.UTF_8));
            String out = buf.toString(StandardCharsets.UTF_8);
            T.check(s.floodSent() > 1000, "the flood ran: " + out);
            T.check(s.floodPassShare() < 0.10, "the limiter refuses the flood: " + out);
            T.check(1 - s.errorShare() >= 0.95, "legitimate success share stays high: " + out);
            T.check(s.rejectedShare() <= 0.02, "legitimate requests are not shed for the flood: " + out);
        });

        t.test("experiment: summary.md lists every run, the medians and the tuning table", () -> {
            Path ev = tmp.resolve("evidence");
            Files.createDirectories(ev.resolve("tuning"));
            String common = "seconds,30\nwarmup,10\nrate,200\nusers,50\nseed,1\nlegit_sources,0\noverrides,\n"
                    + "defence.rateLimit,true\ndefence.prioritySplit,true\nratelimit.perIp.rate,20\n"
                    + "ratelimit.perIp.burst,40\nratelimit.global.rate,400\nbanking.workers,16\nbanking.queue,128\n"
                    + "host_cores,12\nload_avg_before,1.00\njdk,27\nos,Linux\nstarted,2026-12-24T00:00:00Z\n"
                    + "flood_connections,0\nflood_sources,0\naudit_verify,OK\n";
            double[] p95 = {30, 10, 20};
            for (int n = 1; n <= 3; n++) {
                Files.writeString(ev.resolve("hardened-normal-" + n + ".csv"), "metric,value\nprofile,hardened\n"
                        + "scenario,normal\nrun," + n + "\ntag,\n" + common + "ev_p95_ms," + p95[n - 1]
                        + "\nerror_pct,1.5\nemergency_availability_pct,100.000\n");
            }
            Files.writeString(ev.resolve("tuning").resolve("r5-hardened-http-flood-1.csv"), "metric,value\n"
                    + "profile,hardened\nscenario,http-flood\nrun,1\ntag,r5\n" + common
                    + "legit_rejected_pct,12.500\nflood_pass_pct,0.100\n");
            String md = Files.readString(RunExperiment.writeSummary(ev));
            T.check(md.contains("## hardened-normal"), md);
            T.check(md.contains("| EV (fiat) p95 ms | 30.0 | 10.0 | 20.0 | 20.000 |"), md);
            T.check(md.contains("| hardened-normal | 3 | 20.000 | 98.500 |"), md);
            T.check(md.contains("NOT the network-level evidence"), md);
            T.check(md.contains("## Tuning runs") && md.contains("| r5 | hardened, http-flood |"), md);
            T.check(md.contains("| 12.500 |"), md);
            T.eq("15.000", RunExperiment.median(List.of(Map.of("k", "10"), Map.of("k", "20"), Map.of()), "k"));
        });
    }
}
