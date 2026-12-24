package tr.smartcity.tools;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.io.Writer;
import java.lang.management.ManagementFactory;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import tr.smartcity.audit.AuditVerifier;
import tr.smartcity.common.Config;
import tr.smartcity.common.Crypto;

/**
 * Runs one experiment condition end to end, several times, and writes the
 * evidence: the orchestrator behind every dev-profile number in the report.
 *
 * <pre>
 * RunExperiment &lt;hardened|baseline&gt; &lt;normal|http-flood&gt; [--repeats 3] [--seconds 120] [--warmup 20]
 *               [--rate 200] [--users 50] [--seed 1] [--flood 256] [--flood-sources 1] [--legit-sources 0]
 *               [--port-offset 0] [--load-cpus 8-11] [--tag name] [--crypto-limit 0] [--set key=value]...
 *               [--evidence evidence/phase5] [--work out/experiments]
 * RunExperiment summary [--evidence evidence/phase5]       (only rebuilds summary.md)
 * </pre>
 *
 * <p>{@code --crypto-limit} sets {@code banking.crypto.maxPerHour} for the
 * run. The profile files ship 5; the load mix sends more crypto payments
 * than that from each user, so the experiment runs with its own value
 * (default 0, off), prints it and records it in each run's CSV and in
 * {@code summary.md}.
 *
 * <p>For each repeat it provisions a fresh run directory under
 * {@code --work}, writes the profile (the named file of {@code config/} plus
 * the run directory, shifted ports and any {@code --set} overrides) and
 * starts the five services as SEPARATE JVM processes with the same class
 * path and heap limit {@code ./run.sh} uses. When all listen it starts
 * {@link LoadClient} as a sixth process (same seed, users and mix in every
 * condition; {@code http-flood} adds {@code --flood} attacker connections)
 * and, the moment the warm-up ends, {@link AvailabilityProbe} in this JVM
 * against Emergency Override and Grid Telemetry. The probes run for one
 * second less than the measured window so that every probe lies inside it.
 * {@code --load-cpus} pins the load generator (and with it the flood) to
 * the given CPUs with {@code taskset}, so that on a single host the attacker
 * does not take the cores of the services and of the probe (spec 8.1).
 * Then it stops exactly the processes it started, checks the city's audit
 * log against the witness with {@link AuditVerifier}, and writes
 * {@code <evidence>/<profile>-<scenario>-<n>.csv} (one {@code metric,value}
 * line per figure and per setting). The per-request and per-probe rows go to
 * {@code <evidence>/raw/}, which is not committed.
 *
 * <p>A run with {@code --tag} is a tuning run: its file goes to
 * {@code <evidence>/tuning/<tag>-<profile>-<scenario>-<n>.csv}.
 * {@code summary.md} is rebuilt after every run from all files present: per
 * condition every run and the median, a comparison of the medians, and the
 * tuning table (trade-off 2).
 *
 * <p>This tool is an experiment orchestrator, not a service: it is the one
 * place besides {@code Provision} that starts processes.
 */
public final class RunExperiment {
    private static final List<String> PROFILES = List.of("hardened", "baseline");
    private static final List<String> SCENARIOS = List.of("normal", "http-flood");
    private static final String UTILITY_DUE = "banking.seed.utilityDueMinor";
    private static final int START_TIMEOUT_S = 90;

    /** A service to start: its name, main class, extra argument and the TCP port that shows it is up. */
    private record Service(String name, String mainClass, String arg, String hostKey, String portKey) {
    }

    /** Start order: listeners before their clients, as in run.sh. */
    private static final List<Service> SERVICES = List.of(
            new Service("monitor", "tr.smartcity.monitoring.MonitorMain", "--headless", "monitor.host",
                    "monitor.checkpoint.port"),
            new Service("city", "tr.smartcity.city.CityMain", null, "city.host", "city.normal.port"),
            new Service("crypto", "tr.smartcity.crypto.CryptoMain", null, "crypto.host", "crypto.port"),
            new Service("emergency", "tr.smartcity.emergency.EmergencyMain", null, "emergency.host",
                    "emergency.port"),
            new Service("banking", "tr.smartcity.banking.BankingMain", null, "banking.host", "banking.port"));
    private static final String CRYPTO_LIMIT = "banking.crypto.maxPerHour";
    private static final List<String> PORT_KEYS = List.of("banking.port", "crypto.port", "city.normal.port",
            "city.priority.port", "emergency.port", "monitor.metrics.port", "monitor.checkpoint.port");

    /** The rows of a condition table: label and the key of the figure in a run file. */
    private static final String[][] METRICS = {
        {"EV (fiat) p50 ms", "ev_p50_ms"}, {"EV (fiat) p95 ms", "ev_p95_ms"}, {"EV (fiat) p99 ms", "ev_p99_ms"},
        {"transit p50 ms", "transit_p50_ms"}, {"transit p95 ms", "transit_p95_ms"},
        {"transit p99 ms", "transit_p99_ms"}, {"utility p50 ms", "utility_p50_ms"},
        {"utility p95 ms", "utility_p95_ms"}, {"utility p99 ms", "utility_p99_ms"},
        {"crypto p50 ms", "crypto_p50_ms"}, {"crypto p95 ms", "crypto_p95_ms"}, {"crypto p99 ms", "crypto_p99_ms"},
        {"offered req/s", "offered_rps"}, {"successful req/s", "ok_rps"}, {"error rate %", "error_pct"},
        {"legitimate requests refused (429+503) %", "legit_rejected_pct"}, {"of which 429 %", "legit_429_pct"},
        {"of which 503 %", "legit_503_pct"}, {"answered 202 (pending) %", "legit_pending_pct"},
        {"Emergency Override availability %", "emergency_availability_pct"},
        {"Grid Telemetry availability %", "telemetry_availability_pct"},
        {"flood requests/s", "flood_rps"}, {"flood requests past 429/503 %", "flood_pass_pct"}};

    private final String profile;
    private final String scenario;
    private final Map<String, String> opts;
    private final Map<String, String> overrides;
    private final Path evidence;
    private final List<Process> started = new ArrayList<>();

    private RunExperiment(String profile, String scenario, Map<String, String> opts, Map<String, String> overrides) {
        this.profile = profile;
        this.scenario = scenario;
        this.opts = opts;
        this.overrides = overrides;
        this.evidence = Path.of(opts.get("evidence"));
    }

    /** Command line; see the class comment. Exits 2 on bad usage and 1 if a run failed. */
    public static void main(String[] args) {
        Map<String, String> opts = new LinkedHashMap<>(Map.of("repeats", "3", "seconds", "120", "warmup", "20",
                "rate", "200", "users", "50", "seed", "1", "flood", "256", "flood-sources", "1",
                "legit-sources", "0", "crypto-limit", "0"));
        opts.putAll(Map.of("port-offset", "0", "tag", "", "evidence", "evidence/phase5", "work", "out/experiments",
                "load-cpus", ""));
        Map<String, String> overrides = new TreeMap<>();
        List<String> words = new ArrayList<>();
        try {
            for (int i = 0; i < args.length; i++) {
                if (args[i].equals("--set")) {
                    String[] kv = args[++i].split("=", 2);
                    overrides.put(kv[0], kv[1]);
                } else if (args[i].startsWith("--") && opts.containsKey(args[i].substring(2))) {
                    opts.put(args[i].substring(2), args[++i]);
                } else if (!args[i].startsWith("--")) {
                    words.add(args[i]);
                } else {
                    throw new IllegalArgumentException(args[i]);
                }
            }
            for (String number : List.of("repeats", "seconds", "warmup", "users", "flood", "port-offset",
                    "crypto-limit")) {
                Integer.parseInt(opts.get(number));
            }
            boolean summaryOnly = words.equals(List.of("summary"));
            if (!summaryOnly && (words.size() != 2 || !PROFILES.contains(words.get(0))
                    || !SCENARIOS.contains(words.get(1)) || !opts.get("tag").matches("[A-Za-z0-9_.]*") || !opts.get("load-cpus").matches("[0-9,-]*"))) {
                throw new IllegalArgumentException("profile and scenario");
            }
        } catch (RuntimeException e) {
            System.err.println("usage: RunExperiment <hardened|baseline> <normal|http-flood> [--repeats 3] "
                    + "[--seconds 120] [--warmup 20] [--rate 200] [--users 50] [--seed 1] [--flood 256] "
                    + "[--flood-sources 1] [--legit-sources 0] [--port-offset 0] [--load-cpus 8-11] [--tag name] [--crypto-limit 0] "
                    + "[--set key=value]... "
                    + "[--evidence dir] [--work dir]   |   RunExperiment summary [--evidence dir]");
            System.exit(2);
            return;
        }
        try {
            if (words.size() == 2) {
                RunExperiment x = new RunExperiment(words.get(0), words.get(1), opts, overrides);
                Runtime.getRuntime().addShutdownHook(new Thread(x::killAll, "experiment-cleanup"));
                for (int n = 1; n <= Integer.parseInt(opts.get("repeats")); n++) {
                    x.repeat(n);
                }
            }
            Path summary = writeSummary(Path.of(opts.get("evidence")));
            System.out.println("experiment: wrote " + summary);
            System.exit(0);
        } catch (Exception e) {
            System.err.println("experiment failed: " + e);
            System.exit(1);
        }
    }

    // ---- one repeat ----

    private void repeat(int n) throws Exception {
        String tag = opts.get("tag");
        String name = (tag.isEmpty() ? "" : tag + "-") + profile + "-" + scenario + "-" + n;
        Path work = Path.of(opts.get("work")).resolve(name);
        deleteTree(work);
        Path runDir = work.resolve("run");
        Path raw = evidence.resolve("raw");
        Files.createDirectories(raw);
        Provision.provision(runDir);
        Files.createDirectories(runDir.resolve("logs"));
        Path configFile = work.resolve("experiment.properties");
        Config cfg = writeConfig(configFile, runDir);
        int seconds = Integer.parseInt(opts.get("seconds"));
        int flood = scenario.equals("http-flood") ? Integer.parseInt(opts.get("flood")) : 0;

        Map<String, String> row = new LinkedHashMap<>();
        row.put("profile", profile);
        row.put("scenario", scenario);
        row.put("run", Integer.toString(n));
        row.put("tag", tag);
        row.put("started", Instant.now().truncatedTo(ChronoUnit.SECONDS).toString());
        for (String k : List.of("seconds", "warmup", "rate", "users", "seed", "legit-sources")) {
            row.put(k.replace('-', '_'), opts.get(k));
        }
        row.put("load_cpus", opts.get("load-cpus").replace(',', ' '));
        row.put("flood_connections", Integer.toString(flood));
        row.put("flood_sources", flood == 0 ? "0" : opts.get("flood-sources"));
        row.put("overrides", String.join(";", overrides.entrySet().stream()
                .map(e -> e.getKey() + "=" + e.getValue()).toList()));
        for (String k : List.of("defence.rateLimit", "defence.prioritySplit", "ratelimit.perIp.rate",
                "ratelimit.perIp.burst", "ratelimit.global.rate", "banking.workers", "banking.queue", CRYPTO_LIMIT)) {
            row.put(k, cfg.get(k));
        }
        row.put("host_cores", Integer.toString(Runtime.getRuntime().availableProcessors()));
        row.put("load_avg_before", String.format(Locale.ROOT, "%.2f",
                ManagementFactory.getOperatingSystemMXBean().getSystemLoadAverage()));
        row.put("jdk", System.getProperty("java.version"));
        row.put("os", System.getProperty("os.name") + " " + System.getProperty("os.version"));

        System.out.println("experiment: " + name + " runs with " + CRYPTO_LIMIT + "=" + cfg.get(CRYPTO_LIMIT)
                + " (--crypto-limit; the profile files ship 5, 0 = off): the load mix needs more than 5 crypto"
                + " payments per user");
        System.out.println("experiment: " + name + " starting services in " + work);
        try {
            for (Service s : SERVICES) {
                start(s, cfg, configFile, runDir);
            }
            List<AvailabilityProbe.Result> probes = load(name, cfg, configFile, work, raw, seconds, flood, row);
            for (AvailabilityProbe.Result r : probes) {
                row.put(r.name() + "_attempts", Long.toString(r.attempts()));
                row.put(r.name() + "_ok", Long.toString(r.ok()));
                row.put(r.name() + "_late", Long.toString(r.late()));
                row.put(r.name() + "_failed", Long.toString(r.failed()));
                row.put(r.name() + "_availability_pct", String.format(Locale.ROOT, "%.3f", 100 * r.availability()));
            }
        } finally {
            stopAll();
        }
        AuditVerifier.Result audit = AuditVerifier.verify(runDir.resolve("city").resolve("audit.log"),
                runDir.resolve("monitor").resolve("witness"),
                Crypto.loadPublic(runDir.resolve("pub").resolve("city-audit.pub")));
        row.put("audit_verify", audit.ok() ? "OK" : "FAILED");
        row.put("audit_detail", audit.detail().replace(',', ';'));

        Path dir = tag.isEmpty() ? evidence : evidence.resolve("tuning");
        Files.createDirectories(dir);
        StringBuilder csv = new StringBuilder("metric,value\n");
        row.forEach((k, v) -> csv.append(k).append(',').append(v).append('\n'));
        Files.writeString(dir.resolve(name + ".csv"), csv);
        System.out.println("experiment: " + name + " done, audit " + row.get("audit_verify") + ", EV p95 "
                + row.get("ev_p95_ms") + " ms, emergency " + row.get("emergency_availability_pct") + "%, telemetry "
                + row.get("telemetry_availability_pct") + "%");
    }

    /** The profile of this run: the named profile, a private run directory, shifted ports, the overrides. */
    private Config writeConfig(Path file, Path runDir) throws IOException {
        Properties p = new Properties();
        try (BufferedReader in = Files.newBufferedReader(Path.of("config", profile + ".properties"))) {
            p.load(in);
        }
        p.setProperty("runDir", runDir.toString());
        int offset = Integer.parseInt(opts.get("port-offset"));
        for (String key : PORT_KEYS) {
            p.setProperty(key, Integer.toString(Integer.parseInt(p.getProperty(key).trim()) + offset));
        }
        if (p.getProperty(UTILITY_DUE) == null) {
            p.setProperty(UTILITY_DUE, "50000"); // the utility flow needs a debt to pay
        }
        // The profiles ship a limit of 5 crypto-funded actuations per user and hour. The load mix sends
        // more than that from each of its users, so the experiment states its own value (default 0, off).
        p.setProperty(CRYPTO_LIMIT, opts.get("crypto-limit"));
        overrides.forEach(p::setProperty);
        try (Writer out = Files.newBufferedWriter(file)) {
            p.store(out, "Generated by RunExperiment from config/" + profile + ".properties");
        }
        return Config.load(file);
    }

    /** Starts one service as its own JVM and waits until its port accepts connections. */
    private void start(Service s, Config cfg, Path configFile, Path runDir) throws IOException, InterruptedException {
        InetSocketAddress address = new InetSocketAddress(InetAddress.getByName(cfg.get(s.hostKey())),
                cfg.getInt(s.portKey()));
        try (ServerSocket free = new ServerSocket()) {
            free.bind(address); // fails if something else (./run.sh all, another experiment) holds the port
        } catch (IOException e) {
            throw new IOException(address + " is in use: stop the other deployment or pass --port-offset", e);
        }
        List<String> cmd = new ArrayList<>(List.of(java(), "-Xmx" + cfg.get("limit.heapMb") + "m", "-cp",
                System.getProperty("java.class.path"), s.mainClass(), configFile.toString()));
        if (s.arg() != null) {
            cmd.add(s.arg());
        }
        Path log = runDir.resolve("logs").resolve(s.name() + ".log");
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(log.toFile()).start();
        synchronized (started) {
            started.add(p);
        }
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(START_TIMEOUT_S);
        while (true) {
            if (!p.isAlive()) {
                throw new IOException(s.name() + " exited at start, see " + log);
            }
            try (Socket probe = new Socket()) {
                probe.connect(address, 500);
                return;
            } catch (IOException e) {
                if (System.nanoTime() > deadline) {
                    throw new IOException(s.name() + " is not listening after " + START_TIMEOUT_S + " s, see " + log);
                }
                Thread.sleep(100);
            }
        }
    }

    /**
     * Runs the load generator as its own process and, from the moment its
     * warm-up ends, the availability probes in this JVM. Puts the load
     * figures into {@code row} and returns the probe results.
     */
    private List<AvailabilityProbe.Result> load(String name, Config cfg, Path configFile, Path work, Path raw,
            int seconds, int flood, Map<String, String> row) throws Exception {
        Path summary = work.resolve("load.summary");
        List<String> cmd = new ArrayList<>();
        if (!opts.get("load-cpus").isEmpty()) {
            cmd.addAll(List.of("taskset", "-c", opts.get("load-cpus")));
        }
        cmd.addAll(List.of(java(), "-Xmx1g", "-cp", System.getProperty("java.class.path"),
                "tr.smartcity.tools.LoadClient", "--config", configFile.toString(), "--rate", opts.get("rate"),
                "--users", opts.get("users"), "--seconds", Integer.toString(seconds), "--warmup", opts.get("warmup"),
                "--seed", opts.get("seed"), "--legit-sources", opts.get("legit-sources"),
                "--out", raw.resolve(name + "-requests.csv").toString(), "--summary", summary.toString()));
        if (flood > 0) {
            cmd.addAll(List.of("--flood", Integer.toString(flood), "--flood-sources", opts.get("flood-sources")));
        }
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        synchronized (started) {
            started.add(p);
        }
        CompletableFuture<List<AvailabilityProbe.Result>> probes = new CompletableFuture<>();
        Path probeDir = raw.resolve(name + "-probe");
        try (BufferedReader out = new BufferedReader(new InputStreamReader(p.getInputStream(),
                StandardCharsets.UTF_8))) {
            for (String line = out.readLine(); line != null; line = out.readLine()) {
                System.out.println("  " + line);
                if (line.startsWith("MEASURE_START") && !probes.isDone()) {
                    Thread t = new Thread(() -> {
                        try (PrintStream log = new PrintStream(Files.newOutputStream(work.resolve("probe.log")),
                                true, StandardCharsets.UTF_8)) {
                            probes.complete(AvailabilityProbe.probeServices(cfg,
                                    Duration.ofSeconds(Math.max(1, seconds - 1)), probeDir, true, log));
                        } catch (Exception e) {
                            probes.completeExceptionally(e);
                        }
                    }, "experiment-probe");
                    t.setDaemon(true);
                    t.start();
                }
            }
        }
        if (!p.waitFor(60, TimeUnit.SECONDS) || p.exitValue() != 0) {
            throw new IOException("the load generator failed, see its output above");
        }
        for (String line : Files.readAllLines(summary)) {
            int eq = line.indexOf('=');
            row.put(line.substring(0, eq), line.substring(eq + 1));
        }
        return probes.get(seconds + 30L, TimeUnit.SECONDS);
    }

    /** Stops what this run started, last started first (the monitor last, so the final checkpoint is witnessed). */
    private void stopAll() throws InterruptedException {
        List<Process> all;
        synchronized (started) {
            all = new ArrayList<>(started);
            started.clear();
        }
        for (int i = all.size() - 1; i >= 0; i--) {
            Process p = all.get(i);
            p.destroy();
            if (!p.waitFor(15, TimeUnit.SECONDS)) {
                p.destroyForcibly().waitFor(5, TimeUnit.SECONDS);
            }
        }
    }

    /** Shutdown hook: if the orchestrator is interrupted, its child processes do not outlive it. */
    private void killAll() {
        synchronized (started) {
            started.forEach(Process::destroyForcibly);
        }
    }

    private static String java() {
        return Path.of(System.getProperty("java.home"), "bin", "java").toString();
    }

    private static void deleteTree(Path dir) throws IOException {
        if (Files.exists(dir)) {
            try (Stream<Path> s = Files.walk(dir)) {
                s.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }

    // ---- summary.md ----

    /** Reads the run files of a directory, grouped by condition (file name without the run number). */
    private static Map<String, List<Map<String, String>>> readRuns(Path dir) throws IOException {
        Map<String, List<Map<String, String>>> runs = new TreeMap<>();
        if (!Files.isDirectory(dir)) {
            return runs;
        }
        List<Path> files;
        try (Stream<Path> s = Files.list(dir)) {
            files = s.filter(f -> f.getFileName().toString().matches(".*-(normal|http-flood)-[0-9]+\\.csv"))
                    .sorted().toList();
        }
        for (Path f : files) {
            Map<String, String> m = new LinkedHashMap<>();
            for (String line : Files.readAllLines(f)) {
                int comma = line.indexOf(',');
                if (comma > 0) {
                    m.put(line.substring(0, comma), line.substring(comma + 1));
                }
            }
            String file = f.getFileName().toString();
            runs.computeIfAbsent(file.substring(0, file.lastIndexOf('-')), k -> new ArrayList<>()).add(m);
        }
        return runs;
    }

    /**
     * Rebuilds {@code summary.md} in the evidence directory from every run
     * file found there and under {@code tuning/}, and returns its path.
     */
    static Path writeSummary(Path evidence) throws IOException {
        Map<String, List<Map<String, String>>> main = readRuns(evidence);
        Map<String, List<Map<String, String>>> tuning = readRuns(evidence.resolve("tuning"));
        StringBuilder md = new StringBuilder("# Phase 5 experiments: dev profile\n\n");
        md.append("Generated by `tr.smartcity.tools.RunExperiment` from the run files in this directory; do not edit.\n\n")
                .append("Every figure here is a single-host loopback measurement: the five services, the load ")
                .append("generator, the flood and the probes share one machine and its CPU. They show that the ")
                .append("pipeline works and how the two profiles compare on equal terms; they are NOT the ")
                .append("network-level evidence for acceptance criteria 1 to 3, which comes from the netns profile.\n\n")
                .append("Definitions (spec 8.1): latency is measured at the client from the instant a request was due ")
                .append("to its complete answer, on kept-alive connections, and the percentiles are over successful ")
                .append("requests; error rate counts every legitimate request that did not end in a committed payment; ")
                .append("availability is probes answered correctly within 250 ms over probes scheduled (10 Hz).\n\n");
        if (main.isEmpty()) {
            md.append("No runs yet.\n");
        }
        if (!main.isEmpty()) {
            md.append("## Medians of all conditions\n\n| condition | runs | EV p95 ms | successful % | refused "
                    + "(429+503) % | Emergency avail. % | Telemetry avail. % | flood past limiter % | audit |\n"
                    + "|---|---|---|---|---|---|---|---|---|\n");
            main.forEach((name, list) -> md.append("| ").append(name).append(" | ").append(list.size()).append(" | ")
                    .append(median(list, "ev_p95_ms")).append(" | ").append(successMedian(list)).append(" | ")
                    .append(median(list, "legit_rejected_pct")).append(" | ")
                    .append(median(list, "emergency_availability_pct")).append(" | ")
                    .append(median(list, "telemetry_availability_pct")).append(" | ")
                    .append(median(list, "flood_pass_pct")).append(" | ").append(audits(list)).append(" |\n"));
            md.append('\n');
        }
        main.forEach((name, list) -> {
            md.append("## ").append(name).append("\n\n").append(conditions(list)).append("\n\n| metric |");
            list.forEach(r -> md.append(" run ").append(r.get("run")).append(" |"));
            md.append(" median |\n|---|").append("---|".repeat(list.size() + 1)).append('\n');
            for (String[] metric : METRICS) {
                if (list.stream().anyMatch(r -> !r.getOrDefault(metric[1], "").isEmpty())) {
                    md.append("| ").append(metric[0]).append(" |");
                    list.forEach(r -> md.append(' ').append(r.getOrDefault(metric[1], "")).append(" |"));
                    md.append(' ').append(median(list, metric[1])).append(" |\n");
                }
            }
            md.append("| audit log against the witness |");
            list.forEach(r -> md.append(' ').append(r.get("audit_verify")).append(" |"));
            md.append(" |\n\n");
        });
        if (!tuning.isEmpty()) {
            md.append("## Tuning runs (trade-off 2)\n\nEach row is one setting tried; figures are medians over its ")
                    .append("runs. \"refused\" is the share of legitimate requests answered 429 or 503 (the false ")
                    .append("positives of the defence); \"flood past\" is the share of attacker requests that were ")
                    .append("served.\n\n| setting | profile, scenario | changed keys | per-IP rate/burst | global | "
                            + "workers/queue | legit sources | flood conns/sources | runs | refused % | 429 % | 503 % "
                            + "| flood past % | flood req/s | successful % | EV p95 ms | Emergency % | Telemetry % |\n"
                            + "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n");
            tuning.forEach((name, list) -> {
                Map<String, String> r = list.get(0);
                md.append("| ").append(r.get("tag")).append(" | ").append(r.get("profile")).append(", ")
                        .append(r.get("scenario")).append(" | ").append(r.get("overrides").replace(";", " "))
                        .append(" | ").append(r.get("defence.rateLimit").equals("true")
                                ? r.get("ratelimit.perIp.rate") + "/" + r.get("ratelimit.perIp.burst") : "off")
                        .append(" | ").append(r.get("defence.rateLimit").equals("true")
                                ? r.get("ratelimit.global.rate") : "off")
                        .append(" | ").append(r.get("banking.workers")).append('/').append(r.get("banking.queue"))
                        .append(" | ").append(r.get("legit_sources").equals("0") ? r.get("users") : r.get("legit_sources"))
                        .append(" | ").append(r.get("flood_connections")).append('/').append(r.get("flood_sources"))
                        .append(" | ").append(list.size());
                for (String key : List.of("legit_rejected_pct", "legit_429_pct", "legit_503_pct", "flood_pass_pct",
                        "flood_rps")) {
                    md.append(" | ").append(median(list, key));
                }
                md.append(" | ").append(successMedian(list)).append(" | ").append(median(list, "ev_p95_ms"))
                        .append(" | ").append(median(list, "emergency_availability_pct")).append(" | ")
                        .append(median(list, "telemetry_availability_pct")).append(" |\n");
            });
            md.append('\n');
        }
        Files.createDirectories(evidence);
        Path file = evidence.resolve("summary.md");
        Files.writeString(file, md);
        return file;
    }

    /** How a run's crypto limit is described; runs saved before the limit existed have no value. */
    private static String cryptoLimitText(String value) {
        if (value == null) {
            return "none (run made before the limit existed)";
        }
        return value.equals("0") ? "off for the experiment (--crypto-limit 0; the profiles ship 5)" : value;
    }

    /** The run conditions of one group, from its files. */
    private static String conditions(List<Map<String, String>> list) {
        Map<String, String> r = list.get(0);
        StringBuilder sb = new StringBuilder("Run conditions: ").append(r.get("users")).append(" users at ")
                .append(r.get("rate")).append(" req/s offered for ").append(r.get("seconds")).append(" s after ")
                .append(r.get("warmup")).append(" s warm-up, seed ").append(r.get("seed")).append(", mix ev 70 / ")
                .append("transit 15 / utility 10 / crypto 5; flood: ").append(r.get("flood_connections"))
                .append(" connections from ").append(r.get("flood_sources")).append(" address(es); rate limit ")
                .append(r.get("defence.rateLimit").equals("true") ? "on (" + r.get("ratelimit.perIp.rate") + "/s burst "
                        + r.get("ratelimit.perIp.burst") + " per address, " + r.get("ratelimit.global.rate")
                        + "/s global)" : "off")
                .append(", priority split ").append(r.get("defence.prioritySplit").equals("true") ? "on" : "off")
                .append(", ").append(r.get("banking.workers")).append(" workers, queue ")
                .append(r.get("banking.queue")).append("; crypto limit per user and hour ")
                .append(cryptoLimitText(r.get(CRYPTO_LIMIT))).append("; load generator ")
                .append(r.getOrDefault("load_cpus", "").isEmpty() ? "not pinned"
                        : "pinned to CPUs " + r.get("load_cpus")).append(". Host: ").append(r.get("host_cores")).append(" cores, ")
                .append(r.get("os")).append(", JDK ").append(r.get("jdk"))
                .append("; other work was running on the machine: 1-minute load average before each run ");
        list.forEach(x -> sb.append(x.get("load_avg_before")).append(' '));
        sb.append("(started ");
        list.forEach(x -> sb.append(x.get("started")).append(' '));
        return sb.toString().trim() + ").";
    }

    private static String audits(List<Map<String, String>> list) {
        return list.stream().allMatch(r -> "OK".equals(r.get("audit_verify"))) ? "OK" : "FAILED";
    }

    /** Median of 100 - error rate. */
    private static String successMedian(List<Map<String, String>> list) {
        String m = median(list, "error_pct");
        return m.isEmpty() ? "" : String.format(Locale.ROOT, "%.3f", 100 - Double.parseDouble(m));
    }

    /** The median of one figure over the runs that have it, as text; empty if none has. */
    static String median(List<Map<String, String>> list, String key) {
        double[] v = list.stream().map(r -> r.getOrDefault(key, "")).filter(s -> !s.isEmpty())
                .mapToDouble(Double::parseDouble).sorted().toArray();
        if (v.length == 0) {
            return "";
        }
        double m = v.length % 2 == 1 ? v[v.length / 2] : (v[v.length / 2 - 1] + v[v.length / 2]) / 2;
        return String.format(Locale.ROOT, "%.3f", m);
    }
}
