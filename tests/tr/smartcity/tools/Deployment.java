package tr.smartcity.tools;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Map;
import java.util.stream.Stream;

import tr.smartcity.banking.BankingMain;
import tr.smartcity.city.CityController;
import tr.smartcity.city.CityMain;
import tr.smartcity.common.Config;
import tr.smartcity.crypto.CryptoMain;
import tr.smartcity.emergency.EmergencyMain;
import tr.smartcity.monitoring.MonitorMain;

/**
 * All five services in-process for the tool tests: a freshly provisioned run
 * directory, the dev loopback addresses, ephemeral ports, the seeded users,
 * the rate limiter on with the hardened profile's figures. One instance is
 * shared by the suites of a test run and stopped when the JVM exits.
 */
final class Deployment {
    private static Deployment shared;

    final Path run;
    final MonitorMain monitor;
    final CityMain city;
    final CryptoMain crypto;
    final EmergencyMain emergency;
    final BankingMain bank;
    /** What a client tool needs to find the services: the keys of a profile file, with the real ports. */
    final Map<String, String> settings = new HashMap<>();

    private Deployment() throws Exception {
        Path tmp = Files.createTempDirectory("smartcity-tools");
        run = tmp.resolve("run");
        Provision.provision(run);
        int priorityPort;
        try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.40.1"))) {
            priorityPort = s.getLocalPort();
        }
        monitor = MonitorMain.loopback(run, priorityPort, Map.of());
        monitor.start();
        Map<String, String> toMonitor = Map.of("monitor.host", "127.0.50.1",
                "monitor.metrics.port", Integer.toString(monitor.metricsPort()),
                "monitor.checkpoint.port", Integer.toString(monitor.checkpointPort()));
        CityController.getInstance().resetForTests();
        Map<String, String> cityConf = new HashMap<>(toMonitor);
        cityConf.put("city.priority.port", Integer.toString(priorityPort));
        cityConf.put("audit.checkpointMs", "300");
        city = CityMain.loopback(run, cityConf);
        city.start();
        Map<String, String> cryptoConf = new HashMap<>(toMonitor);
        cryptoConf.putAll(Map.of("runDir", run.toString(), "crypto.host", "127.0.30.1", "crypto.port", "0",
                "crypto.allowedPeers", "127.0.10.1"));
        crypto = new CryptoMain(Config.of(cryptoConf));
        crypto.start();
        emergency = EmergencyMain.loopback(run, city.host(), priorityPort, toMonitor);
        emergency.start();
        Map<String, String> bankConf = new HashMap<>(toMonitor);
        bankConf.putAll(Map.of("banking.seed", "true", "banking.seed.utilityDueMinor", "50000",
                "banking.metrics", "true", "banking.crypto.enabled", "true", "crypto.host", "127.0.30.1",
                "crypto.port", Integer.toString(crypto.port()), "defence.rateLimit", "true",
                "ratelimit.perIp.rate", "20", "ratelimit.perIp.burst", "40"));
        bankConf.putAll(Map.of("ratelimit.global.rate", "400", "ratelimit.maxTracked", "10000"));
        bank = BankingMain.loopback(run, city.normalPort(), bankConf);
        bank.start();

        settings.putAll(toMonitor);
        settings.putAll(Map.of("runDir", run.toString(), "banking.host", "127.0.10.1",
                "banking.port", Integer.toString(bank.port()), "crypto.host", "127.0.30.1",
                "crypto.port", Integer.toString(crypto.port()), "city.host", "127.0.40.1",
                "city.normal.port", Integer.toString(city.normalPort()),
                "city.priority.port", Integer.toString(priorityPort), "emergency.host", "127.0.20.1"));
        settings.putAll(Map.of("emergency.port", Integer.toString(emergency.port()), "probe.host", "127.0.20.9",
                "probe.hz", "10", "probe.deadlineMs", "250"));
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            stop();
            deleteTree(tmp);
        }));
    }

    /** The deployment of this test run, started on first use. */
    static synchronized Deployment shared() throws Exception {
        if (shared == null) {
            shared = new Deployment();
        }
        return shared;
    }

    /** The settings as a profile, with individual keys replaced. */
    Config config(Map<String, String> overrides) {
        Map<String, String> m = new HashMap<>(settings);
        m.putAll(overrides);
        return Config.of(m);
    }

    private void stop() {
        bank.stop();
        emergency.stop();
        crypto.stop();
        city.stop();
        monitor.stop();
    }

    private static void deleteTree(Path dir) {
        try (Stream<Path> s = Files.walk(dir)) {
            s.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException e) {
            // Best effort: the directory is in the system temp area anyway.
        }
    }
}
