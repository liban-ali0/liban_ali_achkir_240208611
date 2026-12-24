package tr.smartcity.banking;

import tr.smartcity.monitoring.MetricEmitter;

/**
 * The metrics and alerts the bank reports. An interface so that the payment
 * code does not depend on the UDP emitter and tests can record what was sent.
 * Implementations must return at once and never throw.
 */
public interface BankMetrics {
    /** Adds one to a counter. */
    void count(String name);

    /** Records one duration in microseconds. */
    void timing(String name, long micros);

    /** Sets a gauge to its latest reading. */
    void gauge(String name, long value);

    /** Raises a genuine alert. */
    void alert(String name, String detail);

    /** Reports nothing (tests, or a bank started without a monitor). */
    BankMetrics NONE = new BankMetrics() {
        @Override
        public void count(String name) {
        }

        @Override
        public void timing(String name, long micros) {
        }

        @Override
        public void gauge(String name, long value) {
        }

        @Override
        public void alert(String name, String detail) {
        }
    };

    /** Forwards everything to the process's metric emitter. */
    static BankMetrics of(MetricEmitter emitter) {
        return new BankMetrics() {
            @Override
            public void count(String name) {
                emitter.count(name);
            }

            @Override
            public void timing(String name, long micros) {
                emitter.timing(name, micros);
            }

            @Override
            public void gauge(String name, long value) {
                emitter.gauge(name, value);
            }

            @Override
            public void alert(String name, String detail) {
                emitter.alert(name, detail);
            }
        };
    }
}
