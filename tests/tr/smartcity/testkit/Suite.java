package tr.smartcity.testkit;

/** A group of related tests. Every class named *Test implements this. */
public interface Suite {
    /** Registers and runs the suite's tests through the given recorder. */
    void run(T t) throws Exception;
}
