package org.microproxy;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.AfterEachCallback;
import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.opentest4j.AssertionFailedError;
import org.opentest4j.MultipleFailuresError;

/**
 * Fails a test, as it ends, for an assertion that failed on another thread and ended that: JUnit sees
 * the test's own thread only. One that comes after its test fails the next one, or the run after the
 * last; its message says which test it came after. The assertions are JUnit's: a test that has
 * something fail on purpose throws {@code AssertionError}. What a callback's caller catches does not
 * come here.
 *
 * <p>It is the default handler of uncaught exceptions from the first test class to the end of the run,
 * and passes each on to the handler it found. A test may set another for itself.
 */
public final class UnseenAssertions
        implements BeforeAllCallback, BeforeEachCallback, AfterEachCallback, AfterAllCallback {

    /** What failed on other threads and no test has been told of. Guards the fields below. */
    private static final List<AssertionError> FAILED = new ArrayList<>();
    /** The test that runs, or ran last. */
    private static String test;
    private static boolean running;

    /** Does what the JVM would without it, and keeps failed assertions. */
    private record Handler(Thread.UncaughtExceptionHandler found) implements Thread.UncaughtExceptionHandler {
        @Override
        public void uncaughtException(Thread thread, Throwable e) {
            if (e instanceof AssertionFailedError || e instanceof MultipleFailuresError) keep(thread, e);
            if (found != null) {
                found.uncaughtException(thread, e);
                return;
            }
            System.err.print("Exception in thread \"" + thread.getName() + "\" ");
            e.printStackTrace();
        }
    }

    /** Ends with the run: JUnit closes it after the last test class. */
    private record Installed(Handler handler) implements ExtensionContext.Store.CloseableResource {
        @Override
        public void close() {
            if (Thread.getDefaultUncaughtExceptionHandler() == handler) {
                Thread.setDefaultUncaughtExceptionHandler(handler.found);
            }
            try {
                check();
            } catch (AssertionError e) {
                System.err.print("No test is left to fail: ");
                e.printStackTrace();
                throw e;
            }
        }
    }

    @Override
    public void beforeAll(ExtensionContext context) {
        context.getRoot().getStore(ExtensionContext.Namespace.create(UnseenAssertions.class))
                .getOrComputeIfAbsent("installed", key -> new Installed(install()));
    }

    /** Sets the handler, which passes on to the one there is. */
    static Handler install() {
        Handler handler = new Handler(Thread.getDefaultUncaughtExceptionHandler());
        Thread.setDefaultUncaughtExceptionHandler(handler);
        return handler;
    }

    @Override
    public void beforeEach(ExtensionContext context) {
        now(context.getRequiredTestClass().getSimpleName() + "." + context.getRequiredTestMethod().getName(), true);
    }

    @Override
    public void afterEach(ExtensionContext context) {
        synchronized (FAILED) {
            running = false;
        }
        check();
    }

    @Override
    public void afterAll(ExtensionContext context) {
        check();
    }

    static void now(String name, boolean runs) {
        synchronized (FAILED) {
            test = name;
            running = runs;
        }
    }

    /**
     * Fails the test for what a test server's or client's own thread threw, whatever it is: nobody would hear of it, and
     * the test would see a connection that closed, as if the proxy had done that.
     *
     * @param helper names it: {@code "raw server"}
     */
    static void helperFailed(String helper, Throwable e) {
        keep(Thread.currentThread(), helper + ": " + e, e);
    }

    private static void keep(Thread thread, Throwable e) {
        keep(thread, e.getMessage(), e);
    }

    private static void keep(Thread thread, String what, Throwable e) {
        synchronized (FAILED) {
            AssertionError unseen = new AssertionError("on the thread \"" + thread.getName() + "\", thrown "
                    + (test == null ? "before any test" : (running ? "during " : "after ") + test) + ": " + what, e);
            unseen.setStackTrace(e.getStackTrace());
            FAILED.add(unseen);
        }
    }

    /** Fails for what has failed on other threads since the last time. */
    static void check() {
        List<AssertionError> failed;
        synchronized (FAILED) {
            failed = List.copyOf(FAILED);
            FAILED.clear();
        }
        if (failed.isEmpty()) return;
        AssertionError first = failed.getFirst();
        failed.stream().skip(1).forEach(first::addSuppressed);
        throw first;
    }
}
