package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.extras.ConcurrencyLimiter;
import org.microproxy.extras.ExternalAuthorization;
import org.microproxy.extras.FaultInjection;
import org.microproxy.extras.HttpLogger;
import org.microproxy.impl.BootstrapView;

/** The {@code --fault-*} flags and {@code fault_*} properties install a {@link FaultInjection}. */
class FaultFlagsTest {

    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private HttpFiltersSource filters(String... args) throws IOException {
        Launcher.Parsed parsed = Launcher.parse(args, new PrintStream(new ByteArrayOutputStream(), true));
        closeables.addAll(parsed.resources());
        return BootstrapView.of(parsed.bootstrap()).filtersSource();
    }

    private static List<HttpFiltersSource> sources(HttpFiltersSource source) {
        return source instanceof HttpFiltersChain chain ? chain.sources() : List.of(source);
    }

    private static FaultInjection only(HttpFiltersSource source) {
        List<FaultInjection> faults = sources(source).stream().filter(FaultInjection.class::isInstance)
                .map(FaultInjection.class::cast).toList();
        assertEquals(1, faults.size(), "fault filters in " + sources(source));
        return faults.getFirst();
    }

    @Test
    void theFlagsInstallAFaultFilter() throws IOException {
        FaultInjection faults = only(filters("--fault-delay", "10:500", "--fault-abort", "5:503",
                "--fault-header-control"));
        assertEquals(10, faults.delayPercent());
        assertEquals(Duration.ofMillis(500), faults.delay());
        assertEquals(5, faults.abortPercent());
        assertEquals(503, faults.abortStatus());
        assertTrue(faults.headerControl());

        FaultInjection headersOnly = only(filters("--fault-header-control"));
        assertTrue(headersOnly.headerControl());
        assertEquals(0, headersOnly.abortStatus());

        assertTrue(sources(filters()).stream().noneMatch(FaultInjection.class::isInstance), "none without the flags");
    }

    @Test
    void badFlagValuesAreRejected() {
        for (String[] args : List.of(new String[] {"--fault-delay", "10"}, new String[] {"--fault-delay", "101:5"},
                new String[] {"--fault-abort", "5:600"}, new String[] {"--fault-abort", "x:503"})) {
            assertThrows(IllegalArgumentException.class, () -> filters(args), String.join(" ", args));
        }
    }

    @Test
    void theFilterGoesAfterTheConcurrencyLimiter() throws IOException {
        List<HttpFiltersSource> chain = sources(filters("--max-concurrent-per-client", "4", "--fault-abort", "50:503"));
        assertInstanceOf(ConcurrencyLimiter.class, chain.get(0));
        assertInstanceOf(FaultInjection.class, chain.get(1));
    }

    @Test
    void theFilterGoesAfterExternalAuthorizationWhereverEitherComesFrom(@TempDir Path dir) throws IOException {
        // The limiter, then ext_authz, then the faults: from the command line, the properties
        // file, or one from each, in either order.
        Path both = dir.resolve("both.properties");
        Files.writeString(both, "max_concurrent_per_client=2\next_authz=http://authz:9000/v1\nfault_abort=5:503\n");
        Path authz = dir.resolve("authz.properties");
        Files.writeString(authz, "max_concurrent_per_client=2\next_authz=http://authz:9000/v1\n");
        Path faults = dir.resolve("faults.properties");
        Files.writeString(faults, "max_concurrent_per_client=2\nfault_abort=5:503\n");
        List<List<String>> cases = List.of(
                List.of("--max-concurrent-per-client", "2", "--ext-authz", "http://authz:9000/v1", "--fault-abort", "5:503"),
                List.of("--config", both.toString()),
                List.of("--config", authz.toString(), "--fault-abort", "5:503"),
                List.of("--config", faults.toString(), "--ext-authz", "http://authz:9000/v1"));
        for (List<String> args : cases) {
            List<Class<?>> order = sources(filters(args.toArray(String[]::new))).stream()
                    .<Class<?>>map(Object::getClass).toList();
            assertEquals(List.of(ConcurrencyLimiter.class, ExternalAuthorization.class, FaultInjection.class), order,
                    String.join(" ", args));
        }
    }

    @Test
    void propertiesInstallOneAndTheFlagsChangeIt(@TempDir Path dir) throws IOException {
        Path props = dir.resolve("faults.properties");
        Files.writeString(props, "fault_delay=20:100\nfault_abort=1:502\nmax_concurrent_per_client=3\nlog_http=basic\n");
        List<HttpFiltersSource> chain = sources(filters("--config", props.toString()));
        assertInstanceOf(HttpLogger.class, chain.get(0));
        assertInstanceOf(ConcurrencyLimiter.class, chain.get(1));
        FaultInjection fromFile = assertInstanceOf(FaultInjection.class, chain.get(2));
        assertEquals(20, fromFile.delayPercent());
        assertEquals(Duration.ofMillis(100), fromFile.delay());
        assertEquals(502, fromFile.abortStatus());
        assertFalse(fromFile.headerControl());

        // A flag changes only its own setting of the file's filter, in its place.
        chain = sources(filters("--config", props.toString(), "--fault-abort", "7:504", "--fault-header-control"));
        FaultInjection changed = only(HttpFiltersChain.of(chain.toArray(HttpFiltersSource[]::new)));
        assertEquals(changed, chain.get(2));
        assertEquals(20, changed.delayPercent(), "kept from the file");
        assertEquals(7, changed.abortPercent());
        assertEquals(504, changed.abortStatus());
        assertTrue(changed.headerControl());

        Files.writeString(props, "fault_header_control=true\n");
        assertTrue(only(filters("--config", props.toString())).headerControl());
        Files.writeString(props, "fault_abort=5:99\n");
        assertThrows(IllegalArgumentException.class, () -> filters("--config", props.toString()));
        Files.writeString(props, "fault_delay=fast\n");
        assertThrows(IllegalArgumentException.class, () -> filters("--config", props.toString()));
    }

    @Test
    void theHelpListsTheFlags() throws IOException {
        String help = DocsDriftTest.launcherHelp();
        for (String flag : List.of("--fault-delay <percent>:<millis>", "--fault-abort <percent>:<status>",
                "--fault-header-control")) {
            assertTrue(help.contains(flag), "help lacks " + flag);
        }
    }
}
