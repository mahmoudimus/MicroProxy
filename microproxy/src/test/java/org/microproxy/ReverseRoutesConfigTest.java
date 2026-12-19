package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.microproxy.impl.BootstrapView;

/**
 * A reverse proxy's clusters and routes on the command line ({@code --reverse-cluster}, {@code
 * --reverse-route}) and in a properties file ({@code reverse_cluster.<name>}, {@code
 * reverse_route.<n>}).
 */
class ReverseRoutesConfigTest {

    private static final String REGEX = "regex:\"/a b,c=d->\\.[0-9]{1,2}\"";

    @TempDir
    Path dir;
    private final ByteArrayOutputStream console = new ByteArrayOutputStream();
    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables) c.close();
    }

    private ReverseRoutes flags(String... args) throws IOException {
        return BootstrapView.reverseRoutes(Launcher.parse(args, out()).bootstrap());
    }

    private PrintStream out() {
        return new PrintStream(console, true, StandardCharsets.UTF_8);
    }

    private String printed() {
        return console.toString(StandardCharsets.UTF_8);
    }

    private String config(String... lines) throws IOException {
        Path file = dir.resolve("proxy.properties");
        Files.writeString(file, String.join("\n", lines) + "\n");
        return file.toString();
    }

    private static String error(org.junit.jupiter.api.function.Executable e) {
        return assertThrows(IllegalArgumentException.class, e).getMessage();
    }

    @Test
    void flagsAndPropertiesGiveTheSameRoutes() throws IOException {
        ReverseRoutes fromFlags = flags("--reverse-route", "host:a.test " + REGEX + " header:X=1 -> api*95, v.2*5",
                "--reverse-cluster", "api=http://10.0.0.1:80*2,[::1]:81 balance:least_request",
                "--reverse-cluster", "v.2=h2c://b.test:82", "--reverse-route", "any -> v.2");
        String file = config("reverse_cluster.api = http://10.0.0.1:80*2,[::1]:81 balance:least_request",
                "reverse_cluster.v.2=h2c://b.test:82",
                "reverse_route.1 = host:a.test " + REGEX.replace("\\", "\\\\") + " header:X=1 -> api*95, v.2*5",
                "reverse_route.2 = any -> v.2");
        assertEquals("ReverseRoutes[host:a.test " + REGEX + " header:X=1 -> api*95, v.2*5, any -> v.2]",
                fromFlags.toString());
        for (ReverseRoutes other : List.of(flags("--config", file),
                BootstrapView.reverseRoutes(MicroProxy.bootstrapFromFile(Path.of(file))))) {
            assertEquals(fromFlags.toString(), other.toString());
            assertEquals(fromFlags.clusters(), other.clusters());
        }
        assertNull(flags("--port", "0"));
        assertEquals("", printed());
    }

    @Test
    void numberedRoutesAreTriedInTheOrderOfTheirNumbers() throws IOException {
        assertEquals("ReverseRoutes[path:/1 -> a, path:/2 -> a, any -> a]", flags("--config",
                config("reverse_route.10=any -> a", "reverse_route.9=path:/2 -> a", "reverse_route.01=path:/1 -> a",
                        "reverse_cluster.a=http://a.test:80")).toString());
    }

    @Test
    void aFlagsClusterReplacesTheFilesOfItsNameAndItsRoutesReplaceThemAll() throws IOException {
        String file = config("reverse_cluster.a=http://a.test:80", "reverse_cluster.b=http://b.test:80",
                "reverse_route.1=path:/b -> b", "reverse_route.2=any -> a");
        ReverseRoutes cluster = flags("--reverse-cluster", "A=https://other.test:443", "--config", file);
        assertEquals(2, cluster.routes().size());
        assertEquals("[b=http://b.test:80, A=https://other.test:443]", cluster.clusters().toString());
        assertEquals("", printed());

        ReverseRoutes routes = flags("--config", file, "--reverse-route", "path:/x -> b", "--reverse-route", "path:/y -> b");
        assertEquals("ReverseRoutes[path:/x -> b, path:/y -> b]", routes.toString());
        assertEquals("Warning: reverse_cluster.a: no route names the cluster a, so it gets no requests\n",
                printed().replace("\r", ""));
    }

    @Test
    void aModeOnTheCommandLineTakesThePlaceOfTheFilesRoutes() throws IOException {
        String file = config("reverse_cluster.a=http://a.test:80", "reverse_route.1=any -> a");
        assertNull(flags("--config", file, "--reverse", "http://b.test"));
        assertNull(flags("--mode", "regular", "--config", file));
        assertEquals("ReverseRoutes[any -> b]", flags("--config", file, "--mode", "regular", "--reverse-cluster",
                "b=http://b.test:80", "--reverse-route", "any -> b").toString());
        assertTrue(error(() -> flags("--config", file, "--mode", "regular", "--reverse-route", "any -> a"))
                .contains("no cluster is named \"a\" (there are none)"));
    }

    @Test
    void aFileClusterThatIsDroppedOrReplacedIsNotRead() throws IOException {
        String file = config("reverse_cluster.a=not a cluster", "reverse_cluster.A=http://a.test:80",
                "reverse_route.1=any -> a");
        assertNull(flags("--config", file, "--mode", "regular"));
        assertNull(flags("--config", file, "--reverse", "http://b.test"));
        assertEquals("ReverseRoutes[any -> a]",
                flags("--config", file, "--reverse-cluster", "a=http://ok.test:80").toString());
        assertTrue(error(() -> flags("--config", file)).startsWith("reverse_cluster.a: the cluster \"a=not a cluster\""));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "reverse-route.1=any -> a        | reverse-route.1 is not a property: a cluster is reverse_cluster.<name>, a route"
                + " reverse_route.<n>, where the routes are tried in the order of <n> | (reverse_route.1?)",
        "reverse_routes.1=any -> a       | reverse_routes.1 is not a property: | (reverse_route.1?)",
        "reverse-routes.2=any -> a       | reverse-routes.2 is not a property: | (reverse_route.2?)",
        "reverse-cluster.b=http://b.test:80 | reverse-cluster.b is not a property: | (reverse_cluster.b?)",
        "reverse_clusters.b=http://b.test:80 | reverse_clusters.b is not a property: | (reverse_cluster.b?)",
        "reverse_route=any -> a          | reverse_route is not a property: | <n>",
        "Reverse_Route.1=any -> a        | Reverse_Route.1 is not a property: | (reverse_route.1?)",
        "REVERSE-CLUSTERS.b=http://b.test:80 | REVERSE-CLUSTERS.b is not a property: | (reverse_cluster.b?)",
        "reverse_cluster.=http://a.test:80 | reverse_cluster.: a cluster's name is | \"\"",
        "reverse_cluster..a=http://a.test:80 | reverse_cluster..a: a cluster's name is | \".a\"",
        "reverse_cluster.a/b=http://a.test:80 | reverse_cluster.a/b: a cluster's name is | \"a/b\"",
    })
    void aKeyMeantAsARoutesOrAClustersIsRefusedWhateverTakesTheirPlace(String line, String problem, String hint)
            throws IOException {
        String file = config("reverse_cluster.a=http://a.test:80", "reverse_route.1=any -> a", line);
        for (String message : List.of(error(() -> flags("--config", file)),
                error(() -> flags("--config", file, "--mode", "regular")),
                error(() -> flags("--config", file, "--reverse-route", "any -> a")))) {
            assertTrue(message.startsWith(problem) && message.endsWith(hint), message);
        }
    }

    @Test
    void otherKeysThatStartAlikeAreLeftAlone() throws IOException {
        assertEquals("ReverseRoutes[any -> a]", flags("--config", config("reverse_cluster.a=http://a.test:80",
                "reverse_route.1=any -> a", "reverse_route_table=main", "reverse_cluster_size=3")).toString());
    }

    @Test
    void aClusterNoRouteNamesIsAWarningAndClustersWithoutRoutesAnError() throws IOException {
        flags("--reverse-cluster", "a=http://a.test:80", "--reverse-cluster", "b=http://b.test:80",
                "--reverse-route", "any -> a");
        assertEquals("Warning: --reverse-cluster: no route names the cluster b, so it gets no requests",
                printed().strip());
        assertEquals("--reverse-cluster: the cluster a needs a route to it (--reverse-route, reverse_route.<n>)",
                error(() -> flags("--reverse-cluster", "a=http://a.test:80")));

        List<String> logged = new CopyOnWriteArrayList<>();
        Logger logger = Logger.getLogger("org.microproxy.impl.RouteSettings");
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                logged.add(record.getLevel() + " " + record.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        logger.addHandler(handler);
        try {
            MicroProxy.bootstrapFromFile(Path.of(config("reverse_cluster.a=http://a.test:80",
                    "reverse_cluster.b=http://b.test:80", "reverse_route.1=any -> a")));
        } finally {
            logger.removeHandler(handler);
        }
        assertEquals(List.of("WARNING Warning: reverse_cluster.b: no route names the cluster b, so it gets no requests"),
                logged);
    }

    @Test
    void aFlagsMistakeIsNamed() {
        assertEquals("--reverse-route: the route \"any -> a\": no cluster is named \"a\" (there are none)",
                error(() -> flags("--reverse-route", "any -> a")));
        assertTrue(error(() -> flags("--reverse-cluster", "a=b")).startsWith("--reverse-cluster: the cluster \"a=b\": expected "));
        assertEquals("--reverse-cluster: the cluster A is given twice", error(() -> flags("--reverse-cluster",
                "a=http://a.test:80", "--reverse-cluster", "A=http://a.test:81")));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "reverse_cluster.b=a.test:80      | reverse_cluster.b: the cluster \"b=a.test:80\": expected <name>",
        "reverse_cluster.=http://a.test:80 | reverse_cluster.: a cluster's name is",
        "reverse_cluster.A=http://b.test:80 | reverse_cluster.a: the cluster a is given twice",
        "reverse_cluster.a=http://b.test:80 | reverse_cluster.a is given twice",
        "reverse_route.2=any -> b         | reverse_route.2: the route \"any -> b\": no cluster is named \"b\" (there are: a)",
        "reverse_route.1=any -> a         | reverse_route.1 is given twice",
        "reverse_route.01=any -> a        | reverse_route.1 has the same number as reverse_route.01",
        "reverse_route.x=any -> a         | reverse_route.x: a route's key ends in its number, such as reverse_route.1",
        "reverse_route.-1=any -> a        | reverse_route.-1: a route's key ends in its number",
        "reverse_route=any -> a           | reverse_route is not a property: a cluster is reverse_cluster.<name>",
        "reverse_routes=any -> a          | reverse_routes is not a property",
        "reverse_clusters=a               | reverse_clusters is not a property",
    })
    void aPropertysMistakeIsNamed(String line, String problem) throws IOException {
        String file = config("reverse_cluster.a=http://a.test:80", "reverse_route.1=any -> a", line);
        for (String message : List.of(error(() -> flags("--config", file)), error(() -> MicroProxy.bootstrapFromFile(Path.of(file))))) {
            assertTrue(message.contains(problem), message);
        }
    }

    static Stream<List<String>> conflicts() {
        return Stream.of(
                List.of("a single upstream (withReverseProxy, --reverse, --mode, mode: reverse:http://b.test", "--reverse", "http://b.test"),
                List.of("an agent (withAgent, --mode agent:<uri>)", "--mode", "agent:https://relay.test",
                        "--tunnel-backend", "nb", "--tunnel-token", "t", "--tunnel-to", "http://b.test"),
                List.of("SOCKS clients are served neither by a reverse proxy", "--mode", "socks5"),
                List.of("CONNECT-UDP", "--masque"),
                List.of("transparent QUIC", "--transparent", "--transparent-quic-port", "0"),
                List.of("the h2c cluster a (--reverse-cluster, reverse_cluster.<name>) ", "--no-http2-upstream"));
    }

    @ParameterizedTest
    @MethodSource("conflicts")
    void whatRoutesCannotBeCombinedWithIsRefusedByTheFlagsNames(List<String> conflict) {
        List<String> args = new ArrayList<>(conflict.subList(1, conflict.size()));
        args.addAll(List.of("--port", "0", "--reverse-cluster", "a=h2c://a.test:80", "--reverse-route", "any -> a"));
        String message = assertThrows(IllegalStateException.class,
                () -> closeables.add(Launcher.start(args.toArray(String[]::new), out())::abort)).getMessage();
        assertTrue(message.contains(conflict.getFirst()), message);
        if (!message.startsWith("the h2c cluster")) {
            assertTrue(message.contains("withReverseRoutes, --reverse-route, reverse_route.<n>"), message);
        }
    }

    @Test
    void theLauncherServesTheRoutesOfAFileAndOfFlags() throws Exception {
        HttpServer api = named("api");
        HttpServer odd = named("odd");
        HttpServer site = named("site");
        String file = config("port=0", "reverse_cluster.api=http://127.0.0.1:" + api.getAddress().getPort(),
                "reverse_cluster.odd=http://127.0.0.1:" + odd.getAddress().getPort(),
                // (The normalized path keeps the escape of a space, and of a comma none: it is no unreserved character.)
                "reverse_route.1=regex:\"/a%20b,c=[0-9]{1,2}( never)?\" -> odd",
                "reverse_route.2=host:www.example.test prefix:/api header:X-Env=\"a b\" -> api",
                "reverse_route.3=any -> site", "reverse_cluster.site=http://127.0.0.1:1");
        HttpProxyServer proxy = Launcher.start(new String[] {"--config", file, "--reverse-cluster",
                "site=http://127.0.0.1:" + site.getAddress().getPort()}, out());
        closeables.add(proxy::abort);
        assertEquals("odd", get(proxy, "/a%20b,c=12", "www.example.test"));
        assertEquals("api", get(proxy, "/api/1", "www.example.test", "X-Env: a b"));
        assertEquals("site", get(proxy, "/api/1", "www.example.test", "X-Env: a"), "the flag's cluster");
        assertEquals("site", get(proxy, "/a%20b,c=123", "www.example.test"));
        assertTrue(printed().contains("MicroProxy listening on "), printed());
    }

    @Test
    void hashingClustersAndRoutesWorkFromFlagsAndPropertiesAndRefuseNonHashingRoutes() throws Exception {
        HttpServer a = named("a");
        HttpServer b = named("b");
        String file = config("port=0",
                "reverse_cluster.ring=http://127.0.0.1:" + a.getAddress().getPort()
                        + ",127.0.0.1:" + b.getAddress().getPort()
                        + " balance:ring_hash minimum_ring_size:512 maximum_ring_size:4096",
                "reverse_cluster.mag=http://127.0.0.1:" + a.getAddress().getPort()
                        + ",127.0.0.1:" + b.getAddress().getPort()
                        + " balance:maglev maglev_table_size:1009",
                "reverse_route.1=prefix:/ring -> ring hash:header=X-User-Id",
                "reverse_route.2=prefix:/mag -> mag hash:query=tenant");
        HttpProxyServer proxy = Launcher.start(new String[] {"--config", file}, out());
        closeables.add(proxy::abort);
        String r1 = get(proxy, "/ring/1", "app.test", "X-User-Id: alice");
        assertEquals(r1, get(proxy, "/ring/2", "app.test", "X-User-Id: alice"));
        String m1 = get(proxy, "/mag/1?tenant=t1", "app.test");
        assertEquals(m1, get(proxy, "/mag/2?tenant=t1", "app.test"));

        // Refused via CLI flag when route has hash policy on non-hashing cluster.
        String err = assertThrows(IllegalArgumentException.class, () -> flags(
                "--reverse-cluster", "rr=http://127.0.0.1:8080",
                "--reverse-route", "any -> rr hash:header=X-User-Id")).getMessage();
        assertTrue(err.contains("ring_hash or maglev"), err);
    }

    private HttpServer named(String name) {
        HttpServer server = TestSupport.origin(TestSupport.fixed(200, name));
        closeables.add(() -> server.stop(0));
        return server;
    }

    private static String get(HttpProxyServer proxy, String target, String host, String... headers) throws Exception {
        String response = TestSupport.rawExchange(proxy.getListenAddress(), "GET " + target + " HTTP/1.1\r\nHost: " + host
                + "\r\nConnection: close\r\n" + String.join("", Stream.of(headers).map(h -> h + "\r\n").toList()) + "\r\n");
        return response.substring(response.indexOf("\r\n\r\n") + 4);
    }

    /** The guide's command line and properties file: each is read, and both say the same. */
    @Test
    void theGuidesExamplesAgree() throws IOException {
        String guide = Files.readString(DocsDriftTest.docsDir().resolve("guides/reverse-proxy.md"));
        String shell = fenced(guide, "```bash\njava -jar microproxy.jar --port 8080 \\\n    --reverse-cluster");
        List<String> args = new ArrayList<>();
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(--reverse-[a-z]+) '([^']*)'").matcher(shell);
        while (m.find()) args.addAll(List.of(m.group(1), m.group(2)));
        Properties props = new Properties();
        props.load(new java.io.StringReader(fenced(guide, "```properties\nreverse_cluster")));
        ReverseRoutes fromFlags = flags(args.toArray(String[]::new));
        ReverseRoutes fromProperties = BootstrapView.reverseRoutes(BootstrapView.fromProperties(props));
        assertEquals(fromProperties.toString(), fromFlags.toString());
        assertEquals(fromProperties.clusters(), fromFlags.clusters());
        assertEquals(4, fromFlags.routes().size());
    }

    private static String fenced(String guide, String start) {
        int from = guide.indexOf(start);
        assertTrue(from >= 0, start);
        return guide.substring(guide.indexOf('\n', from) + 1, guide.indexOf("\n```", from + start.length()));
    }

    @Test
    void thePropertiesReferenceHasBothKeys() throws IOException {
        assertTrue(DocsDriftTest.codeSpans(DocsDriftTest.docsDir().resolve("reference/properties.md"))
                .containsAll(List.of("reverse_cluster.<name>", "reverse_route.<n>")));
    }
}
