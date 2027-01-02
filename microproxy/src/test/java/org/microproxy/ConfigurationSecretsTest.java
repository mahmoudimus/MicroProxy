package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Properties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.microproxy.impl.BootstrapView;

/**
 * What the launcher prints when it refuses a setting: which one, why, and the host where there is one,
 * without what may be a password or a token. (Those here all hold {@code s3}.)
 */
class ConfigurationSecretsTest {

    private static String error(Executable parsing) {
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class, parsing);
        // (Nor in a cause, which a log may have.)
        for (Throwable t = refused.getCause(); t != null; t = t.getCause()) assertFalse(t.toString().contains("s3"), t.getClass().getName());
        String message = refused.getMessage();
        // (The launcher's usage follows an unknown option.)
        String first = message.lines().findFirst().orElse("");
        assertFalse(message.contains("s3"), first);
        return first;
    }

    private static String flags(String... args) {
        return error(() -> Launcher.parse(args, new PrintStream(OutputStream.nullOutputStream(), true, StandardCharsets.UTF_8)));
    }

    private static String property(String key, String value) {
        Properties p = new Properties();
        p.setProperty(key, value);
        return error(() -> BootstrapView.fromProperties(p));
    }

    private static final String BEHIND = ": the proxy's URL has an @ behind its host: in a login, / is %2F, ? is %3F and # is %23";

    private static final String NO_HOST = ": the proxy's URL has no host, or an invalid port";

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "http://al:s3cret@a.example:0x50     | NO_HOST",
        "al:s3cret@a.example:0x50            | NO_HOST",
        "http://al:s3cret@a.example:99999    | NO_HOST",
        "http://al:s3@cret@a.example:81      | NO_HOST",
        // Without its host, or its @.
        "http://al:s3cret                    | NO_HOST: http://al:***",
        "http://a.example:99999              | NO_HOST: http://a.example:99999",
        "http://al:s3 cret@a.example:81      | : the proxy's URL is invalid: Illegal character in authority",
        "http://al:s3cret@a.example/%zz      | : the proxy's URL is invalid: Malformed escape pair",
        "ftp://al:s3cret@a.example:81        | : unsupported proxy scheme",
        "ftp://a.example:81                  | : unsupported proxy scheme: ftp",
        // A login with a slash that is not encoded, of which a part would be the host.
        "http://al:123/s3cret@a.example      | BEHIND",
        "al:123/s3cret@a.example             | BEHIND",
        "al?bad s3cret@a.example             | BEHIND",
        "http://al?s3cret@a.example:81       | BEHIND",
        "http://al:123#s3cret@a.example:81   | BEHIND",
        "http://a.example:81/@s3             | BEHIND",
        "s3cret:x://y@a.example              | BEHIND"})
    void aChainedProxysUrl(String url, String problem) {
        String expected = problem.replace("NO_HOST", NO_HOST).replace("BEHIND", BEHIND);
        for (String flag : new String[] {"--upstream-proxy", "--upstream-https-proxy"}) {
            assertEquals(flag + expected, flags(flag, url));
        }
        for (String key : new String[] {"upstream_proxy", "upstream_https_proxy"}) assertEquals(key + expected, property(key, url));
        for (String variable : new String[] {"http_proxy", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"}) {
            assertEquals(variable + expected, error(() -> UpstreamProxyManager.fromEnvironment(Map.of(variable, url))));
        }
    }

    /** As the admin listener shows the command line: what may have a login is not shown at all. */
    @Test
    void aProxyOnTheCommandLine() {
        for (String flag : PROXY_FLAGS) {
            for (String plain : java.util.List.of("http://a.example:81", "a.example", "env")) {
                assertEquals(Map.of(flag, plain), shown(flag, plain));
            }
            // (Its @ is missing.)
            assertEquals(Map.of(flag, java.util.List.of("http://al:***", "b.example")), shown(flag, "http://al:s3cret", flag, "b.example"));
            assertEquals(Map.of(flag, "a.example:81,http://al:***,h2://b.example"), shown(flag, "a.example:81,http://al:s3cret,h2://b.example"));
            assertEquals(Map.of(flag, java.util.List.of("[redacted]", "b.example"), "--metrics", true),
                    shown(flag, "--al:s3cret@a.example", flag, "b.example", "--metrics"));
        }
    }

    private static final java.util.List<String> PROXY_FLAGS = java.util.List.of("--upstream-proxy", "--upstream-https-proxy", "--tunnel-via",
            "--chained-proxy-health-check-for");

    private static Map<String, Object> shown(String... args) {
        return BootstrapView.redactedCommandLine(TestBootstrap.bootstrap().withCommandLineOptions(java.util.List.of(args)));
    }

    /** Of a list, only the one that is wrong is shown, and nothing if any of them has a login. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "http://al:s3cret@a.example:81,ftp://al:s3@b.example       | : unsupported proxy scheme",
        "http://al:s3cret@a.example:81,http://al:s3cret@b.example:x | NO_HOST",
        "http://al:s3cret@a.example:81,ftp://s3.example             | : number 2 of the list is no proxy's URL",
        "http://al:s3cret@a.example:81,b.example:81                | : the proxy's URL has no host, or an invalid port (in a list, each proxy needs its scheme)",
        "http://a.example:81,b.example:81                          | NO_HOST: http://a.example:*** (in a list, each proxy needs its scheme)",
        "a.example,b.example                                       | NO_HOST: http://a.example,b.example (in a list, each proxy needs its scheme)",
        "http://al:s3cret@a.example:81 http://al:s3cret@b.example  | BEHIND",
        "http://a.example:81,,http://b.example                     | NO_HOST: http://a.example:*** (in a list, each proxy needs its scheme)"})
    void aListOfChainedProxies(String urls, String problem) {
        String expected = problem.replace("NO_HOST", NO_HOST).replace("BEHIND", BEHIND);
        for (String flag : new String[] {"--upstream-proxy", "--upstream-https-proxy"}) assertEquals(flag + expected, flags(flag, urls));
        for (String key : new String[] {"upstream_proxy", "upstream_https_proxy"}) assertEquals(key + expected, property(key, urls));
    }

    /** However a login is written, rightly or not, no part of it is in what a start says, or is shown later. */
    @Test
    void noSpellingOfALoginShowsIt() {
        PrintStream console = new PrintStream(OutputStream.nullOutputStream());
        java.util.Set<String> shown = new java.util.TreeSet<>();
        int taken = 0;
        for (String url : ProxyLogins.listed()) {
            for (String flag : PROXY_FLAGS) {
                look(url, shown(flag, url, "--metrics"), shown);
                java.util.List<String> args = new java.util.ArrayList<>(java.util.List.of(flag, url));
                if (flag.equals("--chained-proxy-health-check-for")) args.addAll(java.util.List.of("--chained-proxy-health-check", "target=t.test:1"));
                if (flag.equals("--tunnel-via")) args.addAll(java.util.List.of("--mode", "agent:https://r.example", "--tunnel-backend", "b"));
                try {
                    BootstrapView.of(Launcher.parse(args.toArray(String[]::new), console).bootstrap());
                } catch (IllegalArgumentException | java.io.IOException e) {
                    for (Throwable t = e; t != null; t = t.getCause()) look(url, t, shown);
                }
            }
            for (Executable parsing : java.util.List.<Executable>of(
                    () -> look(url, UpstreamProxyManager.proxy(url), shown),
                    () -> look(url, new UpstreamProxyManager(url, null, null), shown),
                    () -> look(url, UpstreamProxyManager.fromEnvironment(Map.of("https_proxy", url)), shown),
                    () -> {
                        Properties p = new Properties();
                        p.setProperty("upstream_proxy", url);
                        look(url, BootstrapView.of(BootstrapView.fromProperties(p)).chainProxyManager(), shown);
                    })) {
                try {
                    parsing.execute();
                    taken++;
                } catch (IllegalArgumentException e) {
                    for (Throwable t = e; t != null; t = t.getCause()) look(url, t, shown);
                } catch (Throwable t) {
                    throw new AssertionError(t);
                }
            }
        }
        assertEquals(java.util.Set.of(), shown);
        org.junit.jupiter.api.Assertions.assertTrue(taken > 100, "some of them are right: " + taken);
    }

    /** Keeps one spelling for each output that has a login. */
    private static void look(String url, Object output, java.util.Set<String> shown) {
        if (shown.size() < 20 && ProxyLogins.has(String.valueOf(output))) shown.add(url + " -> " + output.toString().lines().findFirst().orElse(""));
    }

    /** A variable that another takes the place of is not read. */
    @Test
    void anUnusedVariableIsNotJudged() {
        UpstreamProxyManager manager = UpstreamProxyManager.fromEnvironment(Map.of("http_proxy", "http://a.example",
                "https_proxy", "http://b.example", "all_proxy", "http://al:s3cret@c.example:0x50"));
        assertEquals("UpstreamProxyManager[http=http://a.example, https=http://b.example, fallbackToDirect=false]",
                manager.toString());
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "ftp://al:s3cret@a.example           | mirror target must be an http:// URL: ftp://***@a.example",
        "http://al:s3cret@a.example:0x50     | mirror target has no host, or an invalid port: http://***@a.example:***",
        "http://al:s3cret@a.example:81       | mirror target is a host and port only: http://***@a.example:81",
        "al:s3cret@a.example:81              | mirror target is a host and port only: http://***@a.example:81",
        "http://a.example/?token=s3cret      | mirror target is a host and port only: http://a.example/...",
        "s3cret@[::1]                        | mirror target needs a port, or a URL: ***@[::1]",
        "http://al:s3 cret@a.example         | the mirror target is invalid: Illegal character in authority at index 12: http://***@a.example",
        "'http://al:s3,cret-s3@a.example:81' | mirror percentage is not a number (expected <url>[,<percent>])",
        "'http://a.example/?token=a,s3cret'  | mirror percentage is not a number (expected <url>[,<percent>])"})
    void aMirrorsTarget(String target, String message) {
        assertEquals(message, flags("--mirror", target));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "ftp://al:s3cret@a.example           | : ext_authz service must be an http, https, grpc or grpcs URI with a host: ftp://***@a.example",
        "http://a.example/check?key=s3cret   | : ext_authz service URI may not have a query or fragment: http://a.example/...",
        "https://a.example/check?email=a@b&token=s3cret | : ext_authz service URI may not have a query or fragment: https://a.example/...",
        "https://a.example:81/check?email=a@b&token=s3cret | : ext_authz service URI may not have a query or fragment: https://***",
        "grpc://al:s3cret@a.example:81       | : a gRPC ext_authz service URI has a host and a port only: grpc://***@a.example:81",
        "http://al:s3 cret@a.example         | : the service's URI is invalid: Illegal character in authority at index 12: http://***@a.example"})
    void anAuthorizationService(String url, String problem) {
        String expected = "ext_authz=" + problem.substring(problem.lastIndexOf(' ') + 1) + problem;
        assertEquals("--ext-authz: " + expected, flags("--ext-authz", url));
        assertEquals(expected, property("ext_authz", url));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "reverse:https://al:s3cret@a.example:81   | invalid server specification: https://***@a.example:81 (expected [scheme://]host[:port], without user information, a path, a query or white space)",
        "reverse:https://s3cret@a.example:9999999999 | invalid server specification: https://***@a.example:9999999999 (expected [scheme://]host[:port], without user information, a path, a query or white space)",
        "reverse:tcp://s3cret@a.example           | invalid server specification: tcp://***@a.example (expected [scheme://]host[:port], without user information, a path, a query or white space)",
        "https://al:s3cret@a.example              | unsupported mode: https://***@a.example (expected regular, transparent, socks5, reverse:<scheme>://<host>[:<port>], relay or agent:<uri>[,<uri>...])"})
    void aModesServer(String mode, String message) {
        assertEquals(message, flags("--mode", mode));
        assertEquals(message, property("mode", mode));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "ftp://al:s3cret@r.example     | a relay is an https:// URI: ftp://***@r.example",
        "https://al:s3cret@r.example:x | the relay https://***@r.example:*** has no host, or an invalid port",
        "https://al:s3 cret@r.example  | the relay's URI is invalid: Illegal character in authority at index 13: https://***@r.example",
        "https://r.example?t=s3cret    | the relay https://r.example/... has a query or fragment",
        "https://al:s3cret@r.example   | a relay URI carries no user information; use the token"})
    void anAgentsRelay(String relay, String problem) {
        assertEquals("--mode agent:<uri>[,<uri>...]: " + problem, flags("--mode", "agent:" + relay, "--tunnel-backend", "b"));
    }

    @Test
    void anAgentsTarget() {
        assertEquals("--tunnel-to: invalid server specification: https://***@a.example:81"
                + " (expected [scheme://]host[:port], without user information, a path, a query or white space)", flags("--mode", "agent:https://r.example",
                "--tunnel-backend", "b", "--tunnel-to", "https://al:s3cret@a.example:81"));
        assertEquals("invalid server specification: https://a.example/..."
                + " (expected [scheme://]host[:port], without user information, a path, a query or white space)", flags("--reverse", "https://a.example/?token=s3cret"));
    }

    /** Named by the cluster and what is wrong where, without its text. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "a=http://al:s3cret@a.example:81               | a: endpoint 1: an endpoint is <host>:<port>, without user information",
        "a=http://al:s3cret                            | a: endpoint 1: invalid port",
        "a=http://a.example:81,al:s3cret               | a: endpoint 2: invalid port",
        "a=http://al:s3,cret@a.example:81              | a: endpoint 1: invalid port",
        "a=http://al:s3 cret@a.example:81 balance:random | a: endpoint 1: invalid port",
        "a=http://a.example:81 s3cret                  | a: option 1: not an option (expected balance:<policy>, discovery:<discovery>, dns_refresh_ms:<ms>, dns_family:<family>, connect_timeout_ms:<ms>, health_check:<check>, healthy_panic_threshold:<percent>, minimum_ring_size:<n>, maximum_ring_size:<n> or maglev_table_size:<n>; commas separate endpoints)",
        "a=http://a.example:81 balance:random discovery:s3 | a: option 2: unknown discovery (expected static or strict_dns)",
        "a=http://a.example:81 health_check:type=http,path=x?token=s3cret | a: option 1: a health check's path starts with / and is at most 2048 visible ASCII characters, with no ',' (%2C instead)",
        "a=http://a.example:81 health_check:type=http,path=/x?token=1,s3cret | a: option 1: a health check's setting is key=value",
        "a=http://a.example:81 health_check:type=http,path=/x?token=1,s3=2,s3=2 | a: option 1: a health check's setting is given twice",
        "a=http://a.example:81 health_check:type=http,path=/x?token=1,s3=2 | a: option 1: not a health check's setting (expected path, host, expected_statuses, interval_ms, timeout_ms, unhealthy_threshold, healthy_threshold, send, receive, uneject, sni, service_name or authority)",
        "a=http://a.example:81 health_check:type=http,path=/x,sni=s3/cret | a: option 1: Contains non-LDH ASCII characters",
        "a=al:s3cret http://a.example:81               | a: expected <name>=<scheme>://<host>:<port>"})
    void aCluster(String cluster, String problem) {
        String[] messages = {flags("--reverse-cluster", cluster), property("reverse_cluster.a", cluster.substring(2))};
        String[] settings = {"--reverse-cluster", "reverse_cluster.a"};
        for (int i = 0; i < 2; i++) {
            String expected = settings[i] + ": the cluster " + problem;
            // (That one goes on.)
            boolean whole = !problem.endsWith("<port>");
            assertEquals(expected, whole ? messages[i] : messages[i].substring(0, expected.length()));
        }
    }

    @Test
    void aClusterWithoutAName() {
        for (String cluster : new String[] {"al:s3cret@a.example:81", "http://al:s3=cret@a.example:81", "http://al:s3cret"}) {
            assertEquals("--reverse-cluster: the cluster: expected <name>=<scheme>://", flags("--reverse-cluster", cluster)
                    .replaceFirst("(?<=<scheme>://).*", ""));
        }
        assertEquals("--reverse-cluster: the cluster: a cluster's name is 1 to 128 letters, digits, '.', '_' and '-', not"
                + " starting with a dot", flags("--reverse-cluster", "al:s3cret=http://a.example:81"));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "--modify-headers | Authorization: Bearer s3cret       | invalid modify_headers spec: expected 2 or 3 parts separated by 'A', got 1",
        "--modify-headers | //s3cret                           | modify_headers spec without a header name",
        "--modify-headers | /X-Key/s3cret\\x4                   | invalid \\x escape at index 6 of the replacement",
        "--modify-headers | /X-Key/s3cret\\xzz                  | invalid \\x escape at index 6 of the replacement",
        "--modify-body    | /s3cret                            | invalid modify_body spec: expected 2 or 3 parts separated by '/', got 1",
        "--modify-body    | /s3cret(/x                         | invalid regular expression in modify_body spec: Unclosed group near index 7",
        "--map-remote     | ;https://a.example/?token=s3cret   | invalid map_remote spec: expected 2 or 3 parts separated by ';', got 1",
        "--map-remote     | ;token=(s3cret;x                   | invalid regular expression in map_remote spec: Unclosed group near index 13",
        "--map-local      | ;s3cret                            | invalid map_local spec: expected 2 or 3 parts separated by ';', got 1",
        "--map-remote     | ;http://al:s3cret@a.example        | invalid map_remote spec: expected 2 or 3 parts separated by ';', got 1"})
    void aRulesValue(String flag, String spec, String message) {
        assertEquals(message, flags(flag, spec));
        // (Nor in a cause, which a caller may log.)
        Throwable cause = assertThrows(IllegalArgumentException.class, () -> Launcher.parse(new String[] {flag, spec},
                new PrintStream(OutputStream.nullOutputStream()))).getCause();
        assertFalse(String.valueOf(cause).contains("s3"), String.valueOf(cause));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "al:s3cret@9.9.9.9              | DNS resolver must be an IP address or https URL: ***@9.9.9.9",
        "9.9.9.9:s3cret                 | DNS resolver must be an IP address or https URL: 9.9.9.9:***",
        "http://al:s3cret@dns.example   | DNS resolver must be an IP address or https URL: http://***@dns.example",
        "https://al:s3 cret@dns.example | the DNS resolver's URL is invalid: Illegal character in authority at index 13: https://***@dns.example"})
    void aDnsResolver(String spec, String message) {
        assertEquals(message, flags("--dnssec-resolver", spec));
    }

    /** What was read before is read as before. */
    @Test
    void theLastProxyCountsAndAResolversPortIsANumber() throws Exception {
        PrintStream console = new PrintStream(OutputStream.nullOutputStream());
        for (String flag : new String[] {"--upstream-proxy", "--upstream-https-proxy"}) {
            Launcher.parse(new String[] {flag, "http://al:s3cret@a.example:x", flag, "http://a.example:81"}, console);
            assertNull(Launcher.parse(new String[] {flag, "http://al:s3cret@a.example:x", "--help"}, console));
        }
        for (String port : new String[] {"000053", "+53", "53"}) {
            Launcher.parse(new String[] {"--dnssec-resolver", "9.9.9.9:" + port}, console);
        }
    }

    /** A value in the wrong place: after an equals sign, or as an argument of its own. */
    @Test
    void anUnknownOption() {
        assertEquals("unknown option: --mitm-ca-password=...", flags("--mitm-ca-password=s3cret"));
        assertEquals("argument 3 is not an option (a value with spaces goes in quotes)", flags("--admin-token", "a", "s3cret", "--metrics"));
        assertEquals("unknown option: --bogus", flags("--bogus"));
        for (String value : new String[] {"-pS3cret-s3", "-s3cret", "--S3cret-s3", "--s_s3cret", "--=s3cret", "s3=cret"}) {
            assertEquals("argument 2 is not an option (a value with spaces goes in quotes)", flags("--metrics", value));
        }
    }
}
