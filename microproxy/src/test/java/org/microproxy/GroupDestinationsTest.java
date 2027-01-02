package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.http.HttpRequest;
import org.microproxy.impl.GroupRulesProbe;
import org.microproxy.impl.ReloadProbe;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/** What the clients of a group reach that log in, and what they learn of the rest. */
class GroupDestinationsTest extends GroupLoginSetup {

    /** How a client asks for a server. */
    enum Form { PLAIN, TLS, CONNECT, WEBSOCKET }

    /** The names that were looked up. */
    private final List<String> lookedUp = new CopyOnWriteArrayList<>();
    /** The servers and addresses that somebody asked the groups about. */
    private final List<String> askedFor = new CopyOnWriteArrayList<>();
    private final List<FlowRecord> records = new CopyOnWriteArrayList<>();
    private volatile Runnable sending = () -> { };
    private volatile Runnable question = () -> { };
    private Asked groups;

    /** A server that answers each request with its name, and keeps what it was sent and by which connection. */
    private final class Listening {
        final String name;
        final ServerSocket at;
        final List<Socket> connections = new CopyOnWriteArrayList<>();
        final List<String> heads = new CopyOnWriteArrayList<>();

        Listening(String name, String address, int port) throws IOException {
            this.name = name;
            at = new ServerSocket();
            at.setReuseAddress(true);
            at.bind(new InetSocketAddress(address, port), 600);
            closing.add(at);
            Thread.ofVirtual().start(() -> {
                try {
                    while (true) {
                        Socket s = at.accept();
                        connections.add(s);
                        closing.add(s);
                        Thread.ofVirtual().start(() -> serve(s));
                    }
                } catch (IOException over) {
                    // closed
                }
            });
        }

        private void serve(Socket s) {
            try {
                while (true) {
                    String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                    if (!head.endsWith("\r\n\r\n")) throw new IOException("the end");
                    heads.add(head);
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: " + name.length() + "\r\n\r\n" + name);
                }
            } catch (IOException | RuntimeException | AssertionError over) {
                try {
                    s.close();
                } catch (IOException e) {
                    // it is
                }
            }
        }

        int port() {
            return at.getLocalPort();
        }
    }

    /** Servers on one port, which the proxy has at no address: it connects to its own port nowhere on this host. */
    private List<Listening> listening(String... nameAndAddress) throws Exception {
        return TestSupport.onFreePorts(() -> {
            List<Listening> all = new ArrayList<>();
            for (String each : nameAndAddress) {
                String[] its = each.split(" ");
                all.add(all.isEmpty() ? TestSupport.atLocalAddress(InetAddress.getByName(its[1]), closing::add, a -> new Listening(its[0], its[1], a.getPort()))
                        : new Listening(its[0], its[1], all.getFirst().port()));
            }
            return all;
        });
    }

    private static DestinationPolicy.Builder policy() {
        return DestinationPolicy.builder().allow("127.0.0.0/8").connectAnyPort(true);
    }

    private void dns(String name, String address) throws UnknownHostException {
        dns.put(name, List.of(new InetSocketAddress(InetAddress.getByName(address), 0)));
    }

    private void serveOutbound(Groups now, UnaryOperator<HttpProxyServerBootstrap> more) throws Exception {
        groups = new Asked(now) {
            @Override
            public Optional<GroupSettings> current(Group group) {
                question.run();
                return super.current(group);
            }

            @Override
            public Optional<Login> byLogin(String user, String password) {
                question.run();
                return super.byLogin(user, password);
            }

            @Override
            public Optional<Group> ownerOf(String host, int port) {
                question.run();
                askedFor.add(host);
                return super.ownerOf(host, port);
            }
        };
        HostResolver looks = resolver();
        GroupRulesProbe.anySettings();
        proxy = more.apply(MicroProxy.bootstrap().withPort(0).withSslContextSource(certificates()).withGroups(groups, GroupDirection.OUTBOUND)
                .withHttp3(true).withDestinationPolicy(policy().build()).withServerResolver(new HostResolver() {
                    @Override
                    public InetSocketAddress resolve(String host, int port) throws UnknownHostException {
                        lookedUp.add(host);
                        return looks.resolve(host, port);
                    }

                    @Override
                    public List<InetSocketAddress> resolveAll(String host, int port) throws UnknownHostException {
                        lookedUp.add(host);
                        return looks.resolveAll(host, port);
                    }
                }).plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void flowEnded(FlowRecord record) {
                        records.add(record);
                    }
                })).start();
        closing.add(proxy::abort);
    }

    private static UnaryOperator<HttpProxyServerBootstrap> sending(java.util.function.Supplier<Runnable> sending) {
        return b -> b.withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                return new HttpFiltersAdapter(request, flow) {
                    @Override
                    public void proxyToServerRequestSending() {
                        sending.get().run();
                    }
                };
            }
        });
    }

    private static final List<String> ANY_PORT = List.of("1-65535");

    private static GroupSettings.Builder red(String... destinations) {
        return GroupSettings.builder(RED).destinations(List.of(destinations), ANY_PORT);
    }

    private static Groups with(GroupSettings.Builder red, GroupSettings.Builder blue) {
        return Groups.of(List.of(red.build(), blue.build()), Map.of(RED, logins("pw-a").get(RED), BLUE, logins("pw-a").get(BLUE)));
    }

    // ---------------------------------------------------------------------------------------
    // Clients
    // ---------------------------------------------------------------------------------------

    /** What a client was told: nothing of the bytes that only the time, or a stream, makes others. */
    private record Told(int status, List<String> fields, String body) {}

    private static Told told(int status, java.util.stream.Stream<String> fields, byte[] body) {
        return new Told(status, fields.map(f -> f.toLowerCase(Locale.ROOT)).filter(f -> !f.startsWith("date")).toList(), new String(body, StandardCharsets.UTF_8));
    }

    private static Told read(InputStream in) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        while (!head.toString(StandardCharsets.ISO_8859_1).endsWith("\r\n\r\n")) {
            int b = in.read();
            if (b < 0) return new Told(0, List.of(), "");
            head.write(b);
        }
        List<String> lines = List.of(head.toString(StandardCharsets.ISO_8859_1).split("\r\n"));
        int length = lines.stream().map(l -> l.toLowerCase(Locale.ROOT)).filter(l -> l.startsWith("content-length: ")).mapToInt(l -> Integer.parseInt(l.substring(16))).sum();
        return told(Integer.parseInt(lines.getFirst().split(" ")[1]), lines.stream().skip(1), in.readNBytes(length));
    }

    /** One request on a connection of its own; a tunnel has a request of its own in it. */
    private Told ask(Http http, Form form, String server, String login) throws Exception {
        return switch (http) {
            case H1 -> {
                try (SSLSocket s = connect("red.test")) {
                    yield ask(s, form, server, login);
                }
            }
            case H2 -> {
                try (H2TestClient c = H2TestClient.over(connect("red.test", "h2"), "app.test").handshake()) {
                    yield ask(c, 1, form, server, login);
                }
            }
            case H3 -> {
                try (H3TestClient c = H3TestClient.connect(at(), "red.test", CA.getCertificate())) {
                    yield ask(c, form, server, login);
                }
            }
        };
    }

    private static String inside(String server) {
        return "GET / HTTP/1.1\r\nHost: " + server + "\r\n\r\n";
    }

    private static Told ask(SSLSocket s, Form form, String server, String login) throws IOException {
        String more = "\r\nHost: " + server + "\r\nProxy-Authorization: " + login + "\r\n";
        TestSupport.write(s.getOutputStream(), switch (form) {
            case PLAIN -> "GET http://" + server + "/ HTTP/1.1" + more + "\r\n";
            case TLS -> "GET https://" + server + "/ HTTP/1.1" + more + "\r\n";
            case CONNECT -> "CONNECT " + server + " HTTP/1.1" + more + "\r\n";
            case WEBSOCKET -> "GET http://" + server + "/ HTTP/1.1" + more + "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                    + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        });
        Told told = read(s.getInputStream());
        if (form != Form.CONNECT || told.status() != 200) return told;
        TestSupport.write(s.getOutputStream(), inside(server));
        return read(s.getInputStream());
    }

    /** The head of a request, each field as a name and a value. */
    private static List<String[]> head(Form form, String server, String login) {
        List<String[]> head = new ArrayList<>();
        boolean tunnel = form == Form.CONNECT || form == Form.WEBSOCKET;
        head.add(new String[] {":method", tunnel ? "CONNECT" : "GET"});
        if (form == Form.WEBSOCKET) head.add(new String[] {":protocol", "websocket"});
        if (form != Form.CONNECT) {
            head.add(new String[] {":scheme", form == Form.TLS ? "https" : "http"});
            head.add(new String[] {":path", "/"});
        }
        head.add(new String[] {":authority", server});
        if (form == Form.WEBSOCKET) head.add(new String[] {"sec-websocket-version", "13"});
        head.add(new String[] {"proxy-authorization", login});
        return head;
    }

    private static Told ask(H2TestClient c, int id, Form form, String server, String login) throws IOException {
        c.headers(id, head(form, server, login).stream().map(f -> new io.github.mahmoudimus.http2.HeaderField(f[0], f[1])).toList(),
                form == Form.PLAIN || form == Form.TLS);
        if (form == Form.CONNECT) {
            c.data(id, inside(server).getBytes(StandardCharsets.UTF_8), true);
        }
        H2TestClient.Response r = c.response(id);
        Told told = told(r.status(), r.headers().stream().filter(f -> !f.name().equals(":status")).map(f -> f.name() + ": " + f.value()), r.body());
        return form == Form.CONNECT && told.status() == 200 ? read(new java.io.ByteArrayInputStream(r.body())) : told;
    }

    private static Told ask(H3TestClient c, Form form, String server, String login) throws IOException {
        List<io.github.mahmoudimus.http3.HeaderField> head = head(form, server, login).stream()
                .map(f -> new io.github.mahmoudimus.http3.HeaderField(f[0], f[1])).toList();
        if (form == Form.PLAIN || form == Form.TLS) {
            H3TestClient.Response r = c.readResponse(c.send(head, true));
            return told(r.status(), r.fields().stream().map(f -> f.name() + ": " + f.value()), r.body());
        }
        H3TestClient.Tunnel t = c.open(head);
        if (t.status != 200) return told(t.status, t.fields.stream().filter(f -> !f.name().equals(":status")).map(f -> f.name() + ": " + f.value()), t.in().readAllBytes());
        t.out().write(inside(server).getBytes(StandardCharsets.UTF_8));
        t.out().flush();
        Told told = read(t.in());
        t.end();
        return told;
    }

    // ---------------------------------------------------------------------------------------
    // Where to
    // ---------------------------------------------------------------------------------------

    static List<org.junit.jupiter.params.provider.Arguments> all() {
        List<org.junit.jupiter.params.provider.Arguments> all = new ArrayList<>();
        for (Http h : Http.values()) for (Form f : Form.values()) all.add(org.junit.jupiter.params.provider.Arguments.of(h, f));
        return all;
    }

    /**
     * Each way to ask for a server, and each server: only what is listed is reached, and what another group has, or what the policy does
     * not allow, is as a name that does not resolve.
     */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.MethodSource("all")
    void onlyWhatIsListedIsReached(Http http, Form form) throws Exception {
        List<Listening> all = listening("own 127.0.0.2", "blues 127.0.0.3", "mine 127.0.0.5");
        Listening own = all.getFirst();
        int port = own.port();
        Listening blues = all.get(1);
        Listening mine = all.get(2);
        dns("app.test", "127.0.0.2");
        dns("other.test", "127.0.0.2");
        dns("blue-app.wild.test", "127.0.0.3");
        dns("moves.wild.test", "127.0.0.3");
        dns("mapped.wild.test", "::ffff:127.0.0.3");
        dns("embedded.wild.test", "64:ff9b::7f00:3");
        dns("inside.wild.test", "10.1.2.3");
        dns("metadata.wild.test", "169.254.169.254");
        dns("any.wild.test", "0.0.0.0");
        dns("mine.test", "127.0.0.5");
        serveOutbound(with(red("app.test", "*.wild.test").servers("mine.test:" + port + " 127.0.0.5/32"),
                GroupSettings.builder(BLUE).servers("blue-app.wild.test:" + port + " 127.0.0.3/32").destinations(List.of("other.test"), ANY_PORT)), b -> b);
        dns("self.wild.test", "127.0.0.1");

        if (form == Form.PLAIN || form == Form.CONNECT) {
            Told served = ask(http, form, "app.test:" + port, ANN);
            assertEquals(List.of(200, "own"), List.of(served.status(), served.body()));
            assertEquals("own", ask(http, form, "APP.test.:" + port, ANN).body());
        }
        // (Not told apart from each other, nor looked up.)
        lookedUp.clear();
        askedFor.clear();
        Told unlisted = ask(http, form, "unknown.test:" + port, ANN);
        assertEquals(403, unlisted.status());
        int before = own.connections.size();
        for (String server : List.of("other.test", "mine.test", "wild.test", "127.0.0.2", "127.0.0.3", "127.0.0.5", "[::1]", "[::ffff:127.0.0.3]", "169.254.169.254")) {
            assertEquals(unlisted, ask(http, form, server + ":" + port, ANN), server);
        }
        assertEquals(List.of(), lookedUp);
        assertEquals(List.of(), askedFor);
        // (Listed, and as one that nobody knows.)
        Told unknown = ask(http, form, "nobody.wild.test:" + port, ANN);
        assertEquals(502, unknown.status());
        // (A record may come after its answer: each of those until here is there before they are cleared.)
        int asked = form == Form.PLAIN || form == Form.CONNECT ? 13 : 11;
        TestSupport.eventually("the records until here", () -> records.size() == asked);
        records.clear();
        lookedUp.clear();
        for (String server : List.of("blue-app.wild.test", "BLUE-app.wild.test.")) assertEquals(unknown, ask(http, form, server + ":" + port, ANN), server);
        assertEquals(List.of(), lookedUp);
        for (String server : List.of("moves.wild.test", "mapped.wild.test", "embedded.wild.test", "inside.wild.test", "metadata.wild.test", "any.wild.test")) {
            assertEquals(unknown, ask(http, form, server + ":" + port, ANN), server);
        }
        assertEquals(unknown, ask(http, form, "self.wild.test:" + at().getPort(), ANN), "the proxy itself");
        assertEquals(List.of(0, 0, before), List.of(blues.connections.size(), mine.connections.size(), own.connections.size()));
        // (Nor by the record of it.)
        TestSupport.eventually("the records", () -> records.size() == 9);
        assertEquals(1, records.stream().map(r -> r.responseCodeDetails() + " " + r.responseFlags() + " " + r.failure().map(f -> f.getClass()) + " "
                + r.upstreamAddress()).distinct().count(), () -> records.stream().map(r -> r.responseCodeDetails() + " " + r.failure()).toList().toString());
    }

    /** By its address, too, however that is written, and whatever a list has. */
    @ParameterizedTest
    @EnumSource
    void aListOfAddressesDoesNotOpenAnothersServer(Http http) throws Exception {
        List<Listening> all = listening("own 127.0.0.2", "blues 127.0.0.3", "named 127.0.0.4");
        Listening own = all.getFirst();
        int port = own.port();
        Listening blues = all.get(1);
        Listening named = all.get(2);
        dns("somewhere.test", "127.0.0.2");
        dns("hidden.test", "127.0.0.3");
        dns("named.test", "127.0.0.4");
        dns("outside.test", "8.8.8.8");
        serveOutbound(with(red("127.0.0.0/8"), GroupSettings.builder(BLUE).servers("127.0.0.3:" + port, "named.test:" + port + " 127.0.0.7/32")),
                b -> b.withDestinationPolicy(policy().connectIpLiterals(true).build()));
        // (First: the log has room for only so many lines a second.)
        try (PolicyLines lines = new PolicyLines(false)) {
            ask(http, Form.PLAIN, "outside.test:" + port, ANN);
            TestSupport.eventually("why", () -> lines.with("kind=destination", "reason=not_listed", "group=red").size() == 1);
        }
        for (Form form : List.of(Form.PLAIN, Form.CONNECT)) {
            assertEquals("own", ask(http, form, "127.0.0.2:" + port, ANN).body());
            assertEquals("own", ask(http, form, "somewhere.test:" + port, ANN).body());
            assertEquals("own", ask(http, form, "[::ffff:127.0.0.2]:" + port, ANN).body());
            for (String server : List.of("127.0.0.3", "[::ffff:127.0.0.3]", "[64:ff9b::7f00:3]")) {
                assertEquals(403, ask(http, form, server + ":" + port, ANN).status(), server);
            }
            Told unknown = ask(http, form, "nobody.test:" + port, ANN);
            assertEquals(502, unknown.status());
            for (String server : List.of("hidden.test", "named.test", "outside.test")) assertEquals(unknown, ask(http, form, server + ":" + port, ANN), server);
            // (Nobody is asked about what is not listed, which its address says here.)
            assertTrue(askedFor.contains("named.test"), askedFor.toString());
            assertFalse(askedFor.contains("outside.test") || askedFor.contains("nobody.test"), askedFor.toString());
        }
        assertEquals(List.of(0, 0), List.of(blues.connections.size(), named.connections.size()));
    }

    /** Ports and addresses that only a {@code CONNECT} may not have, and a group without a list. */
    @ParameterizedTest
    @EnumSource
    void aConnectHasRulesOfItsOwn(Http http) throws Exception {
        Listening own = listening("own 127.0.0.2").getFirst();
        dns("app.test", "127.0.0.2");
        serveOutbound(with(red("app.test", "127.0.0.2"), GroupSettings.builder(BLUE)), b -> b.withDestinationPolicy(
                DestinationPolicy.builder().allow("127.0.0.0/8").connectPorts("443").build()));
        String at = "app.test:" + own.port();
        assertEquals("own", ask(http, Form.PLAIN, at, ANN).body());
        // (A WebSocket is none, though HTTP/2 and 3 ask for it by one.)
        ask(http, Form.WEBSOCKET, at, ANN);
        assertEquals(2, own.heads.size());
        int before = own.connections.size();
        try (PolicyLines lines = new PolicyLines(false)) {
            assertEquals(403, ask(http, Form.CONNECT, at, ANN).status());
            TestSupport.eventually("why", () -> lines.with("kind=destination", "reason=connect_port", "group=red").size() == 1);
            assertEquals(403, ask(http, Form.PLAIN, at, BOB).status());
            TestSupport.eventually("why", () -> lines.with("kind=destination", "reason=not_listed", "group=blue").size() == 1);
        }
        assertEquals(before, own.connections.size());
    }

    /** An address in a {@code CONNECT} is refused unless the operator allows that, though the group lists it. */
    @Test
    void anAddressInAConnectIsTheOperatorsToAllow() throws Exception {
        serveOutbound(with(red("8.8.8.8"), GroupSettings.builder(BLUE)), b -> b.withDestinationPolicy(DestinationPolicy.builder().connectAnyPort(true).build()));
        try (PolicyLines lines = new PolicyLines(false)) {
            assertEquals(403, ask(Http.H1, Form.CONNECT, "8.8.8.8:443", ANN).status());
            TestSupport.eventually("why", () -> lines.with("kind=destination", "reason=connect_ip_literal").size() == 1);
        }
    }

    /** Without an answer about whose a server is, it is refused, and not as another group's. */
    @ParameterizedTest
    @EnumSource
    void noAnswerIsARefusal(Http http) throws Exception {
        Listening own = listening("own 127.0.0.2").getFirst();
        dns("app.test", "127.0.0.2");
        serveOutbound(with(red("app.test"), GroupSettings.builder(BLUE)), b -> b);
        groups.to = (address, port) -> {
            throw new IllegalStateException("not now");
        };
        assertEquals(503, ask(http, Form.PLAIN, "app.test:" + own.port(), ANN).status());
        assertEquals(503, ask(http, Form.CONNECT, "app.test:" + own.port(), ANN).status());
        assertEquals(403, ask(http, Form.PLAIN, "other.test:" + own.port(), ANN).status(), "nobody is asked about that");
        assertEquals(0, own.connections.size());
    }

    /** No server gets the login, nor a line of the log who it was. */
    @ParameterizedTest
    @EnumSource
    void noServerSeesTheLogin(Http http) throws Exception {
        Listening own = listening("own 127.0.0.2").getFirst();
        dns("app.test", "127.0.0.2");
        serveOutbound(with(red("app.test"), GroupSettings.builder(BLUE)), b -> b);
        for (Form form : List.of(Form.PLAIN, Form.CONNECT)) assertEquals("own", ask(http, form, "app.test:" + own.port(), ANN).body());
        ask(http, Form.WEBSOCKET, "app.test:" + own.port(), ANN);
        TestSupport.eventually("all three", () -> own.heads.size() >= 3);
        for (String head : own.heads) {
            // (The key of a WebSocket is random, and may have any letters.)
            String h = head.toLowerCase(Locale.ROOT).replaceFirst("sec-websocket-key: [^\r]*", "");
            assertFalse(h.contains("proxy-auth") || h.contains(ANN.substring(6).toLowerCase(Locale.ROOT)) || h.contains("red") || h.contains("ann"), head);
        }
    }

    /** A listed name leads to another group's server, which has a certificate for its own name: it gets no request. */
    @ParameterizedTest
    @EnumSource
    void aServerHasToHaveTheNameThatWasAskedFor(Http http) throws Exception {
        H2TestOrigin own = http2();
        AtomicInteger blues = new AtomicInteger();
        H2TestOrigin blue = new H2TestOrigin(SERVERS.serverContext("blue.test"), s -> {
            blues.incrementAndGet();
            s.respond(200, true);
        });
        closing.add(blue);
        dns("app.test", "127.0.0.1");
        serveOutbound(with(red("app.test"), GroupSettings.builder(BLUE)), b -> b.withHttp2Upstream(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, SERVERS.clientContext())));
        assertEquals(200, ask(http, Form.TLS, "app.test:" + own.port(), ANN).status());
        assertEquals(502, ask(http, Form.TLS, "app.test:" + blue.port(), ANN).status());
        assertEquals(List.of(1, 0), List.of(blue.accepts.get(), blues.get()));
    }

    /** A request has a {@code Host} that is another group's: the server that the URL names gets that name, or nothing. */
    @ParameterizedTest
    @EnumSource
    void aServerIsToldTheNameThatWasAskedFor(Http http) throws Exception {
        Listening own = listening("own 127.0.0.2").getFirst();
        dns("app.test", "127.0.0.2");
        serveOutbound(with(red("app.test"), GroupSettings.builder(BLUE).servers("blue.test:" + own.port())), b -> b);
        String server = server(own);
        String blue = "blue.test:" + own.port();
        for (List<String> hosts : List.of(List.of(blue), List.of(server, blue), List.of(blue, server))) {
            int status;
            if (http == Http.H1) {
                SSLSocket s = connect("red.test");
                TestSupport.write(s.getOutputStream(), "GET http://" + server + "/ HTTP/1.1\r\nHost: " + String.join("\r\nHost: ", hosts)
                        + "\r\nProxy-Authorization: " + ANN + "\r\n\r\n");
                status = read(s.getInputStream()).status();
            } else {
                List<String[]> head = head(Form.PLAIN, server, ANN);
                for (String host : hosts) head.add(new String[] {"host", host});
                status = status(http, head);
            }
            // (Over HTTP/1.1 the URL's name replaces a single one. All else is a malformed request.)
            if (http == Http.H1 && hosts.size() == 1) assertEquals(200, status);
            else assertNotEquals(200, status, hosts.toString());
        }
        // (The other way round it is the URL that counts.)
        if (http == Http.H1) {
            SSLSocket s = connect("red.test");
            TestSupport.write(s.getOutputStream(), "GET http://" + blue + "/ HTTP/1.1\r\nHost: " + server + "\r\nProxy-Authorization: " + ANN + "\r\n\r\n");
            assertEquals(403, read(s.getInputStream()).status());
        }
        assertEquals(http == Http.H1 ? 1 : 0, own.heads.size());
        for (String h : own.heads) {
            assertTrue(h.toLowerCase(Locale.ROOT).contains("\r\nhost: " + server + "\r\n"), h);
            assertFalse(h.contains("blue.test"), h);
        }
    }

    /** The status of the answer to {@code head}; 0 if it is given back. */
    private int status(Http http, List<String[]> head) throws Exception {
        if (http == Http.H2) {
            try (H2TestClient c = H2TestClient.over(connect("red.test", "h2"), "app.test").handshake()) {
                c.headers(1, head.stream().map(f -> new io.github.mahmoudimus.http2.HeaderField(f[0], f[1])).toList(), true);
                return c.response(1).status();
            }
        }
        try (H3TestClient c = H3TestClient.connect(at(), "red.test", CA.getCertificate())) {
            return c.readResponse(c.send(head.stream().map(f -> new io.github.mahmoudimus.http3.HeaderField(f[0], f[1])).toList(), true)).status();
        } catch (java.net.SocketTimeoutException e) {
            throw e;
        } catch (IOException givenBack) {
            return 0;
        }
    }

    // ---------------------------------------------------------------------------------------
    // What changes meanwhile
    // ---------------------------------------------------------------------------------------

    enum Change { SEALED, MOVED, NO_LONGER_LISTED, PASSWORD, CONNECT_PORT }

    private Groups changed(Change what, int port) {
        return switch (what) {
            case SEALED -> with(red("app.test").state(GroupSettings.State.SEALED), GroupSettings.builder(BLUE));
            case MOVED -> with(red("app.test"), GroupSettings.builder(BLUE).servers("blue.test:" + port + " 127.0.0.2/32"));
            case NO_LONGER_LISTED -> with(red("other.test"), GroupSettings.builder(BLUE));
            case PASSWORD -> Groups.of(List.of(red("app.test").build(), GroupSettings.builder(BLUE).build()), Map.of(RED, logins("new").get(RED)));
            case CONNECT_PORT -> groups.now;
        };
    }

    /** A tunnel that is open ends with what allowed it: as the groups say, and by a reload. */
    @ParameterizedTest
    @CsvSource({"H1, SEALED, false", "H2, SEALED, false", "H3, SEALED, false", "H1, MOVED, false", "H2, MOVED, false", "H3, MOVED, false",
            "H1, NO_LONGER_LISTED, false", "H2, NO_LONGER_LISTED, false", "H3, NO_LONGER_LISTED, false", "H1, PASSWORD, false", "H2, PASSWORD, false",
            "H1, SEALED, true", "H2, MOVED, true", "H3, NO_LONGER_LISTED, true", "H1, PASSWORD, true", "H1, CONNECT_PORT, true", "H3, CONNECT_PORT, true"})
    void aTunnelEndsWithItsRight(Http http, Change what, boolean reload) throws Exception {
        GroupRulesProbe.watch(reload ? Duration.ofDays(1) : Duration.ofMillis(50), Duration.ofDays(2));
        List<Listening> all = listening("own 127.0.0.2", "next 127.0.0.3");
        Listening own = all.getFirst();
        Listening next = all.get(1);
        dns("app.test", "127.0.0.2");
        dns("next.test", "127.0.0.3");
        serveOutbound(with(red("app.test"), GroupSettings.builder(BLUE).destinations(List.of("next.test"), ANY_PORT)), b -> b);
        InputStream in;
        OutputStream out;
        String server = "app.test:" + own.port();
        switch (http) {
            case H1 -> {
                SSLSocket s = connect("red.test");
                TestSupport.write(s.getOutputStream(), "CONNECT " + server + " HTTP/1.1\r\nHost: " + server + "\r\nProxy-Authorization: " + ANN + "\r\n\r\n");
                assertEquals(200, read(s.getInputStream()).status());
                in = s.getInputStream();
                out = s.getOutputStream();
            }
            case H2 -> {
                H2TestClient c = H2TestClient.over(connect("red.test", "h2"), "app.test").handshake();
                closing.add(c);
                c.headers(1, head(Form.CONNECT, server, ANN).stream().map(f -> new io.github.mahmoudimus.http2.HeaderField(f[0], f[1])).toList(), false);
                c.data(1, inside(server).getBytes(StandardCharsets.UTF_8), false);
                in = null;
                out = null;
            }
            default -> {
                H3TestClient c = H3TestClient.connect(at(), "red.test", CA.getCertificate());
                closing.add(c);
                H3TestClient.Tunnel t = c.open(head(Form.CONNECT, server, ANN).stream().map(f -> new io.github.mahmoudimus.http3.HeaderField(f[0], f[1])).toList());
                assertEquals(200, t.status);
                in = t.in();
                out = t.out();
            }
        }
        if (in != null) {
            TestSupport.write(out, inside(server));
            assertEquals("own", read(in).body());
        }
        TestSupport.eventually("the tunnel", () -> own.heads.size() == 1);
        Groups now = changed(what, own.port());
        if (!reload) {
            groups.now = now;
        } else {
            HttpProxyServer.Reloaded done = proxy.reload(b -> {
                if (what == Change.CONNECT_PORT) b.withDestinationPolicy(DestinationPolicy.builder().allow("127.0.0.0/8").connectPorts("443").build());
                else b.withGroups(now, GroupDirection.OUTBOUND);
            });
            assertEquals(List.of(1, List.of()), List.of(done.ended(), done.notEnded()));
        }
        // (The server sees the end of its connection.)
        Socket s = own.connections.getFirst();
        TestSupport.eventually("the end of the tunnel", s::isClosed);
        assertEquals(1, own.heads.size());
    }

    static List<org.junit.jupiter.params.provider.Arguments> connects() {
        List<org.junit.jupiter.params.provider.Arguments> all = new ArrayList<>();
        for (Http h : Http.values()) {
            for (Form f : List.of(Form.PLAIN, Form.TLS, Form.CONNECT)) {
                for (Change c : Change.values()) {
                    if (c == Change.CONNECT_PORT && f != Form.CONNECT) continue;
                    if (c != Change.CONNECT_PORT) all.add(org.junit.jupiter.params.provider.Arguments.of(h, f, c, false, false));
                    all.add(org.junit.jupiter.params.provider.Arguments.of(h, f, c, true, false));
                }
                all.add(org.junit.jupiter.params.provider.Arguments.of(h, f, Change.SEALED, false, true));
                all.add(org.junit.jupiter.params.provider.Arguments.of(h, f, Change.MOVED, false, true));
            }
        }
        return all;
    }

    /** A connect that is under way ends with what allowed it, also at the {@code second} address of its server: nothing is connected after that. */
    @ParameterizedTest
    @MethodSource("connects")
    void aConnectEndsWithItsRight(Http http, Form form, Change what, boolean reload, boolean second) throws Exception {
        assumeTrue(Files.exists(CONNECTIONS.getFirst()), "the connections of this host are not listed");
        GroupRulesProbe.watch(reload ? Duration.ofDays(1) : Duration.ofMillis(50), Duration.ofDays(2));
        int port = TestSupport.onFreePorts(() -> TestSupport.atLocalAddress(InetAddress.getByName("127.0.0.2"), closing::add,
                a -> HappyEyeballsProxyTest.silent(closing::add, "127.0.0.2", a.getPort()))).getLocalPort();
        // (Nobody listens at the first of two.)
        dns("app.test", "127.0.0.2");
        if (second) {
            dns.put("app.test", List.of(new InetSocketAddress(InetAddress.getByName("127.0.0.3"), 0), new InetSocketAddress(InetAddress.getByName("127.0.0.2"), 0)));
        }
        serveOutbound(with(red("app.test"), GroupSettings.builder(BLUE)), b -> b);
        // (An earlier one to this port may still be listed, and go meanwhile.)
        java.util.Set<String> before = connections(port);
        java.util.function.LongSupplier since = () -> connections(port).stream().filter(c -> !before.contains(c)).count();
        String server = "app.test:" + port;
        switch (http) {
            case H1 -> TestSupport.write(connect("red.test").getOutputStream(), (form == Form.CONNECT ? "CONNECT " + server : "GET "
                    + (form == Form.TLS ? "https://" : "http://") + server + "/") + " HTTP/1.1\r\nHost: " + server + "\r\nProxy-Authorization: " + ANN + "\r\n\r\n");
            case H2 -> {
                H2TestClient c = H2TestClient.over(connect("red.test", "h2"), "app.test").handshake();
                closing.add(c);
                c.headers(1, head(form, server, ANN).stream().map(f -> new io.github.mahmoudimus.http2.HeaderField(f[0], f[1])).toList(), form != Form.CONNECT);
            }
            case H3 -> {
                H3TestClient c = H3TestClient.connect(at(), "red.test", CA.getCertificate());
                closing.add(c);
                c.send(head(form, server, ANN).stream().map(f -> new io.github.mahmoudimus.http3.HeaderField(f[0], f[1])).toList(), form != Form.CONNECT);
            }
        }
        TestSupport.eventually("it connects", () -> since.getAsLong() == 1);
        Groups now = changed(what, port);
        if (!reload) {
            groups.now = now;
        } else {
            proxy.reload(b -> {
                if (what == Change.CONNECT_PORT) b.withDestinationPolicy(DestinationPolicy.builder().allow("127.0.0.0/8").connectPorts("443").build());
                else b.withGroups(now, GroupDirection.OUTBOUND);
            });
        }
        // (The server takes none until the test is over: one that is gone was not made.)
        TestSupport.eventually("the end of the connect", () -> since.getAsLong() == 0);
        TestSupport.eventually("the record", () -> records.size() == 1);
        assertEquals(0, since.getAsLong());
    }

    /** Has the watch look at what is open, from the start to the end at least once. */
    private void looks() {
        java.util.concurrent.atomic.AtomicInteger asked = new java.util.concurrent.atomic.AtomicInteger();
        question = asked::incrementAndGet;
        TestSupport.eventually("looks", () -> asked.get() > 5);
        question = () -> {};
    }

    /** A server that is refused is answered as a name that nobody knows, in full, also if others find meanwhile that it is refused. */
    @ParameterizedTest
    @CsvSource({"H1, PLAIN", "H1, TLS", "H1, CONNECT", "H1, WEBSOCKET", "H2, PLAIN", "H2, TLS", "H2, CONNECT", "H2, WEBSOCKET", "H3, PLAIN", "H3, TLS", "H3, CONNECT",
            "H3, WEBSOCKET"})
    void nobodyEndsWhatIsRefused(Http http, Form form) throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(1), Duration.ofDays(2));
        dns("self.wild.test", "127.0.0.1");
        java.util.concurrent.atomic.AtomicReference<Runnable> failed = new java.util.concurrent.atomic.AtomicReference<>(() -> {});
        serveOutbound(with(red("*.wild.test"), GroupSettings.builder(BLUE)), b -> failing(b, failed));
        int port = at().getPort();
        Told unknown = ask(http, form, "nobody.wild.test:" + port, ANN);
        assertEquals(502, unknown.status());
        java.util.concurrent.atomic.AtomicInteger looked = new java.util.concurrent.atomic.AtomicInteger();
        Runnable looks = () -> {
            looks();
            looked.incrementAndGet();
        };
        try (AutoCloseable hook = ReloadProbe.asItWasJudged("asking", looks)) {
            assertEquals(unknown, ask(http, form, "self.wild.test:" + port, ANN), "while it asks");
        }
        failed.set(looks);
        assertEquals(unknown, ask(http, form, "self.wild.test:" + port, ANN), "before it is answered");
        // (One that it may reach, where nobody listens, and which is another group's by the time that it knows.)
        int nobodys = TestSupport.onFreePorts(() -> TestSupport.atLocalAddress(InetAddress.getByName("127.0.0.2"), closing::add, a -> a)).getPort();
        dns("gone.wild.test", "127.0.0.2");
        failed.set(() -> {
            groups.now = with(red("*.wild.test"), GroupSettings.builder(BLUE).servers("blue.test:" + nobodys + " 127.0.0.2/32"));
            looks.run();
        });
        assertEquals(unknown, ask(http, form, "gone.wild.test:" + nobodys, ANN), "after it did not connect");
        assertEquals(3, looked.get());
    }

    /**
     * A reload asks about the login of a request first. One that comes to its server meanwhile asks whether it may be there by the settings of
     * the reload: so it is refused as by its own answer, and the reload does not end it for a server that it did not know of.
     */
    @ParameterizedTest
    @CsvSource({"H1, PLAIN, false", "H1, CONNECT, false", "H2, PLAIN, false", "H2, CONNECT, false", "H3, PLAIN, false", "H3, CONNECT, false", "H1, PLAIN, true",
            "H1, CONNECT, true", "H2, PLAIN, true", "H2, CONNECT, true", "H3, PLAIN, true", "H3, CONNECT, true"})
    void aReloadDoesNotEndWhatComesMeanwhile(Http http, Form form, boolean moves) throws Exception {
        GroupRulesProbe.watch(Duration.ofDays(1), Duration.ofDays(2));
        Listening own = listening("own 127.0.0.2").getFirst();
        CountDownLatch looksUp = new CountDownLatch(1);
        CountDownLatch asksLogin = new CountDownLatch(1);
        CountDownLatch asksPlace = new CountDownLatch(1);
        CountDownLatch reloaded = new CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean holds = new java.util.concurrent.atomic.AtomicBoolean();
        GroupSettings.Builder blue = GroupSettings.builder(BLUE);
        serveOutbound(with(red("*.wild.test"), blue), b -> b.withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                return new HttpFiltersAdapter(request, flow) {
                    @Override
                    public InetSocketAddress proxyToServerResolutionStarted(String server) {
                        if (holds.get()) {
                            looksUp.countDown();
                            await(asksLogin);
                        }
                        return null;
                    }
                };
            }
        }));
        dns("self.wild.test", "127.0.0.1");
        dns("app.wild.test", "127.0.0.2");
        int port = moves ? own.port() : at().getPort();
        Told unknown = ask(http, form, "nobody.wild.test:" + port, ANN);
        assertEquals(502, unknown.status());
        Asked after = new Asked(with(red("*.wild.test"), moves ? blue.servers("blue.test:" + port + " 127.0.0.2/32") : blue));
        java.util.concurrent.atomic.AtomicBoolean first = new java.util.concurrent.atomic.AtomicBoolean(true);
        after.user = user -> {
            if (!first.getAndSet(false)) return;
            asksLogin.countDown();
            await(asksPlace);
        };
        holds.set(true);
        java.util.concurrent.CompletableFuture<Void> reload = java.util.concurrent.CompletableFuture.runAsync(() -> {
            await(looksUp);
            try {
                proxy.reload(b -> b.withGroups(after, GroupDirection.OUTBOUND));
            } finally {
                reloaded.countDown();
            }
        }, r -> Thread.ofPlatform().daemon().start(r));
        try (AutoCloseable hook = ReloadProbe.asItWasJudged("asking", () -> {
            asksPlace.countDown();
            await(reloaded);
        })) {
            assertEquals(unknown, ask(http, form, (moves ? "app" : "self") + ".wild.test:" + port, ANN));
        }
        reload.get(30, java.util.concurrent.TimeUnit.SECONDS);
        assertFalse(first.get(), "the reload asked about the login");
        assertEquals(0, own.connections.size());
    }

    private static void await(CountDownLatch latch) {
        try {
            assertTrue(latch.await(30, java.util.concurrent.TimeUnit.SECONDS), "in time");
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A reload that gets no answer about a server, while a request asks about it, has the request refused as without an answer of its own. */
    @ParameterizedTest
    @CsvSource({"H1, PLAIN, answered", "H1, CONNECT, answered", "H2, PLAIN, answered", "H3, CONNECT, answered", "H1, PLAIN, connected", "H2, PLAIN, connected"})
    void noAnswerToAReloadIsNoAnswer(Http http, Form form, String step) throws Exception {
        GroupRulesProbe.watch(Duration.ofDays(1), Duration.ofDays(2));
        Listening own = listening("own 127.0.0.2").getFirst();
        dns("app.test", "127.0.0.2");
        Groups now = with(red("app.test"), GroupSettings.builder(BLUE));
        serveOutbound(now, b -> b);
        Asked silent = new Asked(now);
        silent.to = (address, port) -> {
            throw new IllegalStateException("not now");
        };
        try (AutoCloseable hook = ReloadProbe.asItWasJudged(step, () -> {
            proxy.reload(b -> b.withGroups(silent, GroupDirection.OUTBOUND));
            // (The request's own question has an answer.)
            silent.to = (address, port) -> { };
        })) {
            assertEquals(503, ask(http, form, "app.test:" + own.port(), ANN).status());
        }
        assertEquals(List.of(), own.heads);
    }

    /** Has {@code failed} run as a request has failed, before its client is told. */
    private static HttpProxyServerBootstrap failing(HttpProxyServerBootstrap b, java.util.concurrent.atomic.AtomicReference<Runnable> failed) {
        return b.withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                return new HttpFiltersAdapter(request, flow) {
                    @Override
                    public org.microproxy.http.HttpResponse proxyToServerFailure(ProxyFailure failure) {
                        failed.get().run();
                        return super.proxyToServerFailure(failure);
                    }
                };
            }
        });
    }

    /** What another group has by the time that the request has its answer is refused like that, and not reached; another address is. */
    @ParameterizedTest
    @CsvSource({"H1, PLAIN, asking, false", "H1, PLAIN, answered, false", "H1, PLAIN, connected, false", "H1, CONNECT, asking, false", "H1, CONNECT, answered, false",
            "H2, PLAIN, answered, false", "H2, PLAIN, connected, false", "H2, CONNECT, answered, false", "H3, PLAIN, answered, false", "H3, PLAIN, connected, false",
            "H3, CONNECT, answered, false", "H1, PLAIN, asking, true", "H1, PLAIN, answered, true", "H1, PLAIN, connected, true", "H2, CONNECT, answered, true",
            "H3, CONNECT, answered, true"})
    void whatMovesMeanwhileIsRefused(Http http, Form form, String step, boolean reload) throws Exception {
        GroupRulesProbe.watch(reload ? Duration.ofDays(1) : Duration.ofMillis(1), Duration.ofDays(2));
        List<Listening> all = listening("own 127.0.0.2", "next 127.0.0.3");
        Listening own = all.getFirst();
        int port = own.port();
        dns("app.wild.test", "127.0.0.2");
        Groups before = with(red("*.wild.test"), GroupSettings.builder(BLUE));
        Groups after = with(red("*.wild.test"), GroupSettings.builder(BLUE).servers("blue.test:" + port + " 127.0.0.2/32"));
        serveOutbound(before, b -> b);
        Told unknown = ask(http, form, "nobody.wild.test:" + port, ANN);
        assertEquals(502, unknown.status());
        Runnable moves = () -> {
            if (reload) {
                proxy.reload(b -> b.withGroups(after, GroupDirection.OUTBOUND));
            } else {
                groups.now = after;
                looks();
            }
        };
        try (AutoCloseable hook = ReloadProbe.asItWasJudged(step, moves)) {
            assertEquals(unknown, ask(http, form, "app.wild.test:" + port, ANN));
        }
        assertEquals(List.of(), own.heads);
        if (!step.equals("connected")) assertEquals(0, own.connections.size());

        if (reload) proxy.reload(b -> b.withGroups(before, GroupDirection.OUTBOUND));
        else groups.now = before;
        dns.put("app.wild.test", List.of(new InetSocketAddress(InetAddress.getByName("127.0.0.2"), 0), new InetSocketAddress(InetAddress.getByName("127.0.0.3"), 0)));
        try (AutoCloseable hook = ReloadProbe.asItWasJudged(step, moves)) {
            // (With a connection made, its name is looked up again: refused for its first address, unless it goes by the groups of before the reload.)
            assertEquals(step.equals("connected") && !reload ? unknown.body() : "next", ask(http, form, "app.wild.test:" + port, ANN).body());
        }
        assertEquals(List.of(), own.heads);
    }

    /** Where Linux lists the connections of the host, each with its two ends. */
    private static final List<Path> CONNECTIONS = List.of(Path.of("/proc/net/tcp"), Path.of("/proc/net/tcp6"));

    /** The connections to {@code port} of 127.0.0.2, in any state: those that are being made too. */
    private static java.util.Set<String> connections(int port) {
        String to = String.format("0200007F:%04X", port);
        java.util.Set<String> all = new java.util.HashSet<>();
        for (Path p : CONNECTIONS) {
            if (!Files.exists(p)) continue;
            try {
                for (String l : Files.readAllLines(p)) {
                    String[] its = l.trim().split(" +");
                    if (its[2].endsWith(to)) all.add(its[1] + " " + its[2]);
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
        return all;
    }

    /** What is open at one address is not another group's by a change that is none for it. */
    @ParameterizedTest
    @EnumSource
    void aKeptConnectionIsJudgedByItsAddress(Http http) throws Exception {
        GroupRulesProbe.watch(Duration.ofDays(1), Duration.ofDays(2));
        Listening own = listening("own 127.0.0.2", "next 127.0.0.3").getFirst();
        dns("app.test", "127.0.0.2");
        serveOutbound(with(red("app.test"), GroupSettings.builder(BLUE)), b -> b);
        String server = "app.test:" + own.port();
        Several c = several(http);
        assertEquals("own", c.ask(server, ANN).body());
        assertEquals("own", c.ask(server, ANN).body());
        assertEquals(1, own.connections.size());
        groups.now = changed(Change.MOVED, own.port());
        assertEquals(502, c.ask(server, ANN).status());
        assertEquals(2, own.heads.size());
        dns("app.test", "127.0.0.3");
        assertEquals("next", several(http).ask(server, ANN).body());
    }

    /** A reload keeps the connections that the group may still have, and only these. */
    @Test
    void aReloadKeepsWhatIsStillAllowed() throws Exception {
        Listening own = listening("own 127.0.0.2").getFirst();
        dns("app.test", "127.0.0.2");
        serveOutbound(with(red("app.test"), GroupSettings.builder(BLUE)), b -> b);
        String server = "app.test:" + own.port();
        Several c = several(Http.H1);
        assertEquals("own", c.ask(server, ANN).body());
        proxy.reload(b -> b.withMaxInitialLineLength(7777));
        assertEquals("own", c.ask(server, ANN).body());
        assertEquals(1, own.connections.size());
        Groups now = changed(Change.NO_LONGER_LISTED, own.port());
        proxy.reload(b -> b.withGroups(now, GroupDirection.OUTBOUND));
        TestSupport.eventually("the end of the kept connection", () -> own.connections.getFirst().isClosed());
    }

    /** The settings are others as the request is about to be written: nothing is sent. */
    @ParameterizedTest
    @CsvSource({"H1, SEALED", "H2, SEALED", "H1, MOVED", "H2, MOVED", "H3, MOVED", "H1, NO_LONGER_LISTED", "H2, NO_LONGER_LISTED", "H1, PASSWORD", "H2, PASSWORD", "H3, PASSWORD"})
    void nothingIsSentAnyMore(Http http, Change what) throws Exception {
        GroupRulesProbe.watch(Duration.ofDays(1), Duration.ofDays(2));
        Listening own = listening("own 127.0.0.2").getFirst();
        dns("app.test", "127.0.0.2");
        serveOutbound(with(red("app.test"), GroupSettings.builder(BLUE)), sending(() -> sending));
        Groups now = changed(what, own.port());
        for (boolean kept : new boolean[] {false, true}) {
            groups.now = with(red("app.test"), GroupSettings.builder(BLUE));
            sending = () -> { };
            Several c = several(http);
            int before = own.heads.size();
            if (kept) {
                assertEquals("own", c.ask(server(own), ANN).body());
                before++;
            }
            sending = () -> groups.now = now;
            assertNotEquals(200, c.ask(server(own), ANN).status());
            assertEquals(before, own.heads.size(), "kept: " + kept);
        }
    }

    private static String server(Listening l) {
        return "app.test:" + l.port();
    }

    /** One connection of a client, for several requests. */
    private interface Several {
        Told ask(String server, String login) throws IOException;
    }

    private Several several(Http http) throws Exception {
        switch (http) {
            case H1 -> {
                SSLSocket s = connect("red.test");
                return (server, login) -> ask(s, Form.PLAIN, server, login);
            }
            case H2 -> {
                H2TestClient c = H2TestClient.over(connect("red.test", "h2"), "app.test").handshake();
                closing.add(c);
                int[] next = {1};
                return (server, login) -> {
                    int id = next[0];
                    next[0] += 2;
                    try {
                        return ask(c, id, Form.PLAIN, server, login);
                    } catch (java.net.SocketTimeoutException e) {
                        throw e;
                    } catch (IOException over) {
                        return new Told(0, List.of(), "");
                    }
                };
            }
            default -> {
                H3TestClient c = H3TestClient.connect(at(), "red.test", CA.getCertificate());
                closing.add(c);
                return (server, login) -> {
                    try {
                        return ask(c, Form.PLAIN, server, login);
                    } catch (IOException over) {
                        return new Told(0, List.of(), "");
                    }
                };
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Users
    // ---------------------------------------------------------------------------------------

    /** Two users of a group on one connection, as through a browser's: a server that knows somebody by the connection does not mix them up. */
    @ParameterizedTest
    @EnumSource
    void eachUserHasConnectionsOfTheirOwn(Http http) throws Exception {
        Listening own = listening("own 127.0.0.2").getFirst();
        dns("app.test", "127.0.0.2");
        serveOutbound(with(red("app.test"), GroupSettings.builder(BLUE)), b -> b);
        Several c = several(http);
        for (String login : List.of(ANN, ADA, ANN, ADA)) assertEquals("own", c.ask(server(own), login).body());
        // (Over HTTP/1.1 they are let go of as another user comes.)
        assertEquals(http == Http.H1 ? 4 : 2, own.connections.size());
    }

    /** As well where the connection to the server is HTTP/2. */
    @Test
    void eachUserHasHttp2ConnectionsOfTheirOwn() throws Exception {
        H2TestOrigin origin = http2();
        dns("app.test", "127.0.0.1");
        serveOutbound(with(red("app.test"), GroupSettings.builder(BLUE)), b -> b.withHttp2Upstream(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, SERVERS.clientContext())));
        H2TestClient c = H2TestClient.over(connect("red.test", "h2"), "app.test").handshake();
        closing.add(c);
        List<String> on = new ArrayList<>();
        int id = 1;
        for (String login : List.of(ANN, ADA, ANN, ADA)) {
            on.add(ask(c, id, Form.TLS, "app.test:" + origin.port(), login).body());
            id += 2;
        }
        assertEquals(List.of("0", "1", "0", "1"), on);
    }

    /** What a login may reach is the group's: one that has more to say of it is refused, as nothing would go by it. */
    @Test
    void aLoginHasNoDestinationsOfItsOwn() throws Exception {
        CredentialBinding narrow = CredentialBinding.builder().upstream("app.test").build();
        Groups now = Groups.of(List.of(red("app.test", "other.test").build()), Map.of(RED, BasicCredentials.builder().add("ann", "pw-a", narrow).build()));
        HttpProxyServerBootstrap b = MicroProxy.bootstrap().withPort(0).withSslContextSource(certificates());
        String said = assertThrows(IllegalStateException.class, () -> b.withGroups(now, GroupDirection.OUTBOUND).start().abort()).getMessage();
        assertTrue(said.startsWith("a login of the group red has upstream destinations of its own"), said);
        assertFalse(said.contains("ann"), said);
        b.withGroups(now, GroupDirection.INBOUND).start().abort();
        // (A program's own is found out as it answers.)
        serveOutbound(now, x -> x);
        assertEquals(407, ask(Http.H1, Form.PLAIN, "app.test:1", ANN).status());
        serveOutbound(with(red("app.test"), GroupSettings.builder(BLUE)), x -> x);
        assertThrows(IllegalStateException.class, () -> proxy.reload(x -> x.withGroups(now, GroupDirection.OUTBOUND)));
    }

    /** Few users with many tunnels: a reload that changes nothing for them ends none, though each answer takes its time. */
    @Test
    void aReloadAsksOnceForAllThatIsTheSame() throws Exception {
        GroupRulesProbe.watch(Duration.ofDays(1), Duration.ofDays(2));
        Listening own = listening("own 127.0.0.2").getFirst();
        dns("app.test", "127.0.0.2");
        Groups now = Groups.of(List.of(red("app.test").build()), Map.of(RED,
                BasicCredentials.builder().add("u0", "p0").add("u1", "p1").add("u2", "p2").build()));
        serveOutbound(now, b -> b.withMaxConnectionsPerClient(1000));
        List<SSLSocket> tunnels = new CopyOnWriteArrayList<>();
        List<Throwable> failed = new CopyOnWriteArrayList<>();
        List<Thread> opening = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            int t = i;
            opening.add(Thread.ofVirtual().start(() -> {
                try {
                    for (int j = 0; j < 25; j++) {
                        int u = (t + j) % 3;
                        SSLSocket s = connect("red.test");
                        TestSupport.write(s.getOutputStream(), "CONNECT " + server(own) + " HTTP/1.1\r\nHost: " + server(own)
                                + "\r\nProxy-Authorization: " + basic("u" + u, "p" + u) + "\r\n\r\n");
                        assertEquals(200, read(s.getInputStream()).status());
                        // (A tunnel looks once more by itself after its 200. It has, once it takes bytes: what is asked from here on, the reload asks.)
                        TestSupport.write(s.getOutputStream(), inside(server(own)));
                        assertEquals("own", read(s.getInputStream()).body());
                        tunnels.add(s);
                    }
                } catch (Throwable e) {
                    failed.add(e);
                }
            }));
        }
        for (Thread t : opening) t.join();
        assertEquals(List.of(), failed);
        assertEquals(500, tunnels.size());
        java.util.concurrent.atomic.AtomicInteger questions = new java.util.concurrent.atomic.AtomicInteger();
        question = () -> {
            questions.incrementAndGet();
            try {
                Thread.sleep(50);
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        };
        HttpProxyServer.Reloaded done = proxy.reload(b -> b.withMaxInitialLineLength(7777));
        question = () -> { };
        assertEquals(List.of(0, 0, List.of()), List.of(done.ended(), done.unjudged(), done.notEnded()));
        assertTrue(questions.get() <= 12, "asked " + questions);
        for (SSLSocket s : tunnels) {
            TestSupport.write(s.getOutputStream(), inside(server(own)));
            assertEquals("own", read(s.getInputStream()).body());
        }
        // (And one whose password is another by then is ended, with all that it has.)
        Groups other = Groups.of(List.of(red("app.test").build()), Map.of(RED, BasicCredentials.builder().add("u0", "new").add("u1", "p1").add("u2", "p2").build()));
        HttpProxyServer.Reloaded ended = proxy.reload(b -> b.withGroups(other, GroupDirection.OUTBOUND));
        assertTrue(ended.ended() > 160 && ended.ended() < 170, "ended " + ended.ended());
    }
}
