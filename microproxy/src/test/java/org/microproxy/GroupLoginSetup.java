package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import javax.net.ssl.SSLSocket;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.GroupRulesProbe;

/** A proxy whose clients log in to groups, and clients over each protocol, for tests. */
abstract class GroupLoginSetup extends InboundGroupsSetup {

    static final Group GONE = new Group("gone");
    /** What is wrong with a login, each with the reason that the log has. */
    static final Map<String, String[]> WRONG = new java.util.LinkedHashMap<>();

    static {
        WRONG.put("missing", new String[0]);
        WRONG.put("rejected: password", new String[] {basic("ann", "pw-b")});
        WRONG.put("rejected: user", new String[] {basic("nobody", "pw-a")});
        WRONG.put("rejected: no user", new String[] {basic("", "")});
        WRONG.put("rejected: twice", new String[] {basic("ann", "pw-a"), basic("ann", "pw-a")});
        WRONG.put("rejected: scheme", new String[] {"Bearer YW5uOnB3LWE="});
        WRONG.put("rejected: digits", new String[] {"Basic YW5uOn=B3LWE"});
        WRONG.put("rejected: colon", new String[] {"Basic " + Base64.getEncoder().encodeToString("ann".getBytes(StandardCharsets.UTF_8))});
        WRONG.put("sealed", new String[] {basic("gil", "pw-g")});
        WRONG.put("credential_source", new String[] {basic("far", "pw-f")});
        WRONG.put("no_answer", new String[] {basic("lost", "pw-l")});
    }

    /** What a filter says of each request that is served: this is how a test sees whose it was taken for. */
    final List<String> served = new CopyOnWriteArrayList<>();
    /** What requests for {@code /wait} wait for. */
    final CountDownLatch go = new CountDownLatch(1);
    final java.util.concurrent.atomic.AtomicInteger waiting = new java.util.concurrent.atomic.AtomicInteger();

    static String basic(String user, String password) {
        return "Basic " + Base64.getEncoder().encodeToString((user + ":" + password).getBytes(StandardCharsets.UTF_8));
    }

    static final String ANN = basic("ann", "pw-a");
    static final String ADA = basic("ada", "pw-d");
    static final String BOB = basic("bob", "pw-b");

    static Map<Group, BasicCredentials> logins(String annsPassword) {
        CredentialBinding far = CredentialBinding.builder().source("192.0.2.0/24").build();
        return Map.of(RED, BasicCredentials.builder().add("ann", annsPassword).add("ada", "pw-d").add("far", "pw-f", far).add("lost", "pw-l").build(),
                BLUE, BasicCredentials.builder().add("bob", "pw-b").build(), GONE, BasicCredentials.builder().add("gil", "pw-g").build());
    }

    static final List<GroupSettings> ALL = List.of(GroupSettings.builder(RED).build(), GroupSettings.builder(BLUE).build(),
            GroupSettings.builder(GONE).state(GroupSettings.State.SEALED).build());

    /** Groups of a program that has no answer about the user {@code lost}. */
    static class Asked extends Changing {
        /** Run as a login is asked about. */
        volatile java.util.function.Consumer<String> user = u -> { };

        Asked(Groups now) {
            super(now);
        }

        @Override
        public java.util.Optional<Login> byLogin(String user, String password) {
            this.user.accept(user);
            if (user.equals("lost")) throw new IllegalStateException("lost");
            return super.byLogin(user, password);
        }
    }

    /** For how long a body a filter is given the request whole. */
    int buffered;
    /** The trailers of those. */
    final List<String> trailers = new java.util.concurrent.CopyOnWriteArrayList<>();

    Asked asked = new Asked(Groups.of(ALL, logins("pw-a")));

    void serveLogins(Groups groups, UnaryOperator<HttpProxyServerBootstrap> more) throws Exception {
        GroupRulesProbe.starts();
        GroupRulesProbe.anySettings();
        proxy = more.apply(MicroProxy.bootstrap().withPort(0).withSslContextSource(certificates()).withGroups(groups, GroupDirection.OUTBOUND)
                .withHttp3(true).withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                        return answering(original, flow);
                    }

                    @Override
                    public int getMaximumRequestBufferSizeInBytes() {
                        return buffered;
                    }
                })).start();
        closing.add(proxy::abort);
        closing.add(go::countDown);
    }

    private HttpFilters answering(HttpRequest original, FlowContext flow) {
        return new HttpFiltersAdapter(original, flow) {
            @Override
            public HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject head) {
                HttpRequest request = (HttpRequest) head;
                String user = flow.getClientDetails().getUserName();
                if (head instanceof org.microproxy.http.FullHttpRequest whole) whole.trailingHeaders().names().forEach(trailers::add);
                served.add(user + " " + request.headers().get(HttpHeaderNames.PROXY_AUTHORIZATION));
                if (request.uri().endsWith("/wait")) {
                    waiting.incrementAndGet();
                    try {
                        go.await();
                    } catch (InterruptedException e) {
                        throw new IllegalStateException(e);
                    }
                }
                byte[] body = user.getBytes(StandardCharsets.UTF_8);
                DefaultFullHttpResponse r = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK, body);
                r.headers().set(HttpHeaderNames.CONTENT_LENGTH, body.length);
                return r;
            }
        };
    }

    enum Http { H1, H2, H3 }

    /** @param status 0 for a request that was given back, or whose connection ended */
    record Answer(int status, List<String> fields, String body) {
        static final Answer NONE = new Answer(0, List.of(), "");

        @Override
        public String toString() {
            return status + " " + fields + " " + body;
        }
    }

    /** A connection of a client. */
    interface Client extends AutoCloseable {
        /** Sends a request with these logins; its answer is there once it is asked for. */
        Waiting send(String path, String... logins) throws IOException;

        default Answer ask(String... logins) throws IOException {
            return send("/", logins).get();
        }

        /** Returns once the proxy has ended the connection, or takes no more requests on it; fails if it does neither. */
        void ended() throws Exception;

        @Override
        void close() throws IOException;
    }

    interface Waiting {
        Answer get() throws IOException;
    }

    private static List<String> fields(List<String> all) {
        return all.stream().filter(f -> !f.toLowerCase(Locale.ROOT).startsWith("date")).toList();
    }

    Client client(Http http) throws Exception {
        Client c = switch (http) {
            case H1 -> new OverHttp1(connect("red.test"));
            case H2 -> new OverHttp2(H2TestClient.over(connect("red.test", "h2"), "app.test").handshake());
            case H3 -> new OverHttp3(H3TestClient.connect(at(), "red.test", CA.getCertificate()));
        };
        closing.add(c);
        return c;
    }

    static final class OverHttp1 implements Client {
        final SSLSocket s;

        OverHttp1(SSLSocket s) {
            this.s = s;
        }

        static String head(String path, String... logins) {
            StringBuilder b = new StringBuilder("GET http://app.test" + path + " HTTP/1.1\r\nHost: app.test\r\n");
            for (String l : logins) b.append("Proxy-Authorization: ").append(l).append("\r\n");
            return b.append("\r\n").toString();
        }

        @Override
        public Waiting send(String path, String... logins) throws IOException {
            try {
                TestSupport.write(s.getOutputStream(), head(path, logins));
            } catch (IOException over) {
                return () -> Answer.NONE;
            }
            return this::read;
        }

        Answer read() throws IOException {
            try {
                InputStream in = s.getInputStream();
                ByteArrayOutputStream head = new ByteArrayOutputStream();
                for (int b; !head.toString(StandardCharsets.ISO_8859_1).endsWith("\r\n\r\n"); head.write(b)) {
                    if ((b = in.read()) < 0) return Answer.NONE;
                }
                List<String> lines = List.of(head.toString(StandardCharsets.ISO_8859_1).split("\r\n"));
                int length = lines.stream().filter(l -> l.toLowerCase(Locale.ROOT).startsWith("content-length: ")).mapToInt(l -> Integer.parseInt(l.substring(16))).sum();
                return new Answer(Integer.parseInt(lines.getFirst().split(" ")[1]), fields(lines), new String(in.readNBytes(length), StandardCharsets.UTF_8));
            } catch (java.net.SocketTimeoutException e) {
                throw e;
            } catch (IOException over) {
                return Answer.NONE;
            }
        }

        @Override
        public void ended() throws Exception {
            s.setSoTimeout(10_000);
            assertEquals(Answer.NONE, read());
        }

        @Override
        public void close() throws IOException {
            s.close();
        }
    }

    static final class OverHttp2 implements Client {
        final H2TestClient h2;
        private int next = 1;

        OverHttp2(H2TestClient h2) {
            this.h2 = h2;
        }

        @Override
        public Waiting send(String path, String... logins) throws IOException {
            String[] extra = new String[logins.length * 2];
            for (int i = 0; i < extra.length; i++) extra[i] = i % 2 == 0 ? "proxy-authorization" : logins[i / 2];
            int id = next;
            next += 2;
            List<io.github.mahmoudimus.http2.HeaderField> head = new ArrayList<>(h2.request("GET", path, extra));
            head.set(1, new io.github.mahmoudimus.http2.HeaderField(":scheme", "http"));
            try {
                h2.headers(id, head, true);
            } catch (IOException over) {
                return () -> Answer.NONE;
            }
            return () -> {
                try {
                    H2TestClient.Response r = h2.response(id);
                    if (r.status() == 0) return Answer.NONE;
                    return new Answer(r.status(), fields(r.headers().stream().map(f -> f.name() + ": " + f.value()).toList()), r.text());
                } catch (java.net.SocketTimeoutException e) {
                    throw e;
                } catch (IOException over) {
                    return Answer.NONE;
                }
            };
        }

        @Override
        public void ended() throws Exception {
            try {
                h2.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.GoAway g && g.errorCode() == io.github.mahmoudimus.http2.ErrorCode.NO_ERROR.code());
            } catch (java.net.SocketTimeoutException e) {
                throw new AssertionError("it is still open", e);
            } catch (IOException over) {
                // closed
            }
        }

        @Override
        public void close() throws IOException {
            h2.close();
        }
    }

    static final class OverHttp3 implements Client {
        final H3TestClient h3;

        OverHttp3(H3TestClient h3) {
            this.h3 = h3;
        }

        @Override
        public Waiting send(String path, String... logins) {
            List<io.github.mahmoudimus.http3.HeaderField> head = new ArrayList<>(List.of(new io.github.mahmoudimus.http3.HeaderField(":method", "GET"),
                    new io.github.mahmoudimus.http3.HeaderField(":scheme", "http"), new io.github.mahmoudimus.http3.HeaderField(":authority", "app.test"),
                    new io.github.mahmoudimus.http3.HeaderField(":path", path)));
            for (String l : logins) head.add(new io.github.mahmoudimus.http3.HeaderField("proxy-authorization", l));
            CompletableFuture<Answer> answer = new CompletableFuture<>();
            io.github.mahmoudimus.quic.QuicStream sent;
            try {
                sent = h3.send(head, true);
            } catch (IOException over) {
                return () -> Answer.NONE;
            }
            Thread.ofVirtual().start(() -> {
                try {
                    H3TestClient.Response r = h3.readResponse(sent);
                    answer.complete(new Answer(r.status(), fields(r.fields().stream().map(f -> f.name() + ": " + f.value()).toList()), r.text()));
                } catch (IOException over) {
                    answer.complete(Answer.NONE);
                }
            });
            return () -> {
                try {
                    return answer.get(20, TimeUnit.SECONDS);
                } catch (Exception e) {
                    throw new IOException("no answer", e);
                }
            };
        }

        @Override
        public void ended() throws Exception {
            TestSupport.eventually("the end of the connection", () -> {
                try {
                    return !h3.quic.isOpen() || h3.awaitGoAway(java.time.Duration.ofMillis(1)) >= 0;
                } catch (java.io.InterruptedIOException e) {
                    throw new AssertionError(e);
                }
            });
        }

        @Override
        public void close() {
            h3.close();
        }
    }

    static void isRefused(Answer a) {
        assertEquals(407, a.status(), a.toString());
        assertEquals("Proxy Authentication Required", a.body());
        assertTrue(a.fields().stream().anyMatch(f -> f.toLowerCase(Locale.ROOT).equals("proxy-authenticate: basic realm=\"restricted files\"")), a.toString());
    }

    static void isServed(String user, Answer a) {
        assertEquals(List.of(200, user), Arrays.asList(a.status(), a.body()), a.toString());
    }
}
