package org.microproxy.starlark;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.get;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.http.HttpClient;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.extras.RequestMirror;

/**
 * Scripts choose per request whether {@link RequestMirror request mirrors} copy it, and where to,
 * with {@code req.mirror}, as Envoy's per-route mirror policies.
 */
class ScriptedMirrorTest {

    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    /** A mirror that records the request line of every request it gets and answers {@code 204}. */
    private ServerSocket mirror(BlockingQueue<String> lines) throws IOException {
        ServerSocket server = new ServerSocket();
        server.bind(new InetSocketAddress(TestSupport.LOOPBACK, 0), 50);
        closeables.add(server);
        Thread.ofVirtual().start(() -> {
            while (!server.isClosed()) {
                try {
                    Socket s = server.accept();
                    Thread.ofVirtual().start(() -> {
                        try (s) {
                            InputStream in = s.getInputStream();
                            String requestLine = line(in);
                            while (!line(in).isEmpty()) {
                                // the headers
                            }
                            lines.add(requestLine);
                            s.getOutputStream().write(
                                    "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".getBytes(ISO_8859_1));
                        } catch (IOException ignored) {
                            // a test peer
                        }
                    });
                } catch (IOException e) {
                    return;
                }
            }
        });
        return server;
    }

    private static String line(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) >= 0 && c != '\n') b.write(c);
        if (c < 0) throw new IOException("closed");
        String s = b.toString(ISO_8859_1);
        return s.endsWith("\r") ? s.substring(0, s.length() - 1) : s;
    }

    /** The {@code X-Mirror} header the script set, as the origin got it. */
    private static String mirrorHeader(HttpClient client, HttpServer origin, String path) throws Exception {
        List<String> values = TestSupport.echoedHeader(get(client, url(origin, path)).body(), "x-mirror");
        assertEquals(1, values.size(), path + ": " + values);
        return values.getFirst();
    }

    private static List<String> drain(BlockingQueue<String> lines) {
        List<String> out = new ArrayList<>();
        lines.drainTo(out);
        out.sort(null);
        return out;
    }

    @Test
    void scriptsChooseWhetherAndWhereRequestsAreCopied() throws Exception {
        BlockingQueue<String> atMirror = new LinkedBlockingQueue<>();
        BlockingQueue<String> atOther = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = mirror(atMirror);
        ServerSocket otherServer = mirror(atOther);
        HttpServer origin = TestSupport.origin(TestSupport.echo());
        closeables.add(() -> origin.stop(0));
        ScriptedProxy script = ScriptedProxy.builder("""
                def on_request(req, ctx):
                    before = req.mirror
                    if req.path == "/copy":
                        req.mirror = True
                    elif req.path == "/skip":
                        req.mirror = False
                    elif req.path == "/elsewhere":
                        req.mirror = "127.0.0.1:%d"
                    elif req.path == "/undecided":
                        req.mirror = True
                        req.mirror = None
                    elif req.path == "/bad":
                        req.mirror = "https://example.com"
                    req.headers["X-Mirror"] = "%%s then %%s" %% (before, req.mirror)
                """.formatted(otherServer.getLocalPort()), "mirror.star").build();
        // The mirror's own share: none, so only what scripts choose is copied.
        RequestMirror mirror = RequestMirror.builder().target("http://127.0.0.1:" + mirrorServer.getLocalPort())
                .percent(0).build();
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withFiltersSource(script)
                .withRequestMirror(mirror).start();
        closeables.add(proxy::abort);
        HttpClient client = client(proxy);

        assertEquals("None then True", mirrorHeader(client, origin, "/copy"));
        assertEquals("None then None", mirrorHeader(client, origin, "/plain"),
                "a choice lasts one exchange");
        assertEquals("None then False", mirrorHeader(client, origin, "/skip"));
        assertEquals("None then http://127.0.0.1:" + otherServer.getLocalPort(),
                mirrorHeader(client, origin, "/elsewhere"));
        assertEquals("None then None", mirrorHeader(client, origin, "/undecided"));
        assertEquals(500, get(client, url(origin, "/bad")).statusCode(), "a target that is not http:// fails the hook");

        eventually("two copies to count as sent", () -> mirror.sent() == 2);
        eventually("the copies' threads to end", () -> mirror.active() == 0);
        assertEquals("GET /elsewhere HTTP/1.1", atOther.poll(20, TimeUnit.SECONDS));
        assertEquals(List.of("GET /copy HTTP/1.1"), drain(atMirror));
        assertNull(atOther.poll());
        assertEquals(0, mirror.dropped());
        assertEquals(0, mirror.failed());
    }
}
