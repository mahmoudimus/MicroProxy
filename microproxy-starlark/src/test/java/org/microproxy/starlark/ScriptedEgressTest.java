package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.get;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.DestinationPolicy;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.TestSupport;
import org.microproxy.extras.RequestMirror;

/**
 * What a script chooses is judged by the destination policy: the chained proxy its {@code
 * upstream} hook returns and the target {@code req.mirror} names, as any destination a client or
 * a filter picks. The proxies here run the default policy, with only the origin's address allowed.
 */
class ScriptedEgressTest {

    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private HttpServer origin() {
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "origin"));
        closeables.add(() -> origin.stop(0));
        return origin;
    }

    /** A listener at {@code address}, not 127.0.0.1, that counts connections and answers 200. */
    private ServerSocket counting(String address, AtomicInteger hits) throws IOException {
        ServerSocket s = TestSupport.atLocalAddress(InetAddress.getByName(address), closeables::add,
                at -> new ServerSocket(at.getPort(), 50, at.getAddress()));
        closeables.add(s);
        Thread t = new Thread(() -> {
            try {
                while (true) {
                    Socket c = s.accept();
                    hits.incrementAndGet();
                    c.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".getBytes());
                    c.close();
                }
            } catch (IOException e) {
                // closed
            }
        });
        t.setDaemon(true);
        t.start();
        return s;
    }

    private HttpProxyServer start(String script, DestinationPolicy policy, RequestMirror mirror) throws Exception {
        ScriptedProxy scripted = ScriptedProxy.builder(script, "egress.star").build();
        var bootstrap = MicroProxy.bootstrap().withPort(0).withDestinationPolicy(policy)
                .withFiltersSource(scripted).withChainProxyManager(scripted);
        if (mirror != null) bootstrap.withRequestMirror(mirror);
        HttpProxyServer proxy = bootstrap.start();
        closeables.add(proxy::abort);
        return proxy;
    }

    @Test
    void aChainedProxyTheUpstreamHookReturnsIsJudged() throws Exception {
        HttpServer origin = origin();
        AtomicInteger hits = new AtomicInteger();
        ServerSocket other = counting("127.0.0.2", hits);
        DestinationPolicy policy = DestinationPolicy.builder().allow("127.0.0.1/32").build();
        for (String upstream : List.of("http://169.254.169.254:80", "http://168.63.129.16:80", "http://[fd00:ec2::254]:80",
                "http://127.0.0.2:" + other.getLocalPort(), "socks5://127.0.0.2:" + other.getLocalPort())) {
            HttpProxyServer proxy = start("def upstream(req, ctx):\n    return \"" + upstream + "\"\n", policy, null);
            int status = get(client(proxy), url(origin, "/")).statusCode();
            assertEquals(403, status, upstream);
            proxy.abort();
        }
        assertEquals(0, hits.get(), "the proxy connected to the address a script chose for a chained proxy");
        // the control: the same proxy, where the policy allows its address
        HttpProxyServer allowed = start("def upstream(req, ctx):\n    return \"http://127.0.0.2:" + other.getLocalPort() + "\"\n",
                DestinationPolicy.builder().allow("127.0.0.0/8").build(), null);
        get(client(allowed), url(origin, "/"));
        TestSupport.eventually("the chained proxy got the connection", () -> hits.get() >= 1);
    }

    @Test
    void theProxyIsNotAChainedProxyOfItself() throws Exception {
        HttpServer origin = origin();
        int admin;
        try (ServerSocket free = new ServerSocket(0, 1, TestSupport.LOOPBACK)) {
            admin = free.getLocalPort();
        }
        ScriptedProxy self = ScriptedProxy.builder("def upstream(req, ctx):\n    return \"socks5://127.0.0.1:" + admin
                + "\"\n", "self.star").build();
        HttpProxyServer proxy = MicroProxy.bootstrap().withPort(0).withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, admin))
                .withDestinationPolicy(DestinationPolicy.builder().allow("127.0.0.0/8").build())
                .withFiltersSource(self).withChainProxyManager(self).withMetrics(true).start();
        closeables.add(proxy::abort);
        assertEquals(403, get(client(proxy), url(origin, "/")).statusCode());
        assertEquals(1, org.microproxy.MetricsAssertions.value(proxy.getStats(), "destination.denied.self_destination"));
    }

    @Test
    void aMirrorTargetAScriptChoosesIsJudged() throws Exception {
        HttpServer origin = origin();
        AtomicInteger chosenHits = new AtomicInteger();
        ServerSocket chosen = counting("127.0.0.2", chosenHits);
        RequestMirror mirror = RequestMirror.builder().target("http://203.0.113.9:9").percent(0).build();
        String script = "def on_request(req, ctx):\n    req.mirror = \"127.0.0.2:" + chosen.getLocalPort() + "\"\n";
        HttpProxyServer proxy = start(script, DestinationPolicy.builder().allow("127.0.0.1/32").build(), mirror);
        assertEquals(200, get(client(proxy), url(origin, "/")).statusCode());
        TestSupport.eventually("the copy to have failed", () -> mirror.failed() == 1);
        Thread.sleep(300);
        assertEquals(0, chosenHits.get(), "the proxy connected to an internal address a script chose for a copy");
        proxy.abort();
        RequestMirror again = RequestMirror.builder().target("http://203.0.113.9:9").percent(0).build();
        HttpProxyServer allowed = start(script, DestinationPolicy.builder().allow("127.0.0.0/8").build(), again);
        assertEquals(200, get(client(allowed), url(origin, "/")).statusCode());
        TestSupport.eventually("the copy an allowance lets through", () -> chosenHits.get() == 1);
        assertTrue(again.failed() == 0);
    }
}
