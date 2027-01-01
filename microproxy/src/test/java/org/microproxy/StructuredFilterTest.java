package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.echo;
import static org.microproxy.TestSupport.echoedBody;
import static org.microproxy.TestSupport.origin;
import static org.microproxy.TestSupport.send;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpServer;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentSkipListSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.impl.StructuredChild;

/** Filters that have structured child tasks work for them, in a scope that is opened and closed within one callback. */
class StructuredFilterTest {

    private final HttpServer origin = origin(echo());
    private final Set<String> callbacks = new ConcurrentSkipListSet<>();
    private final List<String> failures = new CopyOnWriteArrayList<>();
    private final AtomicInteger ended = new AtomicInteger();
    private HttpProxyServer proxy;

    @AfterEach
    void stop() {
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    private void child(String callback) {
        callbacks.add(callback);
        try {
            if (!"done".equals(StructuredChild.call(() -> "done"))) failures.add(callback);
        } catch (Exception e) {
            failures.add(callback + ": " + e);
        }
    }

    /** Filters that do so in every callback there is, and otherwise nothing. */
    private HttpFilters inEveryCallback() {
        InvocationHandler handler = (filters, method, args) -> {
            if (method.getDeclaringClass() == Object.class) return method.invoke(this, args);
            child(method.getName());
            if (method.getName().equals("exchangeEnded")) ended.incrementAndGet();
            return InvocationHandler.invokeDefault(filters, method, args);
        };
        return (HttpFilters) Proxy.newProxyInstance(HttpFilters.class.getClassLoader(), new Class<?>[] {HttpFilters.class}, handler);
    }

    private void start(HttpProxyServerBootstrap bootstrap) {
        proxy = bootstrap.withPort(0).withFiltersSource(new HttpFiltersSource() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest originalRequest, FlowContext ctx) {
                child("filterRequest");
                return inEveryCallback();
            }
        }).start();
    }

    private void exchanges(HttpClient client, String url) {
        for (int i = 0; i < 2; i++) {
            HttpResponse<String> response = send(client, HttpRequest.newBuilder(URI.create(url))
                    .POST(HttpRequest.BodyPublishers.ofString("body")).build());
            assertEquals(200, response.statusCode());
            assertEquals("body", echoedBody(response.body()));
        }
        // (The last callback may come after the client has its answer.)
        TestSupport.eventually("both exchanges ended", () -> ended.get() == 2);
        assertEquals(List.of(), failures);
        for (String callback : List.of("filterRequest", "clientToProxyRequest", "proxyToServerRequest", "proxyToServerConnectionStarted",
                "proxyToServerRequestSending", "serverToProxyResponse", "proxyToClientResponse", "exchangeEnded")) {
            assertTrue(callbacks.contains(callback), callback + " not among " + callbacks);
        }
    }

    @Test
    void everyCallbackOfAForwardProxyMayHaveAStructuredScope() {
        start(TestBootstrap.bootstrap());
        exchanges(client(proxy), url(origin, "/"));
    }

    /** There the thread's values change as the request moves to its server. */
    @Test
    void everyCallbackOfARequestToAClusterMayHaveAStructuredScope() {
        UpstreamCluster cluster = UpstreamCluster.builder("c", "http").endpoint("127.0.0.1", origin.getAddress().getPort()).build();
        start(TestBootstrap.bootstrap().withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(cluster))));
        exchanges(HttpClient.newHttpClient(), "http://127.0.0.1:" + proxy.getListenAddress().getPort() + "/");
    }
}
