package org.microproxy;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A server that answers every request with a redirect to a second server, and counts what reaches
 * each: a client that followed the redirect leaves {@link #landings()} above zero. For testing that
 * the requests MicroProxy makes itself (health checks, the request mirror, external authorization,
 * DNS over HTTPS, OTLP export, the agent's upgrade) never follow one.
 */
public final class RedirectTarget implements AutoCloseable {

    private final HttpServer landing;
    private final HttpServer redirector;
    private final AtomicInteger landed = new AtomicInteger();
    private final AtomicInteger redirected = new AtomicInteger();

    /** @param status the redirect's status: 301, 302, 303, 307 or 308 */
    public RedirectTarget(int status) {
        landing = TestSupport.origin(exchange -> {
            landed.incrementAndGet();
            exchange.getRequestBody().readAllBytes();
            byte[] body = "landed".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        redirector = TestSupport.origin(exchange -> {
            redirected.incrementAndGet();
            exchange.getRequestBody().readAllBytes();
            exchange.getResponseHeaders().set("Location", landingUrl(exchange.getRequestURI().getRawPath()));
            exchange.sendResponseHeaders(status, -1);
            exchange.close();
        });
    }

    /** {@return a URL on the redirecting server} */
    public String url(String path) {
        return "http://127.0.0.1:" + redirector.getAddress().getPort() + path;
    }

    /** {@return where the redirect points, for {@code path}} */
    public String landingUrl(String path) {
        return "http://127.0.0.1:" + landing.getAddress().getPort() + path;
    }

    /** {@return the port of the redirecting server} */
    public int port() {
        return redirector.getAddress().getPort();
    }

    /** {@return the requests the redirecting server answered} */
    public int redirects() {
        return redirected.get();
    }

    /** {@return the requests that reached the server the redirect points to} */
    public int landings() {
        return landed.get();
    }

    @Override
    public void close() throws IOException {
        redirector.stop(0);
        landing.stop(0);
    }
}
