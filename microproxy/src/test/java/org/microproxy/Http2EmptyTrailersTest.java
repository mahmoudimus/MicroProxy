package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.HeaderField;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;

/** A request's trailers of which HTTP/2 carries no field: DATA ends it, not a HEADERS frame without a field. */
class Http2EmptyTrailersTest {

    /** How the proxy relays the body: straight through, piece by piece through a filter, or whole. */
    private enum Body { RELAYED, FILTERED, AGGREGATED }

    @ParameterizedTest
    @EnumSource
    void aRequestEndsWithoutThem(Body how) throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        AtomicInteger kept = new AtomicInteger();
        try (H2TestOrigin origin = new H2TestOrigin(null, options, stream -> {
            byte[] body = stream.readBody();
            if ("yes".equals(stream.trailer("kept"))) kept.incrementAndGet();
            stream.respond(200, false);
            stream.data(body, true);
        })) {
            HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true)
                    .withReverseProxy(ReverseProxyMode.parse("h2c://127.0.0.1:" + origin.port()))
                    .withFiltersSource(new HttpFiltersSourceAdapter() {
                        @Override
                        public int getMaximumRequestBufferSizeInBytes() {
                            return how == Body.AGGREGATED ? 1024 : 0;
                        }

                        @Override
                        public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                            if (how != Body.FILTERED) return new HttpFiltersAdapter(request);
                            return new HttpFiltersAdapter(request) {
                                @Override
                                public HttpResponse proxyToServerRequest(HttpObject o) {
                                    return null;
                                }
                            };
                        }
                    }).start();
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "example.test").handshake()) {
                List<HeaderField> none = List.of(new HeaderField("te", "trailers"));
                c.headers(1, c.request("POST", "/"), false);
                c.headers(1, none, true);
                assertEquals("", c.response(1).text());
                c.headers(3, c.request("POST", "/"), false);
                c.data(3, new byte[] {'x'}, false);
                c.headers(3, none, true);
                assertEquals("x", c.response(3).text());
                String answer = TestSupport.rawExchange(proxy.getListenAddress(), "POST / HTTP/1.1\r\nHost: example.test\r\n"
                        + "Connection: close\r\nTransfer-Encoding: chunked\r\n\r\n1\r\ny\r\n0\r\nTE: trailers\r\n\r\n");
                assertTrue(answer.startsWith("HTTP/1.1 200 "), answer);
                assertEquals(0, origin.trailers.get());
                c.headers(5, c.request("POST", "/"), false);
                c.data(5, new byte[] {'z'}, false);
                c.headers(5, List.of(none.getFirst(), new HeaderField("kept", "yes")), true);
                assertEquals("z", c.response(5).text());
                assertEquals(1, kept.get());
                assertEquals(1, origin.trailers.get());
            } finally {
                proxy.abort();
            }
        }
    }
}
