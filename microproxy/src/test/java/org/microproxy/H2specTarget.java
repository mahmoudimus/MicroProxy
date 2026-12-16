package org.microproxy;

import java.nio.charset.StandardCharsets;
import org.microproxy.frames.FrameInterceptor;
import org.microproxy.frames.Http2Frame;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;

/**
 * The proxy as a target for h2spec (an HTTP/2 conformance tester), run by CI: h2c with prior
 * knowledge on the plain listener, with a filter that reads each request and answers it with 200
 * itself, so h2spec's requests (origin-form, {@code :authority} naming the proxy) succeed without
 * an origin server.
 *
 * <pre>{@code java -cp <classes> org.microproxy.H2specTarget [port]}</pre>
 *
 * <p>With {@code -Dh2spec.intercept=true}, every frame goes through a frame interceptor that
 * returns an equal copy of it, so conformance is checked with interception in the way. With {@code
 * -Dh2spec.cleartextOnly=true}, the listener serves h2c alone ({@link
 * HttpProxyServerBootstrap#withHttp2CleartextOnly}), so that a connection without the preface is
 * an HTTP/2 connection error rather than an HTTP/1 connection, as h2spec's {@code http2/3.5/2}
 * expects.
 */
public final class H2specTarget {

    private H2specTarget() {}

    public static void main(String[] args) {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 8080;
        HttpProxyServer server = start(port);
        System.out.println("h2spec target listening on " + server.getListenAddress());
        Runtime.getRuntime().addShutdownHook(new Thread(server::stop, "h2spec-target-shutdown"));
    }

    /** Returns copies of frames, so each one is converted, checked and rebuilt. */
    static final FrameInterceptor COPYING = (frame, direction, ctx) -> switch (frame) {
        case Http2Frame.Data d -> d.withData(d.data().clone());
        case Http2Frame.Headers h -> h.withFields(h.fields());
        case Http2Frame.Settings s when !s.ack() -> s.withValues(s.values());
        case Http2Frame.RstStream r -> r.withErrorCode(r.errorCode());
        case Http2Frame.GoAway g -> g.withDebugData(g.debugData().clone());
        default -> frame;
    };

    static HttpProxyServer start(int port) {
        return TestBootstrap.bootstrap()
                .withPort(port)
                .withFrameInterceptor(Boolean.getBoolean("h2spec.intercept") ? COPYING : null)
                .withHttp2Cleartext(true)
                .withHttp2CleartextOnly(Boolean.getBoolean("h2spec.cleartextOnly"))
                // Requests name the proxy itself as the authority (h2spec's -h/-p): answer them here.
                .withAllowRequestToOriginServer(true)
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public int getMaximumRequestBufferSizeInBytes() {
                        // Read the whole request first, so malformed bodies are seen before the answer.
                        return 1 << 20;
                    }

                    @Override
                    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext ctx) {
                        return new HttpFiltersAdapter(originalRequest, ctx) {
                            @Override
                            public HttpResponse clientToProxyRequest(HttpObject httpObject) {
                                // Large enough for the flow-control cases, which need more DATA than a window.
                                byte[] body = "ok\n".repeat(400).getBytes(StandardCharsets.US_ASCII);
                                HttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                                        HttpResponseStatus.OK, body);
                                response.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/plain");
                                return response;
                            }
                        };
                    }
                })
                .start();
    }
}
