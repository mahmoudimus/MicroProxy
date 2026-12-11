package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.frames.FrameInterceptor;
import org.microproxy.frames.Http2Frame;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * gRPC through a reverse tunnel between real gRPC peers ({@link GrpcPeers}): grpcio's client calls
 * the relay in HTTP/2 with prior knowledge, the relay sends each call down the tunnel, and the agent
 * forwards it in HTTP/2 over TLS to grpcio's server, whose CA the agent trusts. The status of each
 * call travels in the response's trailers ({@code grpc-status}), which the client reads as the
 * call's code; the relay's frame interceptor shows those trailers going to the client.
 *
 * <p>Skipped where Python with grpcio is missing, unless {@code -Dgrpc.interop.required=true}.
 */
@Timeout(value = 180, unit = TimeUnit.SECONDS)
class ReverseTunnelGrpcTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Tunnel gRPC Origin CA");

    @TempDir
    Path dir;

    private ReverseTunnelHarness tunnel;

    @AfterEach
    void tearDown() {
        if (tunnel != null) tunnel.close();
    }

    @Test
    @SuppressWarnings("unchecked")
    void unaryAndServerStreamingCallsAndAnErrorCrossTheTunnelWithTheirTrailers() throws Exception {
        GrpcPeers.Server server = new GrpcPeers.Server(dir, ORIGIN_CA);
        // The grpc-status fields the relay's HEADERS frames carry: trailers, or a trailers-only response.
        List<String> statuses = new CopyOnWriteArrayList<>();
        FrameInterceptor trailers = (frame, direction, ctx) -> {
            if (frame instanceof Http2Frame.Headers h && h.get("grpc-status") != null) {
                statuses.add(direction + " grpc-status " + h.get("grpc-status") + (h.endStream() ? " END_STREAM" : ""));
            }
            return frame;
        };
        tunnel = ReverseTunnelHarness.builder("https://localhost:" + server.port).origin(server)
                .relay(b -> b.withHttp2CleartextOnly(true).withFrameInterceptor(trailers))
                // The agent checks the origin's certificate with its MITM manager's client context, as reverse mode does.
                .agent(b -> b.withManInTheMiddle(new CertificateAuthorityMitmManager(
                        CertificateAuthority.generate("unused"), ORIGIN_CA.clientContext())))
                .start();

        Map<String, Map<String, Object>> results = GrpcPeers.callPlaintext(dir,
                "127.0.0.1:" + tunnel.userAddress().getPort(), "unary", "server_streaming", "error");

        Map<String, Object> unary = results.get("unary");
        assertEquals("OK", unary.get("code"), unary.toString());
        assertEquals("hello grpc", unary.get("response"));
        // Binary metadata arrives as it was sent, and the server's trailing metadata with the status.
        Map<String, Object> initial = (Map<String, Object>) unary.get("initial");
        assertEquals(Base64.getEncoder().encodeToString(new byte[] {0, 1, (byte) 0xfe, (byte) 0xff}),
                initial.get("x-client-bin"));
        assertEquals("10", ((Map<String, Object>) unary.get("trailing")).get("x-length"));

        Map<String, Object> serverStreaming = results.get("server_streaming");
        assertEquals("OK", serverStreaming.get("code"), serverStreaming.toString());
        assertEquals(List.of(1000L, 1000L, 1000L, 1000L, 1000L), serverStreaming.get("sizes"));
        assertEquals(List.of(0L, 1L, 2L, 3L, 4L), serverStreaming.get("fills"));

        Map<String, Object> error = results.get("error");
        assertEquals("INVALID_ARGUMENT", error.get("code"), error.toString());
        assertEquals("invalid: bad-input", error.get("details"));
        assertEquals("yes", ((Map<String, Object>) error.get("trailing")).get("x-failure"));

        assertEquals("CALL Echo 10", server.await("CALL Echo 10"));
        assertEquals("CALL Split 5 1000", server.await("CALL Split 5 1000"));
        assertEquals("CALL Fail", server.await("CALL Fail"));
        // Each status came to the user in trailers that end the stream: 0 for the two calls, 3 for the error.
        assertEquals(2, statuses.stream().filter("TO_CLIENT grpc-status 0 END_STREAM"::equals).count(), statuses.toString());
        assertTrue(statuses.contains("TO_CLIENT grpc-status 3 END_STREAM"), statuses.toString());
    }
}
