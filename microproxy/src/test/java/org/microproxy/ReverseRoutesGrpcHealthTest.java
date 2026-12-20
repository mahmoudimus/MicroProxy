package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.microproxy.ReverseRoutes.route;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.impl.ClusterHealthProbe;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * A cluster's gRPC health checks against grpcio's server ({@link GrpcPeers}), which answers
 * {@code grpc.health.v1.Health/Check}: over h2c and over TLS, a member passes only on {@code
 * SERVING}, and fails on {@code NOT_SERVING} and on the call's own failure for a service it does
 * not know. The checks' interval is an hour: the first round runs as the proxy starts.
 */
@Timeout(value = 180, unit = TimeUnit.SECONDS)
class ReverseRoutesGrpcHealthTest {

    @TempDir
    Path dir;

    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private HttpProxyServer start(HttpProxyServerBootstrap b, String cluster) {
        HttpProxyServer proxy = b.withReverseRoutes(ReverseRoutes.of(route().to(UpstreamCluster.parse(cluster))))
                .start();
        closeables.add(proxy::abort);
        return proxy;
    }

    /** The member's flags once its first check is done, and its last failure. */
    private static List<String> verdict(HttpProxyServer proxy) {
        TestSupport.eventually("the first check", () -> !ClusterHealthProbe.flags(proxy, "grpc").contains("pending"));
        return java.util.Arrays.asList(ClusterHealthProbe.flags(proxy, "grpc"),
                ClusterHealthProbe.lastFailure(proxy, "grpc", 0));
    }

    private static String check(String settings) {
        return " health_check:type=grpc" + settings + ",interval_ms=3600000,timeout_ms=20000";
    }

    @Test
    void anH2cMemberIsHealthyOnlyWhenItsServiceIsServing() throws Exception {
        GrpcPeers.Server server = GrpcPeers.Server.insecure(dir);
        closeables.add(server);
        String member = "grpc=h2c://127.0.0.1:" + server.port;

        HttpProxyServer whole = start(TestBootstrap.bootstrap().withPort(0), member + check(""));
        assertEquals(java.util.Arrays.asList("healthy", null), verdict(whole));
        assertEquals("CALL Health ", server.await("CALL Health"), "the whole server: the empty name");

        HttpProxyServer named = start(TestBootstrap.bootstrap().withPort(0),
                member + check(",service_name=interop.Interop,authority=api.test"));
        assertEquals(java.util.Arrays.asList("healthy", null), verdict(named));
        server.await("CALL Health interop.Interop");

        HttpProxyServer down = start(TestBootstrap.bootstrap().withPort(0), member + check(",service_name=interop.Down"));
        assertEquals(List.of("/failed_active_hc", "NOT_SERVING"), verdict(down));

        HttpProxyServer unknown = start(TestBootstrap.bootstrap().withPort(0), member + check(",service_name=nope"));
        assertEquals(List.of("/failed_active_hc", "grpc-status 5: unknown service"), verdict(unknown));
    }

    /** Over TLS, with ALPN h2, the member's certificate checked against the name the check names. */
    @Test
    void anHttpsMemberIsCheckedOverTls() throws Exception {
        GrpcPeers.Server server = new GrpcPeers.Server(dir, Http2UpstreamTest.originCa);
        closeables.add(server);
        HttpProxyServerBootstrap trusting = TestBootstrap.bootstrap().withPort(0).withManInTheMiddle(
                new CertificateAuthorityMitmManager(Http2UpstreamTest.proxyCa, Http2UpstreamTest.originCa.clientContext()));
        HttpProxyServer proxy = start(trusting, "grpc=https://127.0.0.1:" + server.port
                + check(",service_name=interop.Interop,sni=localhost"));
        assertEquals(java.util.Arrays.asList("healthy", null), verdict(proxy));

        HttpProxyServer down = start(TestBootstrap.bootstrap().withPort(0).withManInTheMiddle(
                new CertificateAuthorityMitmManager(Http2UpstreamTest.proxyCa, Http2UpstreamTest.originCa.clientContext())),
                "grpc=https://127.0.0.1:" + server.port + check(",service_name=interop.Down,sni=localhost"));
        assertEquals(List.of("/failed_active_hc", "NOT_SERVING"), verdict(down));
    }
}
