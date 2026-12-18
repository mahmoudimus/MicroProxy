package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.TestSupport;
import org.microproxy.tls.CertificateAuthority;

/**
 * The proxy without the optional {@code http2-codec} and {@code http3-codec} modules, for real: its
 * classes are loaded by a class loader that sees them and nothing of the codecs, and plain and
 * intercepted requests still work, which they would not if any class on their path (and the
 * verifier's) needed a codec. HTTP/2 to clients and servers, on by default, falls back to
 * HTTP/1.1 there; enabling any kind of HTTP/2 explicitly fails at startup, and so does building an
 * HTTP/3 frame pipeline.
 */
class Http2CodecAbsentTest {

    private URLClassLoader isolated;
    private HttpServer origin;
    private HttpServer httpsOrigin;
    private final CertificateAuthority originCa = CertificateAuthority.generate("Codec-Absent Origin CA");

    @BeforeEach
    void setUp() throws Exception {
        // Only the proxy's own classes (target/classes), over the platform class loader.
        URL classes = ClientConnection.class.getProtectionDomain().getCodeSource().getLocation();
        isolated = new URLClassLoader(new URL[] {classes}, ClassLoader.getPlatformClassLoader());
        origin = TestSupport.origin(TestSupport.fixed(200, "plain"));
        httpsOrigin = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"), TestSupport.fixed(200, "tls"));
    }

    @AfterEach
    void tearDown() throws Exception {
        origin.stop(0);
        httpsOrigin.stop(0);
        isolated.close();
    }

    /** {@code DestinationPolicy.permitAll()} with any CONNECT port and IP literals, as {@link TestBootstrap} does, in the isolated classes. */
    private Object anywhere() throws Exception {
        Class<?> policy = load("org.microproxy.DestinationPolicy");
        Object builder = policy.getMethod("toBuilder").invoke(policy.getMethod("permitAll").invoke(null));
        Class<?> type = builder.getClass();
        type.getMethod("connectAnyPort", boolean.class).invoke(builder, true);
        type.getMethod("connectIpLiterals", boolean.class).invoke(builder, true);
        return type.getMethod("build").invoke(builder);
    }

    private Class<?> load(String name) throws ClassNotFoundException {
        return isolated.loadClass(name);
    }

    /** A bootstrap from the isolated classes, with a MITM manager trusting the test origin. */
    private Object bootstrap(Object proxyCa) throws Exception {
        Class<?> bootstrapType = load("org.microproxy.HttpProxyServerBootstrap");
        Object b = load("org.microproxy.MicroProxy").getMethod("bootstrap").invoke(null);
        Class<?> destinationPolicy = load("org.microproxy.DestinationPolicy");
        load("org.microproxy.HttpProxyServerBootstrap").getMethod("withDestinationPolicy", destinationPolicy)
                .invoke(b, anywhere());
        bootstrapType.getMethod("withPort", int.class).invoke(b, 0);
        Class<?> caType = load("org.microproxy.tls.CertificateAuthority");
        Object mitm = load("org.microproxy.tls.CertificateAuthorityMitmManager")
                .getConstructor(caType, SSLContext.class).newInstance(proxyCa, originCa.clientContext());
        bootstrapType.getMethod("withManInTheMiddle", load("org.microproxy.MitmManager")).invoke(b, mitm);
        return b;
    }

    private Object start(Object bootstrap) throws Exception {
        return load("org.microproxy.HttpProxyServerBootstrap").getMethod("start").invoke(bootstrap);
    }

    @Test
    void theCodecIsInvisibleToTheIsolatedClasses() throws Exception {
        assertThrows(ClassNotFoundException.class, () -> load("io.github.mahmoudimus.http2.FrameReader"));
        Method available = load("org.microproxy.impl.Http2Support").getDeclaredMethod("available");
        available.setAccessible(true);
        assertFalse((Boolean) available.invoke(null));
    }

    @Test
    void plainAndInterceptedRequestsWorkWithoutTheCodec() throws Exception {
        Object proxyCa = load("org.microproxy.tls.CertificateAuthority").getMethod("generate", String.class)
                .invoke(null, "Codec-Absent Proxy CA");
        Object server = start(bootstrap(proxyCa));
        Class<?> serverType = load("org.microproxy.HttpProxyServer");
        try {
            InetSocketAddress address = (InetSocketAddress) serverType.getMethod("getListenAddress").invoke(server);
            SSLContext trust = (SSLContext) proxyCa.getClass().getMethod("clientContext").invoke(proxyCa);
            HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
                    .proxy(java.net.ProxySelector.of(address)).sslContext(trust).build();
            HttpResponse<String> plain = TestSupport.get(client, TestSupport.url(origin, "/"));
            assertEquals("plain", plain.body());
            HttpResponse<String> intercepted = TestSupport.get(client, TestSupport.localhostUrl(httpsOrigin, "/"));
            assertEquals("tls", intercepted.body());
        } finally {
            serverType.getMethod("abort").invoke(server);
        }
    }

    @Test
    void aGrpcAuthorizationServiceNeedsTheCodecAndAnHttpOneDoesNot() throws Exception {
        Class<?> type = load("org.microproxy.extras.ExternalAuthorization");
        Method build = load("org.microproxy.extras.ExternalAuthorization$Builder").getMethod("build");
        Method service = build.getDeclaringClass().getMethod("service", java.net.URI.class);
        Object http = service.invoke(type.getMethod("builder").invoke(null), java.net.URI.create("http://a"));
        ((AutoCloseable) build.invoke(http)).close();
        Object grpc = service.invoke(type.getMethod("builder").invoke(null), java.net.URI.create("grpc://a"));
        Throwable missing = assertThrows(java.lang.reflect.InvocationTargetException.class, () -> build.invoke(grpc)).getCause();
        assertTrue(missing.getMessage().contains("http2-codec"), missing.toString());
    }

    /** A pass-through FrameInterceptor from the isolated classes. */
    private Object passThrough(Class<?> interceptorType) {
        return Proxy.newProxyInstance(isolated, new Class<?>[] {interceptorType}, (proxy, method, args) -> switch (method.getName()) {
            case "intercept" -> args[0];
            case "hashCode" -> System.identityHashCode(proxy);
            case "equals" -> proxy == args[0];
            default -> "pass-through";
        });
    }

    /**
     * Without http2-codec and http3-codec: the frame API loads, a proxy with an interceptor (which
     * only HTTP/2 would use) serves HTTP/1 as before, and the HTTP/3 pipeline says the codec is
     * missing instead of failing to link.
     */
    @Test
    void theFrameApiWorksWithoutEitherCodec() throws Exception {
        assertThrows(ClassNotFoundException.class, () -> load("io.github.mahmoudimus.http3.Http3FrameReader"));
        Class<?> interceptorType = load("org.microproxy.frames.FrameInterceptor");
        Object interceptor = passThrough(interceptorType);
        Class<?> pipeline = load("org.microproxy.frames.Http3FramePipeline");
        assertFalse((Boolean) pipeline.getMethod("available").invoke(null));
        Object builder = pipeline.getMethod("builder", interceptorType).invoke(null, interceptor);
        InvocationTargetException missing = assertThrows(InvocationTargetException.class,
                () -> builder.getClass().getMethod("build").invoke(builder));
        assertTrue(missing.getCause() instanceof IllegalStateException, String.valueOf(missing.getCause()));
        assertTrue(missing.getCause().getMessage().contains("http3-codec"), missing.getCause().getMessage());

        Object proxyCa = load("org.microproxy.tls.CertificateAuthority").getMethod("generate", String.class)
                .invoke(null, "Codec-Absent Frames CA");
        Object b = bootstrap(proxyCa);
        load("org.microproxy.HttpProxyServerBootstrap").getMethod("withFrameInterceptor", interceptorType).invoke(b, interceptor);
        Object server = start(b);
        Class<?> serverType = load("org.microproxy.HttpProxyServer");
        try {
            InetSocketAddress address = (InetSocketAddress) serverType.getMethod("getListenAddress").invoke(server);
            SSLContext trust = (SSLContext) proxyCa.getClass().getMethod("clientContext").invoke(proxyCa);
            HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
                    .proxy(java.net.ProxySelector.of(address)).sslContext(trust).build();
            assertEquals("plain", TestSupport.get(client, TestSupport.url(origin, "/")).body());
            assertEquals("tls", TestSupport.get(client, TestSupport.localhostUrl(httpsOrigin, "/")).body());
        } finally {
            serverType.getMethod("abort").invoke(server);
        }
    }

    /**
     * HTTP/2 is on by default, but not without the codec: a client offering {@code h2} on an
     * intercepted session gets HTTP/1.1, with no flag to say so.
     */
    @Test
    void theDefaultsFallBackToHttp1() throws Exception {
        Object proxyCa = load("org.microproxy.tls.CertificateAuthority").getMethod("generate", String.class)
                .invoke(null, "Codec-Absent Defaults CA");
        Object server = start(bootstrap(proxyCa));
        Class<?> serverType = load("org.microproxy.HttpProxyServer");
        try {
            InetSocketAddress address = (InetSocketAddress) serverType.getMethod("getListenAddress").invoke(server);
            SSLContext trust = (SSLContext) proxyCa.getClass().getMethod("clientContext").invoke(proxyCa);
            HttpClient h2 = HttpClient.newBuilder().version(HttpClient.Version.HTTP_2)
                    .proxy(java.net.ProxySelector.of(address)).sslContext(trust).build();
            HttpResponse<String> intercepted = TestSupport.get(h2, TestSupport.localhostUrl(httpsOrigin, "/"));
            assertEquals("tls", intercepted.body());
            assertEquals(HttpClient.Version.HTTP_1_1, intercepted.version());
        } finally {
            serverType.getMethod("abort").invoke(server);
        }
    }

    @Test
    void enablingHttp2OfAnyKindFailsAtStartup() throws Exception {
        Class<?> bootstrapType = load("org.microproxy.HttpProxyServerBootstrap");
        for (String option : new String[] {"withHttp2", "withHttp2Upstream", "withHttp2Cleartext"}) {
            Object b = load("org.microproxy.MicroProxy").getMethod("bootstrap").invoke(null);
            Class<?> destinationPolicy = load("org.microproxy.DestinationPolicy");
            load("org.microproxy.HttpProxyServerBootstrap").getMethod("withDestinationPolicy", destinationPolicy)
                    .invoke(b, anywhere());
            bootstrapType.getMethod("withPort", int.class).invoke(b, 0);
            bootstrapType.getMethod(option, boolean.class).invoke(b, true);
            InvocationTargetException e = assertThrows(InvocationTargetException.class, () -> start(b));
            assertTrue(e.getCause() instanceof IllegalStateException, option + ": " + e.getCause());
            assertTrue(e.getCause().getMessage().contains("http2-codec"), e.getCause().getMessage());
        }
    }
}
