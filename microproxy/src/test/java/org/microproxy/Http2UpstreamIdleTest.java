package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.impl.Http2OriginsProbe;
import org.microproxy.impl.WaitsProbe;

/** The end of an HTTP/2 connection to a server that clients share, and that no request uses. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class Http2UpstreamIdleTest {

    /** Once the connection is found idle no request gets a stream on it, which would fail as it closes. */
    @Test
    void anIdleConnectionTakesNoStreamAsItCloses() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        try (H2TestOrigin server = new H2TestOrigin(null, options, s -> s.respond(200, true))) {
            HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withSharedServerConnectionPool(true)
                    .withReverseProxy("h2c://localhost:" + server.port()).withIdleConnectionTimeout(1).start();
            try {
                assertEquals(200, status(proxy));
                BooleanSupplier stream = Http2OriginsProbe.stream(proxy);
                ReentrantLock lock = WaitsProbe.http2Lock(proxy);
                // (What closes it takes it off the list first, for which it needs the lock.)
                lock.lock();
                try {
                    TestSupport.eventually("it is about to close", lock::hasQueuedThreads);
                    assertFalse(stream.getAsBoolean());
                } finally {
                    lock.unlock();
                }
                assertEquals(200, status(proxy));
                assertEquals(2, server.accepts.get());
            } finally {
                proxy.abort();
            }
        }
    }

    private static int status(HttpProxyServer proxy) throws Exception {
        try (H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), "localhost")) {
            return client.open(client.request("GET", "/"), true).status();
        }
    }
}
