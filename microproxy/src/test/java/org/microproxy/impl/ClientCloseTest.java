package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.TestBootstrap;

/** Client connections closed at a bad moment, or that fail to close. */
class ClientCloseTest {

    private DefaultHttpProxyServer server;

    @BeforeEach
    void start() {
        server = (DefaultHttpProxyServer) TestBootstrap.bootstrap().withPort(0).start();
    }

    @AfterEach
    void stop() {
        server.abort();
    }

    /** One that was closed as it started to be served, before its timer was there to be cancelled. */
    @Test
    void anHttp2ConnectionClosedAsItStartsLeavesNoTimer() throws Exception {
        Socket socket = new Socket() {
            @Override
            public InputStream getInputStream() {
                return new ByteArrayInputStream(new byte[0]);
            }

            @Override
            public OutputStream getOutputStream() {
                return OutputStream.nullOutputStream();
            }
        };
        ClientConnection client = new ClientConnection(server, socket);
        Http2Connection connection = new Http2Connection(server, client, socket, new byte[0],
                client.connectionFlowContext(), "", new HostAndPort("localhost", 443));
        connection.closed();
        connection.serve();
        assertTrue(connection.watchdog.isCancelled());
    }

    @Test
    void oneThatFailsToCloseLeavesNoneOfTheOthersOpen() {
        Socket failing = new Socket() {
            @Override
            public void close() {
                throw new IllegalStateException("will not close");
            }
        };
        Socket first = new Socket();
        Socket last = new Socket();
        ClientConnection.closeAll(List.of(new ClientConnection(server, first), new ClientConnection(server, failing),
                new ClientConnection(server, last)));
        assertTrue(first.isClosed() && last.isClosed());
    }
}
