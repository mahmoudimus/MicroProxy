package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;

import io.github.mahmoudimus.http2.ErrorCode;
import java.io.EOFException;
import java.io.IOException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import org.junit.jupiter.api.Test;

/**
 * What a failed read or write on an HTTP/2 connection to a chained proxy means for its streams:
 * the peer's reset or close ({@link Http2UpstreamConnection.PeerEnded}), unless the connection
 * was closing on its own. The write path ({@code Http2Endpoint.write}, {@code writeFailed}) uses
 * the same classification as the reader; a write that fails because the peer reset is raced by the
 * reader noticing the reset, so the classification is tested here rather than through that race.
 */
class Http2UpstreamPeerEndedTest {

    @Test
    void aWriteThatFailedWithAResetIsThePeersReset() {
        SocketException broken = new SocketException("Broken pipe");
        IOException ended = Http2UpstreamConnection.peerEnded(broken, false, null, "chained proxy");
        Http2UpstreamConnection.PeerEnded peer = assertInstanceOf(Http2UpstreamConnection.PeerEnded.class, ended);
        assertEquals(Http2UpstreamConnection.PeerEnded.Kind.RESET, peer.kind);
        assertSame(broken, peer.getCause());
    }

    /**
     * The server closing on the GOAWAY of a shutdown (a retired connection's drain timeout, say)
     * may be read before the shutdown closes the connection: its streams end for the shutdown's
     * reason all the same, so that the drain timeout's cut is not counted against the server.
     */
    @Test
    void anEndAfterTheProxyBeganToShutTheConnectionDownIsTheProxys() {
        IOException drain = new UpstreamConnectionLimits.DrainTimedOut("drain timeout after it was retired");
        assertSame(drain, Http2UpstreamConnection.peerEnded(new EOFException(), false, drain, null, "server"));
        assertSame(drain, Http2UpstreamConnection.peerEnded(new SocketException("Connection reset"), false, drain,
                null, "server"));
    }

    /** A failure the reader finds on its own (a protocol error, a timeout) stays as it was, shutdown or not. */
    @Test
    void aFailureOtherThanTheConnectionsEndStaysAsItWasThoughTheProxyShutsItDown() {
        IOException drain = new UpstreamConnectionLimits.DrainTimedOut("drain timeout after it was retired");
        IOException protocol = new IOException("invalid frame from the server");
        assertSame(protocol, Http2UpstreamConnection.peerEnded(protocol, false, drain, null, "server"));
        IOException timeout = new SocketTimeoutException("the server stopped reading");
        assertSame(timeout, Http2UpstreamConnection.peerEnded(timeout, false, drain, null, "server"));
    }

    @Test
    void aWriteThatFailedWhileTheConnectionWasClosingStaysAsItWas() {
        SocketException closed = new SocketException("Socket closed");
        assertSame(closed, Http2UpstreamConnection.peerEnded(closed, true, null, "chained proxy"));
    }

    @Test
    void aTimeoutOrOtherFailureStaysAsItWas() {
        IOException timeout = new SocketTimeoutException("the server stopped reading");
        assertSame(timeout, Http2UpstreamConnection.peerEnded(timeout, false, null, "chained proxy"));
    }

    @Test
    void anEndOfStreamIsClosedUnlessAGoAwayWithAnErrorCameFirst() {
        Http2UpstreamConnection.PeerEnded closed = assertInstanceOf(Http2UpstreamConnection.PeerEnded.class,
                Http2UpstreamConnection.peerEnded(new EOFException(), false, null, "chained proxy"));
        assertEquals(Http2UpstreamConnection.PeerEnded.Kind.CLOSED, closed.kind);
        Http2UpstreamConnection.PeerEnded reset = assertInstanceOf(Http2UpstreamConnection.PeerEnded.class,
                Http2UpstreamConnection.peerEnded(new EOFException(), false, ErrorCode.INTERNAL_ERROR, "chained proxy"));
        assertEquals(Http2UpstreamConnection.PeerEnded.Kind.RESET, reset.kind);
        assertEquals(ErrorCode.INTERNAL_ERROR, reset.code);
    }

    /**
     * A request's write that fails once the proxy began to shut the connection down (its drain
     * timeout, say) fails for the shutdown's reason, which the exchange then sees, the write's own
     * failure kept beside it.
     */
    @Test
    void aWriteThatFailsAsTheProxyShutsTheConnectionDownFailsForTheShutdown() {
        IOException drain = new UpstreamConnectionLimits.DrainTimedOut("HTTP/2 connection to the server closed: drain");
        for (IOException failure : new IOException[] {new SocketException("Connection reset"),
                new IOException("HTTP/2 connection closed")}) {
            IOException thrown = Http2UpstreamConnection.writeFailure(failure, drain);
            assertSame(drain, thrown.getCause());
            assertSame(failure, thrown.getSuppressed()[0]);
            assertEquals(true, UpstreamConnectionLimits.drainCut(new IOException("write to server failed", thrown)));
        }
    }

    /** Without a shutdown, a failed write fails as it was. */
    @Test
    void aWriteThatFailsWithoutAShutdownFailsAsItWas() {
        IOException failure = new SocketException("Connection reset");
        assertSame(failure, Http2UpstreamConnection.writeFailure(failure, null));
    }
}
