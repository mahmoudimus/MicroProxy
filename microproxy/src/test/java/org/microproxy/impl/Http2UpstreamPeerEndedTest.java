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
}
