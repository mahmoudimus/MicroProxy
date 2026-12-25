package org.microproxy.impl;

/** How long a chained proxy may take to open a tunnel, for the tests of {@code org.microproxy}. */
public final class TunnelAnswerProbe {

    private TunnelAnswerProbe() {}

    /** Has chained proxies answer within {@code millis}, if the connect timeout is not longer; 0 for the default. */
    public static void least(int millis) {
        ClientConnection.leastTunnelAnswerMillis = millis > 0 ? millis : DefaultHttpProxyServerBootstrap.IDLE_TIMEOUT_MILLIS;
    }

    /** How long a chained proxy may take to answer with these timeouts, 0 for none. */
    public static int millis(int connect, int idle) {
        return ClientConnection.tunnelAnswerMillis(connect, idle);
    }

    /** How long an agent waits for its proxy's answer, or its relay's, with these timeouts. */
    public static long agentMillis(java.time.Duration handshake, int connectMillis) {
        return TunnelDialer.answerNanos(handshake, connectMillis) / 1_000_000;
    }
}
