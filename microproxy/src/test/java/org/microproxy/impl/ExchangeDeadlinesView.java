package org.microproxy.impl;

import org.microproxy.HttpProxyServer;

/** What tests outside this package may see of a server's {@link ExchangeDeadlines}. */
public final class ExchangeDeadlinesView {

    private ExchangeDeadlinesView() {}

    /** Holds {@code server}'s {@code max_stream_duration} timers up until {@code release} counts down. */
    public static void hold(HttpProxyServer server, java.util.concurrent.CountDownLatch release) {
        ((DefaultHttpProxyServer) server).exchangeDeadlines.hold(release);
    }

    /** How many {@code max_stream_duration} timers of {@code server} wait: armed, not expired, not cancelled. */
    public static int scheduled(HttpProxyServer server) {
        ExchangeDeadlines deadlines = ((DefaultHttpProxyServer) server).exchangeDeadlines;
        return deadlines == null ? 0 : deadlines.scheduled();
    }
}
