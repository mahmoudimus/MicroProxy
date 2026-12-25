package org.microproxy.extras;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.microproxy.ClientDetails;
import org.microproxy.FlowContext;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

class ServerCheckTest {

    private static HttpRequest request(String host) {
        HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/path?token=SECRET");
        r.headers().set("Host", host);
        return r;
    }

    /** A client that sends many such requests does not fill the log. */
    @Test
    void saysItOnceInTenMinutes() {
        AtomicLong now = new AtomicLong(Long.MAX_VALUE - 5); // (nanoTime may overflow.)
        ServerCheck check = new ServerCheck("addon", now::get);
        FlowContext ctx = new FlowContext(1, () -> null, () -> null, new ClientDetails());
        String first = check.line(request("bank.test"), ctx);
        assertTrue(first.startsWith("addon: not applied to 1 request(s), last GET bank.test"), first);
        assertFalse(first.contains("SECRET"), first);
        for (int i = 0; i < 1000; i++) assertNull(check.line(request("bank.test"), ctx));
        now.addAndGet(ServerCheck.LOG_EVERY_NANOS - 1);
        assertNull(check.line(request("bank.test"), ctx));
        now.incrementAndGet();
        String next = check.line(request("bank.test"), ctx);
        assertNotNull(next);
        assertTrue(next.startsWith("addon: not applied to 1002 request(s)"), next);
    }

    /** A context that says nothing of the server vouches for none. */
    @Test
    void aServerThatIsNotKnownIsNotVerified() {
        FlowContext ctx = new FlowContext(1, () -> null, () -> null, new ClientDetails());
        assertFalse(ServerCheck.verified(request("bank.test"), ctx));
        assertFalse(ServerCheck.matchesServer(FlowFilter.parse("!~d evil.test"), request("bank.test"), ctx));
        assertFalse(ServerCheck.matchesServer(FlowFilter.parse("~m GET | ~d bank.test"), request("bank.test"), ctx));
        assertTrue(ServerCheck.matchesServer(FlowFilter.parse("~m GET"), request("bank.test"), ctx));
    }
}
