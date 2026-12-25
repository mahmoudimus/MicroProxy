package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.HeaderField;
import java.io.EOFException;
import java.io.IOException;
import java.net.Socket;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** An assertion that fails on a thread of a test's own fails the test ({@link UnseenAssertions}). */
class UnseenAssertionsTest {

    private static Thread.Builder thread(boolean virtual) {
        return (virtual ? Thread.ofVirtual() : Thread.ofPlatform()).name("another");
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void anAssertionOnAnotherThreadIsSeen(boolean virtual) throws Exception {
        thread(virtual).start(() -> assertEquals(1, 2)).join();
        AssertionError seen = assertThrows(AssertionError.class, UnseenAssertions::check);
        assertEquals("on the thread \"another\", thrown during UnseenAssertionsTest.anAssertionOnAnotherThreadIsSeen:"
                + " expected: <1> but was: <2>", seen.getMessage());
        assertTrue(Arrays.stream(seen.getStackTrace())
                .anyMatch(f -> f.getClassName().equals(UnseenAssertionsTest.class.getName())), "its own stack");
        UnseenAssertions.check(); // (told once)
    }

    /** The test that it fails is not to be taken for the one at fault. */
    @Test
    void aLateOneNamesTheTestItCameAfter() throws Exception {
        UnseenAssertions.now("ATest.before", false);
        try {
            thread(false).start(() -> assertEquals(1, 2)).join();
            thread(true).start(() -> assertEquals(3, 4)).join();
        } finally {
            UnseenAssertions.now("UnseenAssertionsTest.aLateOneNamesTheTestItCameAfter", true);
        }
        AssertionError seen = assertThrows(AssertionError.class, UnseenAssertions::check);
        assertEquals("on the thread \"another\", thrown after ATest.before: expected: <1> but was: <2>", seen.getMessage());
        assertEquals("on the thread \"another\", thrown after ATest.before: expected: <3> but was: <4>",
                seen.getSuppressed()[0].getMessage());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void whatFailsOnPurposeIsNot(boolean virtual) throws Exception {
        thread(virtual).start(() -> {
            throw new AssertionError("on purpose");
        }).join();
        UnseenAssertions.check();
    }

    /** A handler that was there before gets every exception, and one that a test sets for itself is alone. */
    @Test
    void otherHandlersKeepWorking() throws Exception {
        Thread.UncaughtExceptionHandler found = Thread.getDefaultUncaughtExceptionHandler();
        List<Throwable> told = new ArrayList<>();
        try {
            Thread.setDefaultUncaughtExceptionHandler((t, e) -> told.add(e));
            thread(false).start(() -> assertEquals(1, 2)).join();
            assertEquals(1, told.size());
            UnseenAssertions.check(); // (the test's own handler had it)
            UnseenAssertions.install();
            thread(true).start(() -> assertEquals(3, 4)).join();
            assertEquals(2, told.size());
            assertSame(told.getLast(), assertThrows(AssertionError.class, UnseenAssertions::check).getCause());
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(found);
        }
    }

    /** What a test server's handler throws while its client is there fails the test, whatever it is. */
    @ParameterizedTest
    @ValueSource(strings = {"its own", "a timeout", "no I/O"})
    void aServersHandlerThatFails(String how) throws Exception {
        CountDownLatch thrown = new CountDownLatch(1);
        try (TestSupport.RawServer server = TestSupport.rawServer(s -> {
            thrown.countDown();
            switch (how) {
                case "its own" -> throw new IOException("mine");
                case "a timeout" -> {
                    s.setSoTimeout(1);
                    s.getInputStream().read();
                }
                default -> throw new IllegalStateException("mine");
            }
        }); Socket client = new Socket(TestSupport.LOOPBACK, server.port())) {
            thrown.await();
            // (The server closes it once that is told.)
            assertEquals(-1, client.getInputStream().read());
        }
        String seen = assertThrows(AssertionError.class, UnseenAssertions::check).getMessage();
        assertTrue(seen.contains("raw server: java."), seen);
    }

    /** What comes of a client that left does not, nor what the test does itself, nor what it says may fail. */
    @ParameterizedTest
    @ValueSource(strings = {"the client's end", "the client's reset", "closed by the test", "may fail"})
    void aServersHandlerThatEnds(String how) throws Exception {
        CountDownLatch over = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            try {
                go.await();
                if (how.equals("may fail")) throw new IllegalStateException("mine");
                if (how.equals("closed by the test")) s.close();
                if (s.getInputStream().read() < 0) throw new EOFException("the client left");
            } finally {
                over.countDown();
            }
        });
        if (how.equals("may fail")) server.mayFail();
        try (server; Socket client = new Socket(TestSupport.LOOPBACK, server.port())) {
            if (how.equals("the client's reset")) client.setSoLinger(true, 0);
            if (how.startsWith("the client's")) client.close();
            go.countDown();
            over.await();
            if (!client.isClosed()) assertEquals(-1, client.getInputStream().read());
        }
        UnseenAssertions.check();
    }

    /** A write on a stream may fail before the origin has read the end of the connection: only one without an end is unseen. */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aStreamsHandlerThatFindsTheConnectionBroken(boolean leaves) throws Exception {
        CountDownLatch thrown = new CountDownLatch(1);
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        try (H2TestOrigin origin = new H2TestOrigin(null, options, s -> {
            thrown.countDown();
            throw new SocketException("Broken pipe");
        }); H2TestClient client = H2TestClient.cleartext(origin.address(), "x.test").handshake()) {
            client.headers(1, List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                    new HeaderField(":authority", "x.test"), new HeaderField(":path", "/")), true);
            thrown.await();
            if (leaves) {
                Thread.sleep(100);
                client.close();
            }
            if (leaves) {
                TestSupport.await(origin.connections.getFirst().over, 20, TimeUnit.SECONDS);
                // (Time enough to be told of it, if it were.)
                Thread.sleep(100);
                UnseenAssertions.check();
            } else {
                TestSupport.eventually("it is told", () -> {
                    try {
                        UnseenAssertions.check();
                        return false;
                    } catch (AssertionError e) {
                        return e.getMessage().contains("Broken pipe");
                    }
                });
            }
        }
    }

    /** A wait whose time is up fails the test on whatever thread it is, also where something catches it. */
    @Test
    void aWaitWhoseTimeIsUp() throws Exception {
        CountDownLatch never = new CountDownLatch(1);
        Thread.ofVirtual().start(() -> {
            try {
                TestSupport.await(never, 1, TimeUnit.MILLISECONDS);
            } catch (Throwable e) {
                // (as a server or a proxy does with its handler's)
            }
        }).join();
        String seen = assertThrows(AssertionError.class, UnseenAssertions::check).getMessage();
        assertTrue(seen.contains("not there after 1 milliseconds"), seen);
        TestSupport.await(new CountDownLatch(0), 1, TimeUnit.MILLISECONDS);
        UnseenAssertions.check();
    }
}
