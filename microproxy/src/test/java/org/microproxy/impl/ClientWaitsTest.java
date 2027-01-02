package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;

@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ClientWaitsTest {

    private final ClientWaits waits = new ClientWaits();

    /** What was signalled first is not taken either: the lock is held from the signal to the client's leaving. */
    @Test
    void aWaitThatHadItsTurnEndsToo() throws Exception {
        ReentrantLock lock = new ReentrantLock();
        Condition changed = lock.newCondition();
        FutureTask<Boolean> waiter = new FutureTask<>(() -> {
            try (ClientWaits.Scope own = waits.enter()) {
                lock.lock();
                try {
                    assertThrows(ClientConnection.ClientFailure.class, () -> ClientWaits.await(changed, TimeUnit.SECONDS.toNanos(50)));
                } finally {
                    lock.unlock();
                }
                return Thread.currentThread().isInterrupted();
            }
        });
        Thread.ofVirtual().start(waiter);
        TestSupport.eventually("it waits", () -> {
            lock.lock();
            try {
                return lock.hasWaiters(changed);
            } finally {
                lock.unlock();
            }
        });
        lock.lock();
        try {
            changed.signalAll();
            waits.end();
        } finally {
            lock.unlock();
        }
        assertFalse(waiter.get(20, TimeUnit.SECONDS), "left interrupted");
    }

    /** Nothing is taken from when the client is known to leave, though what ends its waits comes later. */
    @Test
    void oneThatIsLeavingTakesNothing() throws Exception {
        List<String> back = new ArrayList<>();
        int[] ends = new int[1];
        try (ClientWaits.Scope own = waits.enter()) {
            ClientWaits.Wait wait = ClientWaits.begin(() -> ends[0]++);
            assertThrows(ClientConnection.ClientFailure.class, () -> ClientWaits.interruptibly(() -> {
                waits.leaving();
                return "given";
            }, back::add));
            assertEquals(List.of("given"), back);
            assertThrows(ClientConnection.ClientFailure.class, ClientWaits::check);
            assertThrows(ClientConnection.ClientFailure.class, () -> ClientWaits.begin(() -> ends[0]++));
            assertEquals(0, ends[0]);
            waits.end();
            assertEquals(1, ends[0]);
            assertThrows(ClientConnection.ClientFailure.class, wait::done);
        }
    }

    /** One that is done has its result either way, or its end. */
    @Test
    void aWaitThatIsDoneIsNotEndedAnyMore() throws Exception {
        int[] ends = new int[1];
        try (ClientWaits.Scope own = waits.enter()) {
            ClientWaits.begin(() -> ends[0]++).done();
            ClientWaits.Wait second = ClientWaits.begin(() -> ends[0]++);
            waits.end();
            assertThrows(ClientConnection.ClientFailure.class, second::done);
            assertThrows(ClientConnection.ClientFailure.class, () -> ClientWaits.begin(() -> ends[0]++));
        }
        assertEquals(1, ends[0]);
    }

    /** What is made for others goes on; the stream that the client wanted is its own, of the outermost one. */
    @Test
    void whatIsForOthersIsNotEnded() throws Exception {
        try (ClientWaits.Scope own = waits.enter()) {
            try (ClientWaits.Scope others = ClientWaits.forOthers()) {
                waits.end();
                ClientWaits.check();
                ClientWaits.begin(() -> {}).done();
                assertTrue(ClientWaits.over());
                assertTrue(ClientWaits.overForStream());
                try (ClientWaits.Scope through = ClientWaits.forOthers()) {
                    assertFalse(ClientWaits.overForStream());
                }
                assertTrue(ClientWaits.overForStream());
            }
            assertThrows(ClientConnection.ClientFailure.class, ClientWaits::check);
        }
        ClientWaits.check();
    }

    /** A step that ended by itself as the client left: what it gives goes back, and that it gives nothing says nothing. */
    @Test
    void aStepThatEndedByItselfAsItsClientLeftGivesNothing() throws Exception {
        List<String> back = new ArrayList<>();
        try (ClientWaits.Scope own = waits.enter()) {
            assertEquals("a", ClientWaits.interruptibly(() -> "a", back::add));
            assertNull(ClientWaits.<String>interruptibly(() -> null, back::add));
            try (ClientWaits.Scope others = ClientWaits.forOthers()) {
                assertEquals("b", ClientWaits.interruptibly(() -> "b", back::add));
            }
        }
        assertEquals(List.of(), back);
        for (String given : new String[] {"c", null}) {
            ClientWaits leaving = new ClientWaits();
            try (ClientWaits.Scope own = leaving.enter()) {
                assertThrows(ClientConnection.ClientFailure.class, () -> ClientWaits.interruptibly(() -> {
                    leaving.end();
                    return given;
                }, back::add));
            }
            assertFalse(Thread.currentThread().isInterrupted());
        }
        assertEquals(List.of("c"), back);
    }

    /** One that leaves right after it was looked at whether it has: what it was given is the caller's, which looks again. */
    @Test
    void whatAStepGaveIsNeverLost() throws Exception {
        List<String> back = new ArrayList<>();
        ClientWaits.looked = waits::end;
        try (ClientWaits.Scope own = waits.enter()) {
            assertEquals("a", ClientWaits.interruptibly(() -> "a", back::add));
            assertTrue(ClientWaits.over());
        } finally {
            ClientWaits.looked = null;
        }
        assertEquals(List.of(), back);
    }

    /** What {@code what} fails with, if its client leaves as it waits for {@code lock}. */
    private Throwable leavingAt(ReentrantLock lock, Callable<?> what) throws Exception {
        FutureTask<Object> task = new FutureTask<>(() -> {
            try (ClientWaits.Scope own = waits.enter()) {
                return what.call();
            }
        });
        lock.lock();
        try {
            Thread thread = Thread.ofVirtual().start(task);
            TestSupport.eventually("it waits for the lock", () -> lock.hasQueuedThread(thread));
            waits.end();
        } finally {
            lock.unlock();
        }
        return assertThrows(ExecutionException.class, () -> task.get(20, TimeUnit.SECONDS)).getCause();
    }

    @Test
    void noPlaceIsTakenForOneThatLeftAtTheLock() throws Exception {
        SharedConnectionPool pool = new SharedConnectionPool(1, 1, null);
        try {
            assertInstanceOf(ClientConnection.ClientFailure.class, leavingAt(pool.lock, () -> pool.acquire("a", "a.test:80", 0, this)));
            assertNull(pool.acquire("a", "a.test:80", 0, this), "the only place");
        } finally {
            pool.closeAll();
        }
    }

    /** Else others would wait for a connection that it makes, or be refused one that it failed to make. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void noConnectionIsMadeForOneThatLeftAtTheLock(boolean http3) throws Exception {
        DefaultHttpProxyServer proxy = (DefaultHttpProxyServer) TestBootstrap.bootstrap().withPort(0)
                .withHttp3Upstream(true).withHttp3UpstreamHosts("a.test").start();
        AtomicInteger lookups = new AtomicInteger();
        try {
            Throwable failure = http3
                    ? leavingAt(proxy.http3Origins.lock, () -> proxy.http3Origins.stream("a", "a.test:443", null,
                            null, "", false, true, () -> {
                                lookups.incrementAndGet();
                                throw new UnknownHostException("a.test");
                            }))
                    : leavingAt(proxy.http2Origins.lock, () -> proxy.http2Origins.stream(new Http2Origins.Key("", "a.test:443"), null,
                            null, null, "a.test:443", "", false, 50_000, null, false, false));
            assertInstanceOf(ClientConnection.ClientFailure.class, failure);
            assertEquals(0, lookups.get());
            assertEquals(0, proxy.http2Origins.claims());
        } finally {
            proxy.abort();
        }
    }
}
