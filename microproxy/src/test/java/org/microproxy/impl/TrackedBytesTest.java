package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.microproxy.FlowContext;

/** The order, the owner and the size of the byte counts {@link TrackedBytes} reports. */
class TrackedBytesTest {

    private final FlowContext connection = new FlowContext(1, () -> null, () -> null, new org.microproxy.ClientDetails());
    private final FlowContext stream = new FlowContext(1, () -> null, () -> null, new org.microproxy.ClientDetails());
    private final List<String> reported = new ArrayList<>();
    private final TrackedBytes tracked = new TrackedBytes(connection,
            (flow, received, n) -> reported.add(
                    (flow == connection ? "connection" : "stream") + (received ? " in " : " out ") + n));

    @Test
    void aCountAboveIntMaxValueIsReportedInSeveralCalls() {
        tracked.queue(stream, true, 3L * Integer.MAX_VALUE + 5);
        tracked.drain();
        String max = "stream in " + Integer.MAX_VALUE;
        assertEquals(List.of(max, max, max, "stream in 5"), reported);
    }

    @Test
    void aStreamsBytesAreHeldUntilItsUserIsKnownThenTheConnectionsOnceItEnds() {
        TrackedBytes.Account account = tracked.account(stream);
        account.count(true, 10);
        account.count(false, 3);
        tracked.drain();
        assertEquals(List.of(), reported, "held");
        account.settle();
        assertEquals(List.of("stream in 10", "stream out 3"), reported);
        account.count(true, 4);
        account.end();
        assertEquals(List.of("stream in 10", "stream out 3", "stream in 4"), reported, "all before the end returns");
        account.count(true, 6);
        tracked.drain();
        assertEquals("connection in 6", reported.getLast(), "after its end");
    }

    @Test
    void underAConnectionsLockNothingIsReportedUntilItIsLetGo() {
        TrackedBytes.deferDrains();
        try {
            tracked.queue(stream, true, 5);
            tracked.drain();
            TrackedBytes.deferDrains();
            tracked.queue(stream, true, 1);
            TrackedBytes.resumeDrains();
            tracked.drain();
            assertEquals(List.of(), reported, "a lock is still held");
        } finally {
            TrackedBytes.resumeDrains();
        }
        tracked.drain();
        assertEquals(List.of("stream in 6"), reported);
        // (Another thread's drains are its own.)
        TrackedBytes.deferDrains();
        try {
            tracked.queue(stream, false, 2);
            Thread t = Thread.ofVirtual().start(tracked::drain);
            assertDoesNotThrow(() -> t.join());
            assertEquals(List.of("stream in 6", "stream out 2"), reported);
        } finally {
            TrackedBytes.resumeDrains();
        }
    }

    /** A stream that carries a tunnel from now on has its user known: what it held is reported, and what comes next. */
    @Test
    void aStreamThatCarriesATunnelReportsWhatItHeld() {
        ClientFlowContext flow = new ClientFlowContext(1, () -> null, () -> null, new org.microproxy.ClientDetails());
        TrackedBytes perFlow = new TrackedBytes(connection, (f, received, n) -> reported.add(
                (f == flow ? "stream" : "connection") + (received ? " in " : " out ") + n));
        TrackedBytes.Account account = perFlow.account(flow);
        flow.trackedBytes(account);
        account.count(true, 9);
        perFlow.drain();
        assertEquals(List.of(), reported, "held");
        flow.tunnelBytes();
        assertEquals(List.of("stream in 9"), reported);
        account.count(true, 2);
        perFlow.drain();
        assertEquals(List.of("stream in 9", "stream in 2"), reported);
    }

    @Test
    void aStreamThatEndsBeforeItsUserIsKnownReportsWhatItHeld() {
        TrackedBytes.Account account = tracked.account(stream);
        account.count(true, 7);
        account.end();
        account.settle();
        assertEquals(List.of("stream in 7"), reported);
    }

    @Test
    void countsOfAFlowAndDirectionAddUpUntilReported() {
        tracked.queue(stream, true, 3);
        tracked.queue(stream, false, 2);
        tracked.queue(stream, true, 4);
        tracked.drain();
        assertEquals(List.of("stream in 7", "stream out 2"), reported);
    }

    /** A drain reports what was pending and what was added meanwhile, not for as long as others add. */
    @Test
    void aDrainDoesNotReportForever() {
        TrackedBytes busy = new TrackedBytes(connection, (flow, received, n) -> {
            reported.add("in " + n);
            // (Bounded, so that a drain that would go on forever ends the test.)
            if (reported.size() < 100) tracked().queue(stream, true, 1);
        });
        holder[0] = busy;
        busy.queue(stream, true, 5);
        busy.drain();
        assertEquals(List.of("in 5", "in 1"), reported);
    }

    private final TrackedBytes[] holder = new TrackedBytes[1];

    private TrackedBytes tracked() {
        return holder[0];
    }

    /** What another thread adds while an end reports, and leaves to it, is reported before the end returns. */
    @Test
    @org.junit.jupiter.api.Timeout(30)
    void anEndReportsWhatWasAddedWhileItReported() throws Exception {
        java.util.concurrent.CountDownLatch inSink = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        List<String> seen = java.util.Collections.synchronizedList(new ArrayList<>());
        TrackedBytes slow = new TrackedBytes(connection, (flow, received, n) -> {
            seen.add((flow == connection ? "connection " : "stream ") + n);
            inSink.countDown();
            try {
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        TrackedBytes.Account account = slow.settledAccount(stream);
        account.count(true, 9);
        Thread ending = Thread.ofVirtual().start(account::end);
        inSink.await();
        slow.connection(true, 5);
        slow.drain();
        release.countDown();
        ending.join();
        assertEquals(List.of("stream 9", "connection 5"), seen);
    }

    @Test
    void onlyTheFirstBytesOfACreditAreNotCounted() throws Exception {
        TrackedBytes.CountingInput in = new TrackedBytes.CountingInput(new java.io.ByteArrayInputStream(new byte[10]), 4);
        assertEquals(3, in.read(new byte[3]));
        assertEquals(0, in.take());
        assertEquals(5, in.read(new byte[5]));
        assertEquals(4, in.take());
        assertEquals(2, in.skip(5));
        assertEquals(2, in.take());
    }
}
