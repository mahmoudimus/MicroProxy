package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.FlowContext;
import org.microproxy.TestSupport;

/** The order, the owner, the size and the thread of the byte counts {@link TrackedBytes} reports. */
class TrackedBytesTest {

    private final FlowContext connection = new FlowContext(1, () -> null, () -> null, new org.microproxy.ClientDetails());
    private final FlowContext stream = new FlowContext(1, () -> null, () -> null, new org.microproxy.ClientDetails());
    private final FlowContext other = new FlowContext(1, () -> null, () -> null, new org.microproxy.ClientDetails());
    private final List<String> reported = Collections.synchronizedList(new ArrayList<>());
    private final TrackedBytes tracked = new TrackedBytes(connection, (flow, received, n) -> reported.add(name(flow)
            + (received ? " in " : " out ") + n));

    private String name(FlowContext flow) {
        return flow == connection ? "connection" : flow == stream ? "stream" : "other";
    }

    /** Each byte to or from a server is in the record of its exchange, unless it comes after that has ended. */
    @Test
    void whatComesAfterTheExchangeIsNotInTheNextOnesRecord() {
        ClientFlowContext client = new ClientFlowContext(1, () -> null, () -> null, new org.microproxy.ClientDetails());
        TrackedBytes.Account account = tracked.settledAccount(
                new org.microproxy.FullFlowContext(client, "origin.test:443", null, null));
        account.sending(5);
        account.count(false, 1);
        account.count(true, 3);
        client.upstreamBytes(account);
        client.endBytes();
        account.sending(7);
        account.count(false, 7);
        account.count(true, 7);
        drained();
        assertEquals(6, client.upstreamSent());
        assertEquals(3, client.upstreamReceived());
        assertEquals(List.of("other out 5", "other out 1", "other in 3", "connection out 7", "connection out 7",
                "connection in 7"), reported);
    }

    /** Bytes about to be sent keep their place before the answer, and both are reported while their writer holds on. */
    @Test
    @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void whatIsSentIsReportedBeforeItsAnswerWhileItsWriterHoldsOn() throws Exception {
        TrackedBytes.Account account = tracked.settledAccount(stream);
        CountDownLatch sending = new CountDownLatch(1);
        CountDownLatch answered = new CountDownLatch(1);
        Thread writer = Thread.ofVirtual().start(() -> {
            TrackedBytes.deferDrains();
            account.sending(5);
            sending.countDown();
            try {
                answered.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            account.sending(4);
            TrackedBytes.resumeDrains();
            tracked.drain();
        });
        sending.await();
        account.count(true, 3);
        drained();
        TestSupport.eventually("both reported", () -> reported.size() == 2);
        assertEquals(List.of("stream out 5", "stream in 3"), reported);
        answered.countDown();
        writer.join();
        assertEquals(List.of("stream out 5", "stream in 3", "stream out 4"), reported, "each once");
        account.count(true, 1);
        drained();
        assertEquals("stream in 1", reported.getLast(), "by the reader itself again");
    }

    /** A tracker that blocks on what a writer sent holds up the writer, not the reader. */
    @Test
    @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void theReaderRunsNoTrackerForAWriter() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        TrackedBytes blocking = new TrackedBytes(connection, (flow, received, n) -> {
            if (!received) {
                try {
                    release.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            reported.add(name(flow) + (received ? " in " : " out ") + n);
        });
        TrackedBytes.Account account = blocking.settledAccount(stream);
        Thread.ofVirtual().start(() -> {
            TrackedBytes.deferDrains();
            account.sending(5);
            TrackedBytes.resumeDrains();
        }).join();
        for (int n = 1; n <= 3; n++) {
            account.count(true, n);
            blocking.drain();
        }
        assertEquals(List.of(), reported);
        release.countDown();
        account.end();
        assertEquals(List.of("stream out 5", "stream in 6"), reported, "what was received meanwhile is added up");
    }

    /** Nor does it when the writer sends while the reader is in a tracker for what it received: another stream goes on. */
    @Test
    @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void theReaderStopsBeforeWhatAWriterSendsMeanwhile() throws Exception {
        CountDownLatch received = new CountDownLatch(1);
        CountDownLatch sending = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        TrackedBytes blocking = new TrackedBytes(connection, (flow, in, n) -> {
            try {
                if (flow == stream && in && n == 1) {
                    received.countDown();
                    sending.await();
                } else if (!in) {
                    release.await();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            reported.add(name(flow) + (in ? " in " : " out ") + n);
        });
        TrackedBytes.Account account = blocking.settledAccount(stream);
        TrackedBytes.Account another = blocking.settledAccount(other);
        Thread reader = Thread.ofVirtual().start(() -> {
            account.count(true, 1);
            blocking.drain();
            another.count(true, 7);
            blocking.drain();
        });
        received.await();
        TrackedBytes.deferDrains();
        account.sending(5);
        TrackedBytes.resumeDrains();
        account.count(true, 2);
        sending.countDown();
        reader.join();
        assertEquals(List.of("stream in 1", "other in 7"), reported);
        release.countDown();
        blocking.drain();
        account.end();
        assertEquals(List.of("stream in 1", "other in 7", "stream out 5", "stream in 2"), reported);
    }

    /** One thread is started for what a writer is sending, however many frames are read before it runs. */
    @Test
    void oneReporterIsStartedAtATime() throws Exception {
        List<Runnable> reporters = new ArrayList<>();
        TrackedBytes own = new TrackedBytes(connection, (flow, received, n) -> reported.add(name(flow)
                + (received ? " in " : " out ") + n), reporters::add);
        TrackedBytes.Account account = own.settledAccount(stream);
        for (int round = 1; round <= 2; round++) {
            Thread.ofVirtual().start(() -> {
                TrackedBytes.deferDrains();
                account.sending(5);
                TrackedBytes.resumeDrains();
            }).join();
            for (int n = 1; n <= 3; n++) {
                account.count(true, n);
                own.drain();
            }
            assertEquals(round, reporters.size());
            reporters.getLast().run();
            assertEquals(2 * round, reported.size());
        }
        assertEquals(List.of("stream out 5", "stream in 6", "stream out 5", "stream in 6"), reported);
    }

    /** What the thread counted before comes first; sends with nothing received between them are one report. */
    @Test
    void sendsAreAddedUpAfterWhatTheThreadCountedBefore() {
        TrackedBytes.Account account = tracked.settledAccount(stream);
        account.count(true, 2);
        account.sending(3);
        account.sending(4);
        account.count(true, 5);
        account.sending(6);
        assertEquals(List.of(), reported, "nothing before the drain");
        drained();
        assertEquals(List.of("stream in 2", "stream out 7", "stream in 5", "stream out 6"), reported);
    }

    /** The end reports what is being sent, before it returns; what is sent after it is the connection's. */
    @Test
    void theEndReportsWhatIsBeingSent() throws Exception {
        TrackedBytes.Account account = tracked.settledAccount(stream);
        Thread writer = Thread.ofVirtual().start(() -> {
            TrackedBytes.deferDrains();
            account.sending(5);
            TrackedBytes.resumeDrains();
        });
        writer.join();
        account.end();
        assertEquals(List.of("stream out 5"), reported);
        account.sending(6);
        drained();
        assertEquals(List.of("stream out 5", "connection out 6"), reported);
    }

    /** What is sent before the stream's user is known is held as what is received is. */
    @Test
    void whatIsSentBeforeTheUserIsKnownIsHeld() {
        TrackedBytes.Account account = tracked.account(stream);
        account.count(true, 1);
        account.sending(2);
        drained();
        assertEquals(List.of(), reported);
        account.settle();
        assertEquals(List.of("stream in 1", "stream out 2"), reported);
    }

    /** Nothing is kept past a drain: what a thread counted is reported then, or never. */
    @AfterEach
    void nothingIsLeft() {
        tracked.drain();
        assertFalse(TrackedBytes.pendingOnThisThread());
    }

    private void drained() {
        tracked.drain();
        assertFalse(TrackedBytes.pendingOnThisThread(), "nothing kept past a drain");
    }

    @Test
    void aCountAboveIntMaxValueIsReportedInSeveralCalls() {
        tracked.queue(stream, true, 3L * Integer.MAX_VALUE + 5);
        drained();
        String max = "stream in " + Integer.MAX_VALUE;
        assertEquals(List.of(max, max, max, "stream in 5"), reported);
    }

    @Test
    void aStreamsBytesAreHeldUntilItsUserIsKnownThenTheConnectionsOnceItEnds() {
        TrackedBytes.Account account = tracked.account(stream);
        account.count(true, 10);
        account.count(false, 3);
        drained();
        assertEquals(List.of(), reported, "held");
        account.settle();
        assertEquals(List.of("stream in 10", "stream out 3"), reported);
        account.count(true, 4);
        account.end();
        assertEquals(List.of("stream in 10", "stream out 3", "stream in 4"), reported, "all before the end returns");
        account.count(true, 6);
        drained();
        assertEquals("connection in 6", reported.getLast(), "after its end");
    }

    @Test
    void underAConnectionsLockNothingIsReportedUntilItIsLetGo() throws Exception {
        TrackedBytes.deferDrains();
        try {
            tracked.queue(stream, true, 5);
            tracked.drain();
            TrackedBytes.deferDrains();
            tracked.queue(stream, true, 1);
            TrackedBytes.resumeDrains();
            tracked.drain();
            assertEquals(List.of(), reported, "a lock is still held");
            // (Another thread's drain reports what it counted, not what this one did.)
            Thread t = Thread.ofVirtual().start(tracked::drain);
            assertDoesNotThrow(() -> t.join());
            assertEquals(List.of(), reported, "this thread's counts are its own");
        } finally {
            TrackedBytes.resumeDrains();
        }
        drained();
        assertEquals(List.of("stream in 6"), reported);
    }

    /** A thread reports what it counted itself, on its own thread, and nothing another thread counted. */
    @Test
    void aThreadReportsWhatItCountedAndNothingElse() throws Exception {
        List<Thread> threads = Collections.synchronizedList(new ArrayList<>());
        TrackedBytes own = new TrackedBytes(connection, (flow, received, n) -> {
            reported.add(name(flow) + " " + n);
            threads.add(Thread.currentThread());
        });
        CountDownLatch counted = new CountDownLatch(1);
        CountDownLatch drainedElsewhere = new CountDownLatch(1);
        Thread counting = Thread.ofVirtual().start(() -> {
            own.queue(other, true, 7);
            counted.countDown();
            try {
                drainedElsewhere.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            own.drain();
        });
        counted.await();
        own.queue(stream, true, 3);
        own.drain();
        assertEquals(List.of("stream 3"), reported, "the other thread's count is its own to report");
        drainedElsewhere.countDown();
        counting.join();
        assertEquals(List.of("stream 3", "other 7"), reported);
        assertEquals(List.of(Thread.currentThread(), counting), threads);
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
        drained();
        assertEquals(List.of("stream in 9", "stream in 2"), reported);
    }

    @Test
    void aStreamThatEndsBeforeItsUserIsKnownReportsWhatItHeld() {
        TrackedBytes.Account account = tracked.account(stream);
        account.count(true, 7);
        account.count(false, 2);
        account.end();
        account.settle();
        assertEquals(List.of("stream in 7", "stream out 2"), reported, "received, then sent");
    }

    @Test
    void countsOfAFlowAndDirectionInARowAddUpUntilReported() {
        tracked.queue(stream, true, 3);
        tracked.queue(stream, true, 4);
        tracked.queue(stream, false, 2);
        drained();
        assertEquals(List.of("stream in 7", "stream out 2"), reported);
    }

    /**
     * What a thread counted under a lock is reported flow by flow in the order of each flow's first
     * count, and a flow's two directions in the order their first bytes were.
     */
    @Test
    void flowsAreReportedInTheOrderTheirFirstCountsWereMade() {
        TrackedBytes.deferDrains();
        try {
            tracked.queue(stream, false, 1);
            tracked.connection(false, 2);
            tracked.connection(true, 3);
            tracked.queue(other, true, 4);
            tracked.queue(stream, true, 5);
            tracked.queue(stream, false, 6);
        } finally {
            TrackedBytes.resumeDrains();
        }
        drained();
        assertEquals(List.of("stream out 7", "stream in 5", "connection out 2", "connection in 3", "other in 4"),
                reported);
    }

    /**
     * A stream's end waits for a report of its bytes in progress on another thread, so that it
     * comes before the stream's {@code flowEnded}.
     */
    @Test
    @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void anEndWaitsForAReportOfItsBytesInProgress() throws Exception {
        CountDownLatch inSink = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        TrackedBytes slow = new TrackedBytes(connection, (flow, received, n) -> {
            if (n == 5) {
                inSink.countDown();
                try {
                    release.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            reported.add(name(flow) + " " + n);
        });
        TrackedBytes.Account account = slow.settledAccount(stream);
        Thread reading = Thread.ofVirtual().start(() -> {
            account.count(true, 5);
            slow.drain();
        });
        inSink.await();
        Thread ending = Thread.ofVirtual().start(() -> {
            account.end();
            reported.add("ended");
        });
        TestSupport.eventually("the end waiting for the report", () -> ending.getState() == Thread.State.BLOCKED
                || ending.getState() == Thread.State.WAITING);
        release.countDown();
        reading.join();
        ending.join();
        assertEquals(List.of("stream 5", "ended"), reported);
    }

    /**
     * A thread with bytes of a stream whose report is in progress on another thread waits for
     * nothing: it hands them over, and that thread reports them next.
     */
    @Test
    @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void bytesOfAStreamBeingReportedElsewhereAreHandedOver() throws Exception {
        CountDownLatch inSink = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        List<Thread> threads = Collections.synchronizedList(new ArrayList<>());
        TrackedBytes slow = new TrackedBytes(connection, (flow, received, n) -> {
            reported.add(name(flow) + (received ? " in " : " out ") + n);
            threads.add(Thread.currentThread());
            if (n == 5) {
                inSink.countDown();
                try {
                    release.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        });
        TrackedBytes.Account account = slow.settledAccount(stream);
        Thread writing = Thread.ofVirtual().start(() -> {
            account.count(false, 5);
            slow.drain();
        });
        inSink.await();
        // (The reader, say: it returns at once.)
        account.count(true, 3);
        slow.drain();
        assertFalse(TrackedBytes.pendingOnThisThread());
        assertEquals(List.of("stream out 5"), reported, "handed over, not reported yet");
        release.countDown();
        writing.join();
        assertEquals(List.of("stream out 5", "stream in 3"), reported);
        assertEquals(List.of(writing, writing), threads, "by the thread whose report was in progress");
    }

    /**
     * Bytes handed over as a stream's end lets the stream go, after it found nothing more to
     * report, are reported all the same: the connection's, the stream having ended.
     */
    @Test
    @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void bytesHandedOverAsAnEndLetsGoAreReported() throws Exception {
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        TrackedBytes.Account account = tracked.settledAccount(stream);
        CountDownLatch counted = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        // (Counted before the end, under a lock: reported once the end has the stream.)
        Thread other = Thread.ofVirtual().start(() -> {
            TrackedBytes.deferDrains();
            try {
                account.count(true, 3);
                counted.countDown();
                go.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                TrackedBytes.resumeDrains();
            }
            TrackedBytes.drainThread();
        });
        counted.await();
        account.count(false, 5);
        tracked.drain();
        TrackedBytes.beforeLettingGo = () -> {
            if (!once.compareAndSet(false, true)) return;
            go.countDown();
            assertDoesNotThrow(() -> other.join());
        };
        try {
            account.end();
        } finally {
            TrackedBytes.beforeLettingGo = null;
        }
        assertEquals(List.of("stream out 5", "connection in 3"), reported);
    }

    /**
     * A connection's close does not wait for a thread that counted its bytes and has yet to report
     * them (a writer between its write and its drain): that one reports them after.
     */
    @Test
    @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void aCloseDoesNotWaitForAWriterThatHasYetToReport() throws Exception {
        CountDownLatch counted = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Thread writer = Thread.ofVirtual().start(() -> {
            TrackedBytes.deferDrains();
            try {
                tracked.connection(false, 7);
                counted.countDown();
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                TrackedBytes.resumeDrains();
            }
            tracked.drain();
        });
        counted.await();
        try {
            Thread closing = Thread.ofVirtual().start(() -> {
                tracked.close();
                reported.add("closed");
            });
            // (Done, or waiting: a close that waits for the writer, which waits for this, is caught.)
            TestSupport.eventually("the close done or waiting", () -> !closing.isAlive()
                    || closing.getState() == Thread.State.WAITING || closing.getState() == Thread.State.TIMED_WAITING);
            assertFalse(closing.isAlive(), "the close waits for the writer");
        } finally {
            release.countDown();
        }
        writer.join();
        assertEquals(List.of("closed", "connection out 7"), reported);
    }

    /** A stream's byte a thread counted before the stream ended, and reports after, is the connection's. */
    @Test
    @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void aByteReportedAfterItsStreamEndedIsTheConnections() throws Exception {
        TrackedBytes.Account account = tracked.settledAccount(stream);
        CountDownLatch counted = new CountDownLatch(1);
        CountDownLatch ended = new CountDownLatch(1);
        Thread reading = Thread.ofVirtual().start(() -> {
            TrackedBytes.deferDrains();
            try {
                account.count(true, 5);
                counted.countDown();
                ended.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                TrackedBytes.resumeDrains();
            }
            tracked.drain();
        });
        counted.await();
        account.end();
        ended.countDown();
        reading.join();
        assertEquals(List.of("connection in 5"), reported);
    }

    /**
     * A stream's end waits for no other flow's report: a tracker that blocks on one flow's bytes
     * until another stream has ended holds up nothing.
     */
    @Test
    @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void anEndDoesNotWaitForAnotherFlowsReport() throws Exception {
        CountDownLatch inSink = new CountDownLatch(1);
        CountDownLatch streamEnded = new CountDownLatch(1);
        TrackedBytes blocking = new TrackedBytes(connection, (flow, received, n) -> {
            reported.add(name(flow) + " " + n);
            if (flow == other) {
                inSink.countDown();
                try {
                    streamEnded.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        });
        TrackedBytes.Account otherAccount = blocking.settledAccount(other);
        Thread reporting = Thread.ofVirtual().start(() -> {
            otherAccount.count(true, 3);
            blocking.drain();
        });
        inSink.await();
        TrackedBytes.Account account = blocking.settledAccount(stream);
        account.count(true, 4);
        account.end();
        streamEnded.countDown();
        reporting.join();
        assertEquals(List.of("other 3", "stream 4"), reported);
    }

    /** A tracker that ends the flow it is told of has what is left reported by it, then, without waiting on itself. */
    @Test
    @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void aTrackerThatEndsTheFlowItIsToldOfReportsWhatIsLeft() {
        TrackedBytes.Account[] account = new TrackedBytes.Account[1];
        TrackedBytes nested = new TrackedBytes(connection, (flow, received, n) -> {
            reported.add(name(flow) + (received ? " in " : " out ") + n);
            if (n == 3) {
                account[0].count(false, 4);
                account[0].end();
            }
        });
        account[0] = nested.settledAccount(stream);
        account[0].count(true, 3);
        nested.drain();
        assertEquals(List.of("stream in 3", "stream out 4"), reported);
        assertFalse(TrackedBytes.pendingOnThisThread());
    }

    /**
     * A tracker that ends the flow it is told of, while another thread has handed over bytes of
     * that flow counted before the end, has those reported against the flow, then the end.
     */
    @Test
    @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void bytesHandedOverBeforeAnEndAreTheStreams() {
        TrackedBytes.Account[] account = new TrackedBytes.Account[1];
        TrackedBytes nested = new TrackedBytes(connection, (flow, received, n) -> {
            reported.add(name(flow) + (received ? " in " : " out ") + n);
            if (n == 5) {
                Thread other = Thread.ofVirtual().start(() -> {
                    account[0].count(true, 3);
                    TrackedBytes.drainThread();
                });
                assertDoesNotThrow(() -> other.join());
                account[0].end();
            }
        });
        account[0] = nested.settledAccount(stream);
        account[0].count(false, 5);
        nested.drain();
        assertEquals(List.of("stream out 5", "stream in 3"), reported);
    }

    /**
     * Bytes handed over as the reporting thread lets the stream go, after it found nothing more
     * to report, are reported by it all the same.
     */
    @Test
    @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void bytesHandedOverAsTheReporterLetsGoAreReported() throws Exception {
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        TrackedBytes.Account account = tracked.settledAccount(stream);
        TrackedBytes.beforeLettingGo = () -> {
            if (!once.compareAndSet(false, true)) return;
            Thread other = Thread.ofVirtual().start(() -> {
                account.count(true, 3);
                TrackedBytes.drainThread();
            });
            assertDoesNotThrow(() -> other.join());
        };
        try {
            account.count(false, 5);
            drained();
        } finally {
            TrackedBytes.beforeLettingGo = null;
        }
        assertEquals(List.of("stream out 5", "stream in 3"), reported);
    }

    /** A tracker that throws loses its own count: the others are reported, and nothing is left behind. */
    @Test
    void aTrackerThatThrowsLosesOnlyItsCount() {
        TrackedBytes throwing = new TrackedBytes(connection, (flow, received, n) -> {
            if (n == 1) throw new IllegalStateException("tracker failed");
            reported.add(name(flow) + " " + n);
        });
        throwing.queue(stream, true, 1);
        throwing.queue(other, true, 2);
        throwing.drain();
        assertEquals(List.of("other 2"), reported);
        assertFalse(TrackedBytes.pendingOnThisThread());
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
