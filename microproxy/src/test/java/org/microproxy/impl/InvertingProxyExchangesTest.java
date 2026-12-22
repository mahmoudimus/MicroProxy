package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.microproxy.TestSupport;
import org.microproxy.impl.InvertingProxyExchanges.Answer;
import org.microproxy.impl.InvertingProxyExchanges.Exchange;
import org.microproxy.impl.InvertingProxyExchanges.Limits;
import org.microproxy.impl.InvertingProxyExchanges.State;

/** An exchange's way through the agents of the inverting proxy's protocol, on a clock the test sets. */
class InvertingProxyExchangesTest {

    private static final long LONG = TimeUnit.SECONDS.toNanos(30);

    private final AtomicLong now = new AtomicLong(Long.MAX_VALUE - 5); // (nanoTime may pass its end)
    private final InvertingProxyExchanges all = new InvertingProxyExchanges(Set.of("nb", "other"),
            new Limits(3, 3, 2, 5_000, 10_000), now::get);

    private List<String> poll(String agent) throws InterruptedException {
        return all.poll("nb", agent, null, 0);
    }

    @Test
    void anExchangeIsListedFetchedAndAnsweredOnce() throws Exception {
        Exchange e = all.offer("nb", null);
        assertTrue(e.id.matches("[0-9a-f]{32}"), e.id);
        assertEquals(List.of(e.id), poll("a"));
        assertEquals(List.of(), poll("a"), "listed once");
        assertSame(e, all.fetch("nb", "a", e.id, null));
        assertTrue(e.awaitFetch(0));
        assertEquals("a", e.agentId());
        assertNull(all.fetch("nb", "a", e.id, null), "fetched once");
        assertSame(e, all.answer("nb", "a", e.id).exchange());
        assertEquals(Answer.RUNNING, all.answer("nb", "a", e.id).answer());
        e.done();
        assertEquals(Answer.UNKNOWN, all.answer("nb", "a", e.id).answer(), "over");
    }

    @Test
    void theFetchBindsItNotTheListing() throws Exception {
        Exchange e = all.offer("nb", null);
        assertEquals(List.of(e.id), poll("a"));
        now.addAndGet(4_999);
        assertEquals(List.of(), poll("b"), "a may still fetch it");
        now.addAndGet(1);
        assertEquals(List.of(e.id), poll("b"));
        assertSame(e, all.fetch("nb", "b", e.id, null));
        assertNull(all.fetch("nb", "a", e.id, null));
        assertEquals(Answer.UNKNOWN, all.answer("nb", "a", e.id).answer(), "not the agent that fetched it");
        assertEquals(Answer.TAKEN, all.answer("nb", "b", e.id).answer());
        now.addAndGet(5_000);
        assertEquals(List.of(), poll("a"), "never listed again");
    }

    @Test
    void ofTwoFetchesAtOnceOneWins() throws Exception {
        for (int i = 0; i < 200; i++) {
            Exchange e = all.offer("nb", null);
            poll("a");
            CyclicBarrier both = new CyclicBarrier(2);
            CompletableFuture<Exchange> other = CompletableFuture.supplyAsync(() -> {
                try {
                    both.await();
                } catch (Exception x) {
                    throw new IllegalStateException(x);
                }
                return all.fetch("nb", "b", e.id, null);
            });
            both.await();
            Exchange a = all.fetch("nb", "a", e.id, null);
            Exchange b = other.get(30, TimeUnit.SECONDS);
            assertTrue(a == null ^ b == null);
            assertEquals(a != null ? "a" : "b", e.agentId());
            e.done();
        }
    }

    @Test
    void anotherBackendsExchangeIsUnknown() throws Exception {
        Exchange e = all.offer("nb", null);
        assertEquals(List.of(), all.poll("other", "a", null, 0));
        assertNull(all.fetch("other", "a", e.id, null));
        poll("a");
        all.fetch("nb", "a", e.id, null);
        assertEquals(Answer.UNKNOWN, all.answer("other", "a", e.id).answer());
        assertEquals(Answer.UNKNOWN, all.answer("nb", "a", "0".repeat(32)).answer());
        assertNotEquals(e.id, all.offer("nb", null).id);
    }

    @Test
    void anAnswerNeedsAFetch() throws Exception {
        Exchange e = all.offer("nb", null);
        poll("a");
        assertEquals(Answer.UNKNOWN, all.answer("nb", "a", e.id).answer());
        assertEquals(State.LISTED, e.state());
    }

    @Test
    void anExchangeWhoseUserLeftIsGone() throws Exception {
        Exchange waits = all.offer("nb", null);
        waits.done();
        assertEquals(List.of(), poll("a"));
        Exchange listed = all.offer("nb", null);
        poll("a");
        listed.done();
        assertNull(all.fetch("nb", "a", listed.id, null));
        now.addAndGet(5_000);
        assertEquals(List.of(), poll("a"));
        assertFalse(listed.awaitFetch(LONG), "at once");
    }

    @Test
    void whatAPollCouldNotSayWaitsAgain() throws Exception {
        Exchange e = all.offer("nb", null);
        Exchange fetched = all.offer("nb", null);
        List<String> ids = poll("a");
        assertEquals(List.of(e.id, fetched.id), ids, "oldest first");
        all.fetch("nb", "a", fetched.id, null);
        all.unlisted("nb", ids);
        assertEquals(State.FETCHED, fetched.state());
        List<String> again = poll("b");
        assertEquals(List.of(e.id), again, "at once");
        all.unlisted("nb", again);
        assertSame(e, all.fetch("nb", "b", e.id, null), "the agent had read it after all");
    }

    @Test
    void anExchangeNobodyFetchesIsOver() throws Exception {
        Exchange e = all.offer("nb", null);
        poll("a");
        assertFalse(e.awaitFetch(1));
        assertEquals(State.DONE, e.state());
        assertNull(all.fetch("nb", "a", e.id, null));
        assertEquals(0, all.waiting("nb"));
    }

    @Test
    void onlySoManyWait() throws Exception {
        Exchange first = all.offer("nb", null);
        all.offer("nb", null);
        all.offer("nb", null);
        poll("a");
        assertNull(all.offer("nb", null), "listed ones still wait");
        assertNotNull(all.offer("other", null));
        all.fetch("nb", "a", first.id, null);
        assertNotNull(all.offer("nb", null), "a fetched one does not");
        assertNull(all.offer("nb", null));
    }

    @Test
    void aPollWaitsForAnExchange() throws Exception {
        CompletableFuture<List<String>> poll = poll("a", LONG);
        TestSupport.eventually("the poll", () -> all.polls("nb") == 1);
        Exchange e = all.offer("nb", null);
        assertEquals(List.of(e.id), poll.get(30, TimeUnit.SECONDS));
        CompletableFuture<Boolean> user = CompletableFuture.supplyAsync(() -> {
            try {
                return e.awaitFetch(LONG);
            } catch (InterruptedException x) {
                throw new IllegalStateException(x);
            }
        });
        all.fetch("nb", "a", e.id, null);
        assertTrue(user.get(30, TimeUnit.SECONDS));
    }

    private CompletableFuture<List<String>> poll(String agent, long nanos) {
        return CompletableFuture.supplyAsync(() -> {
            try {
                return all.poll("nb", agent, null, nanos);
            } catch (InterruptedException x) {
                throw new IllegalStateException(x);
            }
        }, r -> Thread.ofVirtual().start(r));
    }

    @Test
    void onlySoManyPollsAreOpen() throws Exception {
        List<CompletableFuture<List<String>>> open = List.of(poll("a", LONG), poll("a", LONG));
        TestSupport.eventually("two polls", () -> all.polls("nb") == 2);
        assertNull(poll("a"), "the agent's third");
        CompletableFuture<List<String>> b = poll("b", LONG);
        TestSupport.eventually("three polls", () -> all.polls("nb") == 3);
        assertNull(poll("c"), "the backend's fourth");
        all.close();
        for (var p : open) assertEquals(List.of(), p.get(30, TimeUnit.SECONDS));
        assertEquals(List.of(), b.get(30, TimeUnit.SECONDS));
        assertEquals(List.of(), poll("a"), "and none is left counted");
        assertEquals(0, all.polls("nb"));
    }

    @Test
    void aBackendHasAnAgentWhileOnePolls() throws Exception {
        assertFalse(all.hasAgents("nb"));
        assertFalse(all.hasAgents("unknown"));
        CompletableFuture<List<String>> poll = poll("a", LONG);
        TestSupport.eventually("the poll", () -> all.polls("nb") == 1);
        now.addAndGet(20_000);
        assertTrue(all.hasAgents("nb"), "however long it takes");
        all.offer("nb", null);
        poll.get(30, TimeUnit.SECONDS);
        now.addAndGet(9_999);
        assertTrue(all.hasAgents("nb"));
        now.addAndGet(1);
        assertFalse(all.hasAgents("nb"));
        assertFalse(all.hasAgents("other"));
    }

    /** Once the port closes nothing begins, and what is not over fails. */
    @Test
    void aClosedPortHasNothingMore() throws Exception {
        Exchange e = all.offer("nb", null);
        assertSame(e, all.fetch("nb", "a", e.id, null));
        CompletableFuture<List<String>> poll = poll("a", LONG);
        TestSupport.eventually("the poll", () -> all.polls("nb") == 1);
        all.close();
        assertEquals(List.of(), poll.get(30, TimeUnit.SECONDS));
        assertThrows(java.io.IOException.class, () -> e.response.read(new byte[1], 0, 1, 1000));
        assertEquals(InvertingProxyExchanges.Answer.UNKNOWN, all.answer("nb", "a", e.id).answer());
        assertNull(all.offer("nb", null));
        assertEquals(List.of(), all.poll("nb", "a", null, LONG), "at once");
    }

    /** A fetch cut short as the agent answers: the answer is taken and not failed, or refused. */
    @Test
    void aFetchCutAsTheAnswerBeginsLeavesOneOutcome() throws Exception {
        InvertingProxyExchanges x = new InvertingProxyExchanges(List.of("b"), InvertingProxyExchanges.Limits.DEFAULT,
                System::nanoTime);
        for (int i = 0; i < 20_000; i++) {
            InvertingProxyExchanges.Exchange e = x.offer("b", null);
            x.fetch("b", "a", e.id, null);
            java.util.concurrent.CyclicBarrier together = new java.util.concurrent.CyclicBarrier(2);
            Thread cut = Thread.ofPlatform().start(() -> {
                try {
                    together.await();
                } catch (Exception never) {
                    throw new IllegalStateException(never);
                }
                e.fetchCut();
            });
            together.await();
            boolean taken = x.answer("b", "a", e.id).answer() == InvertingProxyExchanges.Answer.TAKEN;
            cut.join();
            if (taken) {
                e.response.end();
                assertEquals(-1, e.response.read(new byte[1], 0, 1, 1000), "taken, then failed");
            } else {
                assertThrows(java.io.IOException.class, () -> e.response.read(new byte[1], 0, 1, 1000));
            }
            e.done();
        }
    }

    /** The agent that was told goes away: another, whose poll began before, is told in time. */
    @Test
    void aSleepingPollIsToldAgain() throws Exception {
        InvertingProxyExchanges x = new InvertingProxyExchanges(List.of("b"),
                new InvertingProxyExchanges.Limits(100, 64, 4, TimeUnit.MILLISECONDS.toNanos(200),
                        TimeUnit.SECONDS.toNanos(10)),
                System::nanoTime);
        java.util.concurrent.BlockingQueue<List<String>> told = new java.util.concurrent.LinkedBlockingQueue<>();
        for (String agent : List.of("a", "b")) {
            Thread.ofVirtual().start(() -> {
                try {
                    told.add(x.poll("b", agent, null, TimeUnit.MINUTES.toNanos(5)));
                } catch (InterruptedException e) {
                    // the test's end
                }
            });
        }
        org.microproxy.TestSupport.eventually("both poll", () -> x.polls("b") == 2);
        InvertingProxyExchanges.Exchange e = x.offer("b", null);
        assertEquals(List.of(e.id), told.poll(20, TimeUnit.SECONDS));
        assertEquals(List.of(e.id), told.poll(20, TimeUnit.SECONDS), "not listed again");
    }

    /** A poll whose answer is lost takes back its own listing, not a later one of another poll. */
    @Test
    void aLostPollTakesBackItsOwnListingOnly() throws Exception {
        Exchange e = all.offer("nb", null);
        List<String> first = all.poll("nb", "a", null, LONG);
        now.addAndGet(5_000);
        List<String> second = all.poll("nb", "b", null, LONG);
        assertEquals(List.of(e.id), second);
        all.unlisted("nb", first);
        assertEquals(List.of(), all.poll("nb", "c", null, 0), "b has it");
        all.unlisted("nb", second);
        assertEquals(List.of(e.id), all.poll("nb", "c", null, 0));
    }
}
