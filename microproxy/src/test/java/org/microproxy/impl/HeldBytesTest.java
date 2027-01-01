package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/** {@link HeldBytes}: what one client or server may have of the budget, and that all of it comes back. */
class HeldBytesTest {

    private final AtomicInteger refused = new AtomicInteger();

    private static HeldBytes.Share share(HeldBytes held, Object client) {
        return held.share(client == null ? List.of() : List.of(new HeldBytes.Client(client, 3)), () -> false);
    }

    @Test
    void aStrangerHasLessThanAThirdOfWhatIsFreeAndAUserAQuarter() {
        HeldBytes held = new HeldBytes(1000, refused::incrementAndGet);
        try (HeldBytes.Share a = share(held, "a"); HeldBytes.Share b = share(held, "b"); HeldBytes.Share a2 = share(held, "a");
                HeldBytes.Share user = held.share(List.of(new HeldBytes.Client("user", 3)), () -> true)) {
            assertTrue(a.offer(200));
            assertTrue(a2.offer(50), "a quarter, on two exchanges");
            assertFalse(a.offer(1));
            assertEquals(1, refused.get());
            assertTrue(b.offer(188));
            assertFalse(b.offer(1), "188 is a third of the 562 that are free with it, rounded up");
            assertTrue(user.offer(250));
            assertFalse(user.offer(1));
            a.give(200);
            assertTrue(a2.offer(80));
            assertEquals(568, held.held());
        }
        assertEquals(0, held.held());
        assertEquals(0, held.parties());
    }

    /** However many strangers take all they can, there is some left for one more, and from one network too. */
    @Test
    void strangersLeaveSomeForOneMore() {
        HeldBytes held = new HeldBytes(1_000_000, refused::incrementAndGet);
        List<HeldBytes.Share> shares = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            HeldBytes.Share s = share(held, "client " + i);
            shares.add(s);
            while (s.offer(100)) assertTrue(held.held() <= 1_000_000);
        }
        HeldBytes.Share one = share(held, "one more");
        assertTrue(one.offer(100), held.held() + " held");
        one.close();
        shares.forEach(HeldBytes.Share::close);
        long network = 0;
        for (int i = 0; i < 40; i++) {
            HeldBytes.Share s = held.share(List.of(new HeldBytes.Client("client " + i, 3), new HeldBytes.Client("/56", 2)), () -> false);
            shares.add(s);
            while (s.offer(100)) network += 100;
        }
        assertEquals(333_300, network, "a third for the network, all its addresses together");
        assertTrue(share(held, "another").offer(100_000));
    }

    /** What outlives its exchange counts for the same client, until it ends itself. */
    @Test
    void aShareApartOutlivesItsExchange() {
        HeldBytes held = new HeldBytes(1000, refused::incrementAndGet);
        assertEquals(null, HeldBytes.apart());
        HeldBytes.Share apart;
        try (HeldBytes.Share exchange = share(held, "a")) {
            apart = HeldBytes.serving(exchange).call(HeldBytes::apart);
            assertTrue(apart.offer(200));
            assertFalse(exchange.offer(100));
        }
        assertEquals(200, held.held());
        assertFalse(share(held, "a").offer(100));
        apart.close();
        assertEquals(0, held.held());
        assertEquals(0, held.parties());
    }

    /** The first bytes of a connection always fit, for all its exchanges together, and are nobody's part of the budget. */
    @Test
    void aConnectionHasAFloor() {
        HeldBytes held = new HeldBytes(1000, refused::incrementAndGet);
        HeldBytes.Floor floor = new HeldBytes.Floor();
        int low = HeldBytes.FLOOR;
        try (HeldBytes.Share others = share(held, null); HeldBytes.Share a = held.share(List.of(), () -> false, floor);
                HeldBytes.Share b = held.share(List.of(), () -> false, floor)) {
            assertTrue(others.offer(1000));
            assertTrue(a.offer(low - 100));
            assertTrue(b.offer(100));
            assertFalse(b.offer(1));
            assertEquals(1000 + low, held.held());
            a.give(50);
            assertTrue(b.offer(50));
            assertFalse(a.offer(1));
            others.give(300);
            assertTrue(a.offer(300));
            assertFalse(a.offer(1));
            a.close();
            assertEquals(700 + 150, held.held());
            assertTrue(b.offer(low - 150 + 300));
            b.give(low + 300);
            assertEquals(700, held.held());
        }
        assertEquals(0, held.held());
        try (HeldBytes.Share again = held.share(List.of(), () -> false, floor)) {
            assertTrue(again.offer(low + 1000));
        }
        assertEquals(0, held.held());
    }

    /** A store that is opened by a filter, for a request, reads its files for nobody, and deletes none for lack of room. */
    @Test
    void openingAStoreIsNotCounted(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        var entry = new org.microproxy.cache.CachedResponse("http://a.test/", java.util.Map.of(), 200, "OK",
                new org.microproxy.http.HttpHeaders(), new byte[5000], 1, 1);
        new org.microproxy.cache.DiskCacheStore(dir, 1 << 20).put(entry);
        HeldBytes held = new HeldBytes(1000, refused::incrementAndGet);
        try (HeldBytes.Share exchange = share(held, null)) {
            HeldBytes.serving(exchange).run(() -> {
                var store = new org.microproxy.cache.DiskCacheStore(dir, 1 << 20);
                assertEquals(1, store.count());
                assertEquals(0, held.held());
                assertEquals(List.of(), store.get("http://a.test/"), "no room to read it");
                assertEquals(1, store.count(), "it stays");
            });
        }
        assertEquals(1, new org.microproxy.cache.DiskCacheStore(dir, 1 << 20).get("http://a.test/").size());
    }

    @Test
    void aStoredBodyIsCopiedForWhoeverMayWriteIntoIt() {
        HeldBytes held = new HeldBytes(1000, refused::incrementAndGet);
        byte[] stored = new byte[600];
        class Answer extends StoredResponse {
            Answer() {
                super(org.microproxy.http.HttpResponseStatus.OK, stored);
            }
        }
        try (HeldBytes.Share exchange = share(held, null)) {
            HeldBytes.serving(exchange).run(() -> {
                Answer first = new Answer();
                assertTrue(StoredResponse.body(first) == stored);
                assertEquals(0, held.held());
                byte[] own = first.content();
                own[0] = 1;
                assertEquals(0, stored[0]);
                assertTrue(first.content() == own && StoredResponse.body(first) == own);
                assertEquals(600, held.held());
                Answer second = new Answer();
                assertThrows(HeldBytes.ExhaustedException.class, second::content);
                assertTrue(StoredResponse.body(second) == stored);
                second.setContent(own);
                assertTrue(second.content() == own && StoredResponse.body(second) == own);
            });
        }
        assertEquals(0, held.held());
    }

    /** Whichever clients ask for them, the bodies of one server leave room for those of others. */
    @Test
    void aServersBodiesCountForItToo() {
        HeldBytes held = new HeldBytes(1000, refused::incrementAndGet);
        List<HeldBytes.Share> shares = new ArrayList<>();
        int took = 0;
        for (int i = 0; i < 20; i++) {
            HeldBytes.Share s = share(held, "client " + i);
            s.party("hostile.test:80");
            shares.add(s);
            while (s.offer(10)) took += 10;
        }
        assertEquals(500, took);
        HeldBytes.Share other = share(held, "client 99");
        other.party("good.test:80");
        assertTrue(other.offer(120));
        other.close();
        shares.forEach(HeldBytes.Share::close);
        assertEquals(0, held.held());
        assertEquals(0, held.parties());
    }

    @Test
    void aThreadTakesForTheExchangeItServes() {
        HeldBytes held = new HeldBytes(1000, refused::incrementAndGet);
        HeldBytes.take(5000);
        try (HeldBytes.Share outer = share(held, null)) {
            HeldBytes.serving(outer).run(() -> {
                HeldBytes.take(100);
                try (HeldBytes.Share inner = share(held, null)) {
                    HeldBytes.serving(inner).run(() -> {
                        HeldBytes.take(200);
                        assertEquals(300, held.held());
                        assertThrows(HeldBytes.ExhaustedException.class, () -> HeldBytes.take(701));
                        assertTrue(HeldBytes.currentOrNone() == inner);
                    });
                }
                assertEquals(100, held.held());
                assertTrue(HeldBytes.currentOrNone() == outer);
                // Without one of its own, a thread's bytes are nobody's.
                HeldBytes.serving(null).run(() -> {
                    assertEquals(null, HeldBytes.currentOrNone());
                    HeldBytes.take(5000);
                });
                assertTrue(HeldBytes.currentOrNone() == outer);
            });
        }
        assertEquals(null, HeldBytes.currentOrNone());
        assertEquals(0, held.held());
    }

    /** What a structured child task of a filter buffers is its own, as on any other thread. */
    @Test
    void aStructuredChildTakesForNoExchange() throws Exception {
        HeldBytes held = new HeldBytes(1000, refused::incrementAndGet);
        try (HeldBytes.Share share = share(held, null)) {
            HeldBytes.serving(share).run(() -> {
                HeldBytes.take(100);
                assertEquals(null, StructuredChild.call(() -> {
                    HeldBytes.take(5000);
                    return HeldBytes.currentOrNone();
                }));
                assertEquals(100, held.held());
                StructuredChild.call(() -> {
                    HeldBytes.serving(share).run(() -> HeldBytes.take(200));
                    return null;
                });
                assertEquals(300, held.held());
            });
        }
    }

    @Test
    void zeroIsNoLimit() {
        HeldBytes held = new HeldBytes(0, refused::incrementAndGet);
        try (HeldBytes.Share s = share(held, "a")) {
            assertTrue(s.offer(Long.MAX_VALUE));
            assertTrue(s.offer(Long.MAX_VALUE));
        }
        assertEquals(0, held.held());
        assertEquals(64 << 20, HeldBytes.limit(-1, 256 << 20));
        assertEquals(7, HeldBytes.limit(7, 256 << 20));
        assertEquals(0, HeldBytes.limit(0, 256 << 20));
    }

    @Test
    void theBudgetHoldsWhateverManyExchangesDo() throws Exception {
        HeldBytes held = new HeldBytes(10_000, refused::incrementAndGet);
        AtomicInteger over = new AtomicInteger();
        List<Thread> threads = new ArrayList<>();
        for (int t = 0; t < 16; t++) {
            int n = t;
            threads.add(Thread.ofVirtual().start(() -> {
                for (int i = 0; i < 2000; i++) {
                    try (HeldBytes.Share s = share(held, "c" + n % 5)) {
                        s.party("s" + i % 3);
                        for (int k = 0; k < 5; k++) if (!s.offer(ThreadLocalRandom.current().nextInt(1, 900))) s.give(300);
                        if (held.held() > 10_000 || held.held() < 0) over.incrementAndGet();
                    }
                }
            }));
        }
        for (Thread t : threads) t.join();
        assertEquals(0, over.get());
        assertTrue(refused.get() > 0);
        assertEquals(0, held.held());
        assertEquals(0, held.parties());
    }
}
