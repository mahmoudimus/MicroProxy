package org.microproxy.thirdparty.larky.modules.re;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * A PyRegex is shared by every script that compiles the same pattern (RegexPattern's cache), so
 * each of its compiled variants is published once and every thread sees the same Pattern
 * (starlarky #902, adapted to MicroProxy's four java.util.regex variants).
 */
class PyRegexVariantCacheTest {

    @Test
    void eachVariantIsCompiledOnceAndCached() throws Exception {
        PyRegex re = new PyRegex("a(b)?c", 0);
        assertEquals(1, re.cachedVariantCount()); // the main variant, compiled up front
        Pattern main = re.pattern(false, false);
        assertSame(main, re.pattern(false, false));
        assertEquals(1, re.cachedVariantCount());
        for (boolean ascii : new boolean[] {false, true}) {
            for (boolean mustAdvance : new boolean[] {false, true}) {
                assertSame(re.pattern(ascii, mustAdvance), re.pattern(ascii, mustAdvance));
            }
        }
        assertEquals(4, re.cachedVariantCount());
    }

    @Test
    void concurrentCallersGetTheSameInstance() throws Exception {
        int threads = 16;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            for (int round = 0; round < 50; round++) {
                PyRegex re = new PyRegex("(x+x+)+y|[a-z]{2,}", 0);
                CountDownLatch start = new CountDownLatch(1);
                List<Future<Pattern>> futures = new ArrayList<>();
                for (int i = 0; i < threads; i++) {
                    futures.add(pool.submit(() -> {
                        start.await();
                        return re.pattern(true, true);
                    }));
                }
                start.countDown();
                Pattern first = futures.get(0).get(10, TimeUnit.SECONDS);
                for (Future<Pattern> f : futures) {
                    assertSame(first, f.get(10, TimeUnit.SECONDS));
                }
                assertSame(first, re.pattern(true, true));
                assertEquals(2, re.cachedVariantCount());
            }
        } finally {
            pool.shutdownNow();
        }
    }
}
