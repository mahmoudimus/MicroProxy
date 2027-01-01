package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.ClientDetails;
import org.microproxy.DestinationPolicy;
import org.microproxy.DestinationPolicy.Allowance;
import org.microproxy.HttpProxyServer;
import org.microproxy.TestBootstrap;
import org.microproxy.UpstreamCluster;
import org.microproxy.impl.ScopedState.Within;

/**
 * Whom a thread connects for ({@link DestinationGuard}) and whose request it serves, by which settings ({@link
 * DecisionLog}): what becomes of each part of that in an inner call, after it, and on another thread.
 */
class ConnectingForTest {

    private final DestinationGuard guard = DestinationCorpusTest.guard(DestinationPolicy.denyInternal());
    private HttpProxyServer one;
    private HttpProxyServer other;

    ConnectingForTest() {
        guard.operatorConfigured("10.0.0.1", 80);
        guard.operatorConfigured("10.0.0.2", 80);
        guard.operatorConfigured("web.test", 80);
    }

    @AfterEach
    void stop() {
        if (one != null) one.abort();
        if (other != null) other.abort();
    }

    /** Whether the calling thread may connect there now. */
    private boolean may(String address) {
        try {
            guard.verifyConnect(new InetSocketAddress(InetAddress.getByName(address), 80), null);
            return true;
        } catch (java.net.UnknownHostException e) {
            return false;
        }
    }

    /** What a request may reach besides keeps no connection for others: whether one is kept is judged for anybody. */
    @Test
    void aConnectionIsNotKeptForWhatItsRequestMayReach() throws Exception {
        one = TestBootstrap.bootstrap().withPort(0).withDestinationPolicy(DestinationPolicy.denyInternal()).start();
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) one;
        InetSocketAddress internal = new InetSocketAddress(InetAddress.getByName("10.6.0.1"), 80);
        InetSocketAddress open = new InetSocketAddress(InetAddress.getByName("8.8.8.8"), 80);
        server.destinations.allowance(Allowance.of("10.6.0.0/16")).run(() -> {
            assertTrue(server.destinations.admits("10.6.0.1:80", internal, false, false), "the request itself may");
            assertFalse(server.keeps(server.live(), "10.6.0.1:80", internal, false));
            assertTrue(server.destinations.admits("10.6.0.1:80", internal, false, false), "and still may after it");
        });
        // (Judged only: nothing is connected to.)
        assertTrue(server.keeps(server.live(), "8.8.8.8:80", open, false));
    }

    private static <T> T onAnotherThread(java.util.concurrent.Callable<T> task) throws Exception {
        CompletableFuture<T> result = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try {
                result.complete(task.call());
            } catch (Throwable e) {
                result.completeExceptionally(e);
            }
        });
        return result.get(30, TimeUnit.SECONDS);
    }

    private void assertNobody() {
        assertFalse(may("10.0.0.1"));
        assertFalse(may("10.0.0.2"));
        assertFalse(may("10.7.0.1"));
        assertFalse(guard.ofConfiguration("web.test", 80));
    }

    @Test
    void nobodysHasNeitherTheAllowanceNorTheOperatorsDestination() {
        guard.allowance(Allowance.of("10.7.0.0/16")).and(() -> guard.operator("10.0.0.1", 80)).run(() -> {
            assertTrue(may("10.0.0.1") && may("10.7.0.1"));
            guard.nobodys().run(this::assertNobody);
            assertTrue(may("10.0.0.1") && may("10.7.0.1"), "both are back");
            assertThrows(IllegalStateException.class, () -> guard.nobodys().run(() -> {
                assertNobody();
                throw new IllegalStateException();
            }));
            assertTrue(may("10.0.0.1") && may("10.7.0.1"), "also after a failure");
            // The session a CONNECT opened: without its allowance, and with all else.
            guard.allowance(null).run(() -> assertTrue(may("10.0.0.1") && !may("10.7.0.1")));
            // Within that, one of its own.
            guard.allowance(null).and(() -> guard.allowance(Allowance.of("10.8.0.0/16")))
                    .run(() -> assertTrue(may("10.8.0.1") && !may("10.7.0.1")));
            assertTrue(may("10.7.0.1"));
        });
        assertNobody();
    }

    @Test
    void oneDestinationOfTheOperatorsWithinAnother() {
        guard.operator("web.test", 80).run(() -> {
            assertTrue(guard.ofConfiguration("web.test", 80));
            guard.operator("10.0.0.2", 80).run(() -> {
                assertTrue(may("10.0.0.2"));
                assertFalse(guard.ofConfiguration("web.test", 80));
            });
            assertFalse(may("10.0.0.2"));
            // A chained proxy that nobody configured, on the way there, changes nothing.
            guard.operator("10.9.9.9", 80).and(guard::chainedProxyHop).run(() -> {
                assertFalse(may("10.9.9.9"));
                assertTrue(guard.ofConfiguration("web.test", 80));
            });
            assertTrue(guard.ofConfiguration("web.test", 80));
            // An address a name was looked up to is exempt; the name it is looked up as stays.
            guard.member("web.test", "10.6.0.1", 80).run(() -> assertTrue(may("10.6.0.1") && guard.ofConfiguration("web.test", 80)));
            assertFalse(may("10.6.0.1"));
        });
        assertNobody();
    }

    /** What is made in one place and run in another adds to what holds there, and brings nothing along from where it was made. */
    @Test
    void onlyWhatHoldsWhereItIsRunCounts() throws Exception {
        List<Within> made = new ArrayList<>();
        guard.allowance(Allowance.of("10.7.0.0/16")).and(() -> guard.operator("10.0.0.2", 80)).run(() -> {
            made.add(guard.operator("10.0.0.1", 80));
            made.add(guard.chainedProxyHop());
            made.add(guard.nobodys());
        });
        made.getFirst().run(() -> assertTrue(may("10.0.0.1") && !may("10.0.0.2") && !may("10.7.0.1")));
        made.get(1).run(this::assertNobody);
        assertTrue(onAnotherThread(() -> made.getFirst().call(() -> may("10.0.0.1") && !may("10.7.0.1"))));
        guard.allowance(Allowance.of("10.8.0.0/16")).run(() -> {
            made.getFirst().run(() -> assertTrue(may("10.0.0.1") && may("10.8.0.1")));
            made.getLast().run(() -> assertFalse(may("10.8.0.1")));
        });
    }

    /** What a call was asked for says nothing about the next: neither one that asks, nor a value that was made and not used. */
    @Test
    void askingLeavesNothing() {
        assertFalse(guard.admits("10.0.0.2:80"));
        assertEquals(0, guard.logLines()[0], "a thread that connects for nobody only asks, too");
        guard.operator("10.0.0.1", 80).run(() -> {
            assertTrue(guard.admits("10.0.0.1:80"));
            assertFalse(guard.admits("10.0.0.2:80"));
            assertEquals(0, guard.logLines()[0], "it only asked");
            assertFalse(may("10.0.0.2"));
            assertEquals(1, guard.logLines()[0]);
        });
        guard.operator("10.0.0.1", 80);
        guard.allowance(Allowance.of("10.0.0.0/8"));
        assertNobody();
    }

    /** A request to a cluster moves from server to server: the one it is at now is exempt, and between two none is. */
    @Test
    void aDestinationThatMoves() throws Exception {
        AtomicReference<DestinationGuard.Own> at = new AtomicReference<>(DestinationGuard.Own.NONE);
        guard.operators(at::get).run(() -> {
            assertNobody();
            at.set(guard.ownOperator("10.0.0.1", 80));
            assertTrue(may("10.0.0.1") && !may("10.0.0.2"));
            Within first = guard.carry();
            guard.allowance(Allowance.of("10.7.0.0/16")).and(guard::chainedProxyHop).run(() -> {
                assertTrue(may("10.0.0.1") && may("10.7.0.1"));
                guard.nobodys().run(this::assertNobody);
                at.set(guard.ownOperator("10.0.0.2", 80));
                assertTrue(may("10.0.0.2") && !may("10.0.0.1"), "also within what was run before it moved");
            });
            assertTrue(may("10.0.0.2") && !may("10.0.0.1"));
            // Another thread keeps to where it was as its work was handed over.
            // What names a destination, or none, goes by where it was as that began.
            at.set(guard.ownOperator("web.test", 80));
            guard.member("web.test", "10.6.0.1", 80).run(() -> {
                at.set(guard.ownOperator("10.0.0.2", 80));
                assertTrue(may("10.6.0.1") && !may("10.0.0.2") && guard.ofConfiguration("web.test", 80));
            });
            at.set(guard.ownOperator("web.test", 80));
            guard.nobodys().run(() -> {
                at.set(guard.ownOperator("10.0.0.2", 80));
                assertTrue(guard.ofConfiguration("web.test", 80) && !may("10.0.0.2"));
            });
            assertTrue(may("10.0.0.2"));
            assertTrue(onAnotherThread(() -> first.call(() -> may("10.0.0.1") && !may("10.0.0.2"))));
            assertEquals(DestinationGuard.Own.NONE, guard.ownOperator("10.9.9.9", 80));
            at.set(guard.ownMember("web.test", "10.6.0.1", 80));
            assertTrue(may("10.6.0.1") && !may("10.0.0.2"));
            at.set(DestinationGuard.Own.NONE);
            assertNobody();
            at.set(guard.ownOperator("10.0.0.1", 80));
        });
        assertNobody();
    }

    /** A filter may have structured child tasks, which connect for nobody, as any other thread it starts. */
    @Test
    void aStructuredChildHasNothing() throws Exception {
        one = TestBootstrap.bootstrap().withPort(0).start();
        LiveSettings live = ((DefaultHttpProxyServer) one).live();
        DecisionLog log = new DecisionLog();
        ClientFlowContext flow = new ClientFlowContext(1, () -> null, () -> null, new ClientDetails());
        flow.principal("alice");
        Object nobody = log.client().id();
        guard.allowance(Allowance.of("10.7.0.0/16")).and(() -> guard.operator("10.0.0.1", 80)).and(() -> log.enter(flow, live)).run(() -> {
            assertTrue(may("10.0.0.1") && may("10.7.0.1"));
            assertSame(live, log.live());
            assertEquals("alice", log.client().id());
            Within asHere = guard.carry();
            StructuredChild.call(() -> {
                assertNobody();
                assertNull(log.live());
                assertEquals(nobody, log.client().id());
                asHere.run(() -> assertTrue(may("10.0.0.1") && may("10.7.0.1")));
                assertNobody();
                return null;
            });
            assertTrue(may("10.0.0.1") && may("10.7.0.1"));
        });
    }

    /** A request's cluster gives it one server at a time: the one before is not exempt while the next is picked, nor after the last. */
    @Test
    void aClustersServersAreExemptOneAtATime() throws Exception {
        one = TestBootstrap.bootstrap().withPort(0).start();
        other = TestBootstrap.bootstrap().withPort(0).start();
        LiveSettings live = ((DefaultHttpProxyServer) one).live();
        LiveSettings now = ((DefaultHttpProxyServer) other).live();
        ClusterBalancer cluster = new ClusterBalancer(UpstreamCluster.builder("c", "http").endpoint("10.0.0.1", 80)
                .endpoint("10.0.0.2", 80).build(), bound -> 0);
        DecisionLog log = new DecisionLog();
        ClientFlowContext flow = new ClientFlowContext(1, () -> null, () -> null, new ClientDetails());
        try (ClusterTarget target = new ClusterTarget(cluster, guard)) {
            target.within(log, flow, live).run(() -> {
                assertNobody();
                assertTrue(target.next(any -> true));
                String first = target.endpoint().host();
                String second = first.equals("10.0.0.1") ? "10.0.0.2" : "10.0.0.1";
                assertTrue(may(first) && !may(second));
                assertSame(live, log.live());
                // The next is of a cluster that other settings have.
                target.follow(cluster, now);
                assertSame(live, log.live());
                assertTrue(target.next(any -> {
                    assertNobody();
                    assertSame(live, log.live());
                    return true;
                }));
                assertEquals(second, target.endpoint().host());
                assertTrue(may(second) && !may(first));
                assertSame(now, log.live());
                assertFalse(target.next(any -> false));
                assertNobody();
                assertSame(live, log.live());
            });
            assertNobody();
        }
    }

    @Test
    void anotherThreadHasWhatItIsGivenAlone() throws Exception {
        guard.allowance(Allowance.of("10.7.0.0/16")).and(() -> guard.operator("10.0.0.1", 80)).run(() -> {
            assertFalse(onAnotherThread(() -> may("10.0.0.1") || may("10.7.0.1")), "nothing by itself");
            Within asHere = guard.carry();
            assertTrue(onAnotherThread(() -> {
                boolean both = asHere.call(() -> may("10.0.0.1") && may("10.7.0.1") && !may("10.0.0.2"));
                assertNobody();
                return both;
            }));
        });
        Within nobody = guard.carry();
        onAnotherThread(() -> {
            nobody.run(this::assertNobody);
            return null;
        });
    }

    @Test
    void aRequestGoesByOtherSettingsWhileItsServerIsOneOfTheirs() throws Exception {
        one = TestBootstrap.bootstrap().withPort(0).start();
        other = TestBootstrap.bootstrap().withPort(0).start();
        LiveSettings live = ((DefaultHttpProxyServer) one).live();
        LiveSettings now = ((DefaultHttpProxyServer) other).live();
        DecisionLog log = new DecisionLog();
        ClientFlowContext flow = new ClientFlowContext(1, () -> null, () -> null, new ClientDetails());
        flow.principal("alice");
        AtomicReference<LiveSettings> asked = new AtomicReference<>();
        log.bindings((by, name) -> {
            asked.set(by);
            return null;
        });
        AtomicReference<LiveSettings> first = new AtomicReference<>();
        assertNull(log.live());
        log.enterWith(flow, live, first::get).run(() -> {
            assertSame(live, log.live());
            first.set(now);
            assertSame(now, log.live());
            log.bindingOrNone();
            assertSame(now, asked.get(), "the credential's binding is that of the same settings");
            Within there = log.carry();
            log.by(live).run(() -> assertSame(live, log.live()));
            first.set(null);
            assertSame(live, log.live());
            log.bindingOrNone();
            assertSame(live, asked.get());
            assertSame(now, onAnotherThread(() -> there.call(log::live)), "another thread, those of when it was handed the work");
            // Of another proxy in the same JVM, the thread serves nothing.
            assertNull(new DecisionLog().live());
        });
        assertNull(log.live());
        assertNull(onAnotherThread(() -> log.carry().call(log::live)));
    }
}
