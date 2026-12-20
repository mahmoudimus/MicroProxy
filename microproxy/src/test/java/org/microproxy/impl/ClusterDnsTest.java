package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.microproxy.DefaultHostResolver;
import org.microproxy.DestinationPolicy;
import org.microproxy.TestSupport;
import org.microproxy.UpstreamCluster;
import org.microproxy.UpstreamCluster.DnsFamily;

/**
 * A strict DNS cluster's members ({@link ClusterDns}): every address of each name, by family,
 * weight and policy; what a failure, a change and no change do; one lookup at a time; and the
 * waits between lookups. The lookups here are the test's, run on its own thread ({@link
 * ClusterDns#refresh}) unless a test starts them.
 */
class ClusterDnsTest {

    /** What each name answers: a list of addresses, or, if absent, a failure. */
    private final Map<String, List<InetAddress>> answers = new ConcurrentHashMap<>();
    private final List<String> asked = new CopyOnWriteArrayList<>();
    private final List<String> retired = new CopyOnWriteArrayList<>();
    private final List<String> admitted = new CopyOnWriteArrayList<>();
    private final Set<String> refused = ConcurrentHashMap.newKeySet();
    private final List<ClusterDns> opened = new ArrayList<>();
    private volatile ClusterDns.Retirer retirer = hostsAndPorts -> {
        retired.add("retire " + hostsAndPorts);
        return () -> {};
    };
    private volatile ClusterDns.Lookup lookup = name -> {
        asked.add(name);
        List<InetAddress> answer = answers.get(name);
        if (answer == null) throw new UnknownHostException(name + ": no such name (test)");
        return answer;
    };

    @AfterEach
    void close() {
        opened.forEach(ClusterDns::close);
    }

    private static InetAddress ip(String text) {
        InetAddress a = DestinationPolicy.parseLiteral(text);
        if (a == null) throw new IllegalArgumentException(text);
        return a;
    }

    private void answer(String name, String... addresses) {
        answers.put(name, java.util.Arrays.stream(addresses).map(ClusterDnsTest::ip).toList());
    }

    /** A strict DNS cluster of {@code endpoints}, as its text writes them, refreshed only by the test. */
    private static UpstreamCluster cluster(String name, String endpoints, String... options) {
        return UpstreamCluster.parse(name + "=http://" + endpoints + " discovery:strict_dns dns_refresh_ms:86400000 "
                + String.join(" ", options));
    }

    private static ClusterBalancer balancer(UpstreamCluster cluster) {
        return new ClusterBalancer(cluster, bound -> 0);
    }

    private ClusterDns dns(ClusterBalancer... balancers) {
        ClusterDns dns = ClusterDns.of(List.of(balancers), name -> lookup.addresses(name), (name, at) -> {
            String what = name + "=" + at.getAddress().getHostAddress();
            admitted.add(what);
            return !refused.contains(at.getAddress().getHostAddress());
        }, hostsAndPorts -> retirer.retiring(hostsAndPorts));
        opened.add(dns);
        return dns;
    }

    private static String members(ClusterBalancer b) {
        return b.members().stream()
                .map(m -> m.key() + (m.name() == null ? "" : "(" + m.name() + ")") + "*" + m.weight())
                .collect(Collectors.joining(","));
    }

    private static ClusterDns.Target only(ClusterDns dns) {
        assertEquals(1, dns.targets().size());
        return dns.targets().getFirst();
    }

    // ---- members ---------------------------------------------------------------------------------------

    @Test
    void aDnssecResolverIsAskedForTheRecordsTheFamilyUses() throws Exception {
        ClusterDns.Lookup dnssec = ClusterDns.lookupOf(org.microproxy.dns.SignedZones.resolver());
        assertEquals(List.of(ip("192.0.2.5"), ip("2001:db8::5")), dnssec.addresses("dual.test"));
        for (DnsFamily both : List.of(DnsFamily.V4_PREFERRED, DnsFamily.AUTO, DnsFamily.ALL)) {
            assertEquals(List.of(ip("192.0.2.5"), ip("2001:db8::5")), dnssec.addresses("dual.test", both), both + "");
            // (Its IPv6 query fails: the IPv4 answer stands.)
            assertEquals(List.of(ip("192.0.2.7")), dnssec.addresses("partial.test", both), both + "");
            assertThrows(org.microproxy.dns.DnssecValidationException.class,
                    () -> dnssec.addresses("bogus6.test", both), both + "");
        }
        assertEquals(List.of(ip("192.0.2.5")), dnssec.addresses("dual.test", DnsFamily.V4_ONLY));
        assertEquals(List.of(ip("192.0.2.8")), dnssec.addresses("bogus6.test", DnsFamily.V4_ONLY), "never asked for IPv6");
        assertEquals(List.of(ip("2001:db8::5")), dnssec.addresses("dual.test", DnsFamily.V6_ONLY));
        assertEquals(List.of(ip("2001:db8::7")), dnssec.addresses("partial6.test", DnsFamily.V6_ONLY));
    }

    @Test
    void aLookupIsToldTheClustersFamily() {
        List<String> told = new CopyOnWriteArrayList<>();
        lookup = new ClusterDns.Lookup() {
            @Override
            public List<InetAddress> addresses(String name) {
                throw new AssertionError("asked without the family");
            }

            @Override
            public List<InetAddress> addresses(String name, DnsFamily family) {
                told.add(name + " " + family);
                return List.of(ip("10.0.0.1"));
            }
        };
        ClusterBalancer b = balancer(cluster("web", "a.test:80", "dns_family:v6_only"));
        ClusterDns dns = ClusterDns.of(List.of(b), lookup, (name, at) -> true, hostsAndPorts -> () -> { });
        opened.add(dns);
        dns.refresh(only(dns));
        assertEquals(List.of("a.test V6_ONLY"), told);
    }

    @Test
    void anAnswerTheDestinationPolicyRefusedIsNotJudgedAgainWhileTheNameKeepsAnsweringIt() {
        answer("a.test", "10.0.0.1", "10.0.0.2");
        refused.add("10.0.0.2");
        ClusterBalancer b = balancer(cluster("web", "a.test:80"));
        ClusterDns dns = dns(b);
        ClusterDns.Target t = only(dns);
        dns.refresh(t);
        dns.refresh(t);
        assertEquals("10.0.0.1:80(a.test)*1", members(b));
        assertEquals(List.of("a.test=10.0.0.1", "a.test=10.0.0.2", "a.test=10.0.0.1"), admitted,
                "the refused one judged (and counted) once; the admitted one each time");
        // Once the name stops answering it, an answer of it is judged again.
        answer("a.test", "10.0.0.1");
        dns.refresh(t);
        answer("a.test", "10.0.0.1", "10.0.0.2");
        dns.refresh(t);
        assertEquals(List.of("a.test=10.0.0.1", "a.test=10.0.0.2", "a.test=10.0.0.1", "a.test=10.0.0.1",
                "a.test=10.0.0.1", "a.test=10.0.0.2"), admitted);
    }

    @Test
    void everyAddressOfANameIsAMemberOnItsPortWithItsWeight() {
        answer("a.test", "10.0.0.2", "10.0.0.1");
        answer("b.test", "10.0.0.3");
        ClusterBalancer b = balancer(cluster("web", "a.test:80*2,b.test:81"));
        assertEquals("", members(b), "none until the names answer");
        ClusterDns dns = dns(b);
        assertTrue(dns.refresh(only(dns)));
        assertEquals("10.0.0.1:80(a.test)*2,10.0.0.2:80(a.test)*2,10.0.0.3:81(b.test)*1", members(b));
        // By weight: a name of two addresses has twice the share of a name of one, given the same weight.
        Map<String, Integer> picks = new HashMap<>();
        for (int i = 0; i < 50; i++) {
            try (ClusterBalancer.Lease lease = b.pick(Set.of(), e -> true)) {
                picks.merge(lease.member().key(), 1, Integer::sum);
            }
        }
        assertEquals(Map.of("10.0.0.1:80", 20, "10.0.0.2:80", 20, "10.0.0.3:81", 10), picks);
        assertEquals(List.of("a.test=10.0.0.2", "a.test=10.0.0.1", "b.test=10.0.0.3"), admitted);
    }

    @Test
    void anAddressTwoNamesAnswerIsOneMemberWithTheirWeightsAndTheFirstName() {
        answer("a.test", "10.0.0.1");
        answer("b.test", "10.0.0.1", "10.0.0.2");
        ClusterBalancer b = balancer(cluster("web", "a.test:80*3,b.test:80*2,b.test:81"));
        ClusterDns dns = dns(b);
        dns.refresh(only(dns));
        assertEquals("10.0.0.1:80(a.test)*5,10.0.0.1:81(b.test)*1,10.0.0.2:80(b.test)*2,10.0.0.2:81(b.test)*1",
                members(b));
    }

    @Test
    void addedWeightsStopAtTheLargestWeight() {
        answer("a.test", "10.0.0.1");
        answer("b.test", "10.0.0.1");
        ClusterBalancer b = balancer(cluster("web", "a.test:80*1000000,b.test:80*7"));
        ClusterDns dns = dns(b);
        dns.refresh(only(dns));
        assertEquals("10.0.0.1:80(a.test)*" + UpstreamCluster.MAX_WEIGHT, members(b));
    }

    @Test
    void aLiteralIsItsOwnMemberAndNeedsNoLookup() {
        answer("a.test", "10.0.0.2");
        ClusterBalancer b = balancer(cluster("web", "[2001:DB8:0:0::1]:80,10.0.0.9:80,a.test:80"));
        ClusterDns dns = dns(b);
        dns.refresh(only(dns));
        assertEquals("10.0.0.2:80(a.test)*1,10.0.0.9:80*1,[2001:db8::1]:80*1", members(b));
        assertEquals(List.of("a.test"), asked);
        // (The literal the operator wrote is its own destination, as in a static cluster: not judged as an answer.)
        assertEquals(List.of("a.test=10.0.0.2"), admitted);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "v4_preferred | 10.0.0.1:80,10.0.0.2:80",
        "auto         | [2001:db8::1]:80,[2001:db8::2]:80",
        "v4_only      | 10.0.0.1:80,10.0.0.2:80",
        "v6_only      | [2001:db8::1]:80,[2001:db8::2]:80",
        "all          | 10.0.0.1:80,10.0.0.2:80,[2001:db8::1]:80,[2001:db8::2]:80",
    })
    void aFamilyTakesItsAddresses(String family, String expected) {
        answer("a.test", "2001:db8::2", "10.0.0.2", "2001:db8::1", "10.0.0.1", "10.0.0.2");
        ClusterBalancer b = balancer(cluster("web", "a.test:80", "dns_family:" + family));
        ClusterDns dns = dns(b);
        dns.refresh(only(dns));
        assertEquals(expected, String.join(",", b.hostsAndPorts()));
    }

    @Test
    void aPreferredFamilyThatIsMissingGivesWayToTheOther() {
        assertEquals(List.of(ip("2001:db8::1")), ClusterDns.family(List.of(ip("2001:db8::1")), DnsFamily.V4_PREFERRED));
        assertEquals(List.of(ip("10.0.0.1")), ClusterDns.family(List.of(ip("10.0.0.1")), DnsFamily.AUTO));
        assertEquals(List.of(), ClusterDns.family(List.of(ip("10.0.0.1")), DnsFamily.V6_ONLY));
        assertEquals(List.of(), ClusterDns.family(List.of(ip("2001:db8::1")), DnsFamily.V4_ONLY));
    }

    @Test
    void anAnswerOfNoAddressOfTheFamilyIsAFailure() {
        answer("a.test", "10.0.0.1");
        ClusterBalancer b = balancer(cluster("web", "a.test:80", "dns_family:v6_only"));
        ClusterDns dns = dns(b);
        ClusterDns.Target t = only(dns);
        dns.refresh(t);
        assertEquals("", members(b));
        assertEquals("the lookup of a.test failed: a.test has no address of the family v6_only", t.lastError());
        assertEquals(1, t.failures.get());
    }

    @Test
    void anAddressThePolicyRefusesIsNoMember() {
        answer("a.test", "10.0.0.1", "169.254.169.254", "10.0.0.2");
        refused.add("169.254.169.254");
        ClusterBalancer b = balancer(cluster("web", "a.test:80"));
        ClusterDns dns = dns(b);
        dns.refresh(only(dns));
        assertEquals("10.0.0.1:80,10.0.0.2:80", String.join(",", b.hostsAndPorts()));
        assertTrue(admitted.contains("a.test=169.254.169.254"), "judged, and refused");
    }

    @Test
    void aClusterTakesItsLowestAddressesUpToItsMost() {
        List<InetAddress> many = new ArrayList<>();
        for (int i = 299; i >= 0; i--) many.add(ip("10.0." + (i / 256) + "." + (i % 256)));
        many.add(ip("2001:db8::1"));
        answers.put("a.test", many);
        ClusterBalancer b = balancer(cluster("web", "a.test:80", "dns_family:all"));
        ClusterDns dns = dns(b);
        dns.refresh(only(dns));
        assertEquals(ClusterDns.MAX_MEMBERS, b.members().size());
        assertEquals("10.0.0.0:80", b.hostsAndPorts().getFirst());
        assertEquals("10.0.0.255:80", b.hostsAndPorts().getLast(), "IPv4 before IPv6, by their bytes");
    }

    @Test
    void addressesAreInOrderOfTheirBytesUnsigned() {
        answer("a.test", "200.0.0.1", "10.0.0.1", "2001:db8::1", "128.0.0.1", "::1");
        ClusterBalancer b = balancer(cluster("web", "a.test:80", "dns_family:all"));
        ClusterDns dns = dns(b);
        dns.refresh(only(dns));
        assertEquals("10.0.0.1:80,128.0.0.1:80,200.0.0.1:80,[::1]:80,[2001:db8::1]:80",
                String.join(",", b.hostsAndPorts()));
    }

    // ---- failures, changes and no change -----------------------------------------------------------------

    @Test
    void aFailedLookupKeepsWhatTheNameAnsweredLast() {
        answer("a.test", "10.0.0.1");
        answer("b.test", "10.0.0.2");
        ClusterBalancer b = balancer(cluster("web", "a.test:80,b.test:80"));
        ClusterDns dns = dns(b);
        ClusterDns.Target t = only(dns);
        dns.refresh(t);
        answers.remove("a.test");
        answer("b.test", "10.0.0.3");
        dns.refresh(t);
        assertEquals("10.0.0.1:80,10.0.0.3:80", String.join(",", b.hostsAndPorts()),
                "a.test as it was, b.test as it is now");
        assertEquals(1, t.failuresInARow());
        assertTrue(t.lastError().startsWith("the lookup of a.test failed: a.test: no such name"), t.lastError());
        answers.put("a.test", List.of());
        dns.refresh(t);
        assertEquals("10.0.0.1:80,10.0.0.3:80", String.join(",", b.hostsAndPorts()), "no address is a failure too");
        assertEquals(2, t.failuresInARow());
        answer("a.test", "10.0.0.4");
        dns.refresh(t);
        assertEquals("10.0.0.3:80,10.0.0.4:80", String.join(",", b.hostsAndPorts()));
        assertEquals(0, t.failuresInARow());
        assertNull(t.lastError());
        assertEquals(List.of(4L, 2L, 2L), List.of(t.attempts.get(), t.successes.get(), t.failures.get()));
    }

    @Test
    void aClusterWhoseNamesHaveNotAnsweredHasNoMembers() {
        ClusterBalancer b = balancer(cluster("web", "a.test:80"));
        ClusterDns dns = dns(b);
        dns.refresh(only(dns));
        assertNull(b.pick(Set.of(), e -> true));
        assertEquals(List.of(), retired, "nothing came, nothing left");
    }

    @Test
    void theSameAnswerChangesNothing() {
        answer("a.test", "10.0.0.1", "10.0.0.2");
        ClusterBalancer b = balancer(cluster("web", "a.test:80"));
        ClusterDns dns = dns(b);
        ClusterDns.Target t = only(dns);
        dns.refresh(t);
        List<String> before = b.hostsAndPorts();
        List<ClusterBalancer.Member> members = b.members();
        retired.clear();
        answer("a.test", "10.0.0.2", "10.0.0.1");
        dns.refresh(t);
        answers.remove("a.test");
        dns.refresh(t);
        assertSame(before, b.hostsAndPorts(), "the same snapshot: in another order, or kept after a failure");
        assertSame(members, b.members());
        assertEquals(2, t.noRebuild.get());
        assertEquals(List.of(), retired);
    }

    /**
     * A name that leaves an address another name keeps is retired there (its connections carry its
     * TLS identity); the name that stays is not.
     */
    @Test
    void aNameThatLeavesAnAddressAnotherKeepsIsRetiredThereAlone() {
        answer("a.test", "10.0.0.1");
        answer("b.test", "10.0.0.2");
        ClusterBalancer b = balancer(cluster("web", "a.test:80,b.test:80"));
        ClusterDns dns = dns(b);
        ClusterDns.Target t = only(dns);
        dns.refresh(t);
        assertEquals(List.of(), retired);
        // (a.test stays where it was.)
        answer("b.test", "10.0.0.4");
        dns.refresh(t);
        assertEquals(List.of("retire [10.0.0.2:80]"), retired);
        // (10.0.0.1 is b.test's now.)
        answer("a.test", "10.0.0.5");
        answer("b.test", "10.0.0.1");
        dns.refresh(t);
        assertEquals(List.of("retire [10.0.0.2:80]", "retire [10.0.0.4:80] {10.0.0.1:80=[a.test]}"), retired);
    }

    /** A name that leaves an address another cluster keeps (under another name) is retired there. */
    @Test
    void aNameThatLeavesAnAddressAnotherClusterKeepsIsRetiredThere() {
        answer("a.test", "10.0.0.1");
        answer("b.test", "10.0.0.1");
        ClusterBalancer a = balancer(cluster("a", "a.test:80"));
        ClusterBalancer b = balancer(cluster("b", "b.test:80"));
        ClusterDns dns = dns(a, b);
        dns.refresh(dns.target("a"));
        dns.refresh(dns.target("b"));
        assertEquals(List.of(), retired);
        answer("a.test", "10.0.0.2");
        dns.refresh(dns.target("a"));
        assertEquals(List.of("retire [] {10.0.0.1:80=[a.test]}"), retired);
    }

    /** Names that differ only in case (or a trailing dot) are one name: one staying keeps the other's connections. */
    @Test
    void namesAlikeButForTheirCaseAreOne() {
        answer("Api.test", "10.0.0.1");
        answer("api.test", "10.0.0.1");
        ClusterBalancer a = balancer(cluster("a", "Api.test:80"));
        ClusterBalancer b = balancer(cluster("b", "api.test:80"));
        ClusterDns dns = dns(a, b);
        dns.refresh(dns.target("a"));
        dns.refresh(dns.target("b"));
        answer("Api.test", "10.0.0.2");
        dns.refresh(dns.target("a"));
        assertEquals(List.of(), retired, "api.test is still at 10.0.0.1");
    }

    @Test
    void membersThatLeaveAreRetiredUnlessAnotherClusterHasThem() {
        answer("a.test", "10.0.0.1", "10.0.0.9");
        ClusterBalancer fixed = new ClusterBalancer(UpstreamCluster.parse("fixed=http://10.0.0.9:80"), bound -> 0);
        ClusterBalancer b = balancer(cluster("web", "a.test:80"));
        ClusterDns dns = dns(fixed, b);
        ClusterDns.Target t = only(dns);
        assertSame(b, t.balancer);
        dns.refresh(t);
        assertEquals(List.of(), retired);
        answer("a.test", "10.0.0.2");
        dns.refresh(t);
        // (10.0.0.9:80 stays, the fixed cluster has it; a.test's connections there, made with its
        // TLS identity, go.)
        assertEquals(List.of("retire [10.0.0.1:80] {10.0.0.9:80=[a.test]}"), retired);
    }

    @Test
    void aMemberThatStaysKeepsItsRequestsInProgressAndOneThatLeftIsGivenBackToIt() {
        answer("a.test", "10.0.0.1", "10.0.0.2");
        ClusterBalancer b = balancer(cluster("web", "a.test:80"));
        ClusterDns dns = dns(b);
        ClusterDns.Target t = only(dns);
        dns.refresh(t);
        ClusterBalancer.Lease one = b.pick(Set.of(), e -> e.equals("10.0.0.1:80"));
        ClusterBalancer.Lease two = b.pick(Set.of(), e -> e.equals("10.0.0.2:80"));
        answer("a.test", "10.0.0.0", "10.0.0.2");
        dns.refresh(t);
        assertEquals("10.0.0.0:80,10.0.0.2:80", String.join(",", b.hostsAndPorts()));
        assertEquals(List.of(0, 1), List.of(b.active(0), b.active(1)), "10.0.0.2's request is still counted");
        one.close();
        two.close();
        assertEquals(List.of(0, 0), List.of(b.active(0), b.active(1)));
        assertEquals(0, one.member().active().get(), "the member that left is given its request back");
        for (int i = 0; i < 4; i++) {
            try (ClusterBalancer.Lease lease = b.pick(Set.of("10.0.0.2:80"), e -> true)) {
                assertEquals("10.0.0.0:80", lease.member().key(), "never one that left; one not tried first");
            }
        }
    }

    // ---- threads and waits -----------------------------------------------------------------------------

    /** A change whose retirement is slow (a pool closing its connections) holds up no other cluster's change. */
    @Test
    @org.junit.jupiter.api.Timeout(value = 30, threadMode = org.junit.jupiter.api.Timeout.ThreadMode.SEPARATE_THREAD)
    void aSlowRetirementHoldsUpNoOtherClustersChange() throws Exception {
        CountDownLatch inside = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        retirer = hostsAndPorts -> {
            retired.add("retire " + hostsAndPorts);
            // (The slow cluster's only: the other's returns.)
            if (!hostsAndPorts.contains("10.0.0.1:80")) return () -> {};
            return () -> {
                inside.countDown();
                try {
                    release.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            };
        };
        answer("a.test", "10.0.0.1");
        answer("b.test", "10.0.0.2");
        ClusterBalancer slow = balancer(cluster("slow", "a.test:80"));
        ClusterBalancer quick = balancer(cluster("quick", "b.test:80"));
        ClusterDns dns = dns(slow, quick);
        dns.refresh(dns.target("slow"));
        dns.refresh(dns.target("quick"));
        answer("a.test", "10.0.0.3");
        answer("b.test", "10.0.0.4");
        Thread retiring = Thread.ofPlatform().start(() -> dns.refresh(dns.target("slow")));
        assertTrue(inside.await(20, TimeUnit.SECONDS), "the retirement started");
        try {
            assertTrue(dns.refresh(dns.target("quick")), "another cluster's change is made meanwhile");
            assertEquals("10.0.0.4:80", String.join(",", quick.hostsAndPorts()));
        } finally {
            release.countDown();
        }
        retiring.join();
        assertEquals(List.of("retire [10.0.0.1:80]", "retire [10.0.0.2:80]"), retired);
    }

    @Test
    void aClusterHasOneLookupAtATime() throws Exception {
        CountDownLatch inside = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        answer("b.test", "10.0.0.2");
        java.util.concurrent.atomic.AtomicInteger slowCalls = new java.util.concurrent.atomic.AtomicInteger();
        lookup = name -> {
            // (Only the first lookup waits: a second one, which must not happen meanwhile, fails the test rather than hang.)
            if (name.equals("a.test") && slowCalls.incrementAndGet() == 1) {
                inside.countDown();
                try {
                    release.await();
                } catch (InterruptedException e) {
                    throw new UnknownHostException("interrupted");
                }
                return List.of(ip("10.0.0.1"));
            }
            return answers.get(name);
        };
        ClusterBalancer slow = balancer(cluster("slow", "a.test:80"));
        ClusterBalancer quick = balancer(cluster("quick", "b.test:80"));
        ClusterDns dns = dns(slow, quick);
        AtomicBoolean first = new AtomicBoolean();
        Thread looking = Thread.ofPlatform().start(() -> first.set(dns.refresh(dns.target("slow"))));
        assertTrue(inside.await(30, TimeUnit.SECONDS));
        assertFalse(dns.refresh(dns.target("slow")), "one is in progress");
        assertTrue(dns.refresh(dns.target("quick")), "another cluster's is not held up");
        assertEquals("10.0.0.2:80", String.join(",", quick.hostsAndPorts()));
        release.countDown();
        looking.join();
        assertTrue(first.get());
        assertEquals("10.0.0.1:80", String.join(",", slow.hostsAndPorts()));
        assertEquals(1, dns.target("slow").attempts.get());
        assertEquals(1, slowCalls.get());
        assertTrue(dns.refresh(dns.target("slow")), "and the next may start once it ended");
    }

    @Test
    void retriesWaitLongerEachTimeUpToTheRefreshInterval() {
        long s = Duration.ofSeconds(1).toNanos();
        long refresh = 5 * s;
        assertEquals(List.of(refresh, s, 2 * s, 4 * s, refresh, refresh, refresh),
                java.util.stream.IntStream.of(0, 1, 2, 3, 4, 5, 1000)
                        .mapToObj(n -> ClusterDns.delayNanos(refresh, n)).toList());
        long short_ = Duration.ofMillis(500).toNanos();
        assertEquals(List.of(short_, short_, short_), java.util.stream.IntStream.of(0, 1, 9)
                .mapToObj(n -> ClusterDns.delayNanos(short_, n)).toList());
    }

    @Test
    void startLooksUpFirstThenAgainEveryInterval() {
        answer("a.test", "10.0.0.1");
        ClusterBalancer b = new ClusterBalancer(UpstreamCluster.parse(
                "web=http://a.test:80 discovery:strict_dns dns_refresh_ms:500"), bound -> 0);
        ClusterDns dns = dns(b);
        dns.start();
        assertEquals("10.0.0.1:80", String.join(",", b.hostsAndPorts()), "looked up before start returns");
        answer("a.test", "10.0.0.2");
        TestSupport.eventually("looked up again", () -> b.hostsAndPorts().equals(List.of("10.0.0.2:80")));
        TestSupport.eventually("and again", () -> dns.target("web").noRebuild.get() >= 1);
        dns.close();
    }

    @Test
    void aClusterWhoseNamesFailAtStartStartsEmptyAndFillsWhenTheyAnswer() {
        ClusterBalancer b = new ClusterBalancer(UpstreamCluster.parse(
                "web=http://a.test:80 discovery:strict_dns dns_refresh_ms:500"), bound -> 0);
        ClusterDns dns = dns(b);
        dns.start();
        assertEquals(List.of(), b.hostsAndPorts());
        answer("a.test", "10.0.0.1");
        TestSupport.eventually("members once the name answers", () -> b.hostsAndPorts().equals(List.of("10.0.0.1:80")));
    }

    @Test
    void aStaticClusterHasNoLookups() {
        assertNull(ClusterDns.of(List.of(new ClusterBalancer(UpstreamCluster.parse("s=http://a.test:80"), n -> 0)),
                lookup, (n, a) -> true, null));
    }

    // ---- lookups and literals ----------------------------------------------------------------------------

    @Test
    void theJdksLookupAnswersEveryAddressAndAnotherResolverOne() throws Exception {
        List<InetAddress> jdk = ClusterDns.lookupOf(new DefaultHostResolver()).addresses("localhost");
        assertEquals(List.of(InetAddress.getAllByName("localhost")), jdk);
        assertEquals(List.of(ip("10.0.0.7")), ClusterDns.lookupOf((host, port) ->
                new InetSocketAddress(ip("10.0.0.7"), port)).addresses("x.test"));
        assertThrows(UnknownHostException.class, () -> ClusterDns.lookupOf((host, port) ->
                InetSocketAddress.createUnresolved(host, port)).addresses("x.test"));
        // (A subclass of the JDK's resolver may answer otherwise: asked as any other resolver.)
        assertEquals(List.of(ip("10.0.0.8")), ClusterDns.lookupOf(new DefaultHostResolver() {
            @Override
            public InetSocketAddress resolve(String host, int port) {
                return new InetSocketAddress(ip("10.0.0.8"), port);
            }
        }).addresses("localhost"));
    }

    /** Written by Python's {@code ipaddress.IPv6Address(text).compressed}, which follows RFC 5952. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "2001:db8:0:0:1:0:0:1|2001:db8::1:0:0:1",
        "2001:0:0:1:0:0:0:1|2001:0:0:1::1",
        "2001:db8:0:1:1:1:1:1|2001:db8:0:1:1:1:1:1",
        "0:0:0:0:0:0:0:1|::1",
        "0:0:0:0:0:0:0:0|::",
        "fe80:0:0:0:0:0:0:1|fe80::1",
        "2001:db8:0:0:0:0:2:1|2001:db8::2:1",
        "1:0:0:0:0:0:0:0|1::",
        "0:0:1:0:0:0:0:0|0:0:1::",
        "1:0:0:2:0:0:3:4|1::2:0:0:3:4",
        "ABCD:EF01:0:0:0:0:0:1|abcd:ef01::1",
        "fd00:ec2:0:0:0:0:0:254|fd00:ec2::254",
        "0:1:0:1:0:1:0:1|0:1:0:1:0:1:0:1",
        "10.1.2.3|10.1.2.3",
    })
    void anAddressIsWrittenInItsShortestForm(String address, String literal) {
        assertEquals(literal, ClusterDns.literal(ip(address)));
    }

    @Test
    void anyAddressWrittenShortReadsBackAsItself() {
        Random random = new Random(255);
        for (int i = 0; i < 20_000; i++) {
            byte[] bytes = new byte[16];
            for (int g = 0; g < 8; g++) {
                // (Mostly zero groups, so that runs of them, of every length, are common.)
                int v = random.nextInt(3) == 0 ? random.nextInt(0x10000) : 0;
                bytes[2 * g] = (byte) (v >> 8);
                bytes[2 * g + 1] = (byte) v;
            }
            InetAddress a;
            try {
                a = InetAddress.getByAddress(bytes);
            } catch (UnknownHostException e) {
                throw new AssertionError(e);
            }
            String literal = ClusterDns.literal(a);
            assertEquals(a, ip(literal), literal);
            assertTrue(literal.indexOf("::") == literal.lastIndexOf("::"), literal);
            assertTrue(literal.length() <= a.getHostAddress().length(), literal);
            assertEquals(literal.toLowerCase(java.util.Locale.ROOT), literal);
        }
    }

    // ---- the destination guard ---------------------------------------------------------------------------

    @Test
    void anAnswerIsJudgedAsTheOperatorsOwnButForTheDenylist() throws Exception {
        DestinationGuard g = DestinationCorpusTest.guard(DestinationPolicy.denyInternal().toBuilder()
                .deny("10.9.0.0/16").build());
        g.operatorConfigured("web.test", 80);
        g.admitMember("web.test", new InetSocketAddress(ip("10.0.0.1"), 80));
        g.admitMember("web.test", new InetSocketAddress(ip("::1"), 80));
        for (String refused : List.of("169.254.169.254", "fd00:ec2::254", "10.9.0.1", "0.0.0.0")) {
            assertThrows(DestinationDeniedException.class,
                    () -> g.admitMember("web.test", new InetSocketAddress(ip(refused), 80)), refused);
        }
        // Only the name the operator configured, on its port.
        assertThrows(DestinationDeniedException.class,
                () -> g.admitMember("other.test", new InetSocketAddress(ip("10.0.0.1"), 80)));
        assertThrows(DestinationDeniedException.class,
                () -> g.admitMember("web.test", new InetSocketAddress(ip("10.0.0.1"), 81)));
        // At the connect: in the member's scope only, exactly its address.
        try (DestinationGuard.Scope own = g.member("web.test", "10.0.0.1", 80)) {
            g.checkDestination("10.0.0.1:80", false);
            assertThrows(DestinationDeniedException.class, () -> g.checkDestination("10.0.0.2:80", false));
            assertThrows(DestinationDeniedException.class, () -> g.checkDestination("10.0.0.1:81", false));
        }
        assertThrows(DestinationDeniedException.class, () -> g.checkDestination("10.0.0.1:80", false));
        try (DestinationGuard.Scope own = g.member("web.test", "10.9.0.1", 80)) {
            assertThrows(DestinationDeniedException.class, () -> g.checkDestination("10.9.0.1:80", false),
                    "the denylist applies to an answer at the connect too");
        }
        assertSame(DestinationGuard.Scope.NONE, g.member("other.test", "10.0.0.1", 80));
        assertSame(DestinationGuard.Scope.NONE, g.member("web.test", "not-an-address", 80));
        // A name the operator wrote is still exempt from the denylist, as before.
        try (DestinationGuard.Scope own = g.operator("web.test", 80)) {
            g.verifyConnect(new InetSocketAddress(ip("10.9.0.1"), 80), "web.test");
        }
    }

    @Test
    void anAnswerUnderAPolicyThatPermitsAllIsJudgedForWhatIsAlwaysRefused() throws Exception {
        DestinationGuard g = DestinationCorpusTest.guard(DestinationPolicy.permitAll());
        g.operatorConfigured("web.test", 80);
        g.admitMember("web.test", new InetSocketAddress(ip("10.0.0.1"), 80));
        assertNotSame(null, g);
        assertThrows(DestinationDeniedException.class,
                () -> g.admitMember("web.test", new InetSocketAddress(ip("0.0.0.0"), 80)));
    }
}
