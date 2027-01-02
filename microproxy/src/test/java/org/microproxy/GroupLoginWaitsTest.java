package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.microproxy.impl.GroupRulesProbe;
import org.microproxy.impl.LookupsProbe;

/** Requests that wait for a server, on connections that are a group's by their login, as that is not good any more. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class GroupLoginWaitsTest extends GroupLoginSetup {

    /** As {@link GroupLoginSetup#ALL}, with the server that they ask for. */
    private static final List<GroupSettings> ALL = GroupLoginSetup.ALL.stream()
            .map(g -> g.toBuilder().destinations(List.of("app.test"), List.of("80")).build()).toList();

    enum Ends { PASSWORD_BY_RELOAD, PASSWORD, SEAL }

    static java.util.stream.Stream<Arguments> all() {
        return java.util.stream.Stream.of(Http.values()).flatMap(h -> java.util.stream.Stream.of(Ends.values()).map(e -> Arguments.of(h, e)));
    }

    /** The first request of a connection, which said whose it is, ends as it waits; that of another user goes on unless the group is sealed. */
    @ParameterizedTest
    @MethodSource("all")
    void whatItWaitsForEnds(Http http, Ends how) throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(50), Duration.ofSeconds(10));
        RecordedFlows flows = new RecordedFlows();
        CountDownLatch asking = new CountDownLatch(1);
        CountDownLatch adas = new CountDownLatch(2);
        CountDownLatch never = new CountDownLatch(1);
        closing.add(never::countDown);
        asked.now = Groups.of(ALL, logins("pw-a"));
        serveLogins(how == Ends.PASSWORD_BY_RELOAD ? asked.now : asked, b -> b.plusActivityTracker(flows)
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void requestReceivedFromClient(FlowContext flow, org.microproxy.http.HttpRequest request) {
                        adas.countDown();
                    }
                })
                .withFiltersSource(new HttpFiltersSourceAdapter()).withServerResolver((host, port) -> {
                    asking.countDown();
                    try {
                        never.await();
                    } catch (InterruptedException e) {
                        throw new java.net.UnknownHostException(host);
                    }
                    return new InetSocketAddress(TestSupport.LOOPBACK, port);
                }));
        LookupsProbe.times(proxy, Duration.ofSeconds(50), Duration.ofSeconds(50));
        Waiting anns = client(http).send("/", ANN);
        asking.await();
        // (It waits for the same lookup.)
        client(http).send("/", ADA);
        adas.await();
        assertEquals(List.of(), flows.records);
        switch (how) {
            case PASSWORD_BY_RELOAD -> proxy.reload(b -> b.withGroups(Groups.of(ALL, logins("new")), GroupDirection.OUTBOUND));
            case PASSWORD -> asked.now = Groups.of(ALL.stream().map(g -> g.toBuilder().build()).toList(), logins("new"));
            case SEAL -> asked.now = Groups.of(List.of(GroupSettings.builder(RED).state(GroupSettings.State.SEALED).build(), ALL.get(1), ALL.get(2)), logins("pw-a"));
        }
        assertEquals(Answer.NONE, anns.get());
        // (The lookup hangs still.)
        int over = how == Ends.SEAL ? 2 : 1;
        TestSupport.eventually("the records", () -> flows.records.size() == over);
        if (how == Ends.SEAL) TestSupport.eventually("none of it", () -> GroupRulesProbe.connections(proxy, RED) == 0);
        else assertEquals(List.of("ann"), flows.records.stream().map(r -> r.context().getClientDetails().getUserName()).toList());
    }
}
