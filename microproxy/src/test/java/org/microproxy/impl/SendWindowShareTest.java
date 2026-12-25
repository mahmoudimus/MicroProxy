package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.microproxy.impl.DownstreamConnectionLimits.Limits;
import org.microproxy.impl.DownstreamConnectionLimits.Permit;

/** How the memory for unacknowledged data is shared: among downloads over HTTP/3, and among uploads to HTTP/3 servers. */
class SendWindowShareTest {

    private static final long MB = 1 << 20;
    private static final long MOST = Http3Listener.MOST_SENT;

    private static DownstreamConnectionLimits limits(long heap) {
        return new DownstreamConnectionLimits(Limits.of(-1, -1, heap, 1 << 20, 24 * 1024));
    }

    private static InetAddress address(int n) throws Exception {
        return InetAddress.getByAddress(new byte[] {(byte) 198, 51, (byte) (n >> 8), (byte) n});
    }

    /** A connection's window, which asks as QUIC does. */
    private static final class Window {
        final Permit place;
        long held;

        Window(Permit place) {
            this.place = place;
        }

        void ask() {
            long may = place.windowKept(held);
            if (may < held) place.give(held - may);
            held = may;
            held += place.takeWindow(held, MOST - held);
        }
    }

    /** One fast download has much, many have less each, and the last as much as the first. */
    @ParameterizedTest
    @CsvSource({"128, 1, 3.4", "128, 5, 2.3", "128, 20, 0.9", "128, 100, 0.08", "512, 1, 9.5", "512, 5, 9.5", "512, 20, 4.3", "512, 100, 0.9",
        "2048, 1, 9.5", "2048, 5, 9.5", "2048, 20, 9.5", "2048, 100, 4.4"})
    void allDownloadsHaveAShare(int heap, int downloads, double least) throws Exception {
        DownstreamConnectionLimits limits = limits(heap * MB);
        List<Window> windows = new ArrayList<>();
        for (int i = 0; i < downloads; i++) {
            Permit place = limits.admit(address(i));
            assertTrue(place.takeForConnection(limits.limits().multiplexedBytes()));
            windows.add(new Window(place));
            // (Each has begun long before the next.)
            for (int k = 0; k < 3; k++) windows.forEach(Window::ask);
        }
        for (int k = 0; k < 50; k++) windows.forEach(Window::ask);
        long smallest = windows.stream().mapToLong(w -> w.held).min().orElseThrow();
        long largest = windows.stream().mapToLong(w -> w.held).max().orElseThrow();
        assertTrue(smallest >= least * 1e6, smallest + " bytes");
        assertTrue(largest <= smallest * 1.1 + 10_000, smallest + " to " + largest);
        assertTrue(limits.bytes() <= limits.limits().bytes() / 2 + downloads * 300L * 1024);
        windows.forEach(w -> w.place.release());
        assertEquals(0, limits.bytes());
    }

    /** One client's uploads, to however many servers, leave the places alone and others room for theirs. */
    @Test
    void aClientsUploadsAreItsOwn() throws Exception {
        DownstreamConnectionLimits limits = limits(512 * MB);
        Permit attacker = limits.admit(address(1));
        long places = limits.bytes();
        List<UploadRoom> servers = new ArrayList<>();
        long[] held = new long[50];
        for (int i = 0; i < held.length; i++) {
            UploadRoom server = new UploadRoom(limits);
            servers.add(server);
            server.begin(4, attacker);
            held[i] = server.hold(4, 0, MOST);
        }
        assertEquals(places, limits.bytes());
        long taken = limits.uploads().bytes();
        assertTrue(taken <= limits.limits().bytes() / 32, taken + " bytes");
        // It leaves: the servers' connections keep what they have, and so it stays the client's.
        attacker.release();
        assertEquals(taken, limits.uploads().bytes());
        Permit back = limits.admit(address(1));
        UploadRoom more = new UploadRoom(limits);
        more.begin(4, back);
        assertTrue(more.hold(4, 0, MOST) < 100_000);

        Permit honest = limits.admit(address(2));
        UploadRoom other = new UploadRoom(limits);
        other.begin(8, honest);
        long gets = other.hold(8, 0, MOST);
        assertTrue(gets >= 1_000_000, gets + " bytes");

        for (int i = 0; i < held.length; i++) if (held[i] > 0) servers.get(i).give(0, held[i]);
        other.give(0, gets);
        assertEquals(0, limits.uploads().bytes());
        assertEquals(0, limits.uploads().trackedClients());
    }

    /** Two clients' uploads over one connection: each holds what it asked for. */
    @Test
    void clientsShareAConnection() throws Exception {
        DownstreamConnectionLimits limits = limits(512 * MB);
        UploadRoom server = new UploadRoom(limits);
        server.begin(0, limits.admit(address(1)));
        server.begin(4, limits.admit(address(2)));
        long first = server.hold(0, 0, 500_000);
        long both = server.hold(4, first, 900_000);
        assertEquals(500_000, first);
        assertEquals(900_000, both);
        assertEquals(2, limits.uploads().trackedClients());
        server.give(0, 600_000);
        assertEquals(1, limits.uploads().trackedClients());
        assertEquals(300_000, limits.uploads().bytes());
        server.end(0);
        assertEquals(400_000, server.hold(0, 300_000, 400_000), "nobody's");
        server.give(0, 400_000);
        assertEquals(0, limits.uploads().bytes());
    }

    /** Who has given back its place has nothing left to pay with. */
    @Test
    void withoutAPlaceNothingIsKept() throws Exception {
        DownstreamConnectionLimits limits = limits(512 * MB);
        Permit place = limits.admit(address(1));
        assertEquals(1_000_000, place.takeWindow(0, 1_000_000));
        assertEquals(1_000_000, place.windowKept(1_000_000));
        place.release();
        assertEquals(0, place.windowKept(1_000_000));
        assertEquals(0, place.takeWindow(0, 1_000_000));
        assertEquals(0, limits.bytes());
    }

    /** Without limits on connections there are none here. */
    @Test
    void withoutLimitsAllIsGiven() {
        DownstreamConnectionLimits none = new DownstreamConnectionLimits(0, 0);
        UploadRoom server = new UploadRoom(none);
        assertEquals(MOST, server.hold(0, 0, MOST));
        server.give(0, MOST);
        Permit place = none.admit((InetAddress) null);
        assertEquals(MOST, place.takeWindow(0, MOST));
        assertEquals(MOST, place.windowKept(MOST));
    }
}
