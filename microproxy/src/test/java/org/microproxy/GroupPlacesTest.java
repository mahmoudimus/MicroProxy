package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;

/** Whatever is written, two groups have an address in common only if both share it, and the owners of one are who it is written for. */
class GroupPlacesTest {

    private record Entry(int group, String server, long from, long to, boolean shared, boolean literal, int port) {}

    private static long v4(String a) throws Exception {
        byte[] b = InetAddress.getByName(a).getAddress();
        return (b[0] & 0xffL) << 24 | (b[1] & 0xffL) << 16 | (b[2] & 0xffL) << 8 | b[3] & 0xffL;
    }

    @Test
    void anyTwoGroupsAnyBlocks() throws Exception {
        String[] blocks = {"10.0.0.0/8", "10.1.0.0/16", "10.1.1.0/24", "10.2.0.0/16", "10.1.1.0/30", "10.128.0.0/9"};
        String[] literals = {"10.1.1.1", "10.2.0.5", "10.200.0.1", "10.1.1.2"};
        String[] asked = {"10.1.1.1", "10.1.1.2", "10.1.1.9", "10.1.2.1", "10.2.0.5", "10.3.0.1", "10.200.0.1", "::ffff:10.1.1.1", "64:ff9b::a01:101", "11.0.0.1"};
        Random random = new Random(42);
        int taken = 0, refused = 0, wrongStart = 0, wrongOwners = 0, cases = 30_000;
        List<String> shown = new ArrayList<>();
        for (int n = 0; n < cases; n++) {
            int groups = 2 + random.nextInt(2);
            List<Entry> entries = new ArrayList<>();
            List<GroupSettings> settings = new ArrayList<>();
            StringBuilder text = new StringBuilder();
            for (int g = 0; g < groups; g++) {
                GroupSettings.Builder b = GroupSettings.builder(new Group("g" + g));
                int many = 1 + random.nextInt(2);
                for (int e = 0; e < many; e++) {
                    boolean shared = random.nextBoolean();
                    int port = random.nextInt(8) == 0 ? 81 : 80;
                    String server;
                    Entry entry;
                    if (random.nextInt(3) == 0) {
                        String l = literals[random.nextInt(literals.length)];
                        server = l + ":" + port + (shared ? " shared" : "");
                        entry = new Entry(g, l + ":" + port, v4(l), v4(l), shared, true, port);
                    } else {
                        String blk = blocks[random.nextInt(blocks.length)];
                        long from = v4(blk.split("/")[0]);
                        long to = from + (1L << 32 - Integer.parseInt(blk.split("/")[1])) - 1;
                        String name = "n" + g + e + ".test:" + port;
                        server = name + " " + blk + (shared ? " shared" : "");
                        entry = new Entry(g, name, from, to, shared, false, port);
                    }
                    try {
                        b.servers(server);
                        entries.add(entry);
                        text.append("g").append(g).append(": ").append(server).append("; ");
                    } catch (IllegalArgumentException twice) {
                        // the same server twice in one group
                    }
                }
                settings.add(b.build());
            }
            boolean expected = true;
            for (Entry a : entries) {
                for (Entry b : entries) {
                    if (a.group == b.group || a.port != b.port) continue;
                    boolean overlap = a.from <= b.to && b.from <= a.to;
                    if (overlap && !(a.shared && b.shared)) expected = false;
                    if (a.literal && b.literal && a.server.equals(b.server)) expected = false; // one server of two groups
                }
            }
            Groups made = null;
            try {
                made = Groups.of(settings, Map.of());
                taken++;
            } catch (IllegalArgumentException e) {
                refused++;
            }
            if ((made != null) != expected) {
                wrongStart++;
                if (shown.size() < 6) shown.add((made != null ? "TAKEN, and should be refused: " : "refused, and could be taken: ") + text);
            }
            if (made == null) continue;
            for (String a : asked) {
                long at = a.equals("11.0.0.1") ? v4(a) : a.contains(":") ? v4("10.1.1.1") : v4(a);
                for (int port : new int[] {80, 81}) {
                    Map<String, Boolean> want = new TreeMap<>();
                    for (Entry e : entries) if (e.port == port && e.from <= at && at <= e.to) want.merge("g" + e.group, e.shared, Boolean::logicalAnd);
                    Map<String, Boolean> got = new TreeMap<>();
                    for (Groups.Owner o : made.ownersOf(InetAddress.getByName(a), port)) got.put(o.group().name(), o.shared());
                    if (!want.equals(got)) {
                        wrongOwners++;
                        if (shown.size() < 12) shown.add("owners of " + a + ":" + port + " are " + got + ", and by what is written " + want + ": " + text);
                    }
                }
            }
        }
        assertEquals(List.of(), shown, wrongStart + " judged otherwise at the start, " + wrongOwners + " owners otherwise");
        // (Both come up often: neither is what it says to everything.)
        assertTrue(taken > 1_000 && refused > 1_000, taken + " taken, " + refused + " refused");
    }
}
