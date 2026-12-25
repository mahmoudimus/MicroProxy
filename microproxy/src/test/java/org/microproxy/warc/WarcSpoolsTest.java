package org.microproxy.warc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import java.io.IOException;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.TestSupport;

/**
 * The files that bodies wait in are closed, and so deleted, as their exchange ends, however it does. The test keeps the
 * spools, so that the garbage collector does not close them instead.
 */
@Timeout(60)
class WarcSpoolsTest {

    private static final int BIG = 2 * Spool.MEMORY_LIMIT;

    /** What ends the exchange. */
    private enum End { AS_IT_SHOULD, THE_CLIENT_LEAVES, THE_SERVER_CUTS, THE_PROXY_STOPS, NOTHING_CAN_BE_WRITTEN, NO_ANSWER }

    @TempDir
    Path dir;
    private final List<Spool> spools = new CopyOnWriteArrayList<>();
    private TestSupport.RawServer origin;
    private WarcRecorder recorder;
    private HttpProxyServer proxy;

    @BeforeEach
    void keepSpools() {
        Spool.opened = spools::add;
    }

    @AfterEach
    void tearDown() throws IOException {
        Spool.opened = null;
        if (proxy != null) proxy.abort();
        if (recorder != null) recorder.close();
        if (origin != null) origin.close();
        spools.forEach(Spool::close);
    }

    /** A server that reads a request with {@link #BIG} bytes and answers with as many, but as {@code end} has it. */
    private void start(End end, Path into) throws IOException {
        origin = TestSupport.rawServer(s -> {
            if (!readUntil(s.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) return;
            s.getInputStream().readNBytes(BIG);
            if (end == End.NO_ANSWER) return;
            boolean whole = end == End.AS_IT_SHOULD || end == End.NOTHING_CAN_BE_WRITTEN;
            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: " + (whole ? BIG : BIG + 1) + "\r\n\r\n");
            s.getOutputStream().write(new byte[BIG]);
            s.getOutputStream().flush();
            // (The last byte never comes.)
            if (end != End.THE_SERVER_CUTS) s.getInputStream().read();
        });
        recorder = WarcRecorder.builder(into).build();
        proxy = MicroProxy.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.port()).withFiltersSource(recorder).start();
    }

    private static void request(Socket client) throws IOException {
        write(client.getOutputStream(), "POST /both HTTP/1.1\r\nHost: h\r\nContent-Length: " + BIG + "\r\n\r\n");
        client.getOutputStream().write(new byte[BIG]);
        client.getOutputStream().flush();
    }

    private void closed(int bodies) {
        // (Where a file is deleted once its channel is closed, that says so a moment before.)
        eventually("every file closed, and gone", () -> spools.stream().noneMatch(Spool::isOpen) && files("spool-").isEmpty());
        assertEquals(bodies, spools.size());
    }

    private List<Path> files(String prefix) {
        try (Stream<Path> all = Files.list(dir)) {
            return all.filter(f -> f.getFileName().toString().startsWith(prefix)).toList();
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    @ParameterizedTest
    @EnumSource(End.class)
    void bothBodiesFilesAreClosedAsTheExchangeEnds(End end) throws Exception {
        start(end, dir);
        if (end == End.NOTHING_CAN_BE_WRITTEN) recorder.close();
        try (Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            client.setSoTimeout(20_000);
            request(client);
            String head = readUntil(client.getInputStream(), "\r\n\r\n");
            assertTrue(head.startsWith(end == End.NO_ANSWER ? "HTTP/1.1 502 " : "HTTP/1.1 200 "), head);
            if (end != End.NO_ANSWER) assertEquals(BIG, client.getInputStream().readNBytes(BIG).length);
            // (So the proxy has had all that came, and the exchange still goes on.)
            if (end == End.THE_CLIENT_LEAVES || end == End.THE_PROXY_STOPS) {
                assertEquals(2, spools.stream().filter(Spool::isOpen).count());
            }
            if (end == End.THE_CLIENT_LEAVES) client.close();
            if (end == End.THE_PROXY_STOPS) proxy.abort();
            closed(end == End.NO_ANSWER ? 1 : 2);
        }
        assertEquals(end == End.AS_IT_SHOULD ? 1 : 0, recorder.recordedExchanges());
        assertEquals(end == End.NOTHING_CAN_BE_WRITTEN ? 1 : 0, recorder.failedExchanges());
    }

    /** A body that finds no place on the disk ends the recording, and not the request. */
    @Test
    void aBodyThatCannotWaitLeavesItsRequestAlone() throws Exception {
        Path gone = dir.resolve("gone");
        start(End.AS_IT_SHOULD, gone);
        Files.delete(gone);
        try (Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            client.setSoTimeout(20_000);
            request(client);
            String head = readUntil(client.getInputStream(), "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), head);
            assertEquals(BIG, client.getInputStream().readNBytes(BIG).length);
        }
        closed(0);
        assertEquals(1, recorder.failedExchanges());
        assertEquals(0, recorder.recordedExchanges());
    }

    /** So does one that the file system refuses in its own way. */
    @Test
    void norDoesOneThatTheFileSystemRefuses() throws Exception {
        start(End.AS_IT_SHOULD, dir);
        Spool.opened = spool -> {
            spools.add(spool);
            throw new UnsupportedOperationException("no such option here");
        };
        try (Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            client.setSoTimeout(20_000);
            request(client);
            assertTrue(readUntil(client.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200 "));
            assertEquals(BIG, client.getInputStream().readNBytes(BIG).length);
        }
        closed(1);
        assertEquals(1, recorder.failedExchanges());
    }

    @Test
    void aClosedSpoolTakesNothing() {
        for (boolean file : new boolean[] {false, true}) {
            Spool spool = new Spool(dir, Long.MAX_VALUE);
            spool.add(new byte[file ? BIG : 10]);
            assertEquals(file, spool.isOpen());
            long size = spool.size();
            spool.close();
            spool.add(new byte[10]);
            spool.add(new byte[BIG]);
            assertEquals(size, spool.size());
            assertEquals(false, spool.isOpen());
        }
    }

    private static WarcWriter.Record record(String type, Spool body) {
        return new WarcWriter.Record(type, WarcWriter.newId(), java.time.Instant.now(), java.util.Map.of(), "application/http",
                "HEAD\r\n\r\n".getBytes(), body);
    }

    private Spool body(int size) {
        Spool spool = new Spool(dir, Long.MAX_VALUE);
        spool.add(new byte[size]);
        return spool;
    }

    /**
     * A thread that is interrupted in the middle of a body, as the threads of a proxy that stops are, leaves nothing half
     * behind which another proxy's records could go, with the same recorder.
     */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void aWriteThatFailsOnTheWayLeavesOnlyWholeRecords(boolean others) throws Exception {
        try (WarcWriter writer = new WarcWriter(dir, "test", 1L << 30, true, "test")) {
            if (others) writer.write(List.of(record("response", body(10)), record("request", body(20))));
            int[] bodies = {0};
            WarcWriter.copying = () -> {
                if (++bodies[0] == 2) Thread.currentThread().interrupt();
            };
            assertThrows(IOException.class, () -> writer.write(List.of(record("response", body(BIG)), record("request", body(BIG)))));
            assertTrue(Thread.interrupted(), "still interrupted for whoever asks");
            WarcWriter.copying = null;
            assertEquals(others ? 1 : 0, files("test-").size());
            writer.write(List.of(record("response", body(30)), record("request", body(40))));
        } finally {
            WarcWriter.copying = null;
            Thread.interrupted();
        }
        List<Integer> lengths = new java.util.ArrayList<>();
        List<Path> files = files("test-").stream().sorted().toList();
        for (Path file : files) {
            assertTrue(file.toString().endsWith(".warc.gz"), file.toString());
            for (WarcRecorderTest.WarcRecord r : WarcRecorderTest.read(file)) {
                if (!"warcinfo".equals(r.field("WARC-Type"))) lengths.add(r.payload().length);
            }
        }
        assertEquals(others ? List.of(10, 20, 30, 40) : List.of(30, 40), lengths);
        assertEquals(others ? 2 : 1, files.size());
    }
}
