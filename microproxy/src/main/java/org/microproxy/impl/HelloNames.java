package org.microproxy.impl;

import java.io.IOException;
import java.util.Arrays;
import java.util.function.Predicate;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;

/**
 * Looks at each ClientHello of a handshake before the JDK reads it. A client that is asked for another one, with a
 * HelloRetryRequest, may send one with another server name or with none; the JDK takes that, and shows the certificate that goes
 * with it.
 *
 * <p>A ClientHello has at most {@link TlsClientHello#MAX_MESSAGE_SIZE} bytes in {@link #MAX_RECORDS} records, which end where it
 * does, and there are at most two: what else comes is refused here, or by the JDK, which takes a second one only after its
 * HelloRetryRequest. The time is the handshake's.
 */
final class HelloNames {

    /** In how many records a ClientHello may come: each makes the proxy look at those before it again. */
    static final int MAX_RECORDS = 32;
    /** One, and one more after a HelloRetryRequest. */
    private static final int MAX_HELLOS = 2;

    private final DeadlineInput in;
    private final SSLSocket socket;
    private final Predicate<String> allowed;
    /** What was read and is not handed on yet, from {@link #given} on. */
    private byte[] held = {};
    private int given;
    private int hellos;
    private boolean over;

    /**
     * @param socket the one whose handshake it is, as the server
     * @param allowed whether a ClientHello may have this server name, which is null for none or if it is no ClientHello
     */
    HelloNames(DeadlineInput in, SSLSocket socket, Predicate<String> allowed) {
        this.in = in;
        this.socket = socket;
        this.allowed = allowed;
    }

    /** The handshake is complete: there may be no other one. */
    void over() {
        over = true;
        in.noHandshake();
    }

    /** Whether there is nothing left to do. */
    boolean done() {
        return over && given == held.length;
    }

    int read(byte[] b, int off, int len) throws IOException {
        if (given == held.length) {
            if (over) return in.next(b, off, len);
            held = new byte[0];
            given = 0;
            look();
            if (held.length == 0) return -1;
        }
        int n = Math.min(len, held.length - given);
        System.arraycopy(held, given, b, off, n);
        given += n;
        return n;
    }

    /** Reads the next record, and if it starts a ClientHello, all of that. */
    private void look() throws IOException {
        int length = more(5) ? 5 + ((held[3] & 0xff) << 8 | held[4] & 0xff) : 0;
        // (Before TLS 1.3 such a record is another message, or is encrypted: there is no second ClientHello in the clear.)
        if (length == 0 || !more(length) || held[0] != 0x16 || olderThan13()) return;
        boolean fits = ++hellos <= MAX_HELLOS;
        String name = null;
        try {
            int[] need = new int[1];
            byte[] message;
            while ((message = TlsClientHello.message(held, held.length, TlsClientHello.MAX_MESSAGE_SIZE, need)) == null) {
                if (records(held) > MAX_RECORDS) throw new TlsClientHello.TooLarge("too many records");
                if (!more(need[0])) return;
            }
            // (Another one behind it in the same record would go unseen.)
            fits &= held.length - 5 * records(held) == message.length;
            if (fits) name = TlsClientHello.parse(message).sni();
        } catch (TlsClientHello.Malformed | TlsClientHello.TooLarge e) {
            // no name then
        }
        if (!allowed.test(name)) {
            held = new byte[0];
            throw new SSLHandshakeException("a ClientHello with another server name than the connection's");
        }
    }

    /** How many whole headers of records {@code data} has. */
    static int records(byte[] data) {
        int n = 0;
        for (int at = 0; at + 5 <= data.length; at += 5 + ((data[at + 3] & 0xff) << 8 | data[at + 4] & 0xff)) n++;
        return n;
    }

    /** Whether the version is agreed on, and is one before TLS 1.3. */
    private boolean olderThan13() {
        SSLSession session = socket.getHandshakeSession();
        return session != null && !"TLSv1.3".equals(session.getProtocol());
    }

    /** Reads until {@link #held} has {@code length} bytes; false if the stream ends before. */
    private boolean more(int length) throws IOException {
        int have = held.length;
        if (have >= length) return true;
        byte[] all = Arrays.copyOf(held, length);
        while (have < length) {
            int n = in.next(all, have, length - have);
            if (n < 0) {
                held = Arrays.copyOf(all, have);
                return false;
            }
            have += n;
        }
        held = all;
        return true;
    }
}
