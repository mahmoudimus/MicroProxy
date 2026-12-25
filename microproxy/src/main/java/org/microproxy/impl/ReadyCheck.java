package org.microproxy.impl;

import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code --check-ready}: asks a running proxy whether it is ready, for health checks where there is no curl, as in the
 * container images. A bare socket, as this runs every few seconds and java.net.http would double its start.
 */
public final class ReadyCheck {
    /** Has the address if the command gives none, as where the command is fixed: a container's health check. */
    static final String ENVIRONMENT = "MICROPROXY_READY";
    /** The stats listener of the container image. */
    static final String DEFAULT = "127.0.0.1:9902";
    private static final int LARGEST_ANSWER = 8192;
    private static final Pattern CONTENT_LENGTH = Pattern.compile("(?i)\r\ncontent-length:[ \t]*(\\d{1,4})[ \t]*\r\n");

    private ReadyCheck() {}

    /**
     * Prints what {@code /ready} answers at {@code host:port}, the proxy's stats or admin listener.
     *
     * @param address where to ask; null for the environment's, else {@link #DEFAULT}
     * @param timeoutMillis the longest it may take in all
     * @return the exit status: 0 if the answer is 200, 1 if it is another or none
     */
    public static int run(String address, Map<String, String> environment, int timeoutMillis, PrintStream out) {
        String named = environment.getOrDefault(ENVIRONMENT, "").strip();
        String target = address != null ? address : named.isEmpty() ? DEFAULT : named;
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        try {
            HostAndPort at = HostAndPort.parse(target, -1);
            if (at.port() < 1) throw new IllegalArgumentException("host:port is needed");
            String response;
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(at.host(), at.port()), remaining(deadline));
                socket.getOutputStream().write("GET /ready HTTP/1.0\r\nHost: localhost\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                byte[] answer = new byte[LARGEST_ANSWER];
                int length = 0;
                for (int n = 0; n >= 0 && length < answer.length && !whole(answer, length); length += Math.max(n, 0)) {
                    socket.setSoTimeout(remaining(deadline)); // what is left, not a limit for each read
                    n = socket.getInputStream().read(answer, length, answer.length - length);
                }
                response = new String(answer, 0, length, StandardCharsets.US_ASCII);
            }
            int body = response.indexOf("\r\n\r\n");
            if (!response.startsWith("HTTP/1.") || body < 0) throw new IOException("the answer is not HTTP");
            // (The address, too, where the command does not say it)
            out.println(response.substring(body + 4).strip() + (address != null ? "" : " (" + target + ")"));
            return response.startsWith("200 ", response.indexOf(' ') + 1) ? 0 : 1;
        } catch (IOException | IllegalArgumentException e) {
            out.println("no answer from " + target + ": " + e.getMessage());
            return 1;
        }
    }

    /** Whether the answer is there by its Content-Length: a server may leave the connection open. */
    private static boolean whole(byte[] answer, int length) {
        String so = new String(answer, 0, length, StandardCharsets.US_ASCII);
        int body = so.indexOf("\r\n\r\n");
        Matcher size = CONTENT_LENGTH.matcher(body < 0 ? "" : so.substring(0, body + 2));
        return size.find() && length >= body + 4 + Integer.parseInt(size.group(1));
    }

    private static int remaining(long deadline) throws SocketTimeoutException {
        long millis = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
        if (millis <= 0) throw new SocketTimeoutException("the time is up");
        return (int) millis;
    }
}
