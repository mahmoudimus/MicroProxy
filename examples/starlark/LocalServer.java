import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The servers the script examples talk to, on this machine only. Start them with
 * {@code java LocalServer.java}; they need nothing but the JDK.
 *
 * <ul>
 *   <li>Port 9000, HTTP and WebSocket: answers with the request it got, so you see what reached
 *       it. {@code /card.json} is a JSON document, {@code /large.json} one of 12 MiB, {@code
 *       /api/flaky} fails twice, then works. A WebSocket gets its own messages back.
 *   <li>Port 9001, a mail server (POP3) that says yes to every command.
 * </ul>
 */
public class LocalServer {

    private static final AtomicInteger FLAKY = new AtomicInteger();

    public static void main(String[] args) throws Exception {
        System.out.println("HTTP and WebSocket on 127.0.0.1:" + serve(9000, LocalServer::http).getLocalPort());
        System.out.println("POP3 on 127.0.0.1:" + serve(9001, LocalServer::mail).getLocalPort());
        Thread.sleep(Long.MAX_VALUE);
    }

    static ServerSocket serveHttp(int port) throws IOException {
        return serve(port, LocalServer::http);
    }

    static ServerSocket serveMail(int port) throws IOException {
        return serve(port, LocalServer::mail);
    }

    interface Handler {
        void handle(InputStream in, OutputStream out) throws Exception;
    }

    /** Listens on {@code port} (0: any free one), a thread for each connection, until closed. */
    private static ServerSocket serve(int port, Handler handler) throws IOException {
        ServerSocket server = new ServerSocket(port, 50, InetAddress.getByName("127.0.0.1"));
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket socket = server.accept();
                    Thread.ofVirtual().start(() -> connection(socket, handler));
                }
            } catch (IOException e) {
                // The server was closed.
            }
        });
        return server;
    }

    private static void connection(Socket socket, Handler handler) {
        try (socket) {
            handler.handle(socket.getInputStream(), socket.getOutputStream());
        } catch (Exception e) {
            // The client went away.
        }
    }

    private static void http(InputStream in, OutputStream out) throws Exception {
        StringBuilder head = new StringBuilder();
        for (String line; !(line = line(in)).isEmpty(); ) head.append(line).append('\n');
        String key = field(head, "Sec-WebSocket-Key");
        if (key != null) {
            webSocket(key, in, out);
            return;
        }
        String length = field(head, "Content-Length");
        String body = new String(in.readNBytes(length == null ? 0 : Integer.parseInt(length)), "UTF-8");
        String path = head.toString().split(" ")[1];
        if (path.endsWith("/card.json")) {
            answer(out, "200 OK", "application/json", "{\"name\": \"Ada\", \"card\": \"4111111111111111\"}\n");
        } else if (path.endsWith("/large.json")) {
            answer(out, "200 OK", "application/json", "{\"card\": \"4111111111111111\"}" + " ".repeat(12 << 20) + "\n");
        } else if (path.endsWith("/api/flaky") && FLAKY.incrementAndGet() % 3 != 0) {
            answer(out, "503 Service Unavailable", "text/plain", "try again\n");
        } else if (path.endsWith("/api/flaky")) {
            answer(out, "200 OK", "text/plain", "third time lucky\n");
        } else {
            answer(out, "200 OK", "text/plain", head + (body.isEmpty() ? "" : "\n" + body + "\n"));
        }
    }

    private static void answer(OutputStream out, String status, String type, String body) throws IOException {
        byte[] bytes = body.getBytes("UTF-8");
        write(out, "HTTP/1.1 " + status + "\r\nServer: LocalServer/1.0\r\nContent-Type: " + type
                + "\r\nContent-Length: " + bytes.length + "\r\nConnection: close\r\n\r\n");
        out.write(bytes);
    }

    /** Sends every frame back, unmasked, until the client closes. */
    private static void webSocket(String key, InputStream in, OutputStream out) throws Exception {
        byte[] accept = MessageDigest.getInstance("SHA-1")
                .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes("UTF-8"));
        write(out, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                + "Sec-WebSocket-Accept: " + Base64.getEncoder().encodeToString(accept) + "\r\n\r\n");
        while (true) {
            int first = read(in);
            int length = read(in) & 0x7f;
            if (length == 126) length = read(in) << 8 | read(in);
            else if (length == 127) throw new IOException("a frame too large for this server");
            byte[] mask = in.readNBytes(4);
            byte[] payload = in.readNBytes(length);
            for (int i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
            ByteArrayOutputStream frame = new ByteArrayOutputStream();
            frame.write(first);
            if (length < 126) {
                frame.write(length);
            } else {
                frame.write(126);
                frame.write(length >> 8);
                frame.write(length);
            }
            frame.write(payload);
            out.write(frame.toByteArray());
            if ((first & 0x0f) == 8) return; // a close frame, answered
        }
    }

    private static void mail(InputStream in, OutputStream out) throws IOException {
        write(out, "+OK mail.example ready\r\n");
        for (String line; !(line = line(in)).equals("QUIT"); ) {
            write(out, line.equals("CAPA") ? "-ERR no extensions\r\n" : "+OK " + line.split(" ")[0] + " done\r\n");
        }
        write(out, "+OK bye\r\n");
    }

    private static String field(CharSequence head, String name) {
        Matcher m = Pattern.compile("(?im)^" + name + ": *(.*)$").matcher(head);
        return m.find() ? m.group(1) : null;
    }

    private static String line(InputStream in) throws IOException {
        StringBuilder line = new StringBuilder();
        for (int c; (c = read(in)) != '\n'; ) if (c != '\r') line.append((char) c);
        return line.toString();
    }

    private static int read(InputStream in) throws IOException {
        int b = in.read();
        if (b < 0) throw new EOFException();
        return b;
    }

    private static void write(OutputStream out, String s) throws IOException {
        out.write(s.getBytes("UTF-8"));
    }
}
