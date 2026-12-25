import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 * The image's health check, which has neither a shell nor curl: exits with 0 when {@code /ready} answers 200, else
 * with 1, and prints the answer. It asks the stats listener of the image's configuration, or the {@code host:port} in
 * {@code MICROPROXY_READY}. A bare socket: java.net.http would double its start time.
 */
public final class Ready {
    private Ready() {}

    public static void main(String[] args) {
        String address = System.getenv().getOrDefault("MICROPROXY_READY", "127.0.0.1:9902");
        int colon = address.lastIndexOf(':');
        String response;
        try (Socket socket = new Socket()) {
            socket.setSoTimeout(4000);
            socket.connect(new InetSocketAddress(address.substring(0, colon), Integer.parseInt(address.substring(colon + 1))), 4000);
            socket.getOutputStream().write("GET /ready HTTP/1.0\r\nHost: localhost\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            response = new String(socket.getInputStream().readAllBytes(), StandardCharsets.US_ASCII);
        } catch (IOException | RuntimeException e) {
            System.out.println("no answer from " + address + ": " + e.getMessage());
            System.exit(1);
            return;
        }
        System.out.println(response.substring(response.indexOf("\r\n\r\n") + 4).strip());
        System.exit(response.startsWith("200", response.indexOf(' ') + 1) ? 0 : 1);
    }
}
