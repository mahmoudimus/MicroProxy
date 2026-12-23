import io.github.mahmoudimus.quic.QuicClient;
import io.github.mahmoudimus.quic.QuicConnection;
import io.github.mahmoudimus.quic.QuicServer;
import io.github.mahmoudimus.quic.QuicStream;
import io.github.mahmoudimus.quic.connection.ClientConfig;
import io.github.mahmoudimus.quic.connection.ServerConfig;
import io.github.mahmoudimus.quic.connection.TransportConfig;
import io.github.mahmoudimus.quic.tls.CertifiedKey;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.util.List;
import org.microproxy.dns.DnsMessage;
import org.microproxy.quic.MessageFramer;
import org.microproxy.tls.CertificateAuthority;

/**
 * A QUIC server and client for the script examples, on this machine only: few public tools speak
 * QUIC without HTTP/3. MicroProxy's jar has all they need.
 *
 * <pre>
 * java -cp microproxy.jar QuicDemo.java serve            # the server, on UDP port 9443
 * java -cp microproxy.jar QuicDemo.java stream hello     # sends hello on a stream
 * java -cp microproxy.jar QuicDemo.java datagram hello   # sends hello in a datagram, each word in one
 * java -cp microproxy.jar QuicDemo.java tiny hello bye   # messages, each after a length byte
 * java -cp microproxy.jar QuicDemo.java doq www.example  # a DNS query (DNS over QUIC)
 * </pre>
 *
 * The client connects to the proxy, on UDP port 8443, and prints the answer. The server sends
 * everything back, and answers every DNS query with 192.0.2.10. It prints the datagrams it gets.
 */
public class QuicDemo {

    public static void main(String[] args) throws Exception {
        if (args[0].equals("serve")) {
            System.out.println("QUIC on 127.0.0.1:" + serve(9443, System.out).localAddress().getPort());
            Thread.sleep(Long.MAX_VALUE);
        }
        System.out.println(ask(8443, args[0], List.of(args).subList(1, args.length)));
        System.exit(0);
    }

    /** Asks the server behind the proxy on {@code port}; returns what came back. */
    static String ask(int port, String mode, List<String> words) throws Exception {
        TlsConfig tls = TlsConfig.builder().serverName("localhost").trustAllCertificates(true)
                .alpnProtocols(mode.equals("doq") || mode.equals("tiny") ? mode : "echo").build();
        ClientConfig config = ClientConfig.builder(tls).transport(transport()).build();
        try (QuicClient client = QuicClient.create(config)) {
            QuicConnection c = client.connect(new InetSocketAddress("127.0.0.1", port), "localhost",
                    Duration.ofSeconds(10));
            try {
                return switch (mode) {
                    case "stream" -> new String(exchange(c, words.getFirst().getBytes("UTF-8")), "UTF-8");
                    case "datagram" -> datagrams(c, words);
                    case "tiny" -> tiny(c, words);
                    case "doq" -> doq(c, words.getFirst());
                    default -> throw new IllegalArgumentException("not a mode: " + mode);
                };
            } finally {
                c.close();
            }
        }
    }

    /** Sends {@code data} on a new stream and ends it; returns the answer. */
    private static byte[] exchange(QuicConnection c, byte[] data) throws IOException {
        QuicStream s = c.openBidirectionalStream();
        try (OutputStream out = s.getOutputStream()) {
            out.write(data);
        }
        return s.getInputStream().readAllBytes();
    }

    /** Sends each word and waits for its answer; returns the answers, a line for each. */
    private static String datagrams(QuicConnection c, List<String> words) throws IOException {
        StringBuilder answers = new StringBuilder();
        for (String word : words) answers.append(answers.isEmpty() ? "" : "\n").append(datagram(c, word));
        return answers.toString();
    }

    /** A datagram may get lost, so it is sent up to three times. */
    private static String datagram(QuicConnection c, String text) throws IOException {
        for (int i = 0; i < 3; i++) {
            c.sendDatagram(text.getBytes("UTF-8"));
            byte[] answer = c.receiveDatagram(Duration.ofSeconds(1));
            if (answer != null) return new String(answer, "UTF-8");
        }
        return "no answer";
    }

    private static String tiny(QuicConnection c, List<String> words) throws IOException {
        ByteArrayOutputStream messages = new ByteArrayOutputStream();
        for (String word : words) {
            messages.write(word.length());
            messages.write(word.getBytes("US-ASCII"));
        }
        byte[] answer = exchange(c, messages.toByteArray());
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < answer.length; i += 1 + answer[i]) {
            text.append(text.isEmpty() ? "" : " ").append(new String(answer, i + 1, answer[i], "US-ASCII"));
        }
        return text.toString();
    }

    private static String doq(QuicConnection c, String name) throws IOException {
        byte[] query = DnsMessage.query(0, name, DnsMessage.A).encode();
        DnsMessage answer = DnsMessage.decode(MessageFramer.u16().payload(
                exchange(c, MessageFramer.u16().frame(query))));
        return name + ": " + (answer.answers().isEmpty() ? DnsMessage.rcodeName(answer.rcode())
                : answer.answers().getFirst().data().text());
    }

    /** Starts the server on {@code port} (0: any free one), until closed; {@code log} gets each datagram. */
    static QuicServer serve(int port, PrintStream log) throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("QuicDemo CA");
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair keys = generator.generateKeyPair();
        TlsConfig tls = TlsConfig.builder().alpnProtocols("echo", "tiny", "doq")
                .certificate(new CertifiedKey(List.of(ca.issue(keys.getPublic(), List.of("localhost"))),
                        keys.getPrivate())).build();
        QuicServer server = QuicServer.bind(new InetSocketAddress("127.0.0.1", port),
                ServerConfig.builder(tls).transport(transport()).build());
        loop(() -> {
            QuicConnection c = server.accept();
            loop(() -> {
                byte[] datagram = c.receiveDatagram();
                log.println("datagram: " + new String(datagram, "UTF-8"));
                c.sendDatagram(datagram);
            });
            loop(() -> {
                QuicStream s = c.acceptStream();
                Thread.ofVirtual().start(() -> answer(c, s));
            });
        });
        return server;
    }

    private static void answer(QuicConnection c, QuicStream s) {
        try (OutputStream out = s.getOutputStream()) {
            byte[] request = s.getInputStream().readAllBytes();
            if ("doq".equals(c.alpn()) && request.length > 0) {
                DnsMessage query = DnsMessage.decode(MessageFramer.u16().payload(request));
                request = MessageFramer.u16().frame(query.reply(List.of(DnsMessage.ResourceRecord.of(
                        query.questions().getFirst().name(), DnsMessage.A, 300,
                        DnsMessage.Address.of("192.0.2.10")))).encode());
            }
            out.write(request);
        } catch (IOException e) {
            // The stream was reset.
        }
    }

    private interface Step {
        void run() throws IOException;
    }

    /** Runs {@code step} again and again, until its connection closes. */
    private static void loop(Step step) {
        Thread.ofVirtual().start(() -> {
            try {
                while (true) step.run();
            } catch (IOException e) {
                // Closed.
            }
        });
    }

    private static TransportConfig transport() {
        return TransportConfig.builder().datagramReceiveBufferSize(64 * 1024).build();
    }
}
