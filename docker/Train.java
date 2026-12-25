import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.FileInputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * Makes the image's AOT cache: runs the proxy once with its usual features, sends it requests, and stops it, upon which
 * the JVM writes the classes it loaded. Arguments: the java command to train, the two jars of the image's class path,
 * and the cache. The build fails if a request does, or if no cache comes out.
 */
public final class Train {
    private static final int PORT = 18080;

    public static void main(String[] args) {
        try {
            train(args);
        } catch (Throwable e) {
            e.printStackTrace();
            System.exit(1); // the origins' threads would keep this JVM
        }
        System.exit(0);
    }

    private static void train(String[] args) throws Exception {
        Path cache = Path.of(args[3]);
        Path dir = Files.createTempDirectory("train");
        Path originKey = dir.resolve("origin.p12");
        run("keytool", "-genkeypair", "-alias", "origin", "-keyalg", "EC", "-groupname", "secp256r1", "-dname",
                "CN=localhost", "-storetype", "PKCS12", "-keystore", originKey.toString(), "-storepass", "training");
        InetSocketAddress any = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);
        HttpsServer secure = HttpsServer.create(any, 0);
        secure.setHttpsConfigurator(new HttpsConfigurator(serverContext(originKey)));
        Path script = Files.writeString(dir.resolve("train.star"),
                "def on_response(req, res, ctx):\n    res.headers[\"x-trained\"] = \"yes\"\n");
        Path ca = dir.resolve("ca.p12");
        ProcessBuilder command = new ProcessBuilder(args[0], "-XX:AOTCacheOutput=" + cache, "-Xlog:aot=error","-Djava.io.tmpdir=" + dir,
                "-cp", args[1] + ":" + args[2], "org.microproxy.Launcher", "--port", String.valueOf(PORT),
                "--allow-internal", "127.0.0.0/8", "--allow-internal", "localhost", "--connect-any-port",
                "--stats-address", "127.0.0.1:9902", "--tls-handshake-timeout", "0",
                "--access-log", dir.resolve("access.log").toString(),
                "--mitm", "--mitm-ca", ca.toString(), "--mitm-trust-all", "--script", script.toString())
                .inheritIO();
        command.environment().keySet().removeIf(name -> name.startsWith("OTEL_")); // BuildKit's own, for its steps
        Process proxy = command.start();
        try {
            for (HttpServer origin : new HttpServer[] {HttpServer.create(any, 0), secure}) {
                origin.createContext("/", exchange -> {
                    exchange.getResponseHeaders().set("Content-Type", "text/plain");
                    exchange.sendResponseHeaders(200, 5);
                    exchange.getResponseBody().write("hello".getBytes());
                    exchange.close();
                });
                origin.start();
                awaitListening(proxy);
                String url = (origin == secure ? "https" : "http") + "://localhost:" + origin.getAddress().getPort() + "/";
                try (HttpClient client = HttpClient.newBuilder().sslContext(clientContext(dir.resolve("ca.pem")))
                        .proxy(ProxySelector.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), PORT))).build()) {
                    for (int i = 0; i < 300; i++) {
                        HttpResponse<String> response = client.send(HttpRequest.newBuilder(URI.create(url)).build(),
                                HttpResponse.BodyHandlers.ofString());
                        if (response.statusCode() != 200 || response.headers().firstValue("x-trained").isEmpty()) {
                            throw new IllegalStateException("training request failed: " + response);
                        }
                    }
                }
                origin.stop(0);
            }
        } finally {
            proxy.destroy(); // SIGTERM: the JVM writes the cache as it exits
        }
        if (!proxy.waitFor(10, TimeUnit.MINUTES)) throw new IllegalStateException("the trained proxy did not stop");
        if (!Files.isRegularFile(cache)) throw new IllegalStateException("no AOT cache was written");
        System.out.println("AOT cache: " + Files.size(cache) + " bytes");
    }

    private static void awaitListening(Process proxy) throws Exception {
        while (proxy.isAlive()) {
            try (var socket = new java.net.Socket(InetAddress.getLoopbackAddress(), PORT)) {
                return;
            } catch (java.net.ConnectException e) {
                Thread.sleep(50);
            }
        }
        throw new IllegalStateException("the proxy exited with " + proxy.exitValue());
    }

    private static SSLContext serverContext(Path keyStore) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (var in = new FileInputStream(keyStore.toFile())) {
            store.load(in, "training".toCharArray());
        }
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, "training".toCharArray());
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), null, null);
        return context;
    }

    private static SSLContext clientContext(Path caPem) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        try (var in = new FileInputStream(caPem.toFile())) {
            store.setCertificateEntry("ca", CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(store);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trust.getTrustManagers(), null);
        return context;
    }

    private static void run(String... command) throws Exception {
        if (new ProcessBuilder(command).inheritIO().start().waitFor() != 0) {
            throw new IllegalStateException(String.join(" ", command) + " failed");
        }
    }
}
