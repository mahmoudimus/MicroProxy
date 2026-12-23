package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.sun.net.httpserver.HttpsServer;
import io.github.mahmoudimus.quic.QuicServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.TimeUnit;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.microproxy.starlark.RawH2;
import org.microproxy.tls.CertificateAuthority;

/**
 * The examples in {@code examples/starlark}, one for each hook, and the page that shows them,
 * {@code docs/reference/starlark-examples.md}.
 *
 * <p>Each example says in its first comments how to {@code Run} it, what to {@code Try} and what to
 * {@code See}. {@link #example} does as they say: it starts the servers and the proxy of the
 * {@code Run} lines from their own options, sends the request of each {@code Try} line, and looks
 * for what {@code See} promises. There every text in backquotes must be in what the command
 * prints, in that order; one after "no" must not be; and those after "the proxy's log" or "the
 * server's window" are looked for there. Only the ports differ, and example.com is a server of this test's.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class StarlarkExamplesTest {

    private static final Path ROOT = DocsDriftTest.docsDir().resolve("..");
    private static final Path EXAMPLES = ROOT.resolve("examples/starlark");
    private static final Path PAGE = ROOT.resolve("docs/reference/starlark-examples.md");
    private static final Pattern FUNCTION = Pattern.compile("(?m)^def ([a-z_]+)\\(");
    /** How the engine asks a script for a hook. */
    private static final Pattern HOOK = Pattern.compile("\\bdefines\\(\"([a-z_]+)\"\\)");
    private static final Pattern CODE = Pattern.compile("(no )?`([^`]+)`");

    /** A command of an example's, and what it promises ({@code See}; null for a {@code Run} line). */
    private record Step(String command, String see) {}

    /** An example's first comments. */
    private record Example(List<String> run, List<Step> tries) {}

    private static Class<?> localServer;
    private static Class<?> quicDemo;
    private static HttpsServer site;

    private final StringBuffer log = new StringBuffer();
    private final Handler handler = new Handler() {
        @Override
        public void publish(LogRecord record) {
            log.append(java.text.MessageFormat.format(record.getMessage(), record.getParameters())).append('\n');
        }

        @Override
        public void flush() {}

        @Override
        public void close() {}
    };
    /** Held for the test: a logger that nothing references may be collected, with the handler on it. */
    private final Logger scriptLog = Logger.getLogger("microproxy.script");
    private Level level;
    private HttpProxyServer proxy;
    /** The servers of the example's Run lines, stopped after it. */
    private final List<AutoCloseable> servers = new ArrayList<>();
    private int http;
    private int mail;
    private int quic;
    /** What QuicDemo's server prints. */
    private final ByteArrayOutputStream served = new ByteArrayOutputStream();

    /** Compiles the examples' two Java programs, as {@code java LocalServer.java} does. */
    @BeforeAll
    static void servers(@TempDir Path classes) throws Exception {
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-proc:none", "-d", classes.toString(),
                "-cp", System.getProperty("java.class.path"), EXAMPLES.resolve("LocalServer.java").toString(),
                EXAMPLES.resolve("QuicDemo.java").toString()));
        try (URLClassLoader loader = new URLClassLoader(new URL[] {classes.toUri().toURL()})) {
            // Everything is loaded now: the directory goes when this method's class is done.
            for (Path c : list(classes, ".class")) loader.loadClass(c.getFileName().toString().replace(".class", ""));
            localServer = loader.loadClass("LocalServer");
            quicDemo = loader.loadClass("QuicDemo");
        }
        site = TestSupport.httpsOrigin(CertificateAuthority.generate("Example Site CA")
                .serverContext("example.com", "www.example.com"), TestSupport.echo());
    }

    @AfterAll
    static void stopSite() {
        if (site != null) site.stop(0);
    }

    @BeforeEach
    void captureLog() {
        level = scriptLog.getLevel();
        scriptLog.setLevel(Level.INFO);
        scriptLog.addHandler(handler);
    }

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable s : servers) s.close();
        scriptLog.removeHandler(handler);
        scriptLog.setLevel(level);
    }

    static List<String> examples() throws IOException {
        return list(EXAMPLES, ".star").stream().map(p -> p.getFileName().toString().replace(".star", "")).toList();
    }

    @ParameterizedTest
    @MethodSource("examples")
    void example(String name, @TempDir Path dir) throws Exception {
        String source = read(EXAMPLES.resolve(name + ".star"));
        Example example = parse(name, source);
        for (String command : example.run()) {
            switch (command) {
                case "java LocalServer.java" -> {
                    http = started((ServerSocket) call(localServer, "serveHttp", 0)).getLocalPort();
                    mail = started((ServerSocket) call(localServer, "serveMail", 0)).getLocalPort();
                }
                case "java -cp microproxy.jar QuicDemo.java serve" -> quic = started((QuicServer) call(quicDemo, "serve", 0,
                        new PrintStream(served, true, StandardCharsets.UTF_8))).localAddress().getPort();
                default -> {
                    // Beside the proxy's own files; the script's ports are the test's.
                    Files.writeString(dir.resolve(name + ".star"), local(source));
                    start(command, name, dir);
                }
            }
        }
        assertNotNull(proxy, name + ": no Run line starts the proxy");
        for (Step step : example.tries()) {
            String printed = run(step.command());
            check(name, step, printed);
        }
    }

    private <T extends AutoCloseable> T started(T server) {
        servers.add(server);
        return server;
    }

    @Test
    void everyHookHasAnExample() throws IOException {
        Set<String> hooks = hooks();
        assertTrue(hooks.contains("on_request") && hooks.contains("quic_message_length"), "not found in the engine: " + hooks);
        Map<String, String> shown = new TreeMap<>();
        for (String name : examples()) {
            Set<String> defined = functions(read(EXAMPLES.resolve(name + ".star")));
            assertTrue(defined.contains(name), name + ".star does not define " + name);
            for (String f : defined) if (hooks.contains(f)) shown.put(f, name);
        }
        assertEquals(hooks, shown.keySet(), "hooks of the engine, and hooks with an example in examples/starlark");
        assertTrue(hooks.containsAll(examples()), "examples are named for a hook: " + examples());
    }

    @Test
    void thePageShowsEveryExample() throws IOException {
        String page = read(PAGE);
        Map<String, String> sections = new TreeMap<>();
        for (String part : page.split("(?m)^(?=#{2,3} )")) {
            sections.put(part.lines().findFirst().orElse("").replaceFirst("^#+ ", ""), part);
        }
        List<String> examples = examples();
        for (String hook : hooks()) {
            String section = sections.get(hook);
            assertNotNull(section, PAGE + " has no section " + hook);
            assertTrue(page.contains("| [`" + hook + "`](#" + hook + ") |"), PAGE + ": " + hook + " is not in the table");
            if (examples.contains(hook)) continue;
            assertTrue(examples.stream().anyMatch(e -> section.contains("](#" + e + ")")
                    && functions(code(sections.get(e))).contains(hook)), "section " + hook + " links to no example of it");
        }
        for (String name : examples) {
            String source = read(EXAMPLES.resolve(name + ".star"));
            String section = sections.get(name);
            assertEquals(source, code(section), PAGE + " differs from " + name + ".star");
            Example example = parse(name, source);
            String prose = section.replace(source, "");
            for (String command : example.run()) assertTrue(prose.contains(command), name + ": the page does not say to run " + command);
            for (Step step : example.tries()) {
                assertTrue(prose.contains(step.command()), name + ": the page does not say to try " + step.command());
                Matcher m = CODE.matcher(step.see());
                while (m.find()) assertTrue(prose.contains(m.group()), name + ": the page does not promise " + m.group());
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Reading the examples
    // ---------------------------------------------------------------------------------------

    /** The hooks the engine looks for in a script, from its source. */
    private static Set<String> hooks() throws IOException {
        Set<String> hooks = new TreeSet<>();
        for (Path file : list(ROOT.resolve("microproxy-starlark/src/main/java/org/microproxy/starlark"), ".java")) {
            HOOK.matcher(read(file)).results().forEach(m -> hooks.add(m.group(1)));
        }
        return hooks;
    }

    private static Set<String> functions(String source) {
        Set<String> names = new TreeSet<>();
        FUNCTION.matcher(source).results().forEach(m -> names.add(m.group(1)));
        return names;
    }

    /** The first Python block of a section. */
    private static String code(String section) {
        int start = section.indexOf("```python\n");
        assertTrue(start >= 0, "no script in " + section);
        return section.substring(start + 10, section.indexOf("\n```", start) + 1);
    }

    /** Reads the {@code Run}, {@code Try} and {@code See} comments, each of which may go on in indented lines. */
    private static Example parse(String name, String source) {
        List<String[]> tags = new ArrayList<>();
        String[] open = null;
        for (String line : source.lines().takeWhile(l -> l.startsWith("#")).toList()) {
            Matcher m = Pattern.compile("# (Run|Try|See): (.*)").matcher(line);
            if (m.matches()) {
                open = new String[] {m.group(1), m.group(2)};
                tags.add(open);
            } else if (open != null && line.startsWith("#        ")) {
                open[1] += "\n" + line.substring(5);
            } else {
                open = null;
            }
        }
        List<String> run = new ArrayList<>();
        List<Step> tries = new ArrayList<>();
        for (int i = 0; i < tags.size(); i++) {
            String[] tag = tags.get(i);
            if (tag[0].equals("Run")) {
                run.add(tag[1]);
            } else {
                assertTrue(tag[0].equals("Try") && i + 1 < tags.size() && tags.get(i + 1)[0].equals("See"),
                        name + ": a Try line is followed by its See line");
                String see = tags.get(++i)[1].replaceAll("\\s+", " ");
                assertTrue(CODE.matcher(see).results().anyMatch(m -> m.group(1) == null), name + ": See promises nothing in backquotes");
                tries.add(new Step(tag[1], see));
            }
        }
        assertFalse(run.isEmpty() || tries.isEmpty(), name + ": needs Run, Try and See lines");
        return new Example(run, tries);
    }

    private void check(String name, Step step, String printed) {
        String[] see = step.see().split("(?=the proxy's log|the server's window)", 2);
        assertEquals("", missing(see[0], printed), () -> name + ", " + step + ", printed:\n" + printed);
        if (see.length > 1) {
            boolean proxys = see[1].startsWith("the proxy's log");
            TestSupport.eventually(name + ": " + see[1], () -> missing(see[1],
                    proxys ? log.toString() : served.toString(StandardCharsets.UTF_8)).isEmpty());
        }
    }

    /** What {@code see} promises of {@code text} and does not hold; empty when all is as promised. */
    private static String missing(String see, String text) {
        int from = 0;
        for (Matcher m = CODE.matcher(see); m.find(); ) {
            if (m.group(1) != null) {
                if (text.contains(m.group(2))) return m.group();
                continue;
            }
            int at = text.indexOf(m.group(2), from);
            if (at < 0) return m.group();
            from = at + m.group(2).length();
        }
        return "";
    }

    // ---------------------------------------------------------------------------------------
    // Run
    // ---------------------------------------------------------------------------------------

    /** The examples' fixed server ports, as this test's. */
    private String local(String text) {
        return text.replace("127.0.0.1:9000", "127.0.0.1:" + http).replace("127.0.0.1:9001", "127.0.0.1:" + mail);
    }

    /** Starts the proxy with the options of {@code command}, but on free ports, with the test's servers. */
    private void start(String command, String name, Path dir) throws Exception {
        List<String> words = words(local(command));
        assertEquals(List.of("java", "-jar", "microproxy.jar"), words.subList(0, 3), name);
        List<String> args = new ArrayList<>(words.subList(3, words.size()));
        assertFalse(args.contains("--port"), "the examples use the default port");
        args.addAll(List.of("--port", "0"));
        int script = args.indexOf("--script") + 1;
        assertEquals(name + ".star", args.get(script), "the script the Run line starts");
        args.set(script, dir.resolve(name + ".star").toString());
        if (args.contains("--transparent")) {
            assertEquals("8443", args.set(args.indexOf("--transparent-quic-port") + 1, "0"));
            assertEquals("9443", args.set(args.indexOf("--transparent-tls-port") + 1, String.valueOf(quic)));
        }
        if (args.contains("--mitm")) {
            args.addAll(List.of("--mitm-ca", dir.resolve("ca.p12").toString(), "--mitm-trust-all"));
        }
        // example.com is on this machine here.
        args.addAll(List.of("--allow-internal", "example.com", "--allow-internal", "www.example.com"));
        Launcher.Parsed parsed = Launcher.parse(args.toArray(String[]::new), new PrintStream(PrintStream.nullOutputStream()));
        proxy = parsed.bootstrap().withServerResolver(StarlarkExamplesTest::resolve).start();
        parsed.resources().forEach(proxy::closeOnStop);
    }

    /** No name leaves this machine. */
    private static InetSocketAddress resolve(String host, int port) throws UnknownHostException {
        return switch (host) {
            case "example.com", "www.example.com" -> new InetSocketAddress(TestSupport.LOOPBACK, site.getAddress().getPort());
            case "localhost", "127.0.0.1" -> new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port);
            default -> throw new UnknownHostException(host);
        };
    }

    // ---------------------------------------------------------------------------------------
    // Try: the few commands the examples use, as those tools do them
    // ---------------------------------------------------------------------------------------

    private String run(String command) throws Exception {
        List<String> words = words(local(command).replace("127.0.0.1:8080", "127.0.0.1:" + proxy.getListenAddress().getPort()));
        if (words.subList(0, Math.min(4, words.size())).equals(List.of("java", "-cp", "microproxy.jar", "QuicDemo.java"))) {
            return (String) call(quicDemo, "ask", proxy.getTransparentQuicAddress().getPort(), words.get(4),
                    words.subList(5, words.size()));
        }
        int pipe = words.indexOf("|");
        if (pipe < 0 && words.getFirst().equals("curl")) return curl(words.subList(1, words.size()));
        if (pipe == 2 && words.get(3).equals("websocat")) {
            String input = words.get(0).equals("printf") ? printf(words.get(1)) : words.get(1);
            return websocat(URI.create(words.get(4)), input.lines().toList());
        }
        if (words.getFirst().equals("(")) {
            List<String> writes = new ArrayList<>();
            for (int i = 0; i < pipe; i++) if (words.get(i).equals("printf")) writes.add(printf(words.get(i + 1)));
            assertEquals("curl", words.get(pipe + 1), command);
            return telnet(writes);
        }
        return fail("a Try line this test cannot do; teach it, or use another tool: " + command);
    }

    /** Splits a shell command at blanks, outside single quotes; {@code | ; ( )} are words. */
    private static List<String> words(String command) {
        List<String> words = new ArrayList<>();
        Matcher m = Pattern.compile("'([^']*)'|[|;()]|[^\\s|;()']+").matcher(command.replace("\\\n", " "));
        while (m.find()) words.add(m.group(1) != null ? m.group(1) : m.group());
        return words;
    }

    /** What {@code printf} makes of a format with octal escapes, {@code \r} and {@code \n}, a character for each byte. */
    private static String printf(String format) {
        return Pattern.compile("\\\\([0-7]{1,3}|r|n)").matcher(format).replaceAll(m -> Matcher.quoteReplacement(switch (m.group(1)) {
            case "r" -> "\r";
            case "n" -> "\n";
            default -> String.valueOf((char) Integer.parseInt(m.group(1), 8));
        }));
    }

    private String curl(List<String> options) throws Exception {
        ArrayDeque<String> args = new ArrayDeque<>(options);
        List<String> headers = new ArrayList<>();
        String method = "GET";
        String body = "";
        String format = null;
        URI url = null;
        String request = null;
        boolean discard = false;
        boolean verbose = false;
        boolean http2 = false;
        boolean head = false;
        while (!args.isEmpty()) {
            String arg = args.poll();
            switch (arg) {
                case "-s", "-k", "-l" -> {}
                case "-sv" -> verbose = true;
                case "-i" -> head = true;
                case "-o" -> discard = args.poll().equals("/dev/null");
                case "-w" -> format = args.poll();
                case "-x" -> assertEquals("http://127.0.0.1:" + proxy.getListenAddress().getPort(), args.poll());
                case "-H" -> headers.add(args.poll());
                case "-X" -> request = args.poll();
                case "-U" -> headers.add("Proxy-Authorization: Basic "
                        + Base64.getEncoder().encodeToString(args.poll().getBytes(StandardCharsets.UTF_8)));
                case "-d" -> {
                    method = "POST";
                    body = args.poll();
                    headers.add("Content-Type: application/x-www-form-urlencoded");
                    headers.add("Content-Length: " + body.length());
                }
                case "--http2-prior-knowledge" -> http2 = true;
                default -> {
                    assertFalse(arg.startsWith("-") || url != null, "a curl option this test does not know: " + arg);
                    if (arg.endsWith("[1-3]")) {
                        StringBuilder all = new StringBuilder();
                        for (int i = 1; i <= 3; i++) {
                            List<String> one = new ArrayList<>(options);
                            one.set(options.indexOf(arg), arg.replace("[1-3]", String.valueOf(i)));
                            all.append(curl(one));
                        }
                        return all.toString();
                    }
                    url = URI.create(arg);
                }
            }
        }
        assertNotNull(url, "no URL");
        if (url.getScheme().equals("pop3")) return pop3(url, request);
        if (http2) {
            try (RawH2 h2 = new RawH2(proxy.getListenAddress(), url.getAuthority())) {
                String[] extra = headers.stream().flatMap(h -> Arrays.stream(h.split(": ", 2))).toArray(String[]::new);
                h2.request(1, "GET", url.getPath(), null, extra);
                return h2.response(1).body();
            }
        }
        // Connection: close is for the proxy, and tells the answer's end.
        String fields = " HTTP/1.1\r\nHost: " + url.getAuthority() + "\r\nConnection: close\r\n"
                + String.join("", headers.stream().map(h -> h + "\r\n").toList()) + "\r\n" + body;
        if (url.getScheme().equals("https")) {
            assertTrue(verbose && discard, "for https this test tells only what -v prints");
            return https(url, method + " " + url.getPath() + fields);
        }
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), method + " " + url + fields);
        if (format != null) {
            assertTrue(discard && format.equals("%{http_code}\\n"), format);
            return answer.split(" ")[1] + "\n";
        }
        return head ? answer : answer.substring(answer.indexOf("\r\n\r\n") + 4);
    }

    /** The issuer of the certificate a client gets after a {@code CONNECT}, as {@code curl -v} tells it. */
    private String https(URI url, String request) throws Exception {
        TrustManager all = new X509ExtendedTrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String type) {}

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String type) {}

            @Override
            public void checkClientTrusted(X509Certificate[] chain, String type, Socket s) {}

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String type, Socket s) {}

            @Override
            public void checkClientTrusted(X509Certificate[] chain, String type, javax.net.ssl.SSLEngine e) {}

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String type, javax.net.ssl.SSLEngine e) {}

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[] {all}, new SecureRandom());
        try (Socket s = connect()) {
            String target = url.getHost() + ":443";
            TestSupport.write(s.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
            String accepted = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            assertTrue(accepted.startsWith("HTTP/1.1 200"), accepted);
            try (SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(s, url.getHost(), 443, true)) {
                TestSupport.write(tls.getOutputStream(), request);
                String answer = TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n");
                X509Certificate leaf = (X509Certificate) tls.getSession().getPeerCertificates()[0];
                return "*   issuer: " + leaf.getIssuerX500Principal() + "\n" + answer;
            }
        }
    }

    /** Signs in and sends {@code command}; returns the server's lines. */
    private String pop3(URI url, String command) throws IOException {
        StringBuilder answers = new StringBuilder();
        String[] user = url.getUserInfo().split(":");
        try (Socket s = connect()) {
            answers.append(TestSupport.readUntil(s.getInputStream(), "\r\n"));
            for (String line : List.of("CAPA", "USER " + user[0], "PASS " + user[1], command, "QUIT")) {
                TestSupport.write(s.getOutputStream(), line + "\r\n");
                answers.append(TestSupport.readUntil(s.getInputStream(), "\r\n"));
            }
        }
        return answers.toString();
    }

    /** Writes each of {@code writes}, once the answer to a request among them has begun; returns the first answer. */
    private String telnet(List<String> writes) throws IOException {
        try (Socket s = connect()) {
            String answer = "";
            for (String w : writes) {
                s.getOutputStream().write(w.getBytes(StandardCharsets.ISO_8859_1));
                s.getOutputStream().flush();
                if (w.endsWith("\r\n\r\n")) answer = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            }
            // The script answers the last one, in a capsule: type 0, then its length.
            InputStream in = s.getInputStream();
            assertEquals(0, in.read());
            assertEquals(writes.getLast().charAt(1), in.read());
            return answer;
        }
    }

    /** Sends each line as a message, then closes; returns the messages that came back, a line for each. */
    private static String websocat(URI url, List<String> lines) throws Exception {
        StringBuffer received = new StringBuffer();
        CompletableFuture<String> closed = new CompletableFuture<>();
        try (HttpClient client = HttpClient.newHttpClient()) {
            WebSocket ws = client.newWebSocketBuilder().buildAsync(url, new WebSocket.Listener() {
                @Override
                public CompletionStage<?> onText(WebSocket ws, CharSequence data, boolean last) {
                    received.append(data).append(last ? "\n" : "");
                    ws.request(1);
                    return null;
                }

                @Override
                public CompletionStage<?> onClose(WebSocket ws, int code, String reason) {
                    closed.complete(received.toString());
                    return null;
                }

                @Override
                public void onError(WebSocket ws, Throwable error) {
                    closed.completeExceptionally(error);
                }
            }).get(20, TimeUnit.SECONDS);
            for (String line : lines) ws.sendText(line, true).get(20, TimeUnit.SECONDS);
            ws.sendClose(WebSocket.NORMAL_CLOSURE, "").get(20, TimeUnit.SECONDS);
            return closed.get(20, TimeUnit.SECONDS);
        }
    }

    private Socket connect() throws IOException {
        InetSocketAddress address = proxy.getListenAddress();
        Socket s = new Socket(address.getAddress(), address.getPort());
        s.setSoTimeout(20_000);
        return s;
    }

    // ---------------------------------------------------------------------------------------

    private static Object call(Class<?> type, String method, Object... args) throws Exception {
        for (Method m : type.getDeclaredMethods()) {
            if (m.getName().equals(method) && m.getParameterCount() == args.length) {
                m.setAccessible(true);
                return m.invoke(null, args);
            }
        }
        return fail(type + " has no " + method);
    }

    private static List<Path> list(Path dir, String suffix) throws IOException {
        try (var files = Files.list(dir)) {
            return files.filter(f -> f.toString().endsWith(suffix)).sorted().toList();
        }
    }

    private static String read(Path file) throws IOException {
        return Files.readString(file, StandardCharsets.UTF_8);
    }
}
