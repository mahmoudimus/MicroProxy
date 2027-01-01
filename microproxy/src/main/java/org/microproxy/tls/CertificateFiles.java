package org.microproxy.tls;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Predicate;
import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedKeyManager;
import org.microproxy.KeyMaterial;
import org.microproxy.SslContextSource;
import org.microproxy.impl.KeyFiles;
import org.microproxy.impl.TunnelSettings;

/**
 * An {@link SslContextSource} for the proxy's own TLS listener and its HTTP/3 one, presenting
 * certificates from files, PEM or key stores, which it reads again when they change:
 *
 * <pre>{@code
 * CertificateFiles files = CertificateFiles.builder()
 *         .pem(Path.of("fullchain.pem"), Path.of("privkey.pem"))
 *         .build();
 * MicroProxy.bootstrap().withPort(443).withSslContextSource(files)...
 * }</pre>
 *
 * <p><b>Which certificate.</b> The one whose subject alternative names have the server name the
 * client asks for (SNI), else one with a wildcard for its first label ({@code *.example.com}), else
 * the first given, or none with {@link Builder#requireSniMatch}. Of several with the name (an RSA
 * and an EC one), a client gets the first whose key suits it.
 *
 * <p><b>Changes.</b> When a certificate is asked for, and at most once a second, the files are
 * looked at: another modification time, size or file (links are followed) means another version, as
 * does another content just after a change. All files are read then, none of one version together
 * with others of another, and used from the next handshake on; open connections go on. If a
 * certificate cannot be read, may be written by every user of the machine, does not fit its key or
 * its issuers, all certificates in use stay, a warning is logged, and it is tried again. So for the
 * clients' CAs, which do not wait for the certificates, nor these for them. {@link #reload()} looks at
 * once. A session begun with the certificates of before is not resumed.
 */
public final class CertificateFiles implements SslContextSource {

    private static final System.Logger LOG = System.getLogger(CertificateFiles.class.getName());
    /** How long the files are not looked at again; replaceable by tests. */
    static volatile long checkNanos = TimeUnit.SECONDS.toNanos(1);

    /** A certificate's files: PEM with a key file, or a key store with its password. */
    private record Source(Path certificate, Path key, char[] password) {}

    /** The largest file read: far more than certificates need. */
    private static final long MAX_BYTES = 1 << 20;

    /** What tells one version of a file from another; null for a file that is not there. */
    private record Stamp(FileTime modified, long size, Object fileKey, boolean readable, Object changed, String content) {
        /** @param now as of when {@code file} is {@link #young} or not: one moment for stamps that are compared for a change meanwhile */
        static Stamp of(Path file, long now) {
            try {
                BasicFileAttributes a = Files.readAttributes(file, BasicFileAttributes.class);
                return new Stamp(a.lastModifiedTime(), a.size(), a.fileKey(), Files.isReadable(file), ctime(file),
                        young(a, now) ? digest(file) : null);
            } catch (IOException e) {
                return null;
            }
        }
    }

    /** For how long a file is {@link #young}. */
    static final long YOUNG_MILLIS = 2_500;

    /**
     * Whether a file changed so lately that another change may leave its times and size as they
     * are: file systems count time in ticks, some of two seconds.
     */
    private static boolean young(BasicFileAttributes a, long now) {
        return a.isRegularFile() && a.size() <= MAX_BYTES
                && now - a.lastModifiedTime().toMillis() < YOUNG_MILLIS;
    }

    private static String digest(Path file) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
        } catch (IOException | GeneralSecurityException e) {
            return null; // (not readable: that is in the stamp)
        }
    }

    /**
     * A certificate in use.
     *
     * @param file the file it was read from
     * @param keyMaterial its chain and key
     */
    public record Certificate(Path file, KeyMaterial keyMaterial) {}

    /** Run after each certificate read, by tests. */
    static volatile Runnable whileReading;

    private final List<Source> sources;
    private final Path clientCa;
    private final boolean requireSniMatch;
    private final ReentrantLock lock = new ReentrantLock();
    private final LongAdder failures = new LongAdder();
    /** The files as they were when last read, whether that went well or not; under {@link #lock}. */
    private List<Stamp> read;
    /** The files whose access was judged already ({@link #check}); under {@link #lock}. */
    private final Set<Path> warned = new HashSet<>();
    private volatile State state;
    private volatile String failure;
    private volatile long lastCheck;

    private CertificateFiles(Builder b) throws IOException {
        this.sources = List.copyOf(b.sources);
        this.clientCa = b.clientCa;
        this.requireSniMatch = b.requireSniMatch;
        read();
        this.lastCheck = System.nanoTime();
    }

    /** {@return a builder without certificates} */
    public static Builder builder() {
        return new Builder();
    }

    /** {@return a builder with these files and settings} */
    public Builder toBuilder() {
        Builder b = new Builder();
        b.sources.addAll(sources);
        b.clientCa = clientCa;
        b.requireSniMatch = requireSniMatch;
        return b;
    }

    /** Builds a {@link CertificateFiles}. */
    public static final class Builder {
        private final List<Source> sources = new ArrayList<>();
        private Path clientCa;
        private boolean requireSniMatch;

        private Builder() {}

        /**
         * Adds a certificate from PEM files, as ACME clients write them.
         *
         * @param certificate the certificate, then its issuers
         * @param key its private key, not encrypted: PKCS#8, SEC1 EC or PKCS#1 RSA; may be the same file
         * @return this builder
         */
        public Builder pem(Path certificate, Path key) {
            sources.add(new Source(Objects.requireNonNull(certificate), Objects.requireNonNull(key), null));
            return this;
        }

        /**
         * Adds the first key entry of a key store, whose type (PKCS#12 or JKS) is detected.
         *
         * @param keyStore the key store file
         * @param password the key store's password, which is also the entry's
         * @return this builder
         */
        public Builder keyStore(Path keyStore, char[] password) {
            sources.add(new Source(Objects.requireNonNull(keyStore), null, password.clone()));
            return this;
        }

        /**
         * Removes the certificates added so far.
         *
         * @return this builder
         */
        public Builder clearCertificates() {
            sources.clear();
            return this;
        }

        /**
         * Requires a certificate of every client, issued by one of the CAs in {@code file}, over
         * TCP and HTTP/3 ({@link org.microproxy.HttpProxyServerBootstrap#withAuthenticateSslClients}
         * is then on). The JDK's trust store does not count. The file is read again as the
         * certificates are.
         *
         * @param file the CA certificates, PEM or DER; null to ask clients for none (the default)
         * @return this builder
         */
        public Builder clientCa(Path file) {
            this.clientCa = file;
            return this;
        }

        /**
         * Whether to refuse the handshake of a client that asks for a name no certificate has, or
         * for none, instead of presenting the first certificate.
         *
         * @param require whether to refuse it (default false)
         * @return this builder
         */
        public Builder requireSniMatch(boolean require) {
            this.requireSniMatch = require;
            return this;
        }

        /**
         * Reads the files.
         *
         * @return the source of the certificates
         * @throws IOException if a file cannot be read, or a key does not fit its certificate
         * @throws IllegalStateException if no certificate was added
         */
        public CertificateFiles build() throws IOException {
            if (sources.isEmpty()) throw new IllegalStateException("no certificate was added");
            return new CertificateFiles(this);
        }
    }

    /** One version of the files. */
    private static final class State {
        final List<Certificate> certificates;
        final List<X509Certificate> clientCas;
        final Instant loaded;
        /** How often the certificates had changed before. */
        final int changes;
        final SSLContext context;
        private final Map<String, List<KeyMaterial>> exact = new HashMap<>();
        /** By what follows the {@code *} of a wildcard. */
        private final Map<String, List<KeyMaterial>> wildcards = new HashMap<>();
        /** For a name without a certificate: the first one, and those with the same names. */
        private final List<KeyMaterial> others = new ArrayList<>();

        State(List<Certificate> certificates, List<X509Certificate> clientCas, boolean requireClient,
                boolean requireSniMatch, int changes) throws GeneralSecurityException {
            // (Without a CA of its own the context would trust every public one.)
            if (requireClient && clientCas.isEmpty()) throw new GeneralSecurityException("no CA for clients' certificates");
            this.certificates = List.copyOf(certificates);
            this.clientCas = clientCas;
            this.loaded = Instant.now();
            this.changes = changes;
            Set<String> firstNames = null;
            for (Certificate c : certificates) {
                Set<String> names = dnsNames(c.keyMaterial().chain().getFirst());
                for (String name : names) {
                    (name.startsWith("*.") ? wildcards : exact)
                            .computeIfAbsent(name.startsWith("*.") ? name.substring(1) : name, n -> new ArrayList<>())
                            .add(c.keyMaterial());
                }
                if (firstNames == null) firstNames = names;
                if (!requireSniMatch && names.equals(firstNames)) others.add(c.keyMaterial());
            }
            TrustManager[] trust = clientCas.isEmpty() ? null
                    : SslContexts.trustManagers(clientCas.toArray(X509Certificate[]::new));
            this.context = SslContexts.withKeys(new KeyManager[] {new Keys(this)}, trust);
        }

        /** The same with the time it was read again. */
        private State(State same) {
            this.certificates = same.certificates;
            this.clientCas = same.clientCas;
            this.loaded = Instant.now();
            this.changes = same.changes;
            this.context = same.context;
            exact.putAll(same.exact);
            wildcards.putAll(same.wildcards);
            others.addAll(same.others);
        }

        /** The certificates for {@code serverName} (null for none), in the order given; empty to refuse it. */
        List<KeyMaterial> select(String serverName) {
            if (serverName == null) return others;
            String name = serverName.toLowerCase(Locale.ROOT);
            List<KeyMaterial> found = exact.get(name);
            int dot = name.indexOf('.');
            if (found == null && dot > 0) found = wildcards.get(name.substring(dot));
            return found != null ? found : others;
        }
    }

    private static Set<String> dnsNames(X509Certificate certificate) throws CertificateParsingException {
        Set<String> names = new TreeSet<>();
        Collection<List<?>> all = certificate.getSubjectAlternativeNames();
        if (all == null) return names;
        for (List<?> san : all) {
            if (san.get(0).equals(2)) names.add(((String) san.get(1)).toLowerCase(Locale.ROOT));
        }
        return names;
    }

    private List<Stamp> stamps(long now) {
        List<Stamp> stamps = new ArrayList<>();
        for (Source s : sources) {
            stamps.add(Stamp.of(s.certificate(), now));
            if (s.key() != null) stamps.add(Stamp.of(s.key(), now));
        }
        if (clientCa != null) stamps.add(Stamp.of(clientCa, now));
        return stamps;
    }

    /** When a file or its mode or owner last changed, links followed; null where that is not kept. */
    private static Object ctime(Path file) throws IOException {
        try {
            return Files.getAttribute(file, "unix:ctime");
        } catch (UnsupportedOperationException | IllegalArgumentException e) {
            return null;
        }
    }

    /** What a file is to the listener. */
    private enum Use { CERTIFICATE, KEY, CLIENT_CA }

    /**
     * Refuses a file that every user of the machine can change ({@link KeyFiles#changeableByAll}): who
     * writes the certificates or the clients' CA decides whom the listener trusts, while it runs. So
     * is what is no plain file (a device, a pipe that is never written to) or too large. Of the rest
     * that is wrong with who can read a key, or change the clients' CA, a warning tells, once.
     */
    private void check(Path file, Use use) throws IOException {
        BasicFileAttributes a;
        try {
            a = Files.readAttributes(file, BasicFileAttributes.class);
        } catch (IOException e) {
            throw new IOException("cannot read " + file + ": " + e, e);
        }
        if (!a.isRegularFile()) throw new IOException(file + " is not a regular file");
        if (a.size() > MAX_BYTES) throw new IOException(file + " is larger than " + MAX_BYTES + " bytes");
        String problem = KeyFiles.changeableByAll(file);
        if (problem != null) throw new IOException(problem);
        if (use == Use.CERTIFICATE || !warned.add(file)) return;
        if (use == Use.KEY) KeyFiles.warnIfExposed(file);
        else KeyFiles.warnIfOthersDecide(file);
    }

    private List<Certificate> readCertificates() throws IOException {
        List<Certificate> certificates = new ArrayList<>();
        try {
            for (Source s : sources) {
                if (s.key() != null) {
                    check(s.certificate(), Use.CERTIFICATE);
                    check(s.key(), Use.KEY);
                } else if (Files.exists(s.certificate())) {
                    check(s.certificate(), Use.KEY);
                }
                certificates.add(new Certificate(s.certificate(), s.key() != null
                        ? TunnelSettings.pemKeyMaterial(s.certificate(), s.key()) : keyStoreEntry(s)));
                Runnable hook = whileReading;
                if (hook != null) hook.run();
            }
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new IOException(e.getMessage(), e);
        }
        return certificates;
    }

    private List<X509Certificate> readClientCas() throws IOException {
        if (clientCa == null) return List.of();
        check(clientCa, Use.CLIENT_CA);
        try {
            return TunnelSettings.loadCertificates(clientCa);
        } catch (IllegalArgumentException e) {
            throw new IOException(e.getMessage(), e);
        }
    }

    /**
     * The first of {@code cas} that anybody can get a certificate from, as far as that can be told: a
     * CA of the JDK's trust store, or one that such a CA certified; null for none.
     */
    private static String publicCa(List<X509Certificate> cas) {
        if (cas.isEmpty()) return null;
        X509Certificate[] known;
        try {
            known = SslContexts.defaultTrustManager().getAcceptedIssuers();
        } catch (GeneralSecurityException e) {
            return null;
        }
        for (X509Certificate ca : cas) {
            for (X509Certificate one : known) {
                boolean its = one.getPublicKey().equals(ca.getPublicKey());
                if (!its && one.getSubjectX500Principal().equals(ca.getIssuerX500Principal())) {
                    try {
                        ca.verify(one.getPublicKey());
                        its = true;
                    } catch (GeneralSecurityException e) {
                        // of the same name only
                    }
                }
                if (its) return plain(ca);
            }
        }
        return null;
    }

    /**
     * Whether one of the clients' CAs is a public one, so that a client's certificate says nothing
     * about whether it may use the proxy.
     *
     * @return whether the certificates of the clients' CAs can be had by anybody, as far as that can
     *     be told: the JDK's trust store has the CA, or one that certified it
     */
    public boolean clientCaIsPublic() {
        return publicCa(current().clientCas) != null;
    }

    /** How often files that change while they are read are read again at once, before that is a failure. */
    private static final int TRIES = 3;

    /**
     * Reads every file and takes what they hold in use: the certificates, and the clients' CAs,
     * each by itself, so that a broken file of one does not keep a change of the other back. Files
     * that change meanwhile are read again: none of one version are used with others of another.
     * Holds {@link #lock}, but when constructed.
     *
     * @return what kept files from being used; null for nothing
     */
    private String read() throws IOException {
        State before = state;
        List<Certificate> certificates = null;
        List<X509Certificate> cas = null;
        List<String> problems = new ArrayList<>();
        for (int tried = 1; ; tried++) {
            // (One that is no longer young by the second look has not changed by that.)
            long now = System.currentTimeMillis();
            List<Stamp> stamps = stamps(now);
            certificates = null;
            cas = null;
            problems.clear();
            try {
                certificates = readCertificates();
            } catch (IOException e) {
                problems.add(e.getMessage());
            }
            try {
                cas = readClientCas();
            } catch (IOException e) {
                problems.add(e.getMessage());
            }
            read = stamps;
            if (stamps(now).equals(stamps)) break;
            if (tried == TRIES) {
                problems = List.of("the files changed while they were read");
                certificates = null;
                cas = null;
                break;
            }
        }
        String problem = problems.isEmpty() ? null : String.join("; ", problems);
        if (before == null && problem != null) throw new IOException(problem);
        String everybody = cas == null ? null : publicCa(cas);
        // (With one from the start the proxy says so itself, with what else weakens it.)
        if (everybody != null && before != null && publicCa(before.clientCas) == null) {
            String said = "the clients' CA " + everybody + " in " + clientCa + " is a public one, or of one: anybody can get"
                    + " a certificate from it";
            // (Not while the proxy runs: it might not have started with it.)
            problem = problem == null ? said : problem + "; " + said;
            cas = null;
        }
        if (certificates == null) certificates = before.certificates;
        if (cas == null) cas = before.clientCas;
        try {
            if (before == null || !before.certificates.equals(certificates) || !before.clientCas.equals(cas)) {
                state = new State(certificates, cas, clientCa != null, requireSniMatch, before == null ? 0 : before.changes + 1);
            } else if (problem == null) {
                state = new State(before);
            }
        } catch (GeneralSecurityException e) {
            if (before == null) throw new IOException(e.getMessage(), e);
            problem = e.getMessage();
        }
        return problem;
    }

    private static KeyMaterial keyStoreEntry(Source s) throws IOException {
        Path file = s.certificate();
        if (!Files.isRegularFile(file)) throw new IOException("key store not found: " + file.toAbsolutePath());
        try {
            KeyMaterial key = KeyMaterial.fromKeyStore(KeyStore.getInstance(file.toFile(), s.password()), null, s.password());
            if (!TunnelSettings.keyMatchesCertificate(key.privateKey(), key.chain().getFirst())) {
                throw new IOException("the private key does not match its certificate");
            }
            TunnelSettings.checkChain(key.chain(), file);
            return key;
        } catch (IOException | GeneralSecurityException | IllegalArgumentException e) {
            throw new IOException("unable to read the key store " + file + ": " + e.getMessage(), e);
        }
    }

    /**
     * Reads the files now, changed or not, and uses them from the next handshake on. The
     * certificates and the clients' CAs do not wait for each other: when files of one cannot be
     * used, those of the other are all the same.
     *
     * @return whether they hold other certificates or CAs than those in use
     * @throws IOException if a file cannot be used, and why; what it held before stays in use
     */
    public boolean reload() throws IOException {
        lock.lock();
        try {
            State before = state;
            attempt(true);
            if (failure != null) throw new IOException(failure);
            return state.changes != before.changes;
        } finally {
            lock.unlock();
        }
    }

    /** {@link #read}, counted and logged: a failure once for each reason, unless it was {@code asked} for. */
    private void attempt(boolean asked) {
        State before = state;
        String problem;
        try {
            problem = read();
        } catch (IOException e) {
            problem = e.getMessage(); // (Never: only the first read throws.)
        } finally {
            lastCheck = System.nanoTime();
        }
        if (problem != null && (asked || !problem.equals(failure))) {
            failures.increment();
            LOG.log(Level.WARNING, "a file of the listener's certificates cannot be used, and what it held stays in use: "
                    + problem);
        }
        failure = problem;
        State now = state;
        if (now.changes == before.changes) return;
        // (Subjects from the files, with nothing that could end the line.)
        LOG.log(Level.INFO, "using the listener's changed certificates: " + difference(
                before.certificates.stream().map(c -> c.keyMaterial().chain().getFirst()).toList(),
                now.certificates.stream().map(c -> c.keyMaterial().chain().getFirst()).toList()));
        if (!before.clientCas.equals(now.clientCas)) {
            LOG.log(Level.WARNING, "the CAs that clients' certificates must come from have changed: "
                    + difference(before.clientCas, now.clientCas));
        }
    }

    /** What is in one list only, by subject and serial number. */
    private static String difference(List<X509Certificate> before, List<X509Certificate> now) {
        return "new " + names(now, before) + ", gone " + names(before, now);
    }

    /** The subject, with nothing that could end a line of the log. */
    private static String plain(X509Certificate c) {
        return c.getSubjectX500Principal().getName().replaceAll("[\\p{Cc}\\p{Cf}\\u2028\\u2029]", "?");
    }

    private static String names(List<X509Certificate> of, List<X509Certificate> without) {
        List<String> names = new ArrayList<>();
        for (X509Certificate c : of) {
            if (!without.contains(c)) {
                names.add(plain(c) + " (serial " + c.getSerialNumber().toString(16) + ")");
            }
        }
        return names.isEmpty() ? "none" : String.join("; ", names);
    }

    /** The state in use, after a look at the files if the last one is a second ago. */
    private State current() {
        if (System.nanoTime() - lastCheck >= checkNanos && lock.tryLock()) {
            try {
                lastCheck = System.nanoTime();
                // (What stopped the last try may be over without a change of the files.)
                if (failure != null || !stamps(System.currentTimeMillis()).equals(read)) attempt(false);
            } finally {
                lock.unlock();
            }
        }
        return state;
    }

    @Override
    public SSLContext getSslContext() {
        return current().context;
    }

    /** The first certificate for {@code serverName}, or null if the handshake is to be refused. */
    @Override
    public KeyMaterial getKeyMaterial(String serverName) {
        List<KeyMaterial> keys = current().select(serverName);
        return keys.isEmpty() ? null : keys.getFirst();
    }

    /**
     * The first certificate for {@code serverName} whose key {@code suits} the client: for a TLS stack
     * other than the JDK's, whose key manager chooses so by itself.
     *
     * @param serverName the server name the client asked for, or null
     * @param suits whether the client can check a signature of the key
     * @return the certificate; the first for the name if none suits, which fails the handshake; null if
     *     it is to be refused
     */
    public KeyMaterial getKeyMaterial(String serverName, Predicate<PrivateKey> suits) {
        List<KeyMaterial> keys = current().select(serverName);
        for (KeyMaterial key : keys) {
            if (suits.test(key.privateKey())) return key;
        }
        return keys.isEmpty() ? null : keys.getFirst();
    }

    /** {@return the certificates in use, in the order given} */
    public List<Certificate> certificates() {
        return current().certificates;
    }

    /** {@return the CAs that clients' certificates must come from; empty when clients are asked for none} */
    public List<X509Certificate> clientCas() {
        return current().clientCas;
    }

    /** {@return whether clients must have a certificate ({@link Builder#clientCa})} */
    public boolean requiresClientCertificate() {
        return clientCa != null;
    }

    /** {@return whether a handshake for a name without a certificate is refused ({@link Builder#requireSniMatch})} */
    public boolean requiresSniMatch() {
        return requireSniMatch;
    }

    /** {@return when the files in use were read} */
    public Instant lastLoaded() {
        return current().loaded;
    }

    /** {@return why the files as they are now are not in use, or null when they are} */
    public String lastFailure() {
        current();
        return failure;
    }

    /** {@return how often other certificates were taken in use} */
    public long changes() {
        return current().changes;
    }

    /** {@return how often changed files could not be used} */
    public long failures() {
        current();
        return failures.sum();
    }

    /** Presents the certificate of one {@link State} for the handshake's server name and key type. */
    private static final class Keys extends X509ExtendedKeyManager {
        private final State state;

        Keys(State state) {
            this.state = state;
        }

        /** The place in {@link State#certificates} of the one to present, or null for none. */
        private String alias(String keyType, SSLSession handshake) {
            String name = null;
            if (handshake instanceof ExtendedSSLSession extended) {
                for (SNIServerName sni : extended.getRequestedServerNames()) {
                    if (sni instanceof SNIHostName host) name = host.getAsciiName();
                }
            }
            for (KeyMaterial key : state.select(name)) {
                if (!key.privateKey().getAlgorithm().equalsIgnoreCase(keyType)) continue;
                for (int i = 0; i < state.certificates.size(); i++) {
                    if (state.certificates.get(i).keyMaterial() == key) return Integer.toString(i);
                }
            }
            return null;
        }

        @Override
        public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
            return alias(keyType, socket instanceof SSLSocket s ? s.getHandshakeSession() : null);
        }

        @Override
        public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) {
            return alias(keyType, engine == null ? null : engine.getHandshakeSession());
        }

        @Override
        public String[] getServerAliases(String keyType, Principal[] issuers) {
            String alias = alias(keyType, null);
            return alias == null ? null : new String[] {alias};
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            return state.certificates.get(Integer.parseInt(alias)).keyMaterial().chain().toArray(X509Certificate[]::new);
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            return state.certificates.get(Integer.parseInt(alias)).keyMaterial().privateKey();
        }

        @Override
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            return null;
        }

        @Override
        public String chooseClientAlias(String[] keyTypes, Principal[] issuers, Socket socket) {
            return null;
        }
    }
}
