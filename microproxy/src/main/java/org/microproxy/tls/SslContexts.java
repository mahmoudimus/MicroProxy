package org.microproxy.tls;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.locks.ReentrantLock;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Small factory methods for {@link SSLContext}s. The contexts made here remember how they validate
 * servers ({@link #trustManagerOf}), so that TLS stacks other than the JDK's, such as QUIC's to
 * HTTP/3 servers, can validate servers the same way.
 */
public final class SslContexts {

    private static final char[] EPHEMERAL_PASSWORD = "microproxy".toCharArray();

    /** How a context validates servers, and whether it may present a certificate. */
    private record Known(X509TrustManager trust, boolean keys) {}

    /** What is known of each context made here; weak, so contexts can be collected. */
    private static final Map<SSLContext, Known> TRUST = new WeakHashMap<>();
    private static final ReentrantLock TRUST_LOCK = new ReentrantLock();

    private SslContexts() {}

    /**
     * Whether {@code context} is a browser profile's ({@link BrowserProfile#sslContext}, or any
     * context {@code io.github.mahmoudimus.quic.tls.FingerprintSslContext} built), whose sockets
     * present a browser's ClientHello. False without the {@code quic} module on the class path,
     * where no such context can exist.
     *
     * @param context the context, or null
     * @return true for a browser profile's context
     */
    public static boolean isBrowserProfile(SSLContext context) {
        return context != null && Fingerprints.PRESENT && Fingerprints.is(context);
    }

    /** The {@code quic} module's fingerprint contexts, touched only when the module is present. */
    private static final class Fingerprints {
        static final boolean PRESENT = present();

        private static boolean present() {
            try {
                Class.forName("io.github.mahmoudimus.quic.tls.FingerprintSslContext", false,
                        SslContexts.class.getClassLoader());
                return true;
            } catch (ClassNotFoundException | LinkageError e) {
                return false;
            }
        }

        static boolean is(SSLContext context) {
            return io.github.mahmoudimus.quic.tls.FingerprintSslContext.isFingerprint(context);
        }
    }

    /**
     * How a context made by this class validates servers: its trust manager, which trusts every
     * server for {@link #trustAll()}. Contexts made elsewhere are unknown, except the JDK's own
     * default context ({@link SSLContext#getDefault()}), whose trust is the JDK's default trust
     * store. A default the application set ({@link SSLContext#setDefault}) is unknown too, unless
     * this class made it: its trust is its own, not the trust store's.
     *
     * @param context the context
     * @return its trust manager, or null if it is unknown
     */
    public static X509TrustManager trustManagerOf(SSLContext context) {
        Known known = known(context);
        return known == null ? null : known.trust();
    }

    /**
     * Whether a connection made with {@code context} for one server name is what one for any other
     * name would be, so that HTTP/2 connections made with it may be coalesced ({@link
     * org.microproxy.Http2Options.Builder#coalesceConnections}): it is known how the context
     * validates servers ({@link #trustManagerOf}), and it has no client certificate, which it could
     * present for some names only. False for a context made elsewhere, whose managers may decide by
     * the name.
     *
     * <p>True for a {@link BrowserProfile}'s, even with a trust manager of the caller's: its handshakes
     * ask that for the certificates alone, and never tell it the server's name. (Were they to, such a
     * context would not be alike any more.)
     *
     * <p>The JDK's default context has a client certificate if {@code javax.net.ssl.keyStore} is set
     * when this class is loaded, or when it is first asked about that context. One that was set for the
     * making of the context only, and cleared before both, is not seen.
     *
     * @param context the context, or null
     * @return whether its connections do not depend on the server's name, but for the check of the
     *     certificate's names
     */
    public static boolean alikeForEveryName(SSLContext context) {
        Known known = known(context);
        return known != null && !known.keys();
    }

    /** Whether the JVM was given a key store for its default context, as this class was loaded. */
    private static final boolean KEY_STORE_AT_LOAD = keyStoreSet();

    private static boolean keyStoreSet() {
        return System.getProperty("javax.net.ssl.keyStore") != null;
    }

    private static Known known(SSLContext context) {
        if (context == null) return null;
        TRUST_LOCK.lock();
        try {
            Known known = TRUST.get(context);
            if (known != null) return known;
        } finally {
            TRUST_LOCK.unlock();
        }
        try {
            // The JDK's own default is SSLContext.getInstance("Default"); one set with
            // SSLContext.setDefault has trust of its own, which cannot be read.
            if (context == SSLContext.getDefault() && "Default".equals(context.getProtocol())) {
                return remember(context, defaultTrustManager(), KEY_STORE_AT_LOAD || keyStoreSet());
            }
        } catch (GeneralSecurityException e) {
            return null;
        }
        return null;
    }

    /**
     * Whether {@code trustManager} trusts every server without checking, as {@link #trustAll()}'s does.
     *
     * @param trustManager the trust manager
     * @return whether it accepts any server certificate
     */
    public static boolean trustsAll(X509TrustManager trustManager) {
        return trustManager instanceof TrustingTrustManager;
    }

    /** Remembers {@code context}, which has no certificate to present. */
    static void remember(SSLContext context, X509TrustManager trustManager) {
        remember(context, trustManager, false);
    }

    /** Remembers {@code context}, a server's, which has a certificate to present. */
    static void rememberWithKeys(SSLContext context, X509TrustManager trustManager) {
        remember(context, trustManager, true);
    }

    private static Known remember(SSLContext context, X509TrustManager trustManager, boolean keys) {
        if (trustManager == null) return null;
        Known known = new Known(trustManager, keys);
        TRUST_LOCK.lock();
        try {
            TRUST.put(context, known);
        } finally {
            TRUST_LOCK.unlock();
        }
        return known;
    }

    private static X509TrustManager firstX509(TrustManager[] managers) {
        if (managers == null) return null;
        for (TrustManager tm : managers) {
            if (tm instanceof X509TrustManager x) return x;
        }
        return null;
    }

    static X509TrustManager defaultTrustManager() throws GeneralSecurityException {
        TrustManagerFactory system = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        system.init((KeyStore) null);
        return firstX509(system.getTrustManagers());
    }

    /** {@return a context using the JDK's default trust store and no client certificate} */
    public static SSLContext systemDefault() {
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, null, null);
            remember(context, defaultTrustManager());
            return context;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * A context that trusts every server. Insecure; for tests and debugging.
     *
     * @return a context that trusts every server
     */
    public static SSLContext trustAll() {
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            TrustingTrustManager trusting = new TrustingTrustManager();
            context.init(null, new TrustManager[] {trusting}, null);
            remember(context, trusting);
            return context;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * A context that trusts only the given certificates.
     *
     * @param anchors the trusted CA certificates
     * @return a context that trusts only the given certificates
     */
    public static SSLContext trusting(X509Certificate... anchors) {
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            TrustManager[] managers = trustManagers(anchors);
            context.init(null, managers, null);
            remember(context, firstX509(managers));
            return context;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * A context that trusts the JDK's default trust store and, in addition, {@code extraAnchors}
     * (e.g. a corporate or test CA). Host names are still verified where endpoint identification
     * is enabled.
     *
     * @param extraAnchors the CA certificates trusted in addition to the system defaults; may be none
     * @return a context that trusts the JDK's default trust store and, in addition, {@code extraAnchors} (e.g. a corporate or test CA)
     */
    public static SSLContext systemDefaultPlus(X509Certificate... extraAnchors) {
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            X509ExtendedTrustManager merged = systemDefaultPlusTrustManager(extraAnchors);
            context.init(null, new TrustManager[] {merged}, null);
            remember(context, merged);
            return context;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static X509ExtendedTrustManager systemDefaultPlusTrustManager(X509Certificate... extraAnchors)
            throws GeneralSecurityException {
        TrustManagerFactory system = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        system.init((KeyStore) null);
        List<X509ExtendedTrustManager> delegates = new ArrayList<>();
        // (One without anchors does not refuse: it fails, and with it every handshake.)
        for (TrustManager tm : extraAnchors.length == 0 ? new TrustManager[0] : trustManagers(extraAnchors)) {
            if (tm instanceof X509ExtendedTrustManager x) delegates.add(x);
        }
        for (TrustManager tm : system.getTrustManagers()) {
            if (tm instanceof X509ExtendedTrustManager x) delegates.add(x);
        }
        return new MergedTrustManager(delegates);
    }

    /**
     * A context presenting {@code chain} (leaf first) with {@code key}, trusting {@code trustAnchors}
     * (or the system default when none are given).
     *
     * @param key the private key matching the leaf certificate
     * @param chain the certificate chain, leaf first
     * @param trustManagers the peer certificate validators, or {@code null} for system defaults
     * @return a TLS context using the supplied private key, chain and peer validators
     */
    public static SSLContext withKey(PrivateKey key, X509Certificate[] chain, TrustManager[] trustManagers) {
        try {
            return withKeys(keyManagers(key, chain), trustManagers);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static SSLContext withKeys(KeyManager[] keys, TrustManager[] trustManagers) throws GeneralSecurityException {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys, trustManagers, null);
        remember(context, trustManagers == null ? defaultTrustManager() : firstX509(trustManagers), keys != null);
        return context;
    }

    static KeyManager[] keyManagers(PrivateKey key, X509Certificate[] chain) throws GeneralSecurityException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try {
            store.load(null, null);
        } catch (IOException e) {
            throw new GeneralSecurityException(e);
        }
        store.setKeyEntry("key", key, EPHEMERAL_PASSWORD, chain);
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(store, EPHEMERAL_PASSWORD);
        return kmf.getKeyManagers();
    }

    static TrustManager[] trustManagers(X509Certificate... anchors) throws GeneralSecurityException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try {
            store.load(null, null);
        } catch (IOException e) {
            throw new GeneralSecurityException(e);
        }
        for (int i = 0; i < anchors.length; i++) {
            store.setCertificateEntry("anchor-" + i, anchors[i]);
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(store);
        return tmf.getTrustManagers();
    }
}
