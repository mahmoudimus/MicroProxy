package org.microproxy.impl;

import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.List;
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
import javax.net.ssl.X509TrustManager;
import org.microproxy.KeyMaterial;
import org.microproxy.SslContextSource;
import org.microproxy.tls.CertificateFiles;
import org.microproxy.tls.SslContexts;

/**
 * The TLS contexts of reverse tunnels authenticated by client certificate: the relay's tunnel port
 * with {@link org.microproxy.RelayOptions#agentTrust()} ({@link #relayContext}), and an agent with
 * {@link org.microproxy.AgentOptions#clientKeyMaterial()} ({@link #agentContext}).
 */
final class TunnelTls {

    private TunnelTls() {}

    /**
     * A server context that presents the certificate {@code tls} gives for each handshake's SNI
     * name ({@link SslContextSource#getKeyMaterial}), or the one it gives for no name when it has
     * none for that name, and verifies client certificates against
     * {@code anchors}. Whether it asks for one is the socket's ({@code setWantClientAuth}, {@code
     * setNeedClientAuth}).
     *
     * @throws IllegalStateException if {@code tls} gives no key material for a handshake without SNI
     */
    static SSLContext relayContext(SslContextSource tls, List<X509Certificate> anchors) {
        if (tls.getKeyMaterial(null) == null && !(tls instanceof CertificateFiles)) {
            throw new IllegalStateException("agents' client certificates (RelayOptions.Builder.agentTrust) need the"
                    + " tunnel port's TLS to give its certificate and key (SslContextSource.getKeyMaterial), as"
                    + " KeyStoreSslContextSource and SelfSignedSslContextSource do; " + tls.getClass().getName()
                    + " gives none");
        }
        X509TrustManager trust = SslContexts.trustManagerOf(SslContexts.trusting(anchors.toArray(X509Certificate[]::new)));
        return context(new SourceKeys(tls), trust);
    }

    /**
     * A client context that presents {@code key} whenever a server asks for a certificate, and
     * verifies servers with {@code trust}.
     */
    static SSLContext agentContext(KeyMaterial key, X509TrustManager trust) {
        return context(new FixedKeys(key), trust);
    }

    private static SSLContext context(KeyManager keys, X509TrustManager trust) {
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(new KeyManager[] {keys}, new TrustManager[] {trust}, null);
            return context;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("unable to make a TLS context", e);
        }
    }

    /** Whether a key of {@code algorithm} suits one of {@code keyTypes} (any, when null). */
    private static boolean suits(String algorithm, String... keyTypes) {
        if (keyTypes == null) return true;
        for (String type : keyTypes) {
            if (type != null && type.equalsIgnoreCase(algorithm)) return true;
        }
        return false;
    }

    /** The one client certificate of an agent, offered whatever CAs the server names. */
    private static final class FixedKeys extends X509ExtendedKeyManager {
        private static final String ALIAS = "agent";
        private final KeyMaterial key;

        FixedKeys(KeyMaterial key) {
            this.key = key;
        }

        private String alias(String... keyTypes) {
            return suits(key.privateKey().getAlgorithm(), keyTypes) ? ALIAS : null;
        }

        @Override
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            return alias(keyType) == null ? null : new String[] {ALIAS};
        }

        @Override
        public String chooseClientAlias(String[] keyTypes, Principal[] issuers, Socket socket) {
            return alias(keyTypes);
        }

        @Override
        public String chooseEngineClientAlias(String[] keyTypes, Principal[] issuers, SSLEngine engine) {
            return alias(keyTypes);
        }

        @Override
        public String[] getServerAliases(String keyType, Principal[] issuers) {
            return null;
        }

        @Override
        public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
            return null;
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            return ALIAS.equals(alias) ? key.chain().toArray(X509Certificate[]::new) : null;
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            return ALIAS.equals(alias) ? key.privateKey() : null;
        }
    }

    /**
     * The certificate an {@link SslContextSource} gives for the handshake's SNI name, or the one it
     * gives for no name when it has none for that name (as the HTTP/3 listener does). The alias is
     * {@code sni:<name>}, or {@code sni:} for the one without a name, so the chain and key are
     * asked for by name.
     */
    private static final class SourceKeys extends X509ExtendedKeyManager {
        private static final String PREFIX = "sni:";
        private final SslContextSource tls;

        SourceKeys(SslContextSource tls) {
            this.tls = tls;
        }

        private KeyMaterial material(String alias) {
            if (alias == null || !alias.startsWith(PREFIX)) return null;
            String name = alias.substring(PREFIX.length());
            return tls.getKeyMaterial(name.isEmpty() ? null : name);
        }

        private String alias(String keyType, SSLSession handshake) {
            String name = null;
            if (handshake instanceof ExtendedSSLSession extended) {
                for (SNIServerName sni : extended.getRequestedServerNames()) {
                    if (sni instanceof SNIHostName host) name = host.getAsciiName();
                }
            }
            String alias = PREFIX + (name == null ? "" : name);
            KeyMaterial key = material(alias);
            if (key == null && name != null) {
                // A name the source has no certificate for gets its default one, as on HTTP/3.
                alias = PREFIX;
                key = material(alias);
            }
            return key != null && suits(key.privateKey().getAlgorithm(), keyType) ? alias : null;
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
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            return null;
        }

        @Override
        public String chooseClientAlias(String[] keyTypes, Principal[] issuers, Socket socket) {
            return null;
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            KeyMaterial key = material(alias);
            return key == null ? null : key.chain().toArray(X509Certificate[]::new);
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            KeyMaterial key = material(alias);
            return key == null ? null : key.privateKey();
        }
    }
}
