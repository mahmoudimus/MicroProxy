package org.microproxy.impl;

import java.io.IOException;
import java.nio.file.Path;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.KeyMaterial;
import org.microproxy.SslContextSource;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateFiles;
import org.microproxy.tls.KeyStoreSslContextSource;

/**
 * The certificates of the TLS listener: the {@code --listener-*} flags and {@code listener_*}
 * properties that name their files, and what the admin listener and the stats show of them.
 *
 * <p>Public for {@link org.microproxy.Launcher}; not an API.
 */
public final class ListenerCertificates {

    /** The key store, or null, and its password. */
    public Path keyStore;
    public String keyStorePassword = "";
    /** The PEM files, a key for each certificate. */
    public final List<Path> certificates = new ArrayList<>();
    public final List<Path> keys = new ArrayList<>();
    public Path clientCa;
    public boolean requireSniMatch;
    private final boolean flags;

    /**
     * Settings to be filled in.
     *
     * @param flags whether they are flags, which errors then name, or properties
     */
    public ListenerCertificates(boolean flags) {
        this.flags = flags;
    }

    private String name(String key) {
        return flags ? "--listener-" + key.replace('_', '-') : "listener_" + key;
    }

    /**
     * Gives {@code bootstrap} a TLS listener with these files, if any is named: the certificates in
     * place of those it has, the other settings added to its own.
     *
     * @param bootstrap the bootstrap, a {@link DefaultHttpProxyServerBootstrap}
     * @throws IOException if a file cannot be used
     * @throws IllegalArgumentException if the settings do not go together
     */
    public void apply(HttpProxyServerBootstrap bootstrap) throws IOException {
        if (certificates.size() != keys.size()) {
            throw new IllegalArgumentException(name("cert") + " and " + name("key") + " go in pairs, but there are "
                    + certificates.size() + " and " + keys.size());
        }
        if (keyStore != null && !certificates.isEmpty()) {
            throw new IllegalArgumentException(name("keystore") + " and " + name("cert") + " are exclusive");
        }
        boolean named = keyStore != null || !certificates.isEmpty();
        if (!named && clientCa == null && !requireSniMatch) return;
        CertificateFiles.Builder files;
        if (((DefaultHttpProxyServerBootstrap) bootstrap).sslContextSource instanceof CertificateFiles before) {
            files = before.toBuilder();
        } else if (named) {
            files = CertificateFiles.builder();
        } else {
            throw new IllegalArgumentException(name(clientCa != null ? "client_ca" : "require_sni_match") + " needs "
                    + name("cert") + " or " + name("keystore"));
        }
        if (named) files.clearCertificates();
        if (keyStore != null) files.keyStore(keyStore, keyStorePassword.toCharArray());
        for (int i = 0; i < certificates.size(); i++) files.pem(certificates.get(i), keys.get(i));
        if (clientCa != null) files.clientCa(clientCa);
        if (requireSniMatch) files.requireSniMatch(true);
        bootstrap.withSslContextSource(files.build());
    }

    /** The certificates {@code source} presents, as far as they are known without asking for a name. */
    private static List<CertificateFiles.Certificate> of(SslContextSource source) {
        if (source instanceof CertificateFiles files) return files.certificates();
        if (source instanceof KeyStoreSslContextSource store) {
            return List.of(new CertificateFiles.Certificate(null, store.getKeyMaterial(null)));
        }
        return List.of();
    }

    /** {@code server.days_until_first_cert_expiring} and the counters of the reloads, for the listener named {@code address}. */
    static void registerStats(StatsRegistry registry, String address, SslContextSource source) {
        if (of(source).isEmpty()) return;
        registry.gauge("server.days_until_first_cert_expiring",
                "Whole days until the first of the TLS listener's certificates expires, 0 once one has",
                () -> of(source).stream().flatMap(c -> c.keyMaterial().chain().stream())
                        .mapToLong(ListenerCertificates::daysLeft).min().orElse(0));
        if (!(source instanceof CertificateFiles files)) return;
        String p = "listener." + address + ".ssl.";
        registry.counter(p + "certificate_reload_success", "Changed certificate files taken in use", files::changes);
        registry.counter(p + "certificate_reload_failure",
                "Changed certificate files that could not be used: the ones before stay in use", files::failures);
    }

    private static long daysLeft(X509Certificate certificate) {
        return Math.max(0, Duration.between(Instant.now(), certificate.getNotAfter().toInstant()).toDays());
    }

    /** What {@code /certs} shows: the certificates {@code source} presents and the CAs of its clients, never a key. */
    static Map<String, Object> describe(SslContextSource source) {
        Map<String, Object> all = new LinkedHashMap<>();
        List<Object> certificates = new ArrayList<>();
        for (CertificateFiles.Certificate c : of(source)) {
            certificates.add(Map.of("cert_chain", c.keyMaterial().chain().stream().map(x -> describe(c.file(), x)).toList()));
        }
        all.put("certificates", certificates);
        if (source instanceof CertificateFiles files) {
            all.put("client_ca", files.clientCas().stream().map(x -> describe(null, x)).toList());
            all.put("last_loaded", files.lastLoaded().toString());
            all.put("reload_failure", files.lastFailure());
        }
        return all;
    }

    private static Map<String, Object> describe(Path file, X509Certificate x) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (file != null) m.put("path", file.toString());
        m.put("subject", x.getSubjectX500Principal().getName());
        m.put("serial_number", x.getSerialNumber().toString(16));
        List<Object> names = new ArrayList<>();
        try {
            Collection<List<?>> sans = x.getSubjectAlternativeNames();
            for (List<?> san : sans == null ? List.<List<?>>of() : sans) {
                String kind = switch ((Integer) san.get(0)) {
                    case 2 -> "dns";
                    case 6 -> "uri";
                    case 7 -> "ip_address";
                    default -> null;
                };
                if (kind != null) names.add(Map.of(kind, san.get(1)));
            }
        } catch (CertificateParsingException e) {
            // (shown without its names)
        }
        m.put("subject_alt_names", names);
        m.put("days_until_expiration", daysLeft(x));
        m.put("valid_from", x.getNotBefore().toInstant().toString());
        m.put("expiration_time", x.getNotAfter().toInstant().toString());
        return m;
    }
}
