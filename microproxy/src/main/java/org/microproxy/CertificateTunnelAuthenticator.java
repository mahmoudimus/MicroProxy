package org.microproxy;

import java.security.cert.Certificate;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.security.auth.x500.X500Principal;

/**
 * A {@link TunnelAuthenticator} that accepts an agent by the TLS client certificate it presented
 * on the relay's tunnel port, when the certificate names the backend the agent asks for ({@code
 * MicroProxy-Backend}). A certificate names a backend {@code <name>} with:
 *
 * <ul>
 *   <li>a subject alternative name URI {@code urn:microproxy:backend:<name>} ({@link
 *       #URI_PREFIX}), always;
 *   <li>a subject alternative name DNS name {@code <name>.<suffix>}, when the authenticator has a
 *       {@linkplain Builder#dnsSuffix DNS suffix}: with {@code agents.example.com}, the DNS name
 *       {@code notebooks.agents.example.com} names {@code notebooks}. Only that one label counts,
 *       so a wildcard ({@code *.agents.example.com}) names no backend;
 *   <li>a subject common name {@code <name>}, only when {@linkplain Builder#matchCommonName
 *       common names match}, which is off by default: a common name is often a host name or a
 *       person, not meant as a backend.
 * </ul>
 *
 * <p>The certificate must have been verified by the relay's TLS: the relay asks agents for a
 * certificate, and checks it against the CAs it trusts, only with {@link
 * RelayOptions.Builder#agentTrust}, which a relay whose authenticator is (or includes) this class
 * must have, on its tunnel port. This class reads the names of the verified certificate; it checks
 * no chain itself. Agents on the relay's user listener ({@link RelayOptions.Builder#sameListener})
 * show it none, so it refuses them ({@code 401}).
 *
 * <p>An agent whose certificate names its backend is accepted, with the certificate's subject
 * ({@link X500Principal#RFC2253}) as its {@link TunnelPrincipal#agentId()}. A certificate that
 * names only other backends gets {@code 403}: a certificate for {@code a} cannot open a tunnel for
 * {@code b}. No certificate, or one that names no backend, gets {@code 401}. To accept a bearer
 * token as well, combine it with {@link TunnelTokens} in {@link TunnelAuthenticator#anyOf}.
 *
 * <pre>{@code
 * RelayOptions.builder()
 *         .tunnelPort(8443)
 *         .tls(new KeyStoreSslContextSource(Path.of("relay.p12"), password))
 *         .agentTrust(List.of(agentCa))
 *         .authenticator(CertificateTunnelAuthenticator.builder().dnsSuffix("agents.example.com").build())
 *         .build();
 * }</pre>
 *
 * <p>Instances are immutable and thread-safe.
 */
public final class CertificateTunnelAuthenticator implements TunnelAuthenticator {

    /** What a subject alternative name URI that names a backend starts with: {@code urn:microproxy:backend:}. */
    public static final String URI_PREFIX = "urn:microproxy:backend:";

    /** {@code GeneralName} tags ({@link X509Certificate#getSubjectAlternativeNames()}). */
    private static final int DNS_NAME = 2;
    private static final int URI = 6;

    private final String dnsSuffix;
    private final boolean matchCommonName;

    private CertificateTunnelAuthenticator(Builder b) {
        this.dnsSuffix = b.dnsSuffix;
        this.matchCommonName = b.matchCommonName;
    }

    /**
     * An authenticator that accepts certificates naming their backend with a subject alternative
     * name URI ({@link #URI_PREFIX}) only.
     *
     * @return the authenticator
     */
    public static CertificateTunnelAuthenticator create() {
        return builder().build();
    }

    /**
     * Starts a builder: subject alternative name URIs only, no DNS suffix, no common names.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /** {@return the DNS suffix whose names name backends, without a leading dot; null for none} */
    public String dnsSuffix() {
        return dnsSuffix;
    }

    /** {@return whether a subject common name names a backend} */
    public boolean matchCommonName() {
        return matchCommonName;
    }

    /**
     * Accepts the agent when its verified client certificate names the backend it asks for.
     *
     * @param hello the agent's request
     * @return the backend and the certificate's subject when the certificate names {@code
     *     hello.backend()}; the first backend it names otherwise, which the relay refuses with
     *     {@code 403}; null when the request names no backend, came without a verified client
     *     certificate, or the certificate names no backend
     */
    @Override
    public TunnelPrincipal authenticate(TunnelHello hello) {
        String backend = hello.backend();
        X509Certificate certificate = peerCertificate(hello.sslSession());
        if (backend == null || certificate == null) return null;
        Set<String> named = backends(certificate);
        if (named.isEmpty()) return null;
        String agentId = agentId(certificate);
        return new TunnelPrincipal(named.contains(backend) ? backend : named.iterator().next(), agentId);
    }

    /**
     * The backends {@code certificate} names, in the order this class finds them: subject
     * alternative name URIs, then DNS names, then common names.
     *
     * @param certificate the certificate
     * @return the backend names, valid ones only (see {@link TunnelPrincipal}); empty if none
     */
    public Set<String> backends(X509Certificate certificate) {
        Set<String> names = new LinkedHashSet<>();
        Collection<List<?>> sans;
        try {
            sans = certificate.getSubjectAlternativeNames();
        } catch (CertificateParsingException e) {
            sans = null; // an extension the JDK cannot parse names nothing
        }
        if (sans != null) {
            List<String> dns = new ArrayList<>();
            for (List<?> san : sans) {
                if (san.size() < 2 || !(san.get(0) instanceof Integer tag) || !(san.get(1) instanceof String value)) continue;
                if (tag == URI) addUri(value, names);
                else if (tag == DNS_NAME) dns.add(value);
            }
            if (dnsSuffix != null) for (String name : dns) addDnsName(name, names);
        }
        if (matchCommonName) {
            for (String cn : commonNames(certificate.getSubjectX500Principal())) {
                if (TunnelPrincipal.isValidBackend(cn)) names.add(cn);
            }
        }
        return names;
    }

    private static void addUri(String uri, Set<String> names) {
        if (uri.length() <= URI_PREFIX.length() || !uri.regionMatches(true, 0, URI_PREFIX, 0, URI_PREFIX.length())) return;
        String name = uri.substring(URI_PREFIX.length());
        if (TunnelPrincipal.isValidBackend(name)) names.add(name);
    }

    private void addDnsName(String dnsName, Set<String> names) {
        String name = dnsName.toLowerCase(Locale.ROOT);
        if (name.endsWith(".")) name = name.substring(0, name.length() - 1); // an absolute name
        if (name.length() <= dnsSuffix.length() + 1 || !name.endsWith("." + dnsSuffix)) return;
        String label = name.substring(0, name.length() - dnsSuffix.length() - 1);
        // One label: a.b.<suffix> names no backend, nor does *.<suffix>.
        if (label.indexOf('.') < 0 && TunnelPrincipal.isValidBackend(label)) names.add(label);
    }

    /** The subject's common names, in order; none if the name cannot be parsed. */
    private static List<String> commonNames(X500Principal subject) {
        List<String> cns = new ArrayList<>();
        try {
            for (Rdn rdn : new LdapName(subject.getName(X500Principal.RFC2253)).getRdns()) {
                if (rdn.getType().equalsIgnoreCase("CN") && rdn.getValue() instanceof String cn) cns.add(cn);
            }
        } catch (InvalidNameException e) {
            // no common names
        }
        return cns;
    }

    /** The first peer certificate of {@code session}, verified by its TLS; null without one. */
    private static X509Certificate peerCertificate(SSLSession session) {
        if (session == null) return null;
        Certificate[] chain;
        try {
            chain = session.getPeerCertificates();
        } catch (SSLPeerUnverifiedException e) {
            return null;
        }
        return chain != null && chain.length > 0 && chain[0] instanceof X509Certificate x509 ? x509 : null;
    }

    /**
     * The agent's identity: the certificate's subject (RFC 2253), or, for an empty subject, its
     * issuer and serial number. Control characters are shown as {@code ?}.
     */
    static String agentId(X509Certificate certificate) {
        String subject = certificate.getSubjectX500Principal().getName(X500Principal.RFC2253);
        String id = !subject.isBlank() ? subject
                : "issuer=" + certificate.getIssuerX500Principal().getName(X500Principal.RFC2253)
                        + " serial=" + certificate.getSerialNumber().toString(16);
        StringBuilder printable = new StringBuilder(id.length());
        id.codePoints().forEach(c -> printable.appendCodePoint(Character.isISOControl(c) ? '?' : c));
        return printable.toString();
    }

    /** {@return the rules this authenticator matches by} */
    @Override
    public String toString() {
        return "CertificateTunnelAuthenticator[uri=" + URI_PREFIX + "<backend>"
                + (dnsSuffix == null ? "" : ", dns=<backend>." + dnsSuffix)
                + (matchCommonName ? ", cn=<backend>" : "") + "]";
    }

    /** Builds a {@link CertificateTunnelAuthenticator}. */
    public static final class Builder {
        private String dnsSuffix;
        private boolean matchCommonName;

        private Builder() {}

        /**
         * Lets a subject alternative name DNS name {@code <backend>.<suffix>} name a backend; null
         * (the default) lets no DNS name do so.
         *
         * @param suffix the DNS suffix, such as {@code agents.example.com} (a leading dot is
         *     ignored; compared without regard to case), or null
         * @return this builder
         * @throws IllegalArgumentException if the suffix is not a DNS name of letters, digits,
         *     {@code -} and dots
         */
        public Builder dnsSuffix(String suffix) {
            if (suffix == null) {
                dnsSuffix = null;
                return this;
            }
            String s = suffix.toLowerCase(Locale.ROOT);
            if (s.startsWith(".")) s = s.substring(1);
            if (s.endsWith(".")) s = s.substring(0, s.length() - 1);
            if (!s.matches("[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*")) {
                throw new IllegalArgumentException("not a DNS suffix: \"" + suffix + "\"");
            }
            dnsSuffix = s;
            return this;
        }

        /**
         * Lets the subject common name name a backend (off by default). Prefer a subject
         * alternative name: a common name is often a host name or a person.
         *
         * @param match whether a common name equal to a backend name names it
         * @return this builder
         */
        public Builder matchCommonName(boolean match) {
            matchCommonName = match;
            return this;
        }

        /**
         * Builds the authenticator.
         *
         * @return the authenticator
         */
        public CertificateTunnelAuthenticator build() {
            return new CertificateTunnelAuthenticator(this);
        }
    }
}
