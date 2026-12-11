package org.microproxy.tls;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Builds and signs X.509 v3 certificates with nothing but the JDK, which has no public
 * certificate-generation API. Supports what a TLS-intercepting proxy needs: CA certificates and
 * server certificates with subject alternative names, signed with ECDSA or RSA (SHA-256).
 */
public final class CertificateBuilder {

    /** Starts a self-signed server certificate with the default subject and validity. */
    public CertificateBuilder() {}

    private static final SecureRandom RANDOM = new SecureRandom();

    private String subjectCommonName = "MicroProxy";
    private String subjectOrganization;
    private X509Certificate issuer;
    private PublicKey publicKey;
    private Instant notBefore = Instant.now().minusSeconds(86_400);
    private Instant notAfter = Instant.now().plusSeconds(365L * 86_400);
    private boolean certificateAuthority;
    private final List<String> subjectAltNames = new ArrayList<>();
    private final List<String> uriAltNames = new ArrayList<>();
    private boolean serverAuth = true;
    private boolean clientAuth;

    /**
     * Sets the certificate subject.
     *
     * @param commonName the certificate subject common name
     * @param organization the subject organization
     * @return this builder
     */
    public CertificateBuilder subject(String commonName, String organization) {
        this.subjectCommonName = commonName;
        this.subjectOrganization = organization;
        return this;
    }

    /**
     * The issuing CA certificate; leave unset for a self-signed certificate.
     *
     * @param issuer the issuing CA certificate
     * @return this builder
     */
    public CertificateBuilder issuer(X509Certificate issuer) {
        this.issuer = issuer;
        return this;
    }

    /**
     * Sets the public key certified by this certificate.
     *
     * @param publicKey the public key to certify
     * @return this builder
     */
    public CertificateBuilder publicKey(PublicKey publicKey) {
        this.publicKey = publicKey;
        return this;
    }

    /**
     * Sets the certificate validity interval.
     *
     * @param notBefore the start of the validity interval
     * @param notAfter the end of the validity interval
     * @return this builder
     */
    public CertificateBuilder validity(Instant notBefore, Instant notAfter) {
        this.notBefore = notBefore;
        this.notAfter = notAfter;
        return this;
    }

    /**
     * Sets whether the certificate may issue other certificates.
     *
     * @param ca whether the certificate may sign other certificates
     * @return this builder
     */
    public CertificateBuilder certificateAuthority(boolean ca) {
        this.certificateAuthority = ca;
        return this;
    }

    /**
     * Adds a DNS name or IP literal to the subject alternative names.
     *
     * @param nameOrIp the DNS name or IP literal to add
     * @return this builder
     */
    public CertificateBuilder addSubjectAltName(String nameOrIp) {
        if (!subjectAltNames.contains(nameOrIp)) {
            subjectAltNames.add(nameOrIp);
        }
        return this;
    }

    /**
     * Adds a URI to the subject alternative names, such as {@code urn:microproxy:backend:notebooks}
     * for a reverse-tunnel agent ({@link org.microproxy.CertificateTunnelAuthenticator}).
     *
     * @param uri the URI, in ASCII
     * @return this builder
     * @throws IllegalArgumentException if the URI is empty or not ASCII
     */
    public CertificateBuilder addSubjectAltNameUri(String uri) {
        if (uri.isEmpty() || !StandardCharsets.US_ASCII.newEncoder().canEncode(uri)) {
            throw new IllegalArgumentException("a subject alternative name URI is non-empty ASCII: " + uri);
        }
        if (!uriAltNames.contains(uri)) {
            uriAltNames.add(uri);
        }
        return this;
    }

    /**
     * Sets the extended key usages of a certificate that is not a CA's: {@code serverAuth} (the
     * default) for a TLS server, {@code clientAuth} for a TLS client, or both.
     *
     * @param serverAuth whether the certificate may identify a TLS server
     * @param clientAuth whether the certificate may identify a TLS client
     * @return this builder
     * @throws IllegalArgumentException if neither is set
     */
    public CertificateBuilder extendedKeyUsage(boolean serverAuth, boolean clientAuth) {
        if (!serverAuth && !clientAuth) throw new IllegalArgumentException("serverAuth, clientAuth or both");
        this.serverAuth = serverAuth;
        this.clientAuth = clientAuth;
        return this;
    }

    /**
     * Signs the certificate with {@code signingKey} (the issuer's key, or the subject's own).
     *
     * @param signingKey the private key used to sign the certificate
     * @return the signed certificate
     * @throws GeneralSecurityException if the certificate cannot be signed
     */
    public X509Certificate sign(PrivateKey signingKey) throws GeneralSecurityException {
        if (publicKey == null) throw new IllegalStateException("publicKey not set");
        boolean ec = signingKey.getAlgorithm().equals("EC");
        // P-384 keys sign with SHA-384; other EC keys (existing P-256 CAs) keep SHA-256
        boolean sha384 = ec && signingKey instanceof java.security.interfaces.ECKey ek
                && ek.getParams().getOrder().bitLength() > 256;
        String jcaAlgorithm = ec ? (sha384 ? "SHA384withECDSA" : "SHA256withECDSA") : "SHA256withRSA";
        byte[] algorithmId = ec
                ? Der.sequence(Der.oid(sha384 ? "1.2.840.10045.4.3.3" : "1.2.840.10045.4.3.2"))
                : Der.sequence(Der.oid("1.2.840.113549.1.1.11"), Der.nullValue());

        byte[] subjectName = name(subjectCommonName, subjectOrganization);
        byte[] issuerName = issuer != null ? issuer.getSubjectX500Principal().getEncoded() : subjectName;
        byte[] subjectKeyId = keyIdentifier(publicKey);
        byte[] authorityKeyId = issuer != null ? issuerKeyIdentifier(issuer) : subjectKeyId;

        List<byte[]> extensions = new ArrayList<>();
        extensions.add(extension("2.5.29.19", true, certificateAuthority
                ? Der.sequence(Der.bool(true), Der.integer(0))
                : Der.sequence()));
        extensions.add(extension("2.5.29.15", true, certificateAuthority
                // digitalSignature, keyCertSign, cRLSign
                ? Der.bitString(new byte[] {(byte) 0x86}, 1)
                // digitalSignature, keyEncipherment
                : Der.bitString(new byte[] {(byte) 0xa0}, 5)));
        if (!certificateAuthority) {
            List<byte[]> usages = new ArrayList<>();
            if (serverAuth) usages.add(Der.oid("1.3.6.1.5.5.7.3.1"));
            if (clientAuth) usages.add(Der.oid("1.3.6.1.5.5.7.3.2"));
            extensions.add(extension("2.5.29.37", false, Der.sequence(usages.toArray(byte[][]::new))));
        }
        if (!subjectAltNames.isEmpty() || !uriAltNames.isEmpty()) {
            List<byte[]> names = new ArrayList<>();
            for (String san : subjectAltNames) {
                names.add(generalName(san));
            }
            for (String uri : uriAltNames) {
                names.add(Der.implicitPrimitive(6, uri.getBytes(StandardCharsets.US_ASCII)));
            }
            extensions.add(extension("2.5.29.17", false, Der.sequence(names.toArray(byte[][]::new))));
        }
        extensions.add(extension("2.5.29.14", false, Der.octetString(subjectKeyId)));
        extensions.add(extension("2.5.29.35", false, Der.sequence(Der.implicitPrimitive(0, authorityKeyId))));

        byte[] tbs = Der.sequence(
                Der.explicit(0, Der.integer(2)),
                Der.integer(new BigInteger(63, RANDOM).add(BigInteger.ONE)),
                algorithmId,
                issuerName,
                Der.sequence(Der.time(notBefore), Der.time(notAfter)),
                subjectName,
                publicKey.getEncoded(),
                Der.explicit(3, Der.sequence(extensions.toArray(byte[][]::new))));

        Signature signature = Signature.getInstance(jcaAlgorithm);
        signature.initSign(signingKey);
        signature.update(tbs);
        byte[] certificate = Der.sequence(tbs, algorithmId, Der.bitString(signature.sign(), 0));
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(certificate));
    }

    private static byte[] name(String commonName, String organization) {
        List<byte[]> rdns = new ArrayList<>();
        if (organization != null) {
            rdns.add(Der.set(Der.sequence(Der.oid("2.5.4.10"), Der.utf8String(organization))));
        }
        rdns.add(Der.set(Der.sequence(Der.oid("2.5.4.3"), Der.utf8String(commonName))));
        return Der.sequence(rdns.toArray(byte[][]::new));
    }

    private static byte[] extension(String oid, boolean critical, byte[] value) {
        return critical
                ? Der.sequence(Der.oid(oid), Der.bool(true), Der.octetString(value))
                : Der.sequence(Der.oid(oid), Der.octetString(value));
    }

    private static byte[] generalName(String san) {
        if (isIpLiteral(san)) {
            try {
                // Literal parsing only, no lookup.
                return Der.implicitPrimitive(7, InetAddress.getByName(san).getAddress());
            } catch (UnknownHostException e) {
                throw new IllegalArgumentException("invalid IP literal: " + san, e);
            }
        }
        return Der.implicitPrimitive(2, san.getBytes(StandardCharsets.US_ASCII));
    }

    static boolean isIpLiteral(String host) {
        if (host.indexOf(':') >= 0) return true;
        if (host.isEmpty()) return false;
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (c != '.' && (c < '0' || c > '9')) return false;
        }
        return true;
    }

    /**
     * The issuer's own Subject Key Identifier, which RFC 5280 (4.2.1.1) requires the Authority Key Identifier to
     * equal: path builders, the JDK's among them, find the issuer by it. CAs made elsewhere usually derive it with
     * method 1 (SHA-1 of the key's BIT STRING), not as {@link #keyIdentifier} does; only an issuer without the
     * extension gets a computed one.
     */
    private static byte[] issuerKeyIdentifier(X509Certificate issuer) throws GeneralSecurityException {
        byte[] extension = issuer.getExtensionValue("2.5.29.14");
        if (extension != null) {
            // OCTET STRING (the extension value) wrapping OCTET STRING (the key identifier)
            byte[] value = octetStringContents(extension);
            if (value != null) {
                byte[] keyId = octetStringContents(value);
                if (keyId != null && keyId.length > 0) {
                    return keyId;
                }
            }
        }
        return keyIdentifier(issuer.getPublicKey());
    }

    /** The contents of a DER OCTET STRING that spans all of {@code der}, or null when it is not one. */
    private static byte[] octetStringContents(byte[] der) {
        if (der.length < 2 || der[0] != 0x04) return null;
        int length = der[1] & 0xff;
        int offset = 2;
        if (length > 0x7f) {
            int count = length & 0x7f;
            if (count < 1 || count > 3 || der.length < 2 + count) return null;
            length = 0;
            for (int i = 0; i < count; i++) {
                length = (length << 8) | (der[2 + i] & 0xff);
            }
            offset += count;
        }
        if (offset + length != der.length) return null;
        return Arrays.copyOfRange(der, offset, der.length);
    }

    private static byte[] keyIdentifier(PublicKey key) throws GeneralSecurityException {
        byte[] digest = MessageDigest.getInstance("SHA-1").digest(key.getEncoded());
        return Arrays.copyOf(digest, 20);
    }
}
