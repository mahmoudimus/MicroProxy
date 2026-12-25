package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.sun.net.httpserver.HttpServer;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.HttpProxyServer;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateBuilder;
import org.microproxy.tls.CertificateFiles;
import org.microproxy.tls.SslContexts;
import org.microproxy.tls.TrustingTrustManager;

/** {@code ctx.client_cert}: a script that lets clients in by the names of their certificate. */
class ScriptedClientCertTest {

    @Test
    void aScriptSeesTheClientsCertificate(@TempDir Path dir) throws Exception {
        CertificateAuthority clients = CertificateAuthority.generate("clients CA");
        CertificateAuthority servers = CertificateAuthority.generate("servers CA");
        servers.save(dir.resolve("listener.p12"), "pw".toCharArray());
        clients.writeCertificatePem(dir.resolve("clients.pem"));
        ScriptedProxy script = ScriptedProxy.builder("""
                def on_request(req, ctx):
                    cert = ctx.client_cert
                    if cert == None:
                        return response(status = 401)
                    if "spiffe://test/client" not in cert["uris"]:
                        return response(status = 403)
                    return response(status = 200, body = "%s %s %s %s" % (
                        cert["subject"], cert["serial"], ",".join(cert["dns_names"]), len(cert["fingerprint_256"])))
                """, "cert.star").build();
        HttpServer origin = TestSupport.origin(TestSupport.fixed(500, "never asked"));
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withFiltersSource(script)
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withSslContextSource(CertificateFiles.builder().keyStore(dir.resolve("listener.p12"), "pw".toCharArray())
                        .clientCa(dir.resolve("clients.pem")).build()).start();
        try {
            KeyPair key = KeyPairGenerator.getInstance("EC").generateKeyPair();
            for (String uri : new String[] {"spiffe://test/client", "spiffe://test/other"}) {
                X509Certificate certificate = new CertificateBuilder().subject("client", "MicroProxy test")
                        .issuer(clients.getCertificate()).publicKey(key.getPublic()).extendedKeyUsage(false, true)
                        .addSubjectAltName("one.test").addSubjectAltNameUri(uri).sign(clients.getPrivateKey());
                SSLContext context = SslContexts.withKey(key.getPrivate(), new X509Certificate[] {certificate},
                        new TrustManager[] {new TrustingTrustManager()});
                HttpResponse<String> r = HttpClient.newBuilder().sslContext(context).build().send(HttpRequest.newBuilder(
                        URI.create("https://127.0.0.1:" + proxy.getListenAddress().getPort() + "/")).build(),
                        HttpResponse.BodyHandlers.ofString());
                assertEquals(uri.endsWith("client") ? 200 : 403, r.statusCode());
                if (r.statusCode() == 200) {
                    assertEquals(certificate.getSubjectX500Principal().getName() + " "
                            + certificate.getSerialNumber().toString(16) + " one.test 64", r.body());
                }
            }
        } finally {
            proxy.abort();
            origin.stop(0);
        }
    }
}
