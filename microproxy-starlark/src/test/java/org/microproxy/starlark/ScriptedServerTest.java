package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.net.Socket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.HttpProxyServer;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/** What a script knows of the server a request goes to, next to the one that the client names. */
class ScriptedServerTest {

    private HttpProxyServer proxy;
    private TestSupport.RawServer server;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        if (server != null) server.close();
    }

    private static String told(Socket s, String request) throws Exception {
        TestSupport.write(s.getOutputStream(), request);
        String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
        assertTrue(head.startsWith("HTTP/1.1 200"), head);
        int at = head.toLowerCase(java.util.Locale.ROOT).indexOf("content-length: ");
        return at < 0 ? "" : new String(s.getInputStream().readNBytes(Integer.parseInt(head.substring(at + 16).split("\r\n")[0])));
    }

    @Test
    void aScriptIsToldTheServerThatIsReached() throws Exception {
        server = TestSupport.rawServer(s -> s.getInputStream().transferTo(s.getOutputStream()));
        ScriptedProxy script = ScriptedProxy.builder("""
                def on_request(req, ctx):
                    if req.method == "CONNECT":
                        return None
                    return response(200, "%s %s %s" % (req.host, req.server, req.server_verified))
                """, "server.star").build();
        proxy = TestBootstrap.bootstrap().withPort(0)
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("Scripted Server CA")))
                .withFiltersSource(script).start();
        String address = "127.0.0.1:" + server.port();
        String name = "shop.test:" + server.port();
        try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(30_000);
            assertEquals("shop.test " + name + " True", told(s, "GET http://" + name + "/ HTTP/1.1\r\nHost: " + name + "\r\n\r\n"));
            String shouted = "SHOP.Test.:" + server.port();
            assertEquals("shop.test " + name + " True", told(s, "GET http://" + shouted + "/ HTTP/1.1\r\nHost: " + shouted + "\r\n\r\n"));
            told(s, "CONNECT " + address + " HTTP/1.1\r\nHost: " + address + "\r\n\r\n");
            assertEquals("bank.test " + address + " False", told(s, "GET / HTTP/1.1\r\nHost: bank.test\r\n\r\n"));
        }
    }
}
