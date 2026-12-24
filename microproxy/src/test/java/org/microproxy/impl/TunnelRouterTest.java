package org.microproxy.impl;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;
import org.junit.jupiter.api.Test;
import org.microproxy.AuthResult;
import org.microproxy.ClientDetails;
import org.microproxy.FlowContext;
import org.microproxy.ProxyAuthenticator;
import org.microproxy.RelayOptions;
import org.microproxy.RelayOptions.Route;
import org.microproxy.TunnelAuthenticator;
import org.microproxy.TunnelTokens;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

/** A relay's routes ({@link TunnelRouter}): which backend each user request goes to, and what reaches the agent. */
class TunnelRouterTest {

    private static final TunnelAuthenticator TOKENS = TunnelTokens.parse("nb=t1,grafana=t2,admin=t3", "test");
    private static final Predicate<String> NONE_CONNECTED = b -> false;

    private static TunnelRouter router(Route... routes) {
        return router(RelayOptions.builder().authenticator(TOKENS).routes(List.of(routes)));
    }

    private static TunnelRouter router(RelayOptions.Builder options) {
        return new TunnelRouter(options.build());
    }

    private static HttpRequest request(String uri, String host, String... headers) {
        HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, uri);
        if (host != null) r.headers().set("Host", host);
        for (int i = 0; i < headers.length; i += 2) r.headers().add(headers[i], headers[i + 1]);
        return r;
    }

    /** Clients' ports are judged before the filters: one that a filter wrote is routed by the host. */
    @Test
    void aHostsPortIsNotJudged() {
        TunnelRouter r = router(RelayOptions.builder().authenticator(TOKENS).route(Route.host("a.example", "admin")));
        assertEquals("admin", assertInstanceOf(TunnelRouter.Backend.class, route(r, request("/", "a.example:+80"))).backend());
    }

    private static TunnelRouter.Decision route(TunnelRouter router, HttpRequest request) {
        return router.route(request, NONE_CONNECTED);
    }

    private static String backend(TunnelRouter router, HttpRequest request) {
        TunnelRouter.Decision d = route(router, request);
        return d instanceof TunnelRouter.Backend b ? b.backend() : d.toString();
    }

    // ---- order and the default ---------------------------------------------------------------------

    @Test
    void theFirstRouteThatMatchesDecides() {
        TunnelRouter r = router(Route.pathPrefix("/grafana", "grafana"), Route.hostSuffix(".relay.test"),
                Route.host("nb.relay.test", "admin"));
        assertEquals("grafana", backend(r, request("/grafana/d/1", "nb.relay.test")), "the path route comes first");
        assertEquals("nb", backend(r, request("/tree", "nb.relay.test")), "then the suffix, before the exact host");
        TunnelRouter reversed = router(Route.host("nb.relay.test", "admin"), Route.hostSuffix(".relay.test"));
        assertEquals("admin", backend(reversed, request("/tree", "nb.relay.test")));
    }

    @Test
    void withoutAMatchTheDefaultBackendElseNoRoute() {
        TunnelRouter r = router(Route.hostSuffix(".relay.test"));
        assertInstanceOf(TunnelRouter.NoRoute.class, route(r, request("/", "example.com")));
        TunnelRouter withDefault = router(RelayOptions.builder().authenticator(TOKENS)
                .route(Route.hostSuffix(".relay.test")).defaultBackend("admin"));
        assertEquals("admin", backend(withDefault, request("/", "example.com")));
        assertEquals("nb", backend(withDefault, request("/", "nb.relay.test")));
        assertEquals("admin", backend(router(RelayOptions.builder().authenticator(TOKENS).defaultBackend("admin")),
                request("/x", null)), "no routes: the default backend, as before routes");
    }

    // ---- CONNECT (TCP through the tunnel) ------------------------------------------------------------

    private static HttpRequest connect(String authority, String host) {
        HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.CONNECT, authority);
        if (host != null) r.headers().set("Host", host);
        return r;
    }

    @Test
    void aConnectIsRoutedByTheHostItNamesNotItsHostField() {
        TunnelRouter r = router(Route.hostSuffix(".relay.test"), Route.host("db.example.com", "admin"),
                Route.pathPrefix("/grafana", "grafana"));
        assertEquals("nb", backend(r, connect("nb.relay.test:5432", null)));
        assertEquals("nb", backend(r, connect("NB.Relay.Test.:5432", "grafana.relay.test")),
                "the target decides, not the Host field");
        assertEquals("admin", backend(r, connect("db.example.com:22", "nb.relay.test")));
        HttpRequest unrouted = connect("other.example:5432", "nb.relay.test");
        assertInstanceOf(TunnelRouter.NoRoute.class, route(r, unrouted), "no path prefix matches a CONNECT");
        assertEquals("other.example:5432", unrouted.uri(), "a CONNECT's target is never rewritten");
        assertInstanceOf(TunnelRouter.Unknown.class, route(r, connect("nobody.relay.test:22", null)));
        HttpRequest byHeader = connect("anything.example:22", null);
        byHeader.headers().set(Route.BACKEND_HEADER, "grafana");
        assertEquals("grafana", backend(router(Route.header()), byHeader));
        assertNull(byHeader.headers().get(Route.BACKEND_HEADER), "removed, as from any request");
    }

    // ---- hosts ---------------------------------------------------------------------------------------

    @Test
    void aHostSuffixGivesTheLabelWithoutPortCaseOrFinalDot() {
        TunnelRouter r = router(Route.hostSuffix(".Relay.Example.COM"));
        assertEquals("nb", backend(r, request("/", "nb.relay.example.com")));
        assertEquals("nb", backend(r, request("/", "NB.Relay.Example.com:8443")));
        assertEquals("grafana", backend(r, request("/", "grafana.relay.example.com.:443")));
        assertEquals("grafana", backend(r, request("/", "  grafana.relay.example.com  ")));
    }

    @Test
    void aHostSuffixMatchesOneLabelOnly() {
        TunnelRouter r = router(RelayOptions.builder().authenticator(TOKENS).route(Route.hostSuffix(".relay.example.com"))
                .defaultBackend("admin"));
        assertEquals("admin", backend(r, request("/", "a.b.relay.example.com")), "two labels: no match");
        assertEquals("admin", backend(r, request("/", "nb.b.relay.example.com")));
        assertEquals("admin", backend(r, request("/", "relay.example.com")), "no label");
        assertEquals("admin", backend(r, request("/", ".relay.example.com")), "an empty label");
        assertEquals("admin", backend(r, request("/", "nbrelay.example.com")), "the dot is part of the suffix");
        assertEquals("admin", backend(r, request("/", "-x.relay.example.com")), "not a backend name");
        assertEquals("admin", backend(r, request("/", "nb.relay.example.com.evil.test")));
        assertEquals("admin", backend(r, request("/", "[::1]:80")));
        assertEquals("admin", backend(r, request("/", null)), "no Host");
    }

    @Test
    void aHostRouteComparesTheWholeHost() {
        TunnelRouter r = router(Route.host("Notebooks.Example.com", "nb"));
        assertEquals("nb", backend(r, request("/", "notebooks.example.com:443")));
        assertInstanceOf(TunnelRouter.NoRoute.class, route(r, request("/", "x.notebooks.example.com")));
        assertInstanceOf(TunnelRouter.NoRoute.class, route(r, request("/", "notebooks.example.co")));
    }

    @Test
    void anUnknownBackendIsNotARouteToAnything() {
        TunnelRouter r = router(Route.hostSuffix(".relay.test"));
        assertEquals(new TunnelRouter.Unknown("nobody"), route(r, request("/", "nobody.relay.test")));
        assertEquals(new TunnelRouter.Backend("nobody"), r.route(request("/", "nobody.relay.test"), "nobody"::equals),
                "a backend with an agent connected is known");
        TunnelRouter declared = router(RelayOptions.builder().authenticator(TOKENS).route(Route.hostSuffix(".relay.test"))
                .backends(Set.of("certs")));
        assertEquals(new TunnelRouter.Backend("certs"), route(declared, request("/", "certs.relay.test")),
                "a declared backend is known without an agent, so it gets 503 rather than 404");
    }

    @Test
    void knownBackendsComeFromTokensRoutesTheDefaultAndDeclarations() {
        RelayOptions o = RelayOptions.builder()
                .authenticator(TunnelAuthenticator.anyOf(hello -> null, TunnelTokens.parse("tok=t", "t")))
                .route(Route.host("a.test", "hosted")).route(Route.pathPrefix("/p", "pathed"))
                .route(Route.hostSuffix(".relay.test")).route(Route.header())
                .defaultBackend("fallback").backends(List.of("declared")).build();
        assertEquals(Set.of("declared", "hosted", "pathed", "fallback", "tok"), o.knownBackends());
    }

    // ---- paths ---------------------------------------------------------------------------------------

    @Test
    void aPathPrefixMatchesWholeSegments() {
        TunnelRouter r = router(Route.pathPrefix("/nb/", "nb"));
        assertEquals("nb", backend(r, request("/nb", "relay.test")));
        assertEquals("nb", backend(r, request("/nb/", "relay.test")));
        assertEquals("nb", backend(r, request("/nb/tree/x?y=1", "relay.test")));
        assertEquals("nb", backend(r, request("/nb?y=1", "relay.test")));
        assertInstanceOf(TunnelRouter.NoRoute.class, route(r, request("/nbx", "relay.test")));
        assertInstanceOf(TunnelRouter.NoRoute.class, route(r, request("/NB/tree", "relay.test")), "paths are case-sensitive");
        HttpRequest asterisk = request("*", "relay.test");
        assertInstanceOf(TunnelRouter.Refused.class, route(r, asterisk), "only OPTIONS may ask for *");
        asterisk.setMethod(HttpMethod.OPTIONS);
        assertInstanceOf(TunnelRouter.NoRoute.class, route(r, asterisk));
        // A CONNECT goes by its target, whatever hosts its fields name.
        HttpRequest connect = request("db.test:5432", "a.test");
        connect.setMethod(HttpMethod.CONNECT);
        connect.headers().add(HttpHeaderNames.HOST, "b.test");
        assertEquals("db", backend(router(Route.host("db.test", "db")), connect));
    }

    @Test
    void dotSegmentsAndEscapesCannotCrossPrefixes() {
        TunnelRouter r = router(Route.pathPrefix("/nb", "nb"), Route.pathPrefix("/admin", "admin"));
        for (String uri : List.of("/nb/../admin", "/nb/%2e%2e/admin", "/nb/%2E%2E/admin", "/nb/./../admin",
                "/nb/x/../../admin", "/nb/.%2e/admin")) {
            HttpRequest req = request(uri, "relay.test");
            assertEquals("admin", backend(r, req), uri);
            assertEquals("/admin", req.uri(), "the agent gets the path routing saw: " + uri);
        }
        HttpRequest up = request("/admin/../nb/x?q=1", "relay.test");
        assertEquals("nb", backend(r, up));
        assertEquals("/nb/x?q=1", up.uri());
        HttpRequest decoded = request("/%6Eb/x", "relay.test");
        assertEquals("nb", backend(r, decoded), "an escaped unreserved character is that character");
        assertEquals("/nb/x", decoded.uri());
    }

    @Test
    void anEscapedSlashIsNotASeparator() {
        TunnelRouter r = router(RelayOptions.builder().authenticator(TOKENS).route(Route.pathPrefix("/nb", "nb"))
                .defaultBackend("admin"));
        for (String uri : List.of("/nb%2f..", "/nb%2F..%2Fadmin", "/nb%5C..")) {
            HttpRequest req = request(uri, "relay.test");
            assertEquals("admin", backend(r, req), uri + " is not under /nb, read either way");
            assertEquals(uri, req.uri(), "a request no path route decided goes on as it came");
        }
    }

    @Test
    void aPathWhoseRouteDependsOnEscapedSlashesIsRefused() {
        TunnelRouter r = router(RelayOptions.builder().authenticator(TOKENS).route(Route.pathPrefix("/nb", "nb"))
                .defaultBackend("admin"));
        for (String uri : List.of("/x%2F..%2Fnb/secret", "/x%5c..%5cnb/secret", "/x\\..\\nb/secret", "/nb%2Fx",
                "/nb%5Cx")) {
            assertInstanceOf(TunnelRouter.Refused.class, route(r, request(uri, "relay.test")), uri);
        }
        assertEquals("nb", backend(r, request("/nb/a%2Fb", "relay.test")), "below the prefix, either way");
        assertEquals("admin", backend(router(Route.hostSuffix(".relay.test"), Route.pathPrefix("/nb", "nb")),
                request("/x%2F..%2Fnb", "admin.relay.test")), "a route before the path decides alone");
    }

    @Test
    void aStrippingPrefixLeavesTheRestOfThePath() {
        TunnelRouter r = router(Route.pathPrefix("/nb/", "nb", true));
        HttpRequest req = request("/nb/tree/x?y=1", "relay.test");
        assertEquals("nb", backend(r, req));
        assertEquals("/tree/x?y=1", req.uri());
        HttpRequest bare = request("/nb?y=1", "relay.test");
        backend(r, bare);
        assertEquals("/?y=1", bare.uri());
        HttpRequest slash = request("/nb/", "relay.test");
        backend(r, slash);
        assertEquals("/", slash.uri());
        HttpRequest dots = request("/nb/a/../../nb/b", "relay.test");
        assertEquals("nb", backend(r, dots));
        assertEquals("/b", dots.uri());
    }

    // ---- the header hook -----------------------------------------------------------------------------

    @Test
    void theHeaderIsIgnoredWithoutAHeaderRouteAndRemovedAnyway() {
        TunnelRouter r = router(RelayOptions.builder().authenticator(TOKENS).route(Route.pathPrefix("/nb", "nb"))
                .defaultBackend("nb"));
        HttpRequest req = request("/", "relay.test", "MicroProxy-Backend", "admin");
        assertEquals("nb", backend(r, req));
        assertNull(req.headers().get("MicroProxy-Backend"), "the agent never sees it");
    }

    @Test
    void theHeaderRouteTakesTheNameAFilterSet() {
        TunnelRouter r = router(Route.header(), Route.hostSuffix(".relay.test"));
        HttpRequest req = request("/", "nb.relay.test");
        // As a clientToProxyRequest filter or a script's on_request would, before routing.
        req.headers().set("MicroProxy-Backend", "Grafana");
        assertEquals("grafana", backend(r, req));
        assertNull(req.headers().get("MicroProxy-Backend"));
        assertEquals("nb", backend(r, request("/", "nb.relay.test")), "without it, the next route");
        assertEquals("nb", backend(r, request("/", "nb.relay.test", "MicroProxy-Backend", " ")), "empty is none");
        assertEquals(new TunnelRouter.Unknown("nobody"), route(r, request("/", "nb.relay.test", "MicroProxy-Backend",
                "nobody")));
        assertEquals(new TunnelRouter.Unknown("../x"), route(r, request("/", "nb.relay.test", "MicroProxy-Backend",
                "../x")));
        assertInstanceOf(TunnelRouter.Refused.class, route(r, request("/", "x", "MicroProxy-Backend", "nb",
                "MicroProxy-Backend", "admin")));
        assertInstanceOf(TunnelRouter.Refused.class, route(r, request("/", "x", "MicroProxy-Backend", "nb, admin")));
    }

    @Test
    void aHeaderRouteOfItsOwnNameRemovesItAndTheDefaultHeader() {
        TunnelRouter r = router(Route.header("X-Backend"));
        HttpRequest req = request("/", "x", "x-backend", "nb", "MicroProxy-Backend", "admin");
        assertEquals("nb", backend(r, req));
        assertFalse(req.headers().contains("X-Backend"));
        assertFalse(req.headers().contains("MicroProxy-Backend"));
    }

    // ---- routes as options ----------------------------------------------------------------------------

    @Test
    void routesParseFromText() {
        assertEquals(List.of(Route.hostSuffix(".relay.example.com"), Route.host("nb.example.com", "nb"),
                        Route.pathPrefix("/nb", "nb"), Route.pathPrefix("/g/", "grafana", true), Route.header(),
                        Route.header("X-Backend")),
                Route.parseAll("host-suffix:.relay.example.com, host:nb.example.com=nb path:/nb/=nb,"
                        + "path-strip:/g=grafana header header:X-Backend"));
        assertEquals(List.of(), Route.parseAll(" "));
        assertEquals("path-strip:/g=grafana", Route.parse("path-strip:/g/=grafana").toString());
        for (String bad : List.of("hosts:x=y", "host:x", "path:/nb", "path:/nb=Bad", "host-suffix:relay.test",
                "header:", "header:Host", "path:/=nb", "path:/a/../b=nb", "path:/a%2Fb=nb", "host:a b=nb")) {
            assertThrows(IllegalArgumentException.class, () -> Route.parse(bad), bad);
        }
    }

    @Test
    void routesAreCheckedAndNormalized() {
        assertEquals(".relay.example.com", ((Route.HostSuffix) Route.hostSuffix(".Relay.Example.com.")).suffix());
        assertEquals("/nb", ((Route.PathPrefix) Route.pathPrefix("/nb/", "nb")).prefix());
        assertThrows(IllegalArgumentException.class, () -> Route.hostSuffix("."));
        assertThrows(IllegalArgumentException.class, () -> Route.hostSuffix("..x"));
        assertThrows(IllegalArgumentException.class, () -> Route.pathPrefix("nb", "nb"));
        assertThrows(IllegalArgumentException.class, () -> Route.pathPrefix("/%6Eb", "nb"), "not normalized");
        assertThrows(IllegalArgumentException.class, () -> Route.pathPrefix("/a//b", "nb"));
        assertThrows(IllegalArgumentException.class, () -> Route.header("Content-Length"));
        assertThrows(IllegalArgumentException.class, () -> Route.header("Bad Name"));
        assertThrows(IllegalArgumentException.class, () -> RelayOptions.builder().backends(List.of("Bad")));
        assertThrows(NullPointerException.class, () -> RelayOptions.builder().route(null));
        RelayOptions o = RelayOptions.builder().authenticator(TOKENS).route(Route.header()).build();
        assertEquals(List.of(Route.header()), o.routes());
        assertEquals(List.of(Route.header()), o.toBuilder().build().routes());
        assertTrue(o.toString().contains("routes=[header:MicroProxy-Backend]"), o.toString());
        assertThrows(UnsupportedOperationException.class, () -> o.routes().add(Route.header()));
    }

    @Test
    void theHostOfARequest() {
        assertEquals("nb.relay.test", TunnelRouter.host("NB.relay.test.:8080"));
        assertEquals("[::1]", TunnelRouter.host("[::1]:8080"));
        assertNull(TunnelRouter.host(""));
        assertNull(TunnelRouter.host(null));
    }

    @Test
    void perBackendAccessRulesAndKnownBackends() {
        TunnelRouter plain = router(RelayOptions.builder().authenticator(TOKENS)
                .route(Route.hostSuffix(".relay.test"))
                .backend("restricted").access(RelayOptions.Access.users("alice")));
        assertEquals(new TunnelRouter.Backend("restricted"), route(plain, request("/", "restricted.relay.test")),
                "a backend with an access rule is known even without a token or agent");
        assertEquals(RelayOptions.Access.users("alice"), plain.access("restricted"));
        assertEquals(RelayOptions.Access.PUBLIC, plain.access("nb"),
                "without userAuthenticator, unlisted backends default to PUBLIC");

        TunnelRouter withAuth = router(RelayOptions.builder().authenticator(TOKENS)
                .userAuthenticator((u, pw) -> false)
                .backend("docs").access(RelayOptions.Access.PUBLIC)
                .backend("nb").access(RelayOptions.Access.users("alice", "bob")));
        assertEquals(RelayOptions.Access.PUBLIC, withAuth.access("docs"));
        assertEquals(RelayOptions.Access.users("alice", "bob"), withAuth.access("nb"));
        assertEquals(RelayOptions.Access.AUTHENTICATED, withAuth.access("grafana"),
                "with userAuthenticator, unlisted backends default to AUTHENTICATED");
    }

    @Test
    void twoArgUserAuthenticatorUsesOriginBasicFromAuthorization() {
        AtomicInteger calls = new AtomicInteger();
        TunnelRouter lambdaRouter = router(RelayOptions.builder().authenticator(TOKENS)
                .userAuthenticator((u, pw) -> {
                    calls.incrementAndGet();
                    return "alice".equals(u) && "pw".equals(pw);
                }));
        String aliceBasic = "Basic " + Base64.getEncoder().encodeToString("alice:pw".getBytes(UTF_8));

        HttpRequest authReq = request("/", "nb.relay.test");
        authReq.headers().set(HttpHeaderNames.AUTHORIZATION, aliceBasic);
        assertEquals(AuthResult.accept("alice"), lambdaRouter.authenticateUser(authReq, null));
        assertEquals(1, calls.get());

        // Proxy-Authorization alone is ignored by a 2-arg relay userAuthenticator.
        HttpRequest proxyAuthReq = request("/", "nb.relay.test");
        proxyAuthReq.headers().set(HttpHeaderNames.PROXY_AUTHORIZATION, aliceBasic);
        assertInstanceOf(AuthResult.Rejected.class, lambdaRouter.authenticateUser(proxyAuthReq, null));
        assertEquals(1, calls.get());

        // Duplicate Authorization headers, CTL characters, and malformed UTF-8 are rejected before calling validator.
        HttpRequest dupReq = request("/", "nb.relay.test");
        dupReq.headers().add(HttpHeaderNames.AUTHORIZATION, aliceBasic);
        dupReq.headers().add(HttpHeaderNames.AUTHORIZATION, aliceBasic);
        assertInstanceOf(AuthResult.Rejected.class, lambdaRouter.authenticateUser(dupReq, null));

        HttpRequest ctlReq = request("/", "nb.relay.test");
        ctlReq.headers().set(HttpHeaderNames.AUTHORIZATION,
                "Basic " + Base64.getEncoder().encodeToString("alice\r\n:pw".getBytes(UTF_8)));
        assertInstanceOf(AuthResult.Rejected.class, lambdaRouter.authenticateUser(ctlReq, null));

        HttpRequest badUtf8 = request("/", "nb.relay.test");
        badUtf8.headers().set(HttpHeaderNames.AUTHORIZATION,
                "Basic " + Base64.getEncoder().encodeToString(new byte[] {(byte) 0xff, ':', 'p', 'w'}));
        assertInstanceOf(AuthResult.Rejected.class, lambdaRouter.authenticateUser(badUtf8, null));
        assertEquals(1, calls.get(), "rejected headers do not invoke 2-arg validator");

        // An authenticator overriding authenticate(HttpRequest, FlowContext) is invoked directly.
        AtomicInteger customCalls = new AtomicInteger();
        TunnelRouter customRouter = router(RelayOptions.builder().authenticator(TOKENS)
                .userAuthenticator(new ProxyAuthenticator() {
                    @Override
                    public boolean authenticate(String u, String pw) {
                        throw new AssertionError("2-arg overload should not be used");
                    }

                    @Override
                    public AuthResult authenticate(HttpRequest request, FlowContext flow) {
                        customCalls.incrementAndGet();
                        String key = request.headers().get("X-Api-Key");
                        return "secret".equals(key) ? AuthResult.accept("api-user") : AuthResult.reject();
                    }
                }));
        HttpRequest apiReq = request("/", "nb.relay.test");
        apiReq.headers().set("X-Api-Key", "secret");
        assertEquals(AuthResult.accept("api-user"), customRouter.authenticateUser(apiReq, null));
        assertEquals(1, customCalls.get());
    }

    // ---- the flow route ----------------------------------------------------------------------------

    private static String asked(TunnelRouter router, HttpRequest request, String requested, Predicate<String> connected) {
        TunnelRouter.Decision d = router.route(request, requested, connected);
        return d instanceof TunnelRouter.Backend b ? b.backend() : d.toString();
    }

    @Test
    void theFlowRouteTakesTheBackendAFilterAskedForInItsPlace() {
        TunnelRouter first = router(Route.flow(), Route.hostSuffix(".relay.test"));
        assertEquals("grafana", asked(first, request("/", "nb.relay.test"), "grafana", NONE_CONNECTED));
        assertEquals("nb", asked(first, request("/", "nb.relay.test"), null, NONE_CONNECTED),
                "nothing asked for: the next route");
        TunnelRouter after = router(Route.hostSuffix(".relay.test"), Route.flow());
        assertEquals("nb", asked(after, request("/", "nb.relay.test"), "grafana", NONE_CONNECTED),
                "an earlier route decides first");
        assertEquals("grafana", asked(after, request("/", "example.com"), "grafana", NONE_CONNECTED));
        assertEquals("NoRoute[]", asked(after, request("/", "example.com"), null, NONE_CONNECTED));
        // A CONNECT too: its host does not matter to the flow route.
        HttpRequest connect = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.CONNECT, "db.example.com:5432");
        assertEquals("admin", asked(first, connect, "admin", NONE_CONNECTED));
    }

    @Test
    void withoutAFlowRouteWhatAFilterAskedForChangesNothing() {
        TunnelRouter r = router(RelayOptions.builder().authenticator(TOKENS)
                .route(Route.hostSuffix(".relay.test")).defaultBackend("admin"));
        assertEquals("admin", asked(r, request("/", "example.com"), "grafana", NONE_CONNECTED));
        assertEquals("nb", asked(r, request("/", "nb.relay.test"), "grafana", NONE_CONNECTED));
    }

    @Test
    void theFlowRouteTakesOnlyKnownOrConnectedBackendsAndNoHeader() {
        TunnelRouter r = router(Route.flow());
        assertEquals("Unknown[backend=ghost]", asked(r, request("/", "example.com"), "ghost", NONE_CONNECTED));
        assertEquals("ghost", asked(r, request("/", "example.com"), "ghost", "ghost"::equals),
                "a backend with an agent connected is known");
        // The user's MicroProxy-Backend asks for nothing, and is removed all the same.
        HttpRequest byHeader = request("/", "example.com", Route.BACKEND_HEADER, "grafana");
        assertEquals("NoRoute[]", asked(r, byHeader, null, NONE_CONNECTED));
        assertNull(byHeader.headers().get(Route.BACKEND_HEADER));
    }

    @Test
    void aFlowHoldsTheBackendAskedForUntilItsNextExchange() {
        ClientFlowContext flow = new ClientFlowContext(1, () -> null, () -> null, new ClientDetails());
        flow.startExchange();
        flow.requestTunnelBackend("grafana");
        assertEquals(Optional.of("grafana"), flow.requestedTunnelBackend());
        assertEquals(Optional.of("grafana"), flow.snapshot().requestedTunnelBackend(), "a snapshot keeps it");
        assertThrows(IllegalArgumentException.class, () -> flow.requestTunnelBackend("Grafana"));
        assertEquals(Optional.of("grafana"), flow.requestedTunnelBackend(), "a refused name changes nothing");
        flow.startExchange();
        assertEquals(Optional.empty(), flow.requestedTunnelBackend(), "the next exchange starts without");
        flow.requestTunnelBackend("nb");
        flow.requestTunnelBackend(null);
        assertEquals(Optional.empty(), flow.requestedTunnelBackend(), "null withdraws it");

        // A filter's own context passes it on; one made outside the proxy checks it and keeps nothing.
        FlowContext wrapped = new FlowContext(flow) {};
        wrapped.requestTunnelBackend("admin");
        assertEquals(Optional.of("admin"), flow.requestedTunnelBackend());
        assertEquals(Optional.of("admin"), wrapped.requestedTunnelBackend());
        FlowContext outside = new FlowContext(1, () -> null, () -> null, new ClientDetails());
        outside.requestTunnelBackend("admin");
        assertEquals(Optional.empty(), outside.requestedTunnelBackend());
        assertThrows(IllegalArgumentException.class, () -> outside.requestTunnelBackend("not a backend"));

        // The refusal does not repeat what was asked for, which may come from the request.
        for (FlowContext f : List.of(flow, wrapped, outside)) {
            String message = assertThrows(IllegalArgumentException.class,
                    () -> f.requestTunnelBackend("evil\r\nX-Injected: 1")).getMessage();
            assertFalse(message.contains("evil") || message.contains("\r") || message.contains("X-Injected"), message);
            assertTrue(message.contains("not a valid backend name"), message);
        }
    }

    @Test
    void theFlowRouteHasText() {
        assertEquals(Route.flow(), Route.parse("flow"));
        assertEquals(Route.flow(), Route.parse(" flow "));
        assertEquals("flow", Route.flow().toString());
        assertEquals(List.of(Route.flow(), Route.header()), Route.parseAll("flow, header"));
        assertTrue(assertThrows(IllegalArgumentException.class, () -> Route.parse("flows")).getMessage()
                .contains("or flow"));
        RelayOptions o = RelayOptions.builder().authenticator(TOKENS).route(Route.flow()).build();
        assertFalse(o.knownBackends().contains("flow"));
        assertEquals(List.of(Route.flow()), o.toBuilder().build().routes());
    }
}
