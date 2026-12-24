package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.http.WebSocketMessage;

class HttpFiltersChainTest {

    private final List<String> calls = new ArrayList<>();

    private HttpFiltersSource source(String name, boolean shortCircuit, int buffer, boolean allowMitm) {
        return new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext ctx) {
                return new HttpFilters() {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject o) {
                        calls.add(name + ".request");
                        return shortCircuit ? new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK) : null;
                    }

                    @Override
                    public HttpObject serverToProxyResponse(HttpObject o) {
                        calls.add(name + ".response");
                        ((HttpResponse) o).headers().add("X-Chain", name);
                        return o;
                    }

                    @Override
                    public int responseBufferSizeInBytes(HttpResponse response) {
                        return buffer;
                    }

                    @Override
                    public boolean proxyToServerAllowMitm() {
                        return allowMitm;
                    }
                };
            }

            @Override
            public int getMaximumResponseBufferSizeInBytes() {
                return buffer / 2;
            }
        };
    }

    private static final HttpRequest REQUEST = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");

    /** A chain in a chain is a filter of its own to the outer one: each message goes through all of it before the next. */
    @Test
    void aMessageGoesThroughAChainInAChainBeforeTheNext() {
        HttpFiltersSource two = (request, flow) -> new HttpFilters() {
            @Override
            public List<WebSocketMessage> filterWebSocketMessages(WebSocketMessage message, boolean fromClient) {
                return List.of(WebSocketMessage.text("A", fromClient), WebSocketMessage.text("B", fromClient));
            }
        };
        HttpFiltersSource inner = (request, flow) -> HttpFiltersChain.of(messages("X"), messages("Y")).filterRequest(request, flow);
        HttpFiltersChain.of(two, inner).filterRequest(REQUEST, null).filterWebSocketMessages(WebSocketMessage.text("", true), true);
        assertEquals(List.of("X(A)", "Y(A)", "X(B)", "Y(B)"), calls);
    }

    private HttpFiltersSource messages(String name) {
        return (request, flow) -> new HttpFilters() {
            @Override
            public List<WebSocketMessage> filterWebSocketMessages(WebSocketMessage message, boolean fromClient) {
                calls.add(name + "(" + message.text() + ")");
                return List.of(message);
            }
        };
    }

    @Test
    void filtersRunAsAPipeline() {
        HttpFiltersSource chain = HttpFiltersChain.of(source("a", false, 10, true), source("b", false, 30, true));
        HttpFilters f = chain.filterRequest(REQUEST, null);
        assertNull(f.clientToProxyRequest(REQUEST));
        HttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        f.serverToProxyResponse(response);
        assertEquals(List.of("a.request", "b.request", "a.response", "b.response"), calls);
        assertEquals(List.of("a", "b"), response.headers().getAll("X-Chain"));
        assertEquals(30, f.responseBufferSizeInBytes(response));
        assertEquals(15, chain.getMaximumResponseBufferSizeInBytes());
        assertTrue(f.proxyToServerAllowMitm());
        assertFalse(f.proxyToServerAllowOfflineMitm());
    }

    @Test
    void anyFilterCanRefuseAResponseOverTheBuffer() {
        HttpFiltersSource other = source("a", false, 10, true);
        assertFalse(refuses(other, other));
        assertTrue(refuses(other, refusing(5)));
        assertTrue(refuses(refusing(5), other));
        assertTrue(refuses(HttpFiltersChain.of(other, refusing(5)), other), "a chain in a chain");
        // One that did not ask for the body has no say.
        assertFalse(refuses(other, refusing(0)));
        assertFalse(refuses(refusing(0), other));
        assertFalse(refuses(refusing(0), refusing(0)));
    }

    private static HttpFiltersSource refusing(int size) {
        return (request, flow) -> new HttpFilters() {
            private boolean asked;

            @Override
            public int responseBufferSizeInBytes(HttpResponse response) {
                assertFalse(asked, "asked once");
                asked = true;
                return size;
            }

            @Override
            public boolean refusesResponseOverBuffer(HttpResponse response) {
                return true;
            }
        };
    }

    private static boolean refuses(HttpFiltersSource... sources) {
        HttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        HttpFilters f = HttpFiltersChain.of(sources).filterRequest(REQUEST, null);
        f.responseBufferSizeInBytes(response);
        return f.refusesResponseOverBuffer(response);
    }

    @Test
    void firstShortCircuitWinsAndAnyFilterCanRefuseMitm() {
        HttpFilters f = HttpFiltersChain.of(source("a", true, 0, true), source("b", true, 0, false))
                .filterRequest(REQUEST, null);
        HttpResponse r = f.clientToProxyRequest(REQUEST);
        assertEquals(200, r.status().code());
        assertEquals(List.of("a.request"), calls);
        assertFalse(f.proxyToServerAllowMitm());
    }

    @Test
    void trivialChainsCollapse() {
        HttpFiltersSource a = source("a", false, 0, true);
        assertSame(a, HttpFiltersChain.of(new HttpFiltersSourceAdapter(), a, null));
        HttpFiltersSource nested = HttpFiltersChain.of(HttpFiltersChain.of(a, source("b", false, 0, true)), source("c", false, 0, true));
        assertEquals(3, ((HttpFiltersChain) nested).sources().size());
    }

    /** A source whose filters choose the exchange's duration limit and stream idle timeout. */
    private static HttpFiltersSource limits(java.time.Duration maxStreamDuration, java.time.Duration streamIdleTimeout) {
        return new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext ctx) {
                return new HttpFilters() {
                    @Override
                    public java.time.Duration maxStreamDuration() {
                        return maxStreamDuration;
                    }

                    @Override
                    public java.time.Duration streamIdleTimeout() {
                        return streamIdleTimeout;
                    }
                };
            }
        };
    }

    @Test
    void theFirstFilterThatChoosesAStreamLimitWins() {
        java.time.Duration oneMinute = java.time.Duration.ofMinutes(1);
        java.time.Duration tenSeconds = java.time.Duration.ofSeconds(10);
        HttpFilters f = HttpFiltersChain.of(limits(null, null), limits(null, tenSeconds),
                limits(oneMinute, java.time.Duration.ZERO), limits(tenSeconds, oneMinute)).filterRequest(REQUEST, null);
        assertEquals(oneMinute, f.maxStreamDuration(), "the first non-null, not the shortest");
        assertEquals(tenSeconds, f.streamIdleTimeout());
        HttpFilters zero = HttpFiltersChain.of(limits(java.time.Duration.ZERO, null), limits(oneMinute, oneMinute))
                .filterRequest(REQUEST, null);
        assertEquals(java.time.Duration.ZERO, zero.maxStreamDuration(), "zero turns the limit off and still wins");
        HttpFilters none = HttpFiltersChain.of(limits(null, null), source("a", false, 0, true)).filterRequest(REQUEST, null);
        assertNull(none.maxStreamDuration(), "null keeps the policy's");
        assertNull(none.streamIdleTimeout());
        assertNull(new HttpFiltersAdapter(REQUEST).maxStreamDuration());
        assertNull(new HttpFiltersAdapter(REQUEST).streamIdleTimeout());
    }

    @Test
    void theFiltersBuilderSetsTheStreamLimits() {
        HttpFilters built = HttpFilters.builder().maxStreamDuration(java.time.Duration.ofSeconds(30))
                .streamIdleTimeout(java.time.Duration.ZERO).build().filterRequest(REQUEST, null);
        assertEquals(java.time.Duration.ofSeconds(30), built.maxStreamDuration());
        assertEquals(java.time.Duration.ZERO, built.streamIdleTimeout());
        HttpFilters unset = HttpFilters.builder().build().filterRequest(REQUEST, null);
        assertNull(unset.maxStreamDuration());
        assertNull(unset.streamIdleTimeout());
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> HttpFilters.builder().maxStreamDuration(java.time.Duration.ofMillis(-1)));
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> HttpFilters.builder().streamIdleTimeout(null));
        // In a chain with a filter that keeps the policy's.
        HttpFilters chained = HttpFiltersChain.of(limits(null, null),
                HttpFilters.builder().streamIdleTimeout(java.time.Duration.ofSeconds(7)).build()).filterRequest(REQUEST, null);
        assertEquals(java.time.Duration.ofSeconds(7), chained.streamIdleTimeout());
    }
}
