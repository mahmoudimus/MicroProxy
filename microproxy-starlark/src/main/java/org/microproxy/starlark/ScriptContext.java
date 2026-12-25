package org.microproxy.starlark;

import com.google.common.collect.ImmutableList;
import java.net.InetSocketAddress;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import org.microproxy.ClientHello;
import org.microproxy.FlowContext;
import org.microproxy.FlowTimings;
import org.microproxy.HostNames;
import org.microproxy.ResponseFlag;
import org.microproxy.ScriptUsage;
import org.microproxy.thirdparty.starlark.annot.Param;
import org.microproxy.thirdparty.starlark.annot.StarlarkBuiltin;
import org.microproxy.thirdparty.starlark.annot.StarlarkMethod;
import org.microproxy.thirdparty.starlark.eval.Dict;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Mutability;
import org.microproxy.thirdparty.starlark.eval.StarlarkList;
import org.microproxy.thirdparty.starlark.eval.Printer;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkInt;
import org.microproxy.thirdparty.starlark.eval.StarlarkSemantics;
import org.microproxy.thirdparty.starlark.eval.Structure;
import org.microproxy.thirdparty.starlark.syntax.StarlarkType;
import org.microproxy.thirdparty.starlark.syntax.TypeConstructor;

/**
 * Per-request context: who the client is, {@code vars}, a dict that lives as long as the request
 * so {@code on_request} can leave notes for {@code on_response}, {@code timings}, a snapshot of the
 * exchange's timings taken when it is read, {@code client_hello}, the TLS ClientHello that
 * started the client's intercepted session ({@code None} before it is read, and for plain HTTP),
 * {@code forwarded_via}, the session's server that the request is forwarded through as the
 * client's proxy ({@code host:port}: an intercepted HTTPS proxy, or an HTTP proxy whose session is
 * plain HTTP), or {@code None}, {@code socks_version}, the SOCKS version the client reached the
 * proxy with ({@code 5}, or {@code 4} for SOCKS4 and 4a), or {@code None} for an HTTP client,
 * {@code transparent_quic}, whether the client's QUIC came to the transparent QUIC listener, and
 * {@code script_stats}, what the calls into scripts for the exchange added up to so far (calls,
 * time, interpreter steps and bytes of values created; see {@link ScriptUsageValue}), {@code
 * early_data}, whether the HTTP/3 request arrived as 0-RTT early data, which may be a
 * replay: a hook may answer it {@code 425} (Too Early) for its client to send again after the
 * handshake, {@code protocol}, the protocol the client speaks to the proxy ({@code "http1"},
 * {@code "http2"} or {@code "http3"}, whose protocol policy applies), or {@code None} where the
 * hook gets no flow. How the exchange is going: {@code failure}, why the proxy has to answer it itself (a
 * {@code Failure}, as {@code on_failure} gets it) or {@code None}, {@code response_flags}, the
 * Envoy-style flags so far as short codes ({@code ["UF"]}), and {@code response_code_details}
 * ({@code "proxy_failure:connect_failed"}, ...) or {@code None}. {@code trace_id} and {@code
 * span_id} are the exchange's trace id and the proxy's span id for it, in hex, with a tracer
 * ({@code microproxy-otel}), else {@code None}; the {@code trace} module adds to that span.
 * {@code add_response_flag(flag)} adds an Envoy response flag to the exchange, as {@link
 * FlowContext#addResponseFlag} does for filters. {@code tunnel_backend}, the one field a script
 * sets, asks a relay for a backend ({@link FlowContext#requestTunnelBackend}); read, it is the
 * backend routing picked ({@link FlowContext#tunnelBackend}), else the one asked for, else {@code
 * None}. {@code route} is the reverse route the request matched as the client sent it ({@link
 * FlowContext#reverseRoute}), a dict: {@code route}, the route's text, {@code clusters}, the names of
 * its clusters, and {@code cluster}, the name of its only one ({@code None} for a split, drawn when
 * the request is sent); {@code None} without reverse routes or a route that matches. {@code
 * client_cert} is the certificate the client presented ({@link FlowContext#getClientCertificate}), a
 * dict of {@code subject}, {@code issuer}, {@code serial}, {@code fingerprint_256}, {@code dns_names}
 * and {@code uris}, or {@code None}.
 */
@StarlarkBuiltin(name = "context", doc = "The client and per-request scratch space.")
public final class ScriptContext implements Structure {

    private static final ImmutableList<String> FIELDS =
            ImmutableList.of("client_ip", "client_port", "user", "connection_id", "tls", "vars", "timings",
                    "script_stats", "client_hello", "forwarded_via", "socks_version", "transparent_quic", "early_data",
                    "protocol",
                    "failure", "response_flags", "response_code_details", "trace_id", "span_id", "tunnel_backend", "route",
                    "client_cert", "identity");

    private final InetSocketAddress client;
    private final String user;
    private final long connectionId;
    private final boolean tls;
    private final Dict<Object, Object> vars;
    /** The client connection, for timings; null where the hook gets no flow ({@code upstream}). */
    private final FlowContext flow;

    ScriptContext(InetSocketAddress client, String user, long connectionId, boolean tls, Mutability mu) {
        this(client, user, connectionId, tls, mu, null);
    }

    /** The context of a request on the client connection {@code flow}. */
    ScriptContext(FlowContext flow, Mutability mu) {
        this(flow.getClientAddress(), flow.getClientDetails().getUserName(), flow.getConnectionId(),
                flow.getClientSslSession() != null, mu, flow);
    }

    private ScriptContext(InetSocketAddress client, String user, long connectionId, boolean tls, Mutability mu,
            FlowContext flow) {
        this.client = client;
        this.user = user;
        this.connectionId = connectionId;
        this.tls = tls;
        this.vars = Dict.of(mu);
        this.flow = flow;
    }

    /**
     * Types the builtins that return this class (see {@link ScriptType}).
     *
     * @return the Starlark type constructor for a context value
     */
    public static TypeConstructor getAssociatedTypeConstructor() {
        return ScriptType.CONTEXT_CONSTRUCTOR;
    }

    @Override
    public StarlarkType getStarlarkType(StarlarkSemantics semantics) {
        return ScriptType.CONTEXT;
    }

    @Override
    public Object getValue(String name) {
        return switch (name) {
            case "client_ip" -> client == null ? "" : client.getAddress() != null
                    ? client.getAddress().getHostAddress() : client.getHostString();
            case "client_port" -> StarlarkInt.of(client == null ? 0 : client.getPort());
            case "user" -> user == null ? Starlark.NONE : user;
            case "connection_id" -> StarlarkInt.of(connectionId);
            case "tls" -> tls;
            case "vars" -> vars;
            case "timings" -> new ScriptTimings(flow == null ? FlowTimings.NONE : flow.timings());
            case "script_stats" -> new ScriptUsageValue(flow == null ? ScriptUsage.NONE : flow.scriptStats());
            case "client_hello" -> {
                ClientHello hello = flow == null ? null : flow.getClientHello();
                yield hello == null ? Starlark.NONE : new ScriptClientHello(hello);
            }
            case "forwarded_via" -> flow == null ? Starlark.NONE
                    : flow.forwardedVia().<Object>map(HostNames::ofAuthority).orElse(Starlark.NONE);
            case "socks_version" -> flow == null || flow.socksVersion().isEmpty() ? Starlark.NONE
                    : StarlarkInt.of(flow.socksVersion().getAsInt());
            case "transparent_quic" -> flow != null && flow.isTransparentQuic();
            case "early_data" -> flow != null && flow.isEarlyData();
            case "protocol" -> flow == null ? Starlark.NONE : "http" + flow.getHttpVersion().majorVersion();
            case "failure" -> flow == null ? Starlark.NONE
                    : flow.failure().<Object>map(ScriptFailure::new).orElse(Starlark.NONE);
            case "response_flags" -> {
                List<String> codes = new ArrayList<>();
                if (flow != null) {
                    for (ResponseFlag f : flow.responseFlags()) codes.add(f.code());
                }
                yield StarlarkList.immutableCopyOf(codes);
            }
            case "response_code_details" -> flow == null ? Starlark.NONE
                    : flow.responseCodeDetails().<Object>map(d -> d).orElse(Starlark.NONE);
            case "trace_id" -> orNone(flow == null ? null : flow.trace().traceId());
            case "span_id" -> orNone(flow == null ? null : flow.trace().spanId());
            case "tunnel_backend" -> flow == null ? Starlark.NONE
                    : flow.tunnelBackend().or(flow::requestedTunnelBackend).<Object>map(b -> b).orElse(Starlark.NONE);
            case "route" -> flow == null ? Starlark.NONE
                    : flow.reverseRoute().<Object>map(ScriptContext::route).orElse(Starlark.NONE);
            case "client_cert" -> {
                X509Certificate certificate = flow == null ? null : flow.getClientCertificate();
                yield certificate == null ? Starlark.NONE : clientCert(certificate);
            }
            case "identity" -> flow == null ? Starlark.NONE
                    : flow.verifiedIdentity().<Object>map(ScriptContext::identity).orElse(Starlark.NONE);
            default -> null;
        };
    }

    /** {@code ctx.client_cert}: the client's certificate as a dict of what identifies it. */
    private static Dict<String, Object> clientCert(X509Certificate certificate) {
        List<String> dns = new ArrayList<>();
        List<String> uris = new ArrayList<>();
        java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
        try {
            java.util.Collection<List<?>> names = certificate.getSubjectAlternativeNames();
            if (names != null) {
                for (List<?> name : names) {
                    if (name.get(0).equals(2)) dns.add((String) name.get(1));
                    if (name.get(0).equals(6)) uris.add((String) name.get(1));
                }
            }
            m.put("fingerprint_256", java.util.HexFormat.of().formatHex(
                    java.security.MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded())));
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e); // (one that was verified can be read)
        }
        m.put("subject", certificate.getSubjectX500Principal().getName());
        m.put("issuer", certificate.getIssuerX500Principal().getName());
        m.put("serial", certificate.getSerialNumber().toString(16));
        m.put("dns_names", StarlarkList.immutableCopyOf(dns));
        m.put("uris", StarlarkList.immutableCopyOf(uris));
        return Dict.immutableCopyOf(m);
    }

    /** {@code ctx.identity}: who sent the request, by a token the proxy verified. */
    private static Dict<String, Object> identity(org.microproxy.VerifiedIdentity identity) {
        java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("id", orNone(identity.id().orElse(null)));
        m.put("provider", identity.provider());
        m.put("subject", orNone(identity.subject().orElse(null)));
        m.put("claims", value(identity.claims()));
        return Dict.immutableCopyOf(m);
    }

    /** A claim's value for a script: whole numbers exactly, others as the text the token has. */
    private static Object value(Object claim) {
        return switch (claim) {
            case null -> Starlark.NONE;
            case java.util.Map<?, ?> map -> {
                java.util.Map<Object, Object> m = new java.util.LinkedHashMap<>();
                map.forEach((k, v) -> m.put(k, value(v)));
                yield Dict.immutableCopyOf(m);
            }
            case List<?> list -> StarlarkList.immutableCopyOf(list.stream().map(ScriptContext::value).toList());
            case java.math.BigInteger i -> StarlarkInt.of(i);
            case java.math.BigDecimal d -> d.toString();
            default -> claim;
        };
    }

    /** {@code ctx.route}: a reverse route as a dict of its text and the names of its clusters. */
    private static Dict<String, Object> route(org.microproxy.ReverseRoutes.Route route) {
        List<String> names = new ArrayList<>();
        for (org.microproxy.ReverseRoutes.WeightedCluster c : route.clusters()) names.add(c.cluster().name());
        java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("route", route.toString());
        m.put("clusters", StarlarkList.immutableCopyOf(names));
        m.put("cluster", names.size() == 1 ? names.getFirst() : Starlark.NONE);
        return Dict.immutableCopyOf(m);
    }

    /**
     * Sets {@code tunnel_backend}, the only field a script may set: asks a relay to send the
     * request to that backend ({@link FlowContext#requestTunnelBackend}), which its flow route
     * ({@code --tunnel-routes flow}) does; {@code None} withdraws the request.
     *
     * @throws EvalException for another field, a value that is not a backend name or {@code
     *     None}, or a hook without an exchange ({@code upstream})
     */
    @Override
    public void setField(String field, Object value) throws EvalException {
        if (!field.equals("tunnel_backend")) {
            throw Starlark.errorf(FIELDS.contains(field) ? "ctx.%s is read-only" : getErrorMessageForUnknownField(field),
                    field);
        }
        if (flow == null) throw Starlark.errorf("ctx.tunnel_backend: this hook has no exchange");
        if (value != Starlark.NONE && !(value instanceof String)) {
            throw Starlark.errorf("ctx.tunnel_backend must be a string or None, not %s", Starlark.type(value));
        }
        try {
            flow.requestTunnelBackend(value == Starlark.NONE ? null : (String) value);
        } catch (IllegalArgumentException e) {
            throw Starlark.errorf("ctx.tunnel_backend: %s", e.getMessage());
        }
    }

    /**
     * Adds an Envoy response flag to the exchange, as a filter does with {@link
     * FlowContext#addResponseFlag}: it shows in the access log's {@code %RESPONSE_FLAGS%}, in
     * {@code downstream_rq_response_flag.<flag>} and in {@code ctx.response_flags}. A script that
     * injects a fault of its own marks it {@code "FI"} (or {@code "DI"} for a delay).
     *
     * @param flag the flag's short code ({@code "FI"}), long name ({@code "FaultInjected"}) or
     *     constant name ({@code "FAULT_INJECTED"}), in any case
     * @throws EvalException if no flag has that name, or the hook has no exchange ({@code
     *     upstream})
     */
    @StarlarkMethod(
            name = "add_response_flag",
            doc = "Adds an Envoy response flag (\"FI\", \"DI\", ...) to the exchange, for the access log and stats.",
            parameters = {@Param(name = "flag")})
    public void addResponseFlag(String flag) throws EvalException {
        if (flow == null) throw Starlark.errorf("add_response_flag: this hook has no exchange");
        ResponseFlag f;
        try {
            f = ResponseFlag.of(flag);
        } catch (IllegalArgumentException e) {
            throw Starlark.errorf("add_response_flag: %s", e.getMessage());
        }
        flow.addResponseFlag(f);
    }

    private static Object orNone(String s) {
        return s == null ? Starlark.NONE : s;
    }

    /** {@return the client connection, or {@code null} where the hook gets no flow} */
    FlowContext flow() {
        return flow;
    }

    @Override
    public ImmutableList<String> getFieldNames() {
        return FIELDS;
    }

    @Override
    public String getErrorMessageForUnknownField(String field) {
        return "context has no field '" + field + "'";
    }

    @Override
    public void repr(Printer printer, StarlarkSemantics semantics) {
        printer.append("<context ").append(String.valueOf(getValue("client_ip"))).append('>');
    }
}
