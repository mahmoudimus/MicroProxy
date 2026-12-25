package org.microproxy.starlark;

import com.google.common.collect.ImmutableList;
import java.util.Locale;
import org.microproxy.FlowContext;
import org.microproxy.HostNames;
import org.microproxy.extras.RequestMirror;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.thirdparty.starlark.annot.StarlarkBuiltin;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Printer;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkInt;
import org.microproxy.thirdparty.starlark.eval.StarlarkSemantics;
import org.microproxy.thirdparty.starlark.syntax.StarlarkType;
import org.microproxy.thirdparty.starlark.syntax.TypeConstructor;

/**
 * A request as scripts see it. {@code method}, {@code uri}, {@code body} and {@code text} can be
 * assigned; {@code url}, {@code scheme}, {@code host}, {@code port}, {@code path} and {@code
 * query} are derived from the request target and the {@code Host} header, {@code host} in lower case
 * and without a final dot, to compare ({@link HostNames#of}); an absolute target's
 * scheme stays after the proxy has made the request origin-form for its server, so the hooks that
 * run afterwards see {@code https} for an {@code https://} URI the proxy fetched over TLS. For
 * {@code CONNECT}, {@code url} is the {@code host:port} authority and {@code scheme} is empty.
 * {@code http_version} is the HTTP version the client used: {@code "HTTP/1.1"}, {@code
 * "HTTP/1.0"}, {@code "HTTP/2"} or {@code "HTTP/3"} (requests reach servers as HTTP/1.1, HTTP/2 or
 * HTTP/3, as each server speaks, whichever the client used). Assigning an absolute {@code uri}
 * in {@code on_request} sends the request to that URI's server, with a {@code Host} header to
 * match, also from inside an intercepted session (over TLS for {@code https://}). {@code mirror}
 * decides whether {@link RequestMirror request mirrors} copy the request: {@code True} copies it
 * whatever their share says, {@code False} does not, a target ({@code "http://host:port"} or
 * {@code "host:port"}) copies it there instead, and {@code None} leaves it to the mirrors; it reads
 * back as it was set ({@code "http://host:port"} for a target). {@code host} is what the client
 * calls the server; {@code server} is the {@code host:port} that the request goes to, or {@code
 * None} where it is not known, and {@code server_verified} whether that is the one it names ({@link
 * FlowContext#isServerVerified}).
 */
@StarlarkBuiltin(name = "request", doc = "An HTTP request.")
public final class ScriptRequest extends ScriptMessage {

    private static final ImmutableList<String> FIELDS = ImmutableList.of(
            "method", "uri", "url", "scheme", "host", "port", "path", "normalized_path", "query", "headers", "body", "text", "has_body", "has_text",
            "http_version", "mirror", "server", "server_verified");

    private final HttpRequest request;
    private final boolean secure;
    /**
     * The scheme of the absolute-form target the request had after {@code on_request}, or null:
     * the proxy makes a forward proxy's request origin-form for the server it goes to, and the
     * hooks that run afterwards still see the scheme it went with ({@code https} for a URI the
     * proxy fetches over TLS of its own), not the client connection's.
     */
    private String absoluteScheme;
    /** The version the client used, kept as it was: the proxy forwards HTTP/2 requests as HTTP/1.1. */
    private final String httpVersion;
    /** The exchange's flow, which {@code mirror} is chosen for; null where it cannot be ({@code None}). */
    private final FlowContext flow;
    /** Tells where the request goes; null where nobody knows yet. */
    private FlowContext where;

    /**
     * @param secure whether an origin-form request arrived over TLS (an intercepted HTTPS request)
     */
    ScriptRequest(HttpRequest request, boolean secure, boolean readOnly) {
        this(request, secure, readOnly, null);
    }

    /**
     * @param flow the exchange's flow, for {@code mirror}; null for a request no mirror sees
     */
    ScriptRequest(HttpRequest request, boolean secure, boolean readOnly, FlowContext flow) {
        super(request, readOnly);
        this.request = request;
        this.secure = secure;
        this.httpVersion = versionLabel(request.protocolVersion());
        this.flow = flow;
        this.where = flow;
        noteScheme();
    }

    /** {@return this request, whose {@code server} is asked of {@code flow}} */
    ScriptRequest in(FlowContext flow) {
        where = flow;
        return this;
    }

    private Object server() {
        String server = where == null ? null : where.getServerAuthority(request).orElse(null);
        // (To compare, as host is.)
        return server == null ? Starlark.NONE : HostNames.ofAuthority(server);
    }

    /**
     * Remembers the scheme of the request's target if it is absolute, for when the proxy has made
     * it origin-form; forgets it if not (a script that made it origin-form sends it by its {@code
     * Host}).
     */
    void noteScheme() {
        String uri = request.uri();
        int sep = uri.indexOf("://");
        absoluteScheme = sep > 0 && uri.indexOf('/') > sep && !request.method().equals(HttpMethod.CONNECT)
                ? uri.substring(0, sep).toLowerCase(Locale.ROOT) : null;
    }

    /** {@code HTTP/2} and {@code HTTP/3} rather than {@code HTTP/2.0} and {@code HTTP/3.0}: they have no minor version. */
    static String versionLabel(org.microproxy.http.HttpVersion version) {
        return version.majorVersion() >= 2 && version.minorVersion() == 0
                ? "HTTP/" + version.majorVersion() : version.text();
    }

    HttpRequest request() {
        return request;
    }

    /** (An HTTP/2 or HTTP/3 request whose body has no declared length has a Transfer-Encoding here.) */
    @Override
    boolean bodiless() {
        String length = request.headers().get(HttpHeaderNames.CONTENT_LENGTH);
        return !request.headers().contains(HttpHeaderNames.TRANSFER_ENCODING) && (length == null || length.equals("0"));
    }

    /**
     * Types the builtins that return this class (see {@link ScriptType}).
     *
     * @return the Starlark type constructor for a request value
     */
    public static TypeConstructor getAssociatedTypeConstructor() {
        return ScriptType.REQUEST_CONSTRUCTOR;
    }

    @Override
    public StarlarkType getStarlarkType(StarlarkSemantics semantics) {
        return ScriptType.REQUEST;
    }

    @Override
    public Object getValue(String name) throws EvalException {
        return switch (name) {
            case "method" -> request.method().name();
            case "uri" -> request.uri();
            case "url" -> target().url();
            case "scheme" -> target().scheme;
            case "host" -> target().host;
            case "port" -> StarlarkInt.of(target().port);
            case "path" -> target().path;
            case "normalized_path" -> {
                Object path = org.microproxy.http.HttpUtil.normalizedPath(request).orElse(null);
                yield path == null ? Starlark.NONE : path;
            }
            case "query" -> target().query;
            case "headers" -> headers();
            case "body" -> body();
            case "text" -> text();
            case "has_body" -> hasBody();
            case "has_text" -> hasText();
            case "http_version" -> httpVersion;
            case "mirror" -> mirror();
            case "server" -> server();
            case "server_verified" -> where != null && where.isServerVerified(request);
            default -> null;
        };
    }

    @Override
    public ImmutableList<String> getFieldNames() {
        return FIELDS;
    }

    @Override
    public void setField(String field, Object value) throws EvalException {
        switch (field) {
            case "method" -> {
                checkWritable(field);
                try {
                    request.setMethod(HttpMethod.valueOf(string(field, value).toUpperCase(Locale.ROOT)));
                } catch (IllegalArgumentException e) {
                    throw Starlark.errorf("%s", e.getMessage());
                }
            }
            case "uri" -> {
                checkWritable(field);
                String uri = string(field, value);
                if (uri.isEmpty() || uri.chars().anyMatch(c -> c <= ' ' || c == 0x7f)) {
                    throw Starlark.errorf("invalid uri %s", uri);
                }
                request.setUri(uri);
            }
            case "body" -> setBody(value);
            case "text" -> setText(value);
            case "mirror" -> setMirror(value);
            default -> throw Starlark.errorf(FIELDS.contains(field)
                    ? "request." + field + " is read-only; change uri or headers instead"
                    : getErrorMessageForUnknownField(field));
        }
    }

    /** The exchange's mirror choice ({@link RequestMirror#choice}) as scripts read it. */
    private Object mirror() {
        RequestMirror.Choice choice = RequestMirror.choice(flow);
        if (choice == null) return Starlark.NONE;
        if (!choice.copies()) return false;
        return choice.target().<Object>map(t -> "http://" + t).orElse(true);
    }

    private void setMirror(Object value) throws EvalException {
        checkWritable("mirror");
        if (flow == null) throw Starlark.errorf("mirror cannot be chosen here");
        RequestMirror.Choice choice;
        if (value == Starlark.NONE) {
            choice = null;
        } else if (value instanceof Boolean copy) {
            choice = copy ? RequestMirror.Choice.COPY : RequestMirror.Choice.SKIP;
        } else if (value instanceof String target) {
            try {
                choice = RequestMirror.Choice.copyTo(target);
            } catch (IllegalArgumentException e) {
                throw Starlark.errorf("%s", e.getMessage());
            }
        } else {
            throw Starlark.errorf("mirror must be True, False, None or a target, not %s", Starlark.type(value));
        }
        RequestMirror.choose(flow, choice);
    }

    @Override
    public void repr(Printer printer, StarlarkSemantics semantics) {
        printer.append("<request ").append(request.method().name()).append(' ').append(request.uri()).append('>');
    }

    private static String string(String field, Object value) throws EvalException {
        if (value instanceof String s) return s;
        throw Starlark.errorf("%s must be a string, not %s", field, Starlark.type(value));
    }

    private Target target() {
        String uri = request.uri();
        if (request.method().equals(HttpMethod.CONNECT)) {
            Target t = Target.authority("", uri, 443);
            t.path = "";
            return t;
        }
        int sep = uri.indexOf("://");
        if (sep > 0 && uri.indexOf('/') > sep) {
            String scheme = uri.substring(0, sep).toLowerCase(Locale.ROOT);
            int start = sep + 3;
            int end = start;
            while (end < uri.length() && uri.charAt(end) != '/' && uri.charAt(end) != '?' && uri.charAt(end) != '#') end++;
            Target t = Target.authority(scheme, uri.substring(start, end), scheme.equals("https") ? 443 : 80);
            t.pathAndQuery(end < uri.length() ? uri.substring(end) : "/");
            return t;
        }
        String scheme = absoluteScheme != null ? absoluteScheme : secure ? "https" : "http";
        String host = request.headers().get(HttpHeaderNames.HOST);
        Target t = Target.authority(scheme, host == null ? "" : host, scheme.equals("https") ? 443 : 80);
        // (OPTIONS * is http://host/* to the rules too: RewriteRules.absoluteUrl.)
        t.pathAndQuery(uri.equals("*") ? "/*" : uri);
        return t;
    }

    private static final class Target {
        String scheme;
        String authority;
        String host;
        int port;
        String path = "/";
        String query = "";

        static Target authority(String scheme, String authority, int defaultPort) {
            Target t = new Target();
            t.scheme = scheme;
            int at = authority.lastIndexOf('@');
            t.authority = at >= 0 ? authority.substring(at + 1) : authority;
            String hostPort = t.authority;
            int colon = hostPort.lastIndexOf(':');
            int bracket = hostPort.lastIndexOf(']');
            if (colon > bracket) {
                t.host = hostPort.substring(0, colon);
                try {
                    t.port = Integer.parseInt(hostPort.substring(colon + 1));
                } catch (NumberFormatException e) {
                    t.port = defaultPort;
                }
            } else {
                t.host = hostPort;
                t.port = defaultPort;
            }
            if (t.host.startsWith("[") && t.host.endsWith("]")) {
                t.host = t.host.substring(1, t.host.length() - 1);
            }
            t.host = HostNames.of(t.host);
            return t;
        }

        void pathAndQuery(String s) {
            int hash = s.indexOf('#');
            if (hash >= 0) s = s.substring(0, hash);
            int q = s.indexOf('?');
            path = q >= 0 ? s.substring(0, q) : s;
            query = q >= 0 ? s.substring(q + 1) : "";
            if (path.isEmpty()) path = "/";
        }

        String url() {
            if (scheme.isEmpty()) return authority;
            return scheme + "://" + authority + path + (query.isEmpty() ? "" : "?" + query);
        }
    }
}
