package org.microproxy;

import java.io.IOException;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.ServiceLoader;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.microproxy.cache.DiskCacheStore;
import org.microproxy.cache.HttpCache;
import org.microproxy.cache.MemoryCacheStore;
import org.microproxy.contentviews.ContentViews;
import org.microproxy.contentviews.ProtoSchema;
import org.microproxy.dns.DnssecHostResolver;
import org.microproxy.extras.AccessLogFilter;
import org.microproxy.extras.AccessLogFormat;
import org.microproxy.extras.AccessLogWriter;
import org.microproxy.extras.ActivityLogger;
import org.microproxy.extras.AntiCache;
import org.microproxy.extras.BlockList;
import org.microproxy.extras.ClientReplay;
import org.microproxy.extras.ConcurrencyLimiter;
import org.microproxy.extras.ExternalAuthorization;
import org.microproxy.extras.FaultInjection;
import org.microproxy.extras.FlowFilter;
import org.microproxy.extras.HarRecorder;
import org.microproxy.extras.HttpLogger;
import org.microproxy.extras.LocalRateLimiter;
import org.microproxy.extras.LogFormat;
import org.microproxy.extras.MapLocal;
import org.microproxy.extras.MapRemote;
import org.microproxy.extras.ModifyBody;
import org.microproxy.extras.ModifyHeaders;
import org.microproxy.extras.RecordedExchange;
import org.microproxy.extras.RequestMirror;
import org.microproxy.extras.ResponseCompressor;
import org.microproxy.extras.ServerReplay;
import org.microproxy.extras.StickyCookie;
import org.microproxy.impl.ConfigReloader;
import org.microproxy.impl.GroupRules;
import org.microproxy.impl.KeyFiles;
import org.microproxy.impl.ListenerCertificates;
import org.microproxy.impl.NativeImage;
import org.microproxy.impl.ProxyUtils;
import org.microproxy.impl.ReadyCheck;
import org.microproxy.impl.RouteSettings;
import org.microproxy.impl.TunnelSettings;
import org.microproxy.simd.Simd;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.stats.StatsdSink;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SslContexts;
import org.microproxy.warc.WarcRecorder;

/** Command-line entry point. Run with {@code --help} for options. */
public final class Launcher {

    private static final System.Logger LOG = System.getLogger(Launcher.class.getName());

    private static final String USAGE = """
            Usage: java -jar microproxy.jar [options]

              --config <file>              one properties file (docs/reference/properties.md); flags override it;
                                           SIGHUP, or POST /reload_config on the admin listener, reads it
                                           again
              --config-watch               read it again whenever it changes, or its proxy_auth_file does
              --port <port>                listen port (default 8080)
              --address <host:port>        listen address
              --server                     listen on all interfaces, not just loopback; needs a login
                                           (--proxy-auth-file, --listener-client-ca, or
                                           --ext-authz that fails closed)
              --allow-open-proxy           start without one: anyone who can connect may use the
                                           proxy (logs a warning)
              --name <name>                server name for logs and threads
              --transparent                do not add Via / strip hop-by-hop headers, and route TLS
                                           that arrives without CONNECT by its SNI
              --transparent-tls-port <port>  port SNI-routed TLS and QUIC go to (default 443)
              --transparent-quic-port <port>  with --transparent, also take QUIC (UDP) redirected to
                                           this UDP port: route it by the SNI of its ClientHello,
                                           intercept HTTP/3 (with --mitm) or relay it untouched;
                                           needs the quic and http3-codec jars
              --transparent-quic-relay-idle-timeout <seconds>  close a relayed QUIC flow after this
                                           long without a datagram (default 60)
              --allow-requests-to-origin-server  accept origin-form requests, routed by Host (for
                                           transparent HTTP)
              --allow-chunked-length       accept HTTP/1.1 requests with both Transfer-Encoding and
                                           Content-Length (dropped; the connection then closes)
              --half-closed-clients        keep the request of an HTTP/1 client that ended its output
                                           while waiting for a slow answer, or for more of it
                                           (by default it counts as gone after a second or two,
                                           and its request ends);
                                           over TLS 1.2 a client's reset goes unnoticed then too
              --no-originate-tls           refuse https:// requests sent without CONNECT (absolute
                                           URIs over plain HTTP, :scheme https on h2c) instead of
                                           opening TLS to the server for them, which
                                           --originate-tls (the default) does
              --mode <mode>                regular, transparent, socks5,
                                           reverse:<scheme>://<host>[:<port>] (scheme http, https,
                                           h2c (HTTP/2 with prior knowledge) or tcp; default https),
                                           relay (a reverse-tunnel relay) or agent:<uri>[,<uri>...]
                                           (an agent dialing those relays)
              --socks                      also serve SOCKS5 and SOCKS4(a) clients on the listener,
                                           told apart by their first byte
              --reverse <spec>             reverse proxy to one upstream: [scheme://]host[:port]
              --reverse-cluster <cluster>  reverse proxy to several upstreams: a named group of servers,
                                           <name>=<scheme>://<host>:<port>[*<weight>][,...]
                                           [balance:round_robin|least_request|random|ring_hash|maglev]
                                           [discovery:static|strict_dns] [dns_refresh_ms:<ms>]
                                           [dns_family:v4_preferred|auto|v4_only|v6_only|all]
                                           [connect_timeout_ms:<ms>]
                                           [health_check:type=http,path=<path>[,<setting>=<value>...]
                                            or type=tcp[,send=<hex>,receive=<hex>[;<hex>...]]
                                            or type=grpc[,service_name=<name>]
                                            [,authority=<authority>] (h2c or https)]
                                           [healthy_panic_threshold:<percent>]
                                           [minimum_ring_size:<n>] [maximum_ring_size:<n>]
                                           [maglev_table_size:<prime>]
                                           (scheme http, https or h2c; repeatable)
              --reverse-route <route>      which requests go to which clusters: conditions, all of
                                           which must hold, then the clusters and their weights, as in
                                           'host:a.example prefix:/api -> api*95, canary*5'; host:,
                                           path:, prefix:, regex: and header:<name>[=<value>], or any
                                           alone; a value with spaces goes in double quotes; after
                                           the clusters, the route's own retry_on:, num_retries:,
                                           per_try_timeout_ms:, retriable_status_codes: and
                                           max_stream_duration_ms:, and hash_policy:<policy> tokens
                                           for those that balance by hash: header=<name>,
                                           cookie=<name>[;ttl_ms=<ms>][;path=<path>], source_ip or
                                           query_parameter=<name>, each with ;terminal last if
                                           terminal (repeatable; the first that matches decides).
                                           scheme:http|https matches what the client used. Rewrites:
                                           prefix_rewrite:<path>, regex_rewrite:<regex>
                                           substitution:<text>, host_rewrite_literal:<host>,
                                           auto_host_rewrite:true|false,
                                           request_headers_to_add:<name>=<value> (in place of the
                                           client's), request_headers_to_append:<name>=<value>,
                                           request_headers_to_remove:<name>, and the same for
                                           response_headers_. In place of clusters, an
                                           answer: https_redirect:true, scheme_redirect:,
                                           host_redirect:, port_redirect:, path_redirect:,
                                           response_code:, strip_query:true; or
                                           direct_response:<status> body:<text>
              --jwt-provider <provider>    an issuer whose JSON Web Tokens routes can ask for with
                                           jwt:<name>[,<name>...][,allow_missing] or jwt:none:
                                           <name>=issuer:<iss> audiences:<aud>[,...] and
                                           remote_jwks:<https url> or local_jwks:<file>, then
                                           [cache_duration_ms:<ms>] [algorithms:<alg>[,...]]
                                           [from_headers:<name>[=<prefix>]] [from_params:<name>]
                                           [from_cookies:<name>] [forward:true]
                                           [forward_payload_header:<name>]
                                           [claim_to_headers:<header>=<claim>]
                                           [clock_skew_seconds:<s>] [require_expiration:false]
                                           (repeatable)
              --jwt-bypass-cors-preflight  let CORS preflights through without a token
              --keep-host-header           in reverse mode, keep the client's Host
              --normalize-path             remove dot segments and needless escapes from request
                                           paths (/a/../%62 is /b) before routing, filters and
                                           scripts see them; the default for a reverse proxy and a
                                           relay, not for a forward proxy
              --no-normalize-path          leave them, in a reverse proxy or a relay too
              --merge-slashes              merge runs of slashes in request paths (//a//b is /a/b);
                                           the default as for --normalize-path
              --no-merge-slashes           leave them, in a reverse proxy or a relay too
              --hook-failure-mode-allow    pass on WebSocket, frame, TCP, UDP and QUIC traffic unjudged
                                           when the hook that is to judge it fails (unsafe: a client
                                           can make most hooks fail)
              --path-with-escaped-slashes <action>  for paths with %2F or %5C: keep (the default of
                                           a forward proxy), reject (400; that of a reverse proxy
                                           and a relay), redirect (307 to the unescaped path) or
                                           unescape (and forward)
              --tunnel-port <port>         with --mode relay (required unless
                                           --tunnel-same-listener), the port agents connect on
                                           (0 = any free port)
              --tunnel-path <path>         with --mode relay, the path agents upgrade at (default
                                           /.well-known/microproxy-tunnel)
              --tunnel-tokens <file>       with --mode relay (required unless --tunnel-agent-ca),
                                           the agents' backend=token entries
              --tunnel-agent-ca <file>     with --mode relay (needs --tunnel-port), PEM/DER CA
                                           certificates that verify agents' TLS client certificates
                                           (SAN URI urn:microproxy:backend:<name>); may be combined
                                           with --tunnel-tokens
              --tunnel-default-backend <name>  with --mode relay, the backend of user requests
                                           routing gives none (default: answer 502)
              --tunnel-routes <routes>     with --mode relay, the routes that pick a request's
                                           backend, in order: host-suffix:<.suffix>,
                                           host:<host>=<backend>, path:<prefix>=<backend>,
                                           path-strip:<prefix>=<backend>, header[:<name>], flow
                                           (repeatable)
              --tunnel-backends <names>    with --mode relay, known backend names (comma-separated,
                                           repeatable) so host-suffix, header or flow routes answer
                                           503 rather than 404 without a token file
              --tunnel-user-auth <file>    with --mode relay, HTTP Basic user:password entries for
                                           per-backend user authentication (401 WWW-Authenticate)
              --tunnel-backend-access <rules>  with --mode relay, per-backend user access rules
                                           (<backend>=public|authenticated|users:<u1>[,<u2>...]),
                                           separated by ';' or spaces (repeatable)
              --tunnel-hash-policy <backend>=<policy>  with --mode relay, balance the backend's
                                           requests over its agent instances by hash: header=<name>,
                                           cookie=<name>[;ttl_ms=<ms>][;path=<path>], source_ip or
                                           query_parameter=<name>, each [;terminal] (repeatable,
                                           in order)
              --tunnel-max-tunnels [<backend>=]<n>  with --mode relay, the tunnels a backend may
                                           have, for every backend or the one named (default 1024
                                           with a hash policy, else no limit); more upgrades are
                                           refused 503 (repeatable)
              --tunnel-max-tunnels-per-agent <n>  with --mode relay, the tunnels one agent identity
                                           (credential) may have over all its backends (default no
                                           limit); more are refused 503
              --tunnel-inverting-proxy-port <port>  with --mode relay, a port of its own for agents
                                           of google/inverting-proxy, with the tunnel port's TLS
                                           and tokens; 0 is any free port (default off)
              --tunnel-inverting-proxy-backends <names>  the backends those agents serve, and no
                                           other agent, separated by commas or spaces
              --tunnel-inverting-proxy-path <path>  the path of those agents' -proxy URL
                                           (default /)
              --tunnel-same-listener       with --mode relay, agents may also upgrade on the TLS
                                           listener at --tunnel-path, which users then get 404 at
              --tunnel-backend <name>      with --mode agent:, the backend the agent serves
              --tunnel-instance <id>       with --mode agent:, a stable name for this agent instance
                                           (1 to 64 token characters), which a relay's hash policy
                                           keeps requests on across reconnects
              --tunnel-to <spec>           with --mode agent:, where the agent sends requests:
                                           [scheme://]host[:port] (scheme http, https or h2c)
              --tunnel-connections <n>     with --mode agent:, tunnels kept open (default 2)
              --tunnel-token <token>       with --mode agent:, the bearer token it sends (visible
                                           to other local users; prefer the next two)
              --tunnel-token-file <file>   the same, read from the file's first line for each tunnel
              --tunnel-token-env <name>    the same, read from this environment variable
              --tunnel-client-cert <file>  with --mode agent:, client certificate PEM chain (with
                                           --tunnel-client-key), combined PEM, or PKCS#12/JKS store
              --tunnel-client-key <file>   with --mode agent:, PEM private key (PKCS#8, encrypted
                                           PKCS#8, SEC1 EC or PKCS#1 RSA) for --tunnel-client-cert
              --tunnel-client-key-password <pw>  with --mode agent:, password for an encrypted
                                           --tunnel-client-key or PKCS#12/JKS --tunnel-client-cert
              --tunnel-client-key-password-file <file>  the same, the file's first line as it is
              --tunnel-via <url|env|off>   with --mode agent:, outbound HTTP/HTTPS proxy for CONNECT
                                           to relays (http(s)://[user:pw@]host[:port]), env for
                                           HTTPS_PROXY/NO_PROXY, or off/direct
              --tunnel-no-proxy <list>     with --mode agent:, relays dialed directly despite
                                           --tunnel-via (NO_PROXY syntax)
              --tunnel-health-check <spec>  with --mode agent:, probe the target: <path>[,interval=5s]
                                           [,timeout=2s][,unhealthy=3][,healthy=2], or off; pauses
                                           tunnels while unhealthy
              --tunnel-http2               with --mode agent:, offer the relays HTTP/2 for the
                                           tunnels (an extended CONNECT, RFC 8441), for a way out
                                           that lets only HTTP/2 through; a relay that chooses
                                           HTTP/1.1 is asked with the upgrade as before
              --tunnel-forward-user        with --mode agent:, pass MicroProxy-User, the user the
                                           relay authenticated, on to the backend (default: removed)
              --tunnel-strip-authorization  with --mode agent:, remove Authorization from requests
                                           before the agent's filters
              --tunnel-tcp-ports <ports>   with --mode agent:, the TCP ports of the target's host the
                                           relay may open with CONNECT, comma-separated (default
                                           none: every CONNECT is answered 403)
              --tunnel-allow-plaintext     for tests only: let a relay take agents without TLS, and
                                           an agent dial http:// relays, sending tokens in the clear
              --idle-timeout <seconds>     idle connection timeout (default 70, 0 = none)
              --connect-timeout <millis>   outbound connect timeout (default 40000)
              --no-happy-eyeballs          connect only to the first address of a name
              --happy-eyeballs-delay <millis>  how long an address has to connect before the
                                           name's next one is tried too (default 250)
              --socket-upstream-receive-buffer <bytes>  SO_RCVBUF of connections to servers and
                                           chained proxies (default: the system's autotuning)
              --socket-upstream-send-buffer <bytes>  SO_SNDBUF of those connections
              --socket-client-send-buffer <bytes>  SO_SNDBUF of accepted client connections
              --socket-client-receive-buffer <bytes>  SO_RCVBUF of accepted client connections
              --request-head-timeout <millis>  longest HTTP/1 request head (default 30000, 0 = none)
              --max-requests-per-connection <n>  requests a client connection may carry, then
                                           Connection: close or GOAWAY (default 0 = no limit)
              --max-connection-duration <millis>  longest a client connection lives, then closes
                                           gracefully (default 0 = no limit)
              --drain-timeout <millis>     how long a connection those limits close keeps its
                                           requests in progress, then resets them (default 5000)
              --request-timeout <millis>   longest a whole request (head and body) may take to
                                           arrive; 408 after (default 0 = no limit)
              --stream-idle-timeout <millis>  longest an HTTP/2 or HTTP/3 stream's client may
                                           send nothing while its body is read; 408 (SI)
                                           (default: the idle connection timeout; 0 = none)
              --max-stream-duration <millis>  longest a whole exchange may take, response
                                           included; 408 before the response, reset after;
                                           a CONNECT until it is answered
                                           (default 0 = no limit)
              --max-headers-count <n>      header fields a request may have; 431 over, and 502
                                           for a server's response with more (default 100,
                                           0 = no limit; none with --littleproxy-compat)
              --max-request-headers-kb <KiB>  largest request head for every protocol, 1 to
                                           8192; 431 over (default: each protocol's own
                                           header size limit)
              --headers-with-underscores <action>  request headers whose names contain an
                                           underscore: allow, drop or reject (400);
                                           default drop for a reverse proxy and a relay, else
                                           allow
              --fit-memory-limit           keep connections and the buffers of their sockets
                                           within the memory limit of the container or service:
                                           fewer connections, and buffers of 256 KB each
              --global-downstream-max-connections <n>  most client connections at once, TCP and
                                           HTTP/3 together; more are closed as accepted,
                                           before any read (default: from the heap and the
                                           file descriptors; 0 = no limit, on memory neither)
              --max-connections-per-client <n>  most connections at once from one client
                                           address or IPv6 /64 (default: a quarter of the
                                           limit above at most, less near it without a
                                           login; not for loopback clients and
                                           --trusted-proxies; 0 = no limit)
              --shared-client-addresses <list>  IPs/CIDRs that many clients share, such as a NAT
                                           gateway's: no limit per client for them
              --max-held-body-bytes <n>    most bytes of bodies held whole for filters, scripts,
                                           rules, retries and the cache, all together (default:
                                           a quarter of the heap; 0 = no limit)
              --tls-handshake-timeout <millis>  longest TLS handshake (default 10000, 0 = none)
              --tls-protocols <list>       TLS versions allowed on every TLS connection
                                           (default TLSv1.3,TLSv1.2; "" = JDK defaults)
              --tls-retry-without-sni      retry TLS with a server once without SNI when it
                                           rejects the name (unrecognized_name alert); default
                                           with --littleproxy-compat
              --no-tls-retry-without-sni   never retry without SNI, even with --littleproxy-compat
              --littleproxy-compat         make LittleProxy's behaviour HTTP/1 clients' default
                                           where MicroProxy differs (the littleproxy preset)
              --policy <field=value,...>   protocol policy fields for every client protocol:
                                           preset (littleproxy, microproxy),
                                           resolve_before_proxy_to_server_request,
                                           filter_connect_answer, serve_plain_http_after_connect,
                                           proxy_protocol_destination (local_address,
                                           server_address), tls_retry_without_sni,
                                           generated_responses (replaceable, in_place, skip),
                                           mitm_server_handshake (deferred, eager), the limits
                                           request_timeout, stream_idle_timeout,
                                           max_stream_duration, max_requests_per_connection,
                                           max_connection_duration, drain_timeout,
                                           max_headers_count, max_request_headers_kb, and
                                           headers_with_underscores_action (allow, drop_header,
                                           reject_request)
              --http1-policy <field=value,...>  the same for HTTP/1.x clients only, which also
                                           take allow_chunked_length
              --http2-policy <field=value,...>  the same for HTTP/2 clients only
              --http3-policy <field=value,...>  the same for HTTP/3 clients only
              --proxy-alias <alias>        name used in Via headers (default: random per run); a
                                           request whose Via already has it is refused with 508
              --protected-headers <list>   also keep these comma-separated headers when a Connection
                                           token names them (X-Forwarded-For, Via, Authorization
                                           and many others are); X-Acme-* for all that start so,
                                           -X-Request-Id for one of those that is not to be
              --allow-trace                forward TRACE requests (refused with 405 by default)
              --decompress-requests        decompress request bodies (gzip, deflate, br; zstd with its
                                           module) before the filters and the server get them
              --decompress-requests-max-bytes <n>  largest body when decompressed (default 67108864);
                                           a larger one gets 413
              --decompress-requests-max-ratio <n>  how many times its compressed size it may be, past
                                           64 KiB (default 100; 0 = any)
              --decompress-requests-ignore-no-transform  also when Cache-Control says no-transform
              --throttle <read> <write>    global server bandwidth limits in bytes/s
              --chained-proxy-backoff <initial>[:<max>]  millis to wait between failed chained
                                           proxy attempts, doubling up to max (default 8 x initial;
                                           0 = no waiting, the default), with full jitter
              --chained-proxy-backoff-deterministic <initial>[:<max>]  the same, without jitter:
                                           exactly initial, 2 x initial, 4 x initial, ... up to max
              --accept-proxy-protocol      require a PROXY protocol header on inbound connections;
                                           needs --proxy-protocol-trusted-sources
              --proxy-protocol-mode <mode> off, required or optional (a header is read if one
                                           comes); needs --proxy-protocol-trusted-sources
              --proxy-protocol-trusted-sources <list>  IPs/CIDRs of the load balancers, whose
                                           PROXY headers count; insecure: any, with which whoever
                                           can connect can claim any address
              --send-proxy-protocol        send a PROXY protocol v1 header upstream
              --trusted-proxies <list>     IPs/CIDRs of the hops whose X-Forwarded-For and
                                           Forwarded name the client (the right-most untrusted
                                           address); the client address of logs, stats and limits
              --trusted-proxy-header <h>   the header the trusted hops write: x-forwarded-for
                                           (default) or forwarded; the other is ignored
              --forwarded-headers <a>      what a reverse proxy and a relay tell the servers of the
                                           client: set (default) replaces what the client says of
                                           itself in X-Forwarded-*, Forwarded and X-Real-IP with its
                                           address and scheme; keep passes on the client's word;
                                           none sends no such header
              --forwarded-host             also tell them the Host the client asked for, whatever it
                                           is (X-Forwarded-Host); one a route is for is always sent
              --proxy-auth-file <file>     Basic proxy credentials, one user:password a line, each
                                           optionally bound with source=, upstream= and ports=
              --reload-max-login-checks <n>  how many logins a reload with another authenticator
                                           checks at a time (default 64)
              --reload-login-timeout <millis>  how long it waits for them in all; what is open of
                                           a login not confirmed by then ends (default 10000)
              --upstream-proxy <url>       chain to http(s)://[user:pw@]host:port or socks5://...;
                                           h2://... (TLS, ALPN h2) or h2c://... (prior knowledge)
                                           speaks HTTP/2 to it, tunnels and requests as streams;
                                           several with commas: the next is for when one fails
              --upstream-https-proxy <url> different upstream for HTTPS / CONNECT
              --chained-proxy-health-check <spec>  open a tunnel through each upstream proxy to a
                                           target of yours every interval, and try those that fail
                                           last: target=<host>:<port>[;...][,interval_ms=10000]
                                           [,timeout_ms=5000][,unhealthy_threshold=3]
                                           [,healthy_threshold=2][,uneject=true][,to_direct=false]
              --chained-proxy-health-check-for <urls>  more proxies to check, those a script
                                           chooses; with commas
              --no-proxy <list>            hosts to reach directly (NO_PROXY syntax)
              --env-proxy                  take upstream proxies from http_proxy/https_proxy/no_proxy
              --strip-tracing-headers      remove traceparent, tracestate, baggage, B3 and other
                                           tracing headers from requests sent upstream
              --strip-request-headers <list>  also remove these comma-separated request headers
              --no-alt-svc-h3              remove h3 (HTTP/3, QUIC) alternatives from Alt-Svc
                                           response headers, so clients stay on TCP through the
                                           proxy (default with --mitm or --transparent)
              --keep-alt-svc-h3            pass Alt-Svc h3 alternatives on even with --mitm or
                                           --transparent
              --allow-internal <cidr|host> allow connections to an internal destination that is
                                           denied by default (repeatable): an address or CIDR block
                                           (10.0.0.0/8, fd00::/8) or a host name (api.internal,
                                           *.corp.example; a name never opens instance metadata).
                                           Loopback, link-local (instance metadata), private,
                                           reserved and multicast addresses, and IPv6 forms of
                                           them, are denied otherwise (403)
              --allow-all-destinations     judge no destination by its address: the proxy may reach
                                           internal services and instance metadata, but never its
                                           own ports or what --deny-destination names. What CONNECT
                                           may ask for stays limited (--connect-port,
                                           --connect-ip-literals)
              --deny-destination <cidr|host> never connect to the platform's own hosts (repeatable):
                                           an address or CIDR block (10.0.0.0/8), a host name
                                           (auth.example) or a suffix (*.example or .example: the
                                           domain and everything under it). Names are judged before
                                           they are resolved, addresses after; it beats every
                                           allowance, --allow-all-destinations included. Only the
                                           proxy's own connection to a server it is configured with
                                           is exempt, never what a client, filter or script asks for
              --connect-port <port|range>  also allow CONNECT (and SOCKS CONNECT) to this port or
                                           range, 8443 or 8000-8100 (repeatable); 443 only otherwise
              --connect-any-port           allow CONNECT to every port
              --connect-udp-port <port|range>  also allow CONNECT-UDP (MASQUE) to this port or range
                                           (repeatable); 443 only otherwise
              --connect-udp-any-port       allow CONNECT-UDP to every port
              --connect-ip-literals        allow CONNECT to an IP address (203.0.113.7:443), which
                                           is refused unless an --allow-internal block covers it
              --dnssec                     resolve server names with DNSSEC validation
              --dnssec-resolver <spec>     DoH URL or comma-separated resolver IPs for --dnssec
              --activity-log-format <fmt>  access log to the System.Logger: CLF, ELF, JSON,
                                           JSON_EXTENDED, SQUID, W3C, LTSV, CSV, HAPROXY, ENVOY
              --log-query-values           show the values in the queries of URLs in the access log,
                                           --log-http and OpenTelemetry; without it only their
                                           names are there, as tokens travel in them
              --access-log <path|->        write an access log line per exchange or flow to a
                                           file, or - for standard output (Envoy's default
                                           format unless --access-log-format or -json says)
              --access-log-format <fmt>    a preset name, or an Envoy format string such as
                                           '%START_TIME% %REQ(:METHOD)% %RESPONSE_CODE% %RESPONSE_FLAGS%'
              --access-log-json <dict>     a JSON object of keys and Envoy format strings, one
                                           JSON line per exchange
              --access-log-filter <expr>   log only what passes, e.g. 'status>=500 ||
                                           response_flag' (repeatable: all must pass)
              --metrics                    keep Envoy-style stats (http.*, cluster.*, listener.*,
                                           server.*; docs/reference/stats.md) for Prometheus, statsd, scripts
              --statsd <host:port>         push the stats to statsd over UDP every 5 seconds
                                           (implies --metrics)
              --dogstatsd <host:port>      the same, with DogStatsD tags
              --stats-prefix <prefix>      prefix of exported stat names (default envoy:
                                           envoy_http_downstream_rq_total, envoy.http....)
              --stats-max-clusters <n>     clusters with stats of their own (default 100); more
                                           share cluster "other" unless --stats-cluster-lru
              --stats-cluster-lru          evict the least recently used cluster's stats instead
              --stats-per-host             a cluster per server of direct connections (host_port),
                                           not one "direct" cluster, bounded by --stats-max-clusters
              --admin-port <port>          serve Envoy's admin API (/stats, /stats/prometheus, /ready,
                                           /server_info, /config_dump, /drain_listeners, ...; see
                                           docs/reference/admin-api.md) on this port of 127.0.0.1 (implies --metrics)
              --admin-address <host:port>  the same on another address, such as 0.0.0.0:9901; an
                                           address that is not loopback needs --admin-token (or
                                           --admin-token-file), else the proxy refuses to start
              --admin-insecure             allow that address without a token (logs a warning)
              --admin-token <token>        require this bearer token (or basic password) on every
                                           admin path but /ready
              --admin-token-file <file>    the same, read from the file's first line
              --stats-port <port>          serve only /stats, /stats/prometheus, /ready and /live
                                           (read-only, no token) on this port of 127.0.0.1, for
                                           Prometheus and probes (implies --metrics)
              --stats-address <host:port>  the same on this address; if it is not loopback,
                                           whoever can reach it can read them (logs a warning)
              --stats-paths <paths>        more paths for them: /metrics=/stats/prometheus,
                                           /health/liveness=/live
              --drain-time <seconds>       how long a drain lasts, and how long stopping (SIGTERM)
                                           lets exchanges in progress finish (default 10)
              --drain-strategy <strategy>  gradual (default: more and more new requests are told to
                                           go elsewhere) or immediate (all at once)
              --health-check-path <path>   answer health checks on the proxy's listener: 200, or
                                           503 when failed (admin /healthcheck/fail) or draining
              --health-check-pass-through  forward a healthy health check to the server instead
              --overload-heap-max <size>   overload manager: monitor the heap against this maximum,
                                           bytes (1g, 1024m) or a share of the JVM's (90%)
              --overload-connections       overload manager: monitor client connections against
                                           --global-downstream-max-connections; by default
                                           with reduce_timeouts=0.8:0.95, unless an overload
                                           option is given
              --overload-max-active-requests <n>  overload manager: monitor the requests in
                                           progress against n
              --overload-action <action>=<threshold>[:<saturation>][@<monitor>]  an overload
                                           action (reduce_timeouts, disable_http_keepalive,
                                           stop_accepting_requests, stop_accepting_connections,
                                           reject_incoming_connections) and its trigger; repeatable;
                                           replaces a --config file's trigger on the same monitor
              --overload-refresh-interval <millis>  how often the pressures are measured
                                           (default 1000)
              --overload-fail-readiness    /ready answers 503 OVERLOADED while
                                           stop_accepting_requests is saturated (needs a trigger
                                           for stop_accepting_requests)
              --overload-timer-minimum <timer>=<millis|percent%>  how short reduce_timeouts makes
                                           a timer (idle_connection, request_head, stream_idle)
                                           at full scale (default 2000); repeatable
              --log-http <level>           log whole requests and responses: basic, headers or
                                           body (to the System.Logger org.microproxy.http)
              --log-http-json              write --log-http as JSON lines (headers if no level)
              --log-http-view <name>       render logged bodies through content views: auto (the
                                           best view per body), or grpc, protobuf, json, msgpack,
                                           ... (body if no level)
              --proto-descriptors <file>   a protobuf FileDescriptorSet (protoc
                                           --descriptor_set_out) for field names in the protobuf
                                           and gRPC views (implies --log-http-view auto)
              --shared-pool                share server connections between clients
              --upstream-max-requests-per-connection <n>  requests a connection to a server
                                           may carry before it is retired (default 0 = no limit)
              --upstream-max-connection-duration <millis>  longest a connection to a server
                                           lives before it is retired (default 0 = no limit)
              --upstream-drain-timeout <millis>  how long a connection to a server retired for its
                                           age keeps its requests in progress (default 5000;
                                           0 = no limit)
              --circuit-breakers <spec>    Envoy's circuit breakers per upstream (server or chained
                                           proxy): max_connections=N,max_pending_requests=N,
                                           max_requests=N,max_retries=N (one left out: Envoy's
                                           1024,1024,1024,3), default (Envoy's), or unlimited (the
                                           default: off); over one, 503 at once (UO)
              --circuit-breakers-for <host:port>=<spec>  thresholds of one destination server
              --circuit-breakers-for-proxy <host:port>=<spec>  thresholds of one chained proxy
              --circuit-breakers-for-cluster <name>=<spec>  thresholds of a --reverse-cluster as a whole
              --retry-on <list>            Envoy's retry policy: retry requests to servers on
                                           connect-failure, reset, refused-stream, 5xx,
                                           gateway-error, retriable-status-codes, retriable-4xx
                                           (idempotent methods, replayable bodies only; off by
                                           default)
              --num-retries <n>            retries per request (default 1)
              --per-try-timeout <millis>   limit on each attempt's wait for the response head
              --retriable-status-codes <list>  statuses retriable-status-codes retries (503,429)
              --retry-backoff <base>[,<max>]  millis between retries, jittered (default 25,250)
              --retry-non-idempotent       retry POST, PATCH and other non-idempotent methods too
              --retry-max-replay-bytes <n>  largest request body read ahead so it can be sent
                                           again (default 65536); larger ones are not retried
              --retry-budget <percent>[,<min>]  Envoy's retry budget: retries in progress to an
                                           upstream at most <percent> of its requests in
                                           progress, always <min> (default 3); default (Envoy's
                                           20,3), or off (the default); over it, no retry (UO)
              --outlier-detection <spec>   Envoy's outlier detection: eject an upstream (chained
                                           proxy or server) after consecutive failures, or by
                                           its group's success rate or failure percentage:
                                           consecutive_5xx=N,base_ejection_time=ms,
                                           max_ejection_percent=N,... (one left out: Envoy's
                                           default), default, or off (the default); an ejected
                                           chained proxy is skipped, an ejected server 503 (UH)
              --max-concurrent-per-client <n>  exchanges each client IP may run at once; more
                                           get 429 (CONNECT tunnels count while open)
              --local-rate-limit <spec>    a token bucket per key, as <tokens>/<interval>
                                           [,key=client|host|user|header:<name>|
                                           jwt:<provider>.<claim>][,burst=<n>]
                                           [,headers]: <tokens> every <interval> (1s, 500ms, m,
                                           1h), per client IP by default; requests over it get
                                           429; runs after scripts, which may set the key header
              --local-rate-limit-shadow    count requests over --local-rate-limit (or the
                                           local_rate_limit of --config), refuse none
              --fault-delay <percent>:<millis>  delay that percentage of requests by millis
                                           (Envoy's fault filter; DI response flag)
              --fault-abort <percent>:<status>  answer that percentage of requests with status
                                           instead of forwarding them (FI response flag)
              --fault-header-control       let the x-envoy-fault-* request headers add faults
              --compress-responses [min-length]  compress text responses the server sent
                                           uncompressed, as br, gzip or deflate (the best the
                                           client accepts), as they stream; bodies of at least
                                           min-length bytes (default 30)
              --compress-responses-codings <list>  the codings in order of preference where the
                                           client has none (default br,gzip,deflate, then zstd
                                           with its module); needs --compress-responses, or
                                           compress_responses=true in the properties file
              --ext-authz <url>            ask an authorization service about each request: 200 (or
                                           OK) lets it through, any other answer is the client's;
                                           http, https, or grpc://host:port or grpcs://host:port
                                           for Envoy's gRPC protocol
              --ext-authz-timeout <millis>  longest wait for its answer (default 200); then 403
              --ext-authz-failure-mode-allow  let requests through when the service fails
              --ext-authz-allowed-headers <names>  client headers sent to the service
                                           (comma-separated; default none)
              --ext-authz-allowed-upstream-headers <names>  headers of a 200 answer set on the
                                           request (comma-separated; default none)
              --ext-authz-cache-key-headers <names>  cache answers by server and these headers,
                                           not by method or path (needs --ext-authz-cache-ttl)
              --ext-authz-cache-ttl <millis>  how long a cached answer is used (default 0 = no cache)
              --ext-authz-cache-max-entries <n>  answers cached at most (default 10000)
              --cache-dir <dir>            cache responses on disk (RFC 9111); survives restarts
              --cache-size <MB>            disk cache limit (default 1024)
              --cache-memory <MB>          cache responses in memory instead
              --offline                    answer only from the cache (needs --cache-dir or --cache-memory)
              --cache-harmless-headers <names>  request headers that do not keep a request from the
                                           cache though they begin with X- (comma-separated):
                                           only ones your servers do not answer by, or that your
                                           load balancer sets over what the client sent
              --cache-single-user          the proxy has one user: also keep pages that belong to a login
                                           or a cookie, which every client then gets. Refused beyond
                                           loopback without a login, and with a login of several users
              --warc-dir <dir>             record traffic with servers as WARC files
              --save-har <file>            record exchanges as a HAR file, written on exit
                                           (.zhar: zlib-compressed)
              --save-har-filter <filter>   record only the exchanges a filter expression matches
              --save-har-stream            write HAR entries as they complete, not on exit
              --save-har-max-body <bytes>  bytes kept of each body (default 1048576; 0 = none)
              --mitm                       intercept HTTPS with a generated CA
              --mitm-ca <file.p12>         CA key store for --mitm (created if missing;
                                           default ./microproxy-ca.p12)
              --mitm-ca-password <pw>      key store password (default "microproxy")
              --mitm-ca-password-file <file>  the same, the file's first line as it is
              --mitm-trust-all             do not validate upstream server certificates
              --ignore-hosts <regex>       tunnel TLS to matching host:port names (CONNECT target or
                                           SNI) untouched; repeatable
              --allow-hosts <regex>        intercept only TLS to matching host:port names; repeatable
              --tcp-hosts <regex>          relay matching hosts (target host or SNI) as raw TCP even
                                           when they look like HTTP; TLS is still intercepted;
                                           repeatable
              --quic-hosts <regex>         relay matching hosts' intercepted QUIC (server host or
                                           SNI) stream by stream through the QUIC hooks, even
                                           HTTP/3, and intercept their other QUIC; repeatable
              --quic-framing <rules>       cut intercepted QUIC streams into messages for the
                                           message hooks, by ALPN or host: key=framer pairs, such
                                           as doq=u16,myproto=varint,*=none; framers u16, u32,
                                           varint, lf, crlf, none, script (default doq=u16)
              --quic-max-message-size <n>  the largest QUIC message framed, in bytes (default
                                           1048576); a larger one resets its stream
              --quic-message-error-code <n>  the error code of that reset (default 2)
              --http2                      serve HTTP/2 to clients that offer it (ALPN h2) on
                                           intercepted TLS and the proxy TLS listener (the
                                           default); needs the http2-codec jar: without it the
                                           default falls back to HTTP/1.1, the flag fails
              --no-http2                   serve clients HTTP/1.1 only
              --http2-upstream             speak HTTP/2 to servers that offer it over TLS (ALPN
                                           h2), one shared connection per server (the default);
                                           needs the http2-codec jar, as --http2 does
              --no-http2-upstream          speak HTTP/1.1 only to servers
              --http2-cleartext            serve HTTP/2 with prior knowledge (h2c) on the plain
                                           listener; needs the http2-codec jar
              --http2-cleartext-only       serve only h2c on the plain listener: a connection
                                           without the HTTP/2 preface gets GOAWAY PROTOCOL_ERROR
                                           instead of HTTP/1.x (implies --http2-cleartext)
              --http2-max-streams <n>      concurrent HTTP/2 streams per client connection
                                           (default 100)
              --http2-coalesce             with HTTP/2 to servers, let an HTTP/2 connection to a
                                           server carry requests for other names its certificate
                                           covers that resolve to its address, or that it names
                                           in an ORIGIN frame (RFC 9113 9.1.1, RFC 8336)
              --http3                      also serve HTTP/3 (QUIC) on the UDP port with the
                                           listener's number: in reverse mode, advertised with
                                           Alt-Svc on TCP responses; in forward mode next to the TLS
                                           listener (--listener-keystore), with CONNECT, WebSockets
                                           and CONNECT-UDP (MASQUE); needs the quic and http3-codec
                                           jars, and a certificate (--listener-keystore, or --mitm's
                                           CA in reverse mode)
              --http3-upstream             speak HTTP/3 to servers that advertise it (Alt-Svc h3),
                                           one shared QUIC connection per server, falling back to
                                           TCP; needs the quic and http3-codec jars
              --http3-upstream-hosts <regex>  reach matching host:port names over HTTP/3 without
                                           waiting for Alt-Svc (with --http3-upstream); repeatable
              --http3-max-streams <n>      concurrent HTTP/3 requests per client connection
                                           (default 100)
              --no-http3-alt-svc           with --http3, do not advertise it with Alt-Svc
              --http3-retry                validate QUIC clients' addresses with a Retry first
                                           (--http3 and --transparent-quic-port)
              --masque                     serve CONNECT-UDP (MASQUE) on the TCP listener, also
                                           without --http3: over HTTP/2 (h2, --http2-cleartext)
                                           and as HTTP/1.1 Upgrade: connect-udp, in DATAGRAM
                                           capsules; a forward proxy with --http3 serves it there
                                           anyway; needs the quic and http3-codec jars
              --masque-udp-template <t>    the URI template of CONNECT-UDP requests (default
                                           /.well-known/masque/udp/{target_host}/{target_port}/)
              --masque-udp-idle-timeout <seconds>  close a CONNECT-UDP flow after this long without
                                           a datagram either way (default 60)
              --masque-max-udp-flows <n>   CONNECT-UDP flows at once (default 4096)
              --masque-max-udp-flows-per-connection <n>  CONNECT-UDP flows of one client connection
                                           (default 64)
              --masque-release-wait <millis>  how long a CONNECT-UDP request that finds
                                           --masque-max-udp-flows reached waits for flows already
                                           ending to give their places back (default 250, 0 = none)
              --masque-intercept-quic      decide on QUIC inside CONNECT-UDP flows as on transparent
                                           QUIC: intercept HTTP/3 (and other QUIC with the QUIC
                                           hooks) unless the host rules or hooks decline, else relay
              --masque-quic-ports <list>   the target ports whose flows --masque-intercept-quic
                                           inspects: comma-separated, or "any" (default 443)
              --http3-0rtt                 accept 0-RTT early data from resuming HTTP/3 clients
                                           (--http3, --transparent-quic-port and
                                           --masque-intercept-quic): replayable, so unsafe methods
                                           get 425 and the rest go on with Early-Data: 1
              --no-http3-upstream-0rtt     never send requests to HTTP/3 servers as 0-RTT data (by
                                           default GET, HEAD and OPTIONS without a body may go)
              --quic-without-proxy-protocol  with --accept-proxy-protocol, serve HTTP/3 and transparent
                                           QUIC all the same: QUIC has no PROXY header, so whoever
                                           reaches the UDP port goes round the load balancer (refused
                                           at start without this)
              --quic-congestion <name>     congestion control of the proxy's QUIC connections:
                                           cubic (default), newreno or bbr (experimental)
              --qlog-dir <dir>             write a qlog file (JSON-SEQ, .sqlog) per QUIC connection,
                                           to clients and to servers, into <dir> (for debugging)
              --qlog-max-files <n>         qlog files the directory keeps, the oldest deleted past
                                           it (default 1000)
              --listener-cert <file>       serve TLS on the listener with this PEM certificate chain
                                           (HTTPS, HTTP/2, and the certificate --http3 presents);
                                           read again when it changes; repeatable, each with its
                                           --listener-key: the client's SNI chooses, else the first
              --listener-key <file>        the PEM private key of the --listener-cert at the same place
                                           (not encrypted)
              --listener-require-sni-match  refuse clients that ask for a name no certificate has, or
                                           for none, instead of presenting the first certificate
              --listener-client-ca <file>  require a client certificate from one of these CAs (PEM or
                                           DER), over HTTP/3 too
              --listener-keystore <file>   serve TLS on the listener with this PKCS#12 or JKS key
                                           store's first key entry (HTTPS, HTTP/2, and the
                                           certificate --http3 presents); read again when it changes
              --listener-keystore-password <pw>  the key store's password (default empty)
              --listener-keystore-password-file <file>  the same, the file's first line as it is

              Addons, as in mitmproxy (repeatable; a spec starts with its separator, here |):
              --map-local <spec>           answer from local files: [|filter]|url-regex|file-or-dir
              --map-remote <spec>          send requests elsewhere: [|filter]|url-regex|replacement
              --modify-body <spec>         replace in bodies: [|filter]|regex|[@]replacement
              --modify-headers <spec>      set headers: [|filter]|name|[@]value (empty removes)
              --block-list <spec>          answer |filter|status (444: close without a response)
              --anticache                  remove If-None-Match and If-Modified-Since from requests
              --stickycookie <filter>      add the cookies servers set to the later requests of the same
                                           user that the filter matches; beyond loopback it needs a
                                           login (--proxy-auth-file)
              --stickycookie-shared        insecure: one cookie jar for all clients, each of which
                                           then acts with the logins of every other
              --server-replay <path>       answer from responses recorded in HAR or WARC files
                                           (a file or a directory of them)
              --server-replay-reuse        let each recording answer any number of times
              --server-replay-extra <x>    unmatched requests: forward (default), kill or a status
              --server-replay-kill-extra   the same as --server-replay-extra kill
              --server-replay-no-refresh   keep the recorded Date, Expires, Last-Modified and
                                           cookie expiry instead of shifting them to now
              --server-replay-ignore-content  match without comparing request bodies
              --server-replay-ignore-host  match without comparing hosts
              --server-replay-ignore-port  match without comparing ports
              --server-replay-ignore-params <list>  query parameters left out of the match
              --server-replay-ignore-payload-params <list>  form fields left out of the match
              --server-replay-use-headers <list>  request headers that must match too
              --client-replay <path>       send the requests recorded in HAR or WARC files
                                           through the proxy once it runs, then exit
              --client-replay-concurrency <n>  requests replayed at once (default 1)
              --keepserving                keep running after --client-replay
              --mirror <url>[,<percent>]   copy a share of requests (default 100%) to a second
                                           server, http://host:port; its replies are discarded and
                                           its Host gets -shadow

              --check-ready [<host:port>]  alone: ask the /ready of a running proxy's stats or admin
                                           listener, print the answer, and exit with 0 if it is 200
                                           (default: $MICROPROXY_READY, else 127.0.0.1:9902)
              --help                       show this help
            """;

    /** What looks like an option, with a value that is no argument of its own. */
    private static final Pattern OPTION = Pattern.compile("(--[a-z0-9-]+)(=.*)?", Pattern.DOTALL);

    private static final String EXTENSION_HEADER = "\n  Options from extensions:\n";

    private Launcher() {}

    /**
     * Starts the proxy from command-line options.
     *
     * @param args the command-line arguments
     * @throws IOException if configuration cannot be read or the proxy cannot be started
     */
    public static void main(String[] args) throws IOException {
        if (args.length > 0 && args.length < 3 && args[0].equals("--check-ready")) {
            System.exit(ReadyCheck.run(args.length == 2 ? args[1] : null, System.getenv(), 4000, System.out));
        }
        registerSocketWaitsDirectly();
        LastResort.install();
        HttpProxyServer server;
        try {
            NativeImage.prepare();
            server = start(args, System.out);
        } catch (IllegalArgumentException | IllegalStateException e) {
            // A configuration the proxy refuses: say why, without a stack trace.
            System.err.println("microproxy: " + e.getMessage());
            System.exit(EXIT_CONFIGURATION);
            return;
        }
        if (server != null) {
            Runtime.getRuntime().addShutdownHook(shutdownHook(server, System.out));
            if (server instanceof org.microproxy.impl.DefaultHttpProxyServer s && s.configReloader() != null) {
                reloadOnHangup(s.configReloader());
            }
        }
    }

    /** Has a SIGHUP read the file of {@code --config} again. Without a file it ends the process, as it does by default. */
    static void reloadOnHangup(ConfigReloader reloader) {
        if (System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("windows")) return;
        try {
            sun.misc.Signal.handle(new sun.misc.Signal("HUP"), signal -> reloader.request());
        } catch (IllegalArgumentException e) {
            LOG.log(System.Logger.Level.WARNING, "SIGHUP does not reload the configuration file here: " + e.getMessage());
        }
    }

    /** The exit status when the options or the configuration are refused. */
    static final int EXIT_CONFIGURATION = 2;

    /** The exit status when a thread the process cannot do without ran out of memory. */
    static final int EXIT_OUT_OF_MEMORY = 3;

    /**
     * What an exception that ended a thread does: it is printed, as the JDK does. An {@link
     * OutOfMemoryError} also ends the process if the thread is one it {@linkplain #needed cannot do
     * without}: the proxy looks alive then and serves nobody, and no more memory brings the thread
     * back. A new process does. Any other thread is a connection's or one of a pool, which makes
     * itself a new one.
     *
     * <p>Nothing runs at the end, neither shutdown hooks nor a drain, as they need memory: a HAR file
     * is not written, and logs and WARC files may lack their last lines.
     *
     * <p>Made while there is memory, and all that the way to the end uses is used once then: the
     * first use of a constant, a method or a class can allocate, which fails when it matters.
     */
    static final class LastResort implements Thread.UncaughtExceptionHandler {

        /**
         * Whether the process cannot do without {@code t}: the JDK's own threads that wake virtual
         * threads (pollers, the unparker; on JDK 25 the scheduler of the pool of carriers, which is
         * in their group), the one that serves the admin port, and the proxy's own that watches idle
         * connections. Told by group and name. The carriers themselves never come here: the JDK gives
         * them a handler that does nothing, and their pool makes new ones. JDK 25's scheduler of the
         * common pool does, and no pool makes a second scheduler, but only the timeouts of {@link
         * java.util.concurrent.CompletableFuture} need it, and nothing in the proxy waits for those.
         */
        static boolean needed(Thread t) {
            if (t.isVirtual()) return false;
            ThreadGroup group = t.getThreadGroup();
            String in = group == null ? "" : group.getName();
            String name = t.getName();
            return in.equals("InnocuousThreadGroup") || in.equals("CarrierThreads") || name.equals("HTTP-Dispatcher")
                    || name.equals("MicroProxy-idle-timeouts");
        }

        private final byte[] outOfMemory = ("microproxy: out of memory, and a thread it cannot do without is lost:"
                + " the process ends\n").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        private final PrintStream err;
        private final java.io.OutputStream last;
        private final java.util.function.IntConsumer halt;

        /**
         * @param err takes the exceptions of all other threads
         * @param last takes the line before the end: no {@link PrintStream}, whose lock a thread may
         *     hold that prints a trace
         * @param halt ends the process with a status
         */
        LastResort(PrintStream err, java.io.OutputStream last, java.util.function.IntConsumer halt) {
            this.err = err;
            this.last = last;
            this.halt = halt;
            needed(Thread.ofPlatform().unstarted(() -> { })); // (none of the names: it is held against each)
            end(0, status -> { });
        }

        @Override
        public void uncaughtException(Thread t, Throwable e) {
            if (e instanceof OutOfMemoryError && endsWith(t)) {
                end(outOfMemory.length, halt);
                return;
            }
            err.print("Exception in thread \"" + t.getName() + "\" ");
            e.printStackTrace(err);
        }

        /** Makes this the handler of all threads without one of their own. */
        static void install() {
            Runtime runtime = Runtime.getRuntime();
            // (Makes the JDK set up its class for the end of the process, which halt would do otherwise.)
            Thread none = new Thread(() -> { });
            runtime.addShutdownHook(none);
            runtime.removeShutdownHook(none);
            Thread.setDefaultUncaughtExceptionHandler(new LastResort(System.err,
                    new java.io.FileOutputStream(java.io.FileDescriptor.err), runtime::halt));
        }

        private static boolean endsWith(Thread t) {
            try {
                return needed(t);
            } catch (OutOfMemoryError another) {
                return true; // no memory even to tell
            }
        }

        private void end(int length, java.util.function.IntConsumer halt) {
            try {
                last.write(outOfMemory, 0, length);
            } catch (IOException | OutOfMemoryError e) {
                // it ends without the line
            } finally {
                halt.accept(EXIT_OUT_OF_MEMORY);
            }
        }
    }

    /**
     * On JDK 21, a virtual thread about to wait for a socket queues the socket's registration to a
     * poller's "updater" thread and waits for that thread to make it: two more thread switches for
     * every wait, which on a busy proxy is most of a request's scheduling cost. JDK 22 and later
     * always register on the waiting thread; {@code jdk.useDirectRegister} asks JDK 21 to do the
     * same. It must be set before the first virtual thread waits for a socket, and is left alone
     * when set on the command line (later JDKs ignore it).
     */
    static void registerSocketWaitsDirectly() {
        if (Runtime.version().feature() == 21 && System.getProperty("jdk.useDirectRegister") == null) {
            System.setProperty("jdk.useDirectRegister", "true");
        }
    }

    /**
     * The shutdown hook: on SIGTERM (or SIGINT, or {@code System.exit}) the proxy drains, then the
     * JVM exits. Stopping closes the listeners, tells clients to go away (idle connections close,
     * HTTP/2 and HTTP/3 ones get GOAWAY, HTTP/1 ones close after their exchange) and lets the
     * exchanges in progress finish for up to the drain time ({@code --drain-time}), as Envoy's
     * shutdown does; then whatever is left is closed. To keep accepting while a load balancer
     * forgets the proxy, drain first through the admin listener ({@code POST
     * /drain_listeners?graceful}).
     */
    static Thread shutdownHook(HttpProxyServer server, PrintStream console) {
        return new Thread(() -> shutdown(server, console), "microproxy-shutdown");
    }

    /** What the shutdown hook does: stops {@code server} gracefully, unless it has stopped already. */
    static void shutdown(HttpProxyServer server, PrintStream console) {
        if (server.state() == ServerState.STOPPED) return;
        console.println("MicroProxy stopping: draining for up to " + server.getDrainTime().toMillis() / 1000.0 + " s");
        server.stop();
    }

    /** Parses {@code args} and starts the proxy; returns null if only help was printed. */
    static HttpProxyServer start(String[] args, PrintStream console) throws IOException {
        Parsed parsed = parse(args, console);
        if (parsed == null) return null;
        judged(parsed.bootstrap()).refuseOpenProxy();
        HttpProxyServer server = parsed.bootstrap().start();
        // Closed after the server's connections finish, so in-flight records are written.
        parsed.resources().forEach(server::closeOnStop);
        for (AutoCloseable resource : parsed.resources()) {
            if (resource instanceof StatsdSink sink) sink.start();
        }
        if (parsed.reloader() != null) {
            parsed.reloader().serve(server);
            if (parsed.configWatch()) parsed.reloader().watch();
        }
        console.println("MicroProxy listening on " + server.getListenAddress());
        if (server.getAdminAddress() != null) {
            console.println("Admin listening on " + server.getAdminAddress());
        }
        if (server.getStatsListenerAddress() != null) {
            console.println("Stats listening on " + server.getStatsListenerAddress()
                    + (server.getStatsListenerAddress().getAddress().isLoopbackAddress()
                            ? ", for this machine only (--stats-address is for others)" : ""));
        }
        if (Simd.isVectorized()) {
            console.println("SIMD: " + Simd.ops().description());
        }
        if (parsed.clientReplay() != null) {
            clientReplay(server, parsed.clientReplay(), console);
        }
        return server;
    }

    /** The settings as {@link org.microproxy.impl.DefaultHttpProxyServerBootstrap#refuseOpenProxy()} can judge them. */
    static org.microproxy.impl.DefaultHttpProxyServerBootstrap judged(HttpProxyServerBootstrap bootstrap) {
        if (bootstrap instanceof org.microproxy.impl.DefaultHttpProxyServerBootstrap settings) return settings;
        throw new IllegalStateException("cannot tell whether this would be an open proxy: " + bootstrap.getClass().getName());
    }

    /** Replays recorded requests through {@code server}, then stops it unless asked to keep serving. */
    private static void clientReplay(HttpProxyServer server, ClientReplayPlan plan, PrintStream console)
            throws IOException {
        List<RecordedExchange> exchanges = new ArrayList<>();
        for (Path recording : plan.recordings()) exchanges.addAll(RecordedExchange.load(recording));
        InetSocketAddress listen = server.getListenAddress();
        if (listen.getAddress() != null && listen.getAddress().isAnyLocalAddress()) {
            listen = new InetSocketAddress(InetAddress.getLoopbackAddress(), listen.getPort());
        }
        console.println("Replaying " + exchanges.size() + " recorded requests through the proxy");
        ClientReplay.Result result;
        try {
            result = ClientReplay.builder(listen).concurrency(plan.concurrency()).build().replay(exchanges);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("client replay interrupted", e);
        }
        console.println("Client replay done: " + result.sent() + " sent, " + result.failed() + " failed");
        if (!plan.keepServing()) {
            server.stop();
        }
    }

    /**
     * A parsed command line: the configured bootstrap, and resources (such as a WARC recorder) to
     * close when the server stops.
     */
    record Parsed(HttpProxyServerBootstrap bootstrap, List<AutoCloseable> resources, ClientReplayPlan clientReplay,
            ConfigReloader reloader, boolean configWatch) {
        Parsed(HttpProxyServerBootstrap bootstrap, List<AutoCloseable> resources) {
            this(bootstrap, resources, null, null, false);
        }
    }

    /** Requests to replay through the proxy once it runs ({@code --client-replay}). */
    record ClientReplayPlan(List<Path> recordings, int concurrency, boolean keepServing) {}

    /** Parses {@code args} into a bootstrap without starting it; returns null if only help was printed. */
    static Parsed parse(String[] args, PrintStream console) throws IOException {
        return parse(args, console, null, false);
    }

    /**
     * @param again null for a start; else the settings of the {@code --config} file that can change while the proxy
     *     runs, for a reload: parsed with the flags as for a start, but nothing is made or opened, and the bootstrap is
     *     good for those settings only
     * @param grouped for a reload, whether the proxy has groups
     */
    private static Parsed parse(String[] args, PrintStream console, java.util.Properties again, boolean grouped) throws IOException {
        Deque<String> queue = new ArrayDeque<>(List.of(args));
        List<LauncherExtension> extensions = ServiceLoader.load(LauncherExtension.class).stream()
                .map(ServiceLoader.Provider::get)
                .toList();
        String usage = usage(extensions);
        HttpProxyServerBootstrap bootstrap = MicroProxy.bootstrap();
        boolean mitm = false;
        boolean dnssec = false;
        List<String> allowInternal = new ArrayList<>();
        boolean allowAllDestinations = false;
        List<String> denyDestination = new ArrayList<>();
        List<String> connectPorts = new ArrayList<>();
        List<String> connectUdpPorts = new ArrayList<>();
        boolean connectAnyPort = false;
        boolean connectUdpAnyPort = false;
        boolean connectIpLiterals = false;
        String upstream = null;
        String upstreamHttps = null;
        String proxyHealthCheck = null;
        String proxyHealthCheckFor = null;
        String noProxy = null;
        boolean envProxy = false;
        String dnssecResolver = null;
        boolean mitmTrustAll = false;
        Path caPath = Path.of("microproxy-ca.p12");
        Path cacheDir = null;
        long cacheSizeMb = 1024;
        long cacheMemoryMb = 0;
        boolean offline = false;
        boolean cacheSingleUser = false;
        String cacheHarmless = null;
        Path warcDir = null;
        String accessLog = null;
        String accessLogFormat = null;
        boolean metrics = false;
        String statsd = null;
        boolean dogStatsd = false;
        StatsRegistry.Builder statsOptions = null;
        OverloadManager.Builder overload = null;
        String accessLogJson = null;
        List<String> accessLogFilters = new ArrayList<>();
        HttpLogger.Level logHttp = null;
        boolean logHttpJson = false;
        String logHttpView = null;
        Path protoDescriptors = null;
        int maxConcurrentPerClient = 0;
        LocalRateLimiter.Builder localRateLimit = null;
        boolean localRateLimitShadow = false;
        String faultDelay = null;
        String faultAbort = null;
        boolean faultHeaderControl = false;
        int compressMinLength = -1;
        String compressCodings = null;
        Map<String, String> extAuthz = new LinkedHashMap<>();
        boolean decompressRequests = false;
        Map<String, String> decompress = new LinkedHashMap<>();
        int http2MaxStreams = 0;
        boolean http2Coalesce = false;
        int http3MaxStreams = 0;
        boolean noHttp3AltSvc = false;
        boolean http3Retry = false;
        boolean http3ZeroRtt = false;
        boolean quicWithoutProxyProtocol = false;
        boolean noHttp3UpstreamZeroRtt = false;
        long quicRelayIdleSeconds = 0;
        String masqueTemplate = null;
        long masqueIdleSeconds = 0;
        int masqueMaxFlows = 0;
        int masqueMaxFlowsPerConnection = 0;
        Long masqueReleaseWaitMillis = null;
        boolean masqueInterceptQuic = false;
        int[] masqueQuicPorts = null;
        Http3Options.QuicCongestionControl quicCongestion = null;
        Path qlogDir = null;
        int qlogMaxFiles = 0;
        List<String> http3UpstreamHosts = new ArrayList<>();
        ListenerCertificates listener = new ListenerCertificates(true);
        List<AutoCloseable> resources = new ArrayList<>();
        List<String> ignoreHosts = new ArrayList<>();
        List<String> allowHosts = new ArrayList<>();
        List<String> tcpHosts = new ArrayList<>();
        List<String> quicHosts = new ArrayList<>();
        String caPassword = "microproxy";
        Path saveHar = null;
        String saveHarFilter = null;
        boolean saveHarStream = false;
        int saveHarMaxBody = -1;
        List<String> mapLocal = new ArrayList<>();
        List<String> mapRemote = new ArrayList<>();
        List<String> modifyBody = new ArrayList<>();
        List<String> modifyHeaders = new ArrayList<>();
        List<String> blockList = new ArrayList<>();
        boolean anticache = false;
        String stickyCookie = null;
        boolean stickyCookieShared = false;
        RequestMirror mirror = null;
        List<Path> serverReplay = new ArrayList<>();
        ServerReplay.Builder replayOptions = ServerReplay.builder();
        String replayOption = null;
        List<Path> clientReplay = new ArrayList<>();
        int clientReplayConcurrency = 1;
        boolean keepServing = false;
        String healthCheckPath = null;
        boolean healthCheckPassThrough = false;
        // The tunnel mode and settings of --config and of the flags, applied together at the end.
        TunnelSettings.Sources tunnel = new TunnelSettings.Sources();
        // So are a reverse proxy's clusters and routes.
        RouteSettings routes = new RouteSettings();
        String configFile = null;
        java.util.Properties atStart = null;
        boolean configWatch = false;
        List<Path> loginFiles = new ArrayList<>();
        // (What they were like as they were read, so that a change since is one that --config-watch sees.)
        java.util.Map<Path, Object> looks = new java.util.HashMap<>();
        boolean groups = grouped;
        if (queue.contains("--config")) {
            List<String> all = List.copyOf(queue);
            int i = all.indexOf("--config");
            if (i + 1 >= all.size()) throw new IllegalArgumentException("--config needs a value");
            Path config = Path.of(all.get(i + 1));
            if (again == null && !java.nio.file.Files.isRegularFile(config)) {
                throw new IllegalArgumentException("--config file not found: " + config.toAbsolutePath());
            }
            if (again == null) {
                atStart = ConfigReloader.readSettings(config, looks);
                groups = GroupRules.checkArguments(List.of(args), usage, atStart.stringPropertyNames());
            }
            bootstrap = tunnel.load(again != null ? again : atStart, routes, queue.contains("--log-query-values"));
        }
        boolean logQueryValues = queue.contains("--log-query-values")
                || bootstrap instanceof org.microproxy.impl.DefaultHttpProxyServerBootstrap d && d.logsQueryValues();
        if (logQueryValues && bootstrap instanceof org.microproxy.impl.DefaultHttpProxyServerBootstrap d) d.logQueryValues(true);
        while (!queue.isEmpty()) {
            String arg = queue.poll();
            switch (arg) {
                case "--help", "-h" -> {
                    console.print(usage);
                    return null;
                }
                case "--config" -> {
                    String file = value(queue, arg);
                    // Either file alone would silently drop what the other sets, a login for one
                    if (configFile != null) {
                        throw new IllegalArgumentException("--config was given twice, " + configFile + " and " + file
                                + ": put all settings in one file");
                    }
                    configFile = file;
                }
                case "--check-ready" -> throw new IllegalArgumentException("--check-ready goes with no other flag");
                case "--config-watch" -> configWatch = true;
                case "--port" -> bootstrap.withPort(intValue(queue, arg));
                case "--address" -> {
                    String[] parts = value(queue, arg).split(":(?=[0-9]+$)");
                    bootstrap.withAddress(new InetSocketAddress(parts[0], parts.length > 1 ? Integer.parseInt(parts[1]) : 8080));
                }
                case "--server" -> bootstrap.withAllowLocalOnly(false);
                case "--allow-open-proxy" -> judged(bootstrap).allowOpenProxy(true);
                case "--name" -> bootstrap.withName(value(queue, arg));
                case "--transparent" -> bootstrap.withTransparent(true);
                case "--transparent-tls-port" -> bootstrap.withTransparentTlsPort(intValue(queue, arg));
                case "--transparent-quic-port" -> bootstrap.withTransparentQuicPort(intValue(queue, arg));
                case "--transparent-quic-relay-idle-timeout" -> quicRelayIdleSeconds = longValue(queue, arg);
                case "--allow-requests-to-origin-server" -> bootstrap.withAllowRequestToOriginServer(true);
                case "--allow-chunked-length" -> bootstrap.withAllowChunkedLength(true);
                case "--half-closed-clients" -> bootstrap.withHalfClosedClients(true);
                case "--originate-tls" -> bootstrap.withTlsOrigination(true);
                case "--no-originate-tls" -> bootstrap.withTlsOrigination(false);
                case "--mode" -> {
                    String mode = value(queue, arg);
                    tunnel.mode(mode);
                    routes.mode();
                    if (TunnelSettings.isTunnelMode(mode)) {
                        // relay or agent:<uri>[,<uri>...]: configured once every --tunnel-* flag is read.
                        bootstrap.withReverseProxy((ReverseProxyMode) null);
                        bootstrap.withSocksServer(false);
                    } else {
                        bootstrap.withReverseProxy(ReverseProxyMode.parseMode(mode));
                        if (mode.strip().equals("transparent")) bootstrap.withTransparent(true);
                        bootstrap.withSocksServer(mode.strip().equals("socks5"));
                        bootstrap.withRelay(null).withAgent(null);
                    }
                }
                case "--tunnel-port", "--tunnel-path", "--tunnel-tokens", "--tunnel-agent-ca",
                        "--tunnel-default-backend", "--tunnel-user-auth",
                        "--tunnel-backend", "--tunnel-instance", "--tunnel-to", "--tunnel-connections", "--tunnel-token",
                        "--tunnel-token-file", "--tunnel-token-env", "--tunnel-client-cert",
                        "--tunnel-client-key", "--tunnel-client-key-password", "--tunnel-via",
                        "--tunnel-no-proxy", "--tunnel-health-check", "--tunnel-tcp-ports" ->
                        tunnel.set(arg.substring(2).replace('-', '_'), value(queue, arg));
                case "--tunnel-client-key-password-file" ->
                        tunnel.set("tunnel_client_key_password", password(Path.of(value(queue, arg)), arg, again));
                case "--tunnel-routes", "--tunnel-backends" ->
                        tunnel.add(arg.substring(2).replace('-', '_'), value(queue, arg), ",");
                case "--tunnel-backend-access" ->
                        tunnel.add("tunnel_backend_access", value(queue, arg), ";");
                case "--tunnel-hash-policy" -> tunnel.add("tunnel_hash_policy", value(queue, arg), " ");
                case "--tunnel-max-tunnels" -> tunnel.add("tunnel_max_tunnels", value(queue, arg), " ");
                case "--tunnel-max-tunnels-per-agent" -> tunnel.set("tunnel_max_tunnels_per_agent", value(queue, arg));
                case "--tunnel-inverting-proxy-port" -> tunnel.set("tunnel_inverting_proxy_port", value(queue, arg));
                case "--tunnel-inverting-proxy-backends" ->
                        tunnel.add("tunnel_inverting_proxy_backends", value(queue, arg), " ");
                case "--tunnel-inverting-proxy-path" -> tunnel.set("tunnel_inverting_proxy_path", value(queue, arg));
                case "--tunnel-allow-plaintext" -> tunnel.set("tunnel_allow_plaintext", "true");
                case "--tunnel-http2" -> tunnel.set("tunnel_http2", "true");
                case "--tunnel-forward-user" -> tunnel.set("tunnel_forward_user", "true");
                case "--tunnel-strip-authorization" -> tunnel.set("tunnel_strip_authorization", "true");
                case "--tunnel-same-listener" -> tunnel.set("tunnel_same_listener", "true");
                case "--socks" -> bootstrap.withSocksDetection(true);
                case "--reverse-cluster" -> routes.cluster(value(queue, arg));
                case "--reverse-route" -> routes.route(value(queue, arg));
                case "--jwt-provider" -> routes.provider(value(queue, arg));
                case "--jwt-bypass-cors-preflight" -> bootstrap.withJwtBypassCorsPreflight(true);
                case "--reverse" -> {
                    routes.mode();
                    bootstrap.withReverseProxy(ReverseProxyMode.parse(value(queue, arg)));
                    bootstrap.withSocksServer(false);
                }
                case "--keep-host-header" -> bootstrap.withKeepHostHeader(true);
                case "--normalize-path" -> bootstrap.withNormalizePath(true);
                case "--no-normalize-path" -> bootstrap.withNormalizePath(false);
                case "--merge-slashes" -> bootstrap.withMergeSlashes(true);
                case "--no-merge-slashes" -> bootstrap.withMergeSlashes(false);
                case "--hook-failure-mode-allow" -> bootstrap.withHookFailureModeAllow(true);
                case "--path-with-escaped-slashes" ->
                        bootstrap.withPathWithEscapedSlashesAction(PathWithEscapedSlashesAction.parse(value(queue, arg)));
                case "--idle-timeout" -> bootstrap.withIdleConnectionTimeout(intValue(queue, arg));
                case "--connect-timeout" -> bootstrap.withConnectTimeout(intValue(queue, arg));
                case "--no-happy-eyeballs" -> bootstrap.withHappyEyeballs(false);
                case "--happy-eyeballs-delay" ->
                        bootstrap.withHappyEyeballsDelay(Duration.ofMillis(longValue(queue, arg)));
                case "--socket-upstream-receive-buffer" -> bootstrap.withUpstreamReceiveBufferSize(intValue(queue, arg));
                case "--socket-upstream-send-buffer" -> bootstrap.withUpstreamSendBufferSize(intValue(queue, arg));
                case "--socket-client-send-buffer" -> bootstrap.withClientSendBufferSize(intValue(queue, arg));
                case "--socket-client-receive-buffer" -> bootstrap.withClientReceiveBufferSize(intValue(queue, arg));
                case "--littleproxy-compat" -> bootstrap.withLittleProxyCompatibility(true);
                case "--policy" -> {
                    String v = value(queue, arg);
                    bootstrap.onAllProtocols(p -> policyFields(p, v, arg));
                }
                case "--http1-policy" -> {
                    String v = value(queue, arg);
                    bootstrap.onHttp1(p -> policyFields(p, v, arg));
                }
                case "--http2-policy" -> {
                    String v = value(queue, arg);
                    bootstrap.onHttp2(p -> policyFields(p, v, arg));
                }
                case "--http3-policy" -> {
                    String v = value(queue, arg);
                    bootstrap.onHttp3(p -> policyFields(p, v, arg));
                }
                case "--tls-protocols" -> bootstrap.withTlsProtocols(value(queue, arg).split(","));
                case "--tls-retry-without-sni" -> bootstrap.withTlsRetryWithoutSni(true);
                case "--no-tls-retry-without-sni" -> bootstrap.withTlsRetryWithoutSni(false);
                case "--request-head-timeout" -> bootstrap.withRequestHeadTimeout(Duration.ofMillis(longValue(queue, arg)));
                case "--max-requests-per-connection" -> bootstrap.withMaxRequestsPerConnection(intValue(queue, arg));
                case "--max-connection-duration" -> bootstrap.withMaxConnectionDuration(millis(queue, arg));
                case "--drain-timeout" -> bootstrap.withDrainTimeout(millis(queue, arg));
                case "--request-timeout" -> bootstrap.withRequestTimeout(millis(queue, arg));
                case "--stream-idle-timeout" -> bootstrap.withStreamIdleTimeout(millis(queue, arg));
                case "--max-stream-duration" -> bootstrap.withMaxStreamDuration(millis(queue, arg));
                case "--max-headers-count" -> bootstrap.withMaxHeadersCount(intValue(queue, arg));
                case "--max-request-headers-kb" -> bootstrap.withMaxRequestHeadersKb(intValue(queue, arg));
                case "--headers-with-underscores" -> bootstrap.withHeadersWithUnderscoresAction(
                        HeadersWithUnderscoresAction.parse(value(queue, arg)));
                case "--fit-memory-limit" -> bootstrap.withFitMemoryLimit(true);
                case "--global-downstream-max-connections" ->
                        bootstrap.withGlobalDownstreamMaxConnections(connectionLimit(queue, arg));
                case "--max-held-body-bytes" -> bootstrap.withMaxHeldBodyBytes(longValue(queue, arg));
                case "--max-connections-per-client" -> bootstrap.withMaxConnectionsPerClient(connectionLimit(queue, arg));
                case "--tls-handshake-timeout" -> bootstrap.withTlsHandshakeTimeout(Duration.ofMillis(longValue(queue, arg)));
                case "--proxy-alias" -> bootstrap.withProxyAlias(value(queue, arg));
                case "--protected-headers" -> bootstrap.plusProtectedHeaders(value(queue, arg).split(","));
                case "--allow-trace" -> bootstrap.withAllowTrace(true);
                case "--decompress-requests" -> decompressRequests = true;
                case "--decompress-requests-max-bytes", "--decompress-requests-max-ratio" ->
                        decompress.put(arg.substring("--decompress-requests-".length()).replace('-', '_'), value(queue, arg));
                case "--decompress-requests-ignore-no-transform" -> decompress.put("ignore_no_transform", "true");
                case "--throttle" -> bootstrap.withThrottling(longValue(queue, arg), longValue(queue, arg));
                case "--chained-proxy-backoff" -> chainedProxyBackoff(bootstrap, value(queue, arg), arg, true);
                case "--chained-proxy-backoff-deterministic" -> chainedProxyBackoff(bootstrap, value(queue, arg), arg, false);
                case "--accept-proxy-protocol" -> bootstrap.withAcceptProxyProtocol(true);
                case "--proxy-protocol-mode" -> bootstrap.withAcceptProxyProtocol(
                        ProxyProtocolMode.parse(value(queue, arg)));
                case "--proxy-protocol-trusted-sources" ->
                        bootstrap.withProxyProtocolTrustedSources(value(queue, arg).split(","));
                case "--send-proxy-protocol" -> bootstrap.withSendProxyProtocol(true);
                case "--forwarded-headers" -> bootstrap.withForwardedHeaders(ForwardedHeadersAction.parse(value(queue, arg)));
                case "--forwarded-host" -> bootstrap.withForwardedHost(true);
                case "--trusted-proxy-header" -> bootstrap.withTrustedProxyHeader(value(queue, arg));
                case "--shared-client-addresses" -> bootstrap.withSharedClientAddresses(value(queue, arg).split(","));
                case "--trusted-proxies" -> bootstrap.withTrustedProxies(value(queue, arg).split(","));
                case "--proxy-auth-file" -> {
                    Path logins = Path.of(value(queue, arg));
                    loginFiles.add(logins);
                    bootstrap.withProxyAuthenticator(ConfigReloader.logins(again != null ? again : atStart, logins));
                }
                case "--reload-max-login-checks" -> bootstrap.withReloadMaxLoginChecks(intValue(queue, arg));
                case "--reload-login-timeout" -> bootstrap.withReloadLoginTimeout(millis(queue, arg));
                case "--upstream-proxy" -> upstream = value(queue, arg);
                case "--upstream-https-proxy" -> upstreamHttps = value(queue, arg);
                case "--chained-proxy-health-check" -> proxyHealthCheck = value(queue, arg);
                case "--chained-proxy-health-check-for" -> proxyHealthCheckFor = value(queue, arg);
                case "--no-proxy" -> noProxy = value(queue, arg);
                case "--env-proxy" -> envProxy = true;
                case "--strip-tracing-headers" -> bootstrap.withoutTracingHeadersUpstream();
                case "--strip-request-headers" -> bootstrap.plusStrippedRequestHeaders(value(queue, arg).split(","));
                case "--no-alt-svc-h3" -> bootstrap.withAltSvcH3Stripping(true);
                case "--keep-alt-svc-h3" -> bootstrap.withAltSvcH3Stripping(false);
                case "--allow-internal" -> allowInternal.add(value(queue, arg));
                case "--allow-all-destinations" -> allowAllDestinations = true;
                case "--deny-destination" -> denyDestination.add(value(queue, arg));
                case "--connect-port" -> connectPorts.add(value(queue, arg));
                case "--connect-any-port" -> connectAnyPort = true;
                case "--connect-udp-port" -> connectUdpPorts.add(value(queue, arg));
                case "--connect-udp-any-port" -> connectUdpAnyPort = true;
                case "--connect-ip-literals" -> connectIpLiterals = true;
                case "--dnssec" -> dnssec = true;
                case "--dnssec-resolver" -> {
                    dnssec = true;
                    dnssecResolver = value(queue, arg);
                }
                case "--activity-log-format" -> bootstrap.plusActivityTracker(
                        ActivityLogger.builder().format(logFormat(value(queue, arg))).showQueryValues(logQueryValues).build());
                case "--log-query-values" -> { } // read above, before the first logger is made
                case "--access-log" -> accessLog = value(queue, arg);
                case "--access-log-format" -> accessLogFormat = value(queue, arg);
                case "--access-log-json" -> accessLogJson = value(queue, arg);
                case "--access-log-filter" -> accessLogFilters.add(value(queue, arg));
                case "--metrics" -> metrics = true;
                case "--statsd", "--dogstatsd" -> {
                    statsd = value(queue, arg);
                    dogStatsd = arg.equals("--dogstatsd");
                }
                case "--stats-prefix" -> statsOptions = statsOptions(statsOptions).prefix(value(queue, arg));
                case "--stats-max-clusters" -> statsOptions = statsOptions(statsOptions).maxClusters(intValue(queue, arg));
                case "--stats-cluster-lru" -> statsOptions = statsOptions(statsOptions).clusterOverflow(StatsRegistry.Overflow.LRU);
                case "--stats-per-host" -> statsOptions = statsOptions(statsOptions).perHostClusters(true);
                case "--admin-port" -> bootstrap.withAdmin(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                        intValue(queue, arg)));
                case "--admin-address" -> bootstrap.withAdmin(address(value(queue, arg), arg));
                case "--admin-insecure" -> bootstrap.withAdminInsecure(true);
                case "--admin-token" -> bootstrap.withAdminToken(value(queue, arg));
                case "--admin-token-file" -> {
                    Path token = Path.of(value(queue, arg));
                    // (A reload has no use for it: it may be gone since the start.)
                    if (again == null) bootstrap.withAdminToken(firstLine(token, arg));
                }
                case "--stats-port" -> bootstrap.withStatsListener(
                        org.microproxy.impl.DefaultHttpProxyServerBootstrap.statsPort(intValue(queue, arg)));
                case "--stats-address" -> bootstrap.withStatsListener(address(value(queue, arg), arg));
                case "--stats-paths" -> bootstrap.withStatsListenerPaths(statsPaths(value(queue, arg)));
                case "--drain-time" -> {
                    long seconds = longValue(queue, arg);
                    if (seconds < 0) throw new IllegalArgumentException(arg + " needs a non-negative number");
                    bootstrap.withDrainTime(Duration.ofSeconds(seconds));
                }
                case "--drain-strategy" -> bootstrap.withDrainStrategy(DrainStrategy.parse(value(queue, arg)));
                case "--health-check-path" -> healthCheckPath = value(queue, arg);
                case "--health-check-pass-through" -> healthCheckPassThrough = true;
                case "--overload-heap-max" -> overload = overloadOptions(overload, bootstrap).heapMonitor(value(queue, arg));
                case "--overload-connections" -> overload = overloadOptions(overload, bootstrap).connectionsMonitor();
                case "--overload-max-active-requests" ->
                        overload = overloadOptions(overload, bootstrap).activeRequestsMonitor(longValue(queue, arg));
                case "--overload-action" ->
                        overload = overloadOptions(overload, bootstrap).action(value(queue, arg), bootstrap.getOverloadManager());
                case "--overload-refresh-interval" ->
                        overload = overloadOptions(overload, bootstrap).refreshInterval(Duration.ofMillis(longValue(queue, arg)));
                case "--overload-fail-readiness" ->
                        overload = overloadOptions(overload, bootstrap).failReadinessOnStopAcceptingRequests(true);
                case "--overload-timer-minimum" ->
                        overload = overloadOptions(overload, bootstrap).timerMinimum(value(queue, arg));
                case "--log-http" -> logHttp = logHttpLevel(value(queue, arg));
                case "--log-http-json" -> logHttpJson = true;
                case "--log-http-view" -> logHttpView = value(queue, arg);
                case "--proto-descriptors" -> protoDescriptors = Path.of(value(queue, arg));
                case "--shared-pool" -> bootstrap.withSharedServerConnectionPool(true);
                case "--upstream-max-requests-per-connection" ->
                        bootstrap.withUpstreamMaxRequestsPerConnection(intValue(queue, arg));
                case "--upstream-max-connection-duration" -> bootstrap.withUpstreamMaxConnectionDuration(millis(queue, arg));
                case "--upstream-drain-timeout" -> bootstrap.withUpstreamDrainTimeout(millis(queue, arg));
                case "--circuit-breakers" -> bootstrap.withCircuitBreakers(
                        bootstrap.getCircuitBreakers().withDefaults(CircuitBreakers.Thresholds.parse(value(queue, arg))));
                case "--circuit-breakers-for" -> circuitBreakersFor(bootstrap, value(queue, arg), arg, false);
                case "--circuit-breakers-for-proxy" -> circuitBreakersFor(bootstrap, value(queue, arg), arg, true);
                case "--circuit-breakers-for-cluster" -> circuitBreakersForCluster(bootstrap, value(queue, arg), arg);
                case "--retry-on" -> retryPolicy(bootstrap, b -> b.retryOn(RetryPolicy.parseRetryOn(value(queue, arg))));
                case "--num-retries" -> retryPolicy(bootstrap, b -> b.numRetries(intValue(queue, arg)));
                case "--per-try-timeout" -> retryPolicy(bootstrap,
                        b -> b.perTryTimeout(Duration.ofMillis(millis(value(queue, arg), arg))));
                case "--retriable-status-codes" -> retryPolicy(bootstrap,
                        b -> b.retriableStatusCodes(RetryPolicy.parseStatusCodes(value(queue, arg))));
                case "--retry-backoff" -> retryPolicy(bootstrap, b -> b.backoff(RetryPolicy.parseBackoff(value(queue, arg))));
                case "--retry-non-idempotent" -> retryPolicy(bootstrap, b -> b.retryNonIdempotent(true));
                case "--retry-max-replay-bytes" -> retryPolicy(bootstrap, b -> b.maxReplayBytes(intValue(queue, arg)));
                case "--retry-budget" -> retryPolicy(bootstrap, b -> b.budget(parseRetryBudget(value(queue, arg))));
                case "--outlier-detection" -> {
                    String spec = value(queue, arg);
                    bootstrap.withOutlierDetection(spec.strip().equalsIgnoreCase("off") ? null : OutlierDetection.parse(spec));
                }
                case "--max-concurrent-per-client" -> {
                    maxConcurrentPerClient = intValue(queue, arg);
                    if (maxConcurrentPerClient <= 0) {
                        throw new IllegalArgumentException(arg + " needs a positive number");
                    }
                }
                case "--local-rate-limit" -> localRateLimit = LocalRateLimiter.parse(value(queue, arg));
                case "--local-rate-limit-shadow" -> localRateLimitShadow = true;
                case "--fault-delay" -> faultDelay = value(queue, arg);
                case "--fault-abort" -> faultAbort = value(queue, arg);
                case "--fault-header-control" -> faultHeaderControl = true;
                case "--compress-responses" -> {
                    // The length is optional: a number right after the flag.
                    String next = queue.peekFirst();
                    compressMinLength = next != null && next.strip().matches("\\d{1,9}")
                            ? Integer.parseInt(queue.pollFirst().strip()) : ResponseCompressor.DEFAULT_MIN_CONTENT_LENGTH;
                }
                case "--compress-responses-codings" -> compressCodings = value(queue, arg);
                case "--ext-authz" -> extAuthz.put("service", value(queue, arg));
                case "--ext-authz-timeout", "--ext-authz-allowed-headers", "--ext-authz-allowed-upstream-headers",
                        "--ext-authz-cache-key-headers", "--ext-authz-cache-ttl", "--ext-authz-cache-max-entries" ->
                        extAuthz.put(arg.substring("--ext-authz-".length()).replace('-', '_'), value(queue, arg));
                case "--ext-authz-failure-mode-allow" -> extAuthz.put("failure_mode_allow", "true");
                case "--cache-dir" -> cacheDir = Path.of(value(queue, arg));
                case "--cache-size" -> cacheSizeMb = longValue(queue, arg);
                case "--cache-memory" -> cacheMemoryMb = longValue(queue, arg);
                case "--offline" -> offline = true;
                case "--cache-single-user" -> cacheSingleUser = true;
                case "--cache-harmless-headers" -> cacheHarmless = value(queue, arg);
                case "--warc-dir" -> warcDir = Path.of(value(queue, arg));
                case "--save-har" -> saveHar = Path.of(value(queue, arg));
                case "--save-har-filter" -> saveHarFilter = value(queue, arg);
                case "--save-har-stream" -> saveHarStream = true;
                case "--save-har-max-body" -> {
                    saveHarMaxBody = intValue(queue, arg);
                    if (saveHarMaxBody < 0) throw new IllegalArgumentException(arg + " needs a non-negative number");
                }
                case "--map-local" -> mapLocal.add(value(queue, arg));
                case "--map-remote" -> mapRemote.add(value(queue, arg));
                case "--modify-body" -> modifyBody.add(value(queue, arg));
                case "--modify-headers" -> modifyHeaders.add(value(queue, arg));
                case "--block-list" -> blockList.add(value(queue, arg));
                case "--anticache" -> anticache = true;
                case "--stickycookie" -> stickyCookie = value(queue, arg);
                case "--stickycookie-shared" -> stickyCookieShared = true;
                case "--server-replay" -> serverReplay.add(Path.of(value(queue, arg)));
                case "--server-replay-reuse", "--server-replay-nopop" -> {
                    replayOptions.reuse(true);
                    replayOption = arg;
                }
                case "--server-replay-extra" -> {
                    replayOptions.extra(ServerReplay.Extra.parse(value(queue, arg)));
                    replayOption = arg;
                }
                case "--server-replay-kill-extra" -> {
                    replayOptions.extra(ServerReplay.Extra.kill());
                    replayOption = arg;
                }
                case "--server-replay-no-refresh" -> {
                    replayOptions.refresh(false);
                    replayOption = arg;
                }
                case "--server-replay-ignore-content" -> {
                    replayOptions.ignoreContent(true);
                    replayOption = arg;
                }
                case "--server-replay-ignore-host" -> {
                    replayOptions.ignoreHost(true);
                    replayOption = arg;
                }
                case "--server-replay-ignore-port" -> {
                    replayOptions.ignorePort(true);
                    replayOption = arg;
                }
                case "--server-replay-ignore-params" -> {
                    replayOptions.ignoreParams(list(value(queue, arg)));
                    replayOption = arg;
                }
                case "--server-replay-ignore-payload-params" -> {
                    replayOptions.ignorePayloadParams(list(value(queue, arg)));
                    replayOption = arg;
                }
                case "--server-replay-use-headers" -> {
                    replayOptions.useHeaders(list(value(queue, arg)));
                    replayOption = arg;
                }
                case "--client-replay" -> clientReplay.add(Path.of(value(queue, arg)));
                case "--client-replay-concurrency" -> {
                    clientReplayConcurrency = intValue(queue, arg);
                    if (clientReplayConcurrency <= 0) throw new IllegalArgumentException(arg + " needs a positive number");
                }
                case "--keepserving" -> keepServing = true;
                case "--mirror" -> mirror = RequestMirror.of(value(queue, arg));
                case "--mitm" -> mitm = true;
                case "--mitm-ca" -> caPath = Path.of(value(queue, arg));
                case "--mitm-ca-password" -> caPassword = value(queue, arg);
                case "--mitm-ca-password-file" -> caPassword = password(Path.of(value(queue, arg)), arg, again);
                case "--mitm-trust-all" -> mitmTrustAll = true;
                case "--ignore-hosts" -> ignoreHosts.add(value(queue, arg));
                case "--allow-hosts" -> allowHosts.add(value(queue, arg));
                case "--tcp-hosts" -> tcpHosts.add(value(queue, arg));
                case "--quic-hosts" -> quicHosts.add(value(queue, arg));
                case "--quic-framing" -> bootstrap.withQuicFraming(bootstrap.getQuicFraming().withRules(value(queue, arg)));
                case "--quic-max-message-size" ->
                        bootstrap.withQuicFraming(bootstrap.getQuicFraming().withMaxMessageSize(intValue(queue, arg)));
                case "--quic-message-error-code" ->
                        bootstrap.withQuicFraming(bootstrap.getQuicFraming().withErrorCode(Long.decode(value(queue, arg))));
                case "--http2" -> bootstrap.withHttp2(true);
                case "--no-http2" -> bootstrap.withHttp2(false);
                case "--http2-upstream" -> bootstrap.withHttp2Upstream(true);
                case "--no-http2-upstream" -> bootstrap.withHttp2Upstream(false);
                case "--http2-cleartext" -> bootstrap.withHttp2Cleartext(true);
                case "--http2-cleartext-only" -> bootstrap.withHttp2CleartextOnly(true);
                case "--http2-max-streams" -> http2MaxStreams = intValue(queue, arg);
                case "--http2-coalesce" -> http2Coalesce = true;
                case "--http3" -> bootstrap.withHttp3(true);
                case "--http3-upstream" -> bootstrap.withHttp3Upstream(true);
                case "--http3-upstream-hosts" -> http3UpstreamHosts.add(value(queue, arg));
                case "--http3-max-streams" -> http3MaxStreams = intValue(queue, arg);
                case "--no-http3-alt-svc" -> noHttp3AltSvc = true;
                case "--http3-retry" -> http3Retry = true;
                case "--masque" -> bootstrap.withConnectUdp(true);
                case "--masque-udp-template" -> masqueTemplate = value(queue, arg);
                case "--masque-udp-idle-timeout" -> masqueIdleSeconds = longValue(queue, arg);
                case "--masque-max-udp-flows" -> masqueMaxFlows = intValue(queue, arg);
                case "--masque-max-udp-flows-per-connection" -> masqueMaxFlowsPerConnection = intValue(queue, arg);
                case "--masque-release-wait" -> masqueReleaseWaitMillis = longValue(queue, arg);
                case "--masque-intercept-quic" -> masqueInterceptQuic = true;
                case "--masque-quic-ports" -> masqueQuicPorts = ports(value(queue, arg), arg);
                case "--http3-0rtt" -> http3ZeroRtt = true;
                case "--quic-without-proxy-protocol" -> quicWithoutProxyProtocol = true;
                case "--no-http3-upstream-0rtt" -> noHttp3UpstreamZeroRtt = true;
                case "--quic-congestion" -> quicCongestion = Http3Options.QuicCongestionControl.parse(value(queue, arg));
                case "--qlog-dir" -> qlogDir = Path.of(value(queue, arg));
                case "--qlog-max-files" -> qlogMaxFiles = intValue(queue, arg);
                case "--listener-cert" -> listener.certificates.add(Path.of(value(queue, arg)));
                case "--listener-key" -> listener.keys.add(Path.of(value(queue, arg)));
                case "--listener-client-ca" -> listener.clientCa = Path.of(value(queue, arg));
                case "--listener-require-sni-match" -> listener.requireSniMatch = true;
                case "--listener-keystore" -> listener.keyStore = Path.of(value(queue, arg));
                case "--listener-keystore-password" -> listener.keyStorePassword = value(queue, arg);
                case "--listener-keystore-password-file" ->
                        listener.keyStorePassword = password(Path.of(value(queue, arg)), arg, again);
                default -> {
                    if (extensions.stream().noneMatch(e -> e.parseOption(arg, queue))) {
                        // (Not a value, which may be a secret: what follows a "=", or an argument that is no option.)
                        Matcher option = OPTION.matcher(arg);
                        throw new IllegalArgumentException((option.matches()
                                ? "unknown option: " + option.group(1) + (option.group(2) == null ? "" : "=...")
                                : "argument " + (args.length - queue.size()) + " is not an option (a value with spaces goes in quotes)")
                                + "\n\n" + usage);
                    }
                }
            }
        }
        if (overload != null) {
            try {
                bootstrap.withOverloadManager(overload.build());
            } catch (IllegalStateException e) {
                throw new IllegalArgumentException(e.getMessage(), e);
            }
        }
        if (bootstrap.getOverloadManager() == null && bootstrap instanceof org.microproxy.impl.DefaultHttpProxyServerBootstrap d
                && d.limitsClientConnections()) {
            // Near the limit on connections slow and idle clients go first. (The heap is no part of it: how
            // full a healthy one gets between two collections is the collector's choice.)
            bootstrap.withOverloadManager(OverloadManager.builder().connectionsMonitor()
                    .action(OverloadAction.REDUCE_TIMEOUTS, OverloadManager.Trigger.scaled(0.8, 0.95)).build());
        }
        if (again == null) tunnel.apply(bootstrap, console::println);
        routes.apply(bootstrap, again == null ? console::println : warning -> LOG.log(System.Logger.Level.WARNING, warning));
        if (healthCheckPath != null) {
            bootstrap.withHealthCheckPath(healthCheckPath, healthCheckPassThrough);
        } else if (healthCheckPassThrough) {
            throw new IllegalArgumentException("--health-check-pass-through needs --health-check-path");
        }
        if (!ignoreHosts.isEmpty()) bootstrap.withIgnoreHosts(ignoreHosts.toArray(String[]::new));
        if (!allowHosts.isEmpty()) bootstrap.withAllowHosts(allowHosts.toArray(String[]::new));
        if (!tcpHosts.isEmpty()) bootstrap.withTcpHosts(tcpHosts.toArray(String[]::new));
        if (!quicHosts.isEmpty()) bootstrap.withQuicHosts(quicHosts.toArray(String[]::new));
        if (upstream != null || upstreamHttps != null) {
            bootstrap.withChainProxyManager(UpstreamProxyManager.of(ProxyUtils.chainedProxyUrls("--upstream-proxy", upstream),
                    ProxyUtils.chainedProxyUrls("--upstream-https-proxy", upstreamHttps), NoProxyRules.parse(noProxy)));
        } else if (envProxy) {
            UpstreamProxyManager fromEnv = UpstreamProxyManager.fromEnvironment(System.getenv());
            if (fromEnv != null) bootstrap.withChainProxyManager(fromEnv);
        }
        if (proxyHealthCheck != null) {
            bootstrap.withChainedProxyHealthCheck(ChainedProxyHealthCheck.parse(proxyHealthCheck),
                    org.microproxy.impl.DefaultHttpProxyServerBootstrap.healthChecked("--chained-proxy-health-check-for", proxyHealthCheckFor));
        } else if (proxyHealthCheckFor != null) {
            throw new IllegalArgumentException("--chained-proxy-health-check-for needs --chained-proxy-health-check");
        }
        DestinationPolicy destinationPolicy = null;
        if (allowAllDestinations || !allowInternal.isEmpty() || !denyDestination.isEmpty() || !connectPorts.isEmpty()
                || !connectUdpPorts.isEmpty() || connectAnyPort || connectUdpAnyPort || connectIpLiterals) {
            // (What a --config file set stays: the flags add to it. A flag only turns something on.)
            DestinationPolicy.Builder policy = bootstrap instanceof org.microproxy.impl.DefaultHttpProxyServerBootstrap d
                    ? d.destinationPolicy().toBuilder() : DestinationPolicy.builder();
            if (allowAllDestinations) policy.permitAll(true);
            for (String entry : allowInternal) {
                String e = entry.strip();
                if (DestinationPolicy.isAddressOrCidr(e)) policy.allow(e);
                else policy.allowHost(e);
            }
            for (String entry : denyDestination) {
                String e = entry.strip();
                if (DestinationPolicy.isAddressOrCidr(e)) policy.deny(e);
                else policy.denyHost(e);
            }
            for (String spec : connectPorts) policy.connectPorts(spec);
            for (String spec : connectUdpPorts) policy.connectUdpPorts(spec);
            if (connectAnyPort) policy.connectAnyPort(true);
            if (connectUdpAnyPort) policy.connectUdpAnyPort(true);
            if (connectIpLiterals) policy.connectIpLiterals(true);
            destinationPolicy = policy.build();
            bootstrap.withDestinationPolicy(destinationPolicy);
        }
        // Here end the settings that a reload can change (ConfigReloader); what follows makes files, objects and threads.
        if (again != null) return new Parsed(bootstrap, List.of());
        HttpProxyServerBootstrap parsed = configFile == null ? null : judged(bootstrap).snapshot();
        if (configWatch && configFile == null) throw new IllegalArgumentException("--config-watch needs --config");
        if (dnssec) {
            bootstrap.withServerResolver(dnssecResolver == null ? new DnssecHostResolver()
                    : DnssecHostResolver.builder().resolver(dnssecResolver).build());
        }
        if (mitm) {
            CertificateAuthority ca;
            Path pem = caPath.resolveSibling(stripExtension(caPath.getFileName().toString()) + ".pem");
            try {
                ca = CertificateAuthority.loadOrCreate(caPath, caPassword.toCharArray(), "MicroProxy CA");
                ca.writeCertificatePem(pem);
            } catch (IOException e) {
                throw new IllegalArgumentException("--mitm-ca: " + (e instanceof java.nio.file.FileSystemException
                        ? "cannot use " + caPath.toAbsolutePath() + ": " + e : e.getMessage()), e);
            }
            KeyFiles.warnIfExposed(caPath);
            console.println("MITM enabled; trust the CA certificate in " + pem.toAbsolutePath());
            bootstrap.withManInTheMiddle(mitmTrustAll
                    ? new CertificateAuthorityMitmManager(ca, SslContexts.trustAll())
                    : new CertificateAuthorityMitmManager(ca));
        }
        if (http2MaxStreams > 0 || http2Coalesce) {
            Http2Options.Builder h2 = bootstrap.getHttp2Options().toBuilder();
            if (http2MaxStreams > 0) h2.maxConcurrentStreams(http2MaxStreams);
            if (http2Coalesce) h2.coalesceConnections(true);
            bootstrap.withHttp2Options(h2.build());
        }
        if (http3MaxStreams > 0 || noHttp3AltSvc || http3Retry || http3ZeroRtt || quicWithoutProxyProtocol || noHttp3UpstreamZeroRtt
                || quicRelayIdleSeconds > 0 || quicCongestion != null || masqueTemplate != null
                || masqueIdleSeconds > 0 || masqueMaxFlows > 0 || masqueMaxFlowsPerConnection > 0 || masqueInterceptQuic
                || masqueReleaseWaitMillis != null || masqueQuicPorts != null || qlogDir != null || qlogMaxFiles > 0) {
            Http3Options.Builder h3 = bootstrap.getHttp3Options().toBuilder();
            if (qlogDir != null) h3.qlogDirectory(qlogDir);
            if (qlogMaxFiles > 0) h3.qlogMaxFiles(qlogMaxFiles);
            if (masqueInterceptQuic) h3.connectUdpInterceptQuic(true);
            if (masqueQuicPorts != null) h3.connectUdpQuicPorts(masqueQuicPorts);
            if (http3MaxStreams > 0) h3.maxConcurrentStreams(http3MaxStreams);
            if (noHttp3AltSvc) h3.altSvc(false);
            if (http3Retry) h3.retry(true);
            if (http3ZeroRtt) h3.zeroRtt(true);
            if (quicWithoutProxyProtocol) h3.quicWithoutProxyProtocol(true);
            if (noHttp3UpstreamZeroRtt) h3.upstreamZeroRtt(false);
            if (quicRelayIdleSeconds > 0) h3.transparentRelayIdleTimeout(Duration.ofSeconds(quicRelayIdleSeconds));
            if (masqueTemplate != null) h3.connectUdpTemplate(masqueTemplate);
            if (masqueIdleSeconds > 0) h3.connectUdpIdleTimeout(Duration.ofSeconds(masqueIdleSeconds));
            if (masqueMaxFlows > 0 || masqueMaxFlowsPerConnection > 0) {
                Http3Options current = bootstrap.getHttp3Options();
                h3.connectUdpMaxFlows(masqueMaxFlows > 0 ? masqueMaxFlows : current.connectUdpMaxFlows(),
                        masqueMaxFlowsPerConnection > 0 ? masqueMaxFlowsPerConnection : current.connectUdpMaxFlowsPerConnection());
            }
            if (masqueReleaseWaitMillis != null) h3.connectUdpReleaseWait(Duration.ofMillis(masqueReleaseWaitMillis));
            if (quicCongestion != null) h3.quicCongestionControl(quicCongestion);
            bootstrap.withHttp3Options(h3.build());
        }
        if (!http3UpstreamHosts.isEmpty()) bootstrap.withHttp3UpstreamHosts(http3UpstreamHosts.toArray(String[]::new));
        listener.apply(bootstrap);
        if (maxConcurrentPerClient > 0) {
            // In place of a limiter from the properties file, else before the other filters, so
            // they do no work for refused requests; recorders and loggers added below still see those.
            bootstrap.withFiltersSource(withLimiter(bootstrap.getFiltersSource(),
                    ConcurrencyLimiter.builder().permits(maxConcurrentPerClient).build()));
        }
        if (faultDelay != null || faultAbort != null || faultHeaderControl) {
            // Changes a fault filter from the properties file, else goes after the concurrency
            // limiters and an ext_authz filter from the properties file.
            bootstrap.withFiltersSource(withFaults(bootstrap.getFiltersSource(), faultDelay, faultAbort,
                    faultHeaderControl));
        }
        if (decompressRequests || !decompress.isEmpty()) {
            RequestDecompression fromConfig = bootstrap.getRequestDecompression();
            if (!decompressRequests && fromConfig == null) {
                throw new IllegalArgumentException("--decompress-requests-* options need --decompress-requests");
            }
            RequestDecompression.Builder b = fromConfig != null ? fromConfig.toBuilder() : RequestDecompression.builder();
            decompress.forEach(b::set);
            bootstrap.withRequestDecompression(b.build());
        }
        if (!extAuthz.isEmpty()) {
            // Changes the filter from the properties file, if any, keeping its place; else after a
            // concurrency limiter and before the other filters.
            ExternalAuthorization fromConfig = ExternalAuthorization.find(bootstrap.getFiltersSource());
            if (fromConfig == null && !extAuthz.containsKey("service")) {
                throw new IllegalArgumentException("--ext-authz-* options need --ext-authz <url>");
            }
            ExternalAuthorization.Builder authz = fromConfig != null ? fromConfig.toBuilder() : ExternalAuthorization.builder();
            try {
                // (The service is judged by the policy the proxy runs with.)
                if (destinationPolicy != null) authz.destinationPolicy(destinationPolicy);
                extAuthz.forEach(authz::set);
                bootstrap.withFiltersSource(authz.build().placeIn(bootstrap.getFiltersSource()));
            } catch (IllegalArgumentException | IllegalStateException e) {
                throw new IllegalArgumentException("--ext-authz: " + e.getMessage(), e);
            }
        }
        ExternalAuthorization authorization = ExternalAuthorization.find(bootstrap.getFiltersSource());
        if (authorization != null) resources.add(authorization);
        if (warcDir != null) {
            // First among the filters, so it records messages before others change them.
            WarcRecorder recorder = WarcRecorder.builder(warcDir).build();
            bootstrap.withFiltersSource(HttpFiltersChain.of(recorder, bootstrap.getFiltersSource()));
            resources.add(recorder);
            console.println("Recording WARC files in " + warcDir.toAbsolutePath());
        }
        if (saveHar != null) {
            // First among the filters too: requests as clients sent them, responses as delivered.
            HarRecorder.Builder har = HarRecorder.builder(saveHar).stream(saveHarStream);
            if (saveHarFilter != null) har.filter(FlowFilter.parse(saveHarFilter));
            if (saveHarMaxBody == 0) har.content(false);
            if (saveHarMaxBody > 0) har.maxBodySize(saveHarMaxBody);
            HarRecorder recorder = har.build();
            bootstrap.withFiltersSource(HttpFiltersChain.of(recorder, bootstrap.getFiltersSource()));
            resources.add(recorder);
            console.println("Recording HAR to " + saveHar.toAbsolutePath()
                    + (saveHarStream ? " (as exchanges complete)" : " (written on exit)"));
        } else if (saveHarFilter != null || saveHarStream || saveHarMaxBody >= 0) {
            throw new IllegalArgumentException("--save-har-filter, --save-har-stream and --save-har-max-body need --save-har");
        }
        // As in mitmproxy, block_list and anticache act before scripts, the other addons after them.
        if (!blockList.isEmpty()) bootstrap.plusFiltersSource(BlockList.of(blockList.toArray(String[]::new)));
        if (anticache) bootstrap.plusFiltersSource(AntiCache.create());
        if (accessLog != null || accessLogFormat != null || accessLogJson != null || !accessLogFilters.isEmpty()) {
            if (accessLogFormat != null && accessLogJson != null) {
                throw new IllegalArgumentException("--access-log-format and --access-log-json are exclusive");
            }
            ActivityLogger.Builder logger = ActivityLogger.builder().showQueryValues(logQueryValues);
            if (accessLogJson != null) logger.format(AccessLogFormat.envoyJson(accessLogJson));
            if (accessLogFormat != null) logger.format(LogFormat.parse(accessLogFormat));
            for (String filter : accessLogFilters) logger.filter(AccessLogFilter.parse(filter));
            if (accessLog != null) {
                AccessLogWriter writer = AccessLogWriter.of(accessLog);
                resources.add(writer);
                logger.sink(writer);
            }
            bootstrap.plusActivityTracker(logger.build());
            console.println("Writing access logs to " + (accessLog == null ? "the System.Logger "
                    + ActivityLogger.class.getName() : "-".equals(accessLog.strip()) ? "standard output"
                    : Path.of(accessLog.strip()).toAbsolutePath()));
        }
        if (logHttp != null || logHttpJson || logHttpView != null || protoDescriptors != null) {
            HttpLogger fromConfig = findHttpLogger(bootstrap.getFiltersSource());
            boolean views = logHttpView != null || protoDescriptors != null;
            HttpLogger.Level level = logHttp != null ? logHttp
                    : fromConfig != null ? fromConfig.level()
                    : views ? HttpLogger.Level.BODY : HttpLogger.Level.HEADERS;
            HttpLogger.Format format = logHttpJson ? HttpLogger.Format.JSON
                    : fromConfig != null ? fromConfig.format() : HttpLogger.Format.TEXT;
            HttpLogger.Builder logger = HttpLogger.builder().level(level).format(format).showQueryValues(logQueryValues);
            ContentViews contentViews = fromConfig != null ? fromConfig.contentViews() : null;
            if (protoDescriptors != null) {
                contentViews = ContentViews.defaults().withSchema(ProtoSchema.load(protoDescriptors));
            }
            if (contentViews != null) logger.contentViews(contentViews);
            if (logHttpView != null) {
                logger.contentView(logHttpView);
            } else if (fromConfig != null && fromConfig.contentViews() != null) {
                logger.contentView(fromConfig.contentView());
            } else if (protoDescriptors != null) {
                logger.contentView(ContentViews.AUTO);
            }
            // First among the filters, replacing one from the properties file.
            bootstrap.withFiltersSource(HttpFiltersChain.of(logger.build(), withoutHttpLoggers(bootstrap.getFiltersSource())));
            console.println("Logging requests and responses (" + level.name().toLowerCase(Locale.ROOT)
                    + (format == HttpLogger.Format.JSON ? ", JSON" : "")
                    + (views || contentViews != null ? ", content views" : "") + ") to the System.Logger "
                    + HttpLogger.LOGGER_NAME);
        }
        if (cacheDir != null || cacheMemoryMb > 0) {
            HttpCache.Builder cache = HttpCache.builder().offline(offline).shared(!cacheSingleUser);
            if (cacheHarmless != null) cache.harmlessFields(cacheHarmless.split(","));
            cache.store(cacheDir != null ? new DiskCacheStore(cacheDir, cacheSizeMb << 20)
                    : new MemoryCacheStore(cacheMemoryMb << 20));
            bootstrap.withHttpCache(cache.build());
            console.println("Caching " + (cacheDir != null ? "in " + cacheDir.toAbsolutePath() : "in memory")
                    + (offline ? " (offline: answering only from the cache)" : ""));
        } else if (offline) {
            throw new IllegalArgumentException("--offline needs --cache-dir or --cache-memory");
        } else if (cacheSingleUser) {
            throw new IllegalArgumentException("--cache-single-user needs --cache-dir or --cache-memory");
        } else if (cacheHarmless != null) {
            throw new IllegalArgumentException("--cache-harmless-headers needs --cache-dir or --cache-memory");
        }
        if (metrics || statsd != null || statsOptions != null) {
            // Before the extensions, whose scripts may count into the registry.
            StatsRegistry registry = statsOptions != null ? statsOptions.build()
                    : bootstrap.getStats().enabled() ? bootstrap.getStats() : StatsRegistry.create();
            bootstrap.withStats(registry);
            if (statsd != null) {
                StatsdSink sink = StatsdSink.builder(registry, statsd).dogStatsd(dogStatsd).build();
                // Started once the proxy runs, and stopped (after a last flush) with it.
                resources.add(sink);
                console.println("Pushing stats to " + (dogStatsd ? "DogStatsD" : "statsd") + " at " + statsd.strip());
            }
        }
        for (LauncherExtension extension : extensions) {
            // (An environment variable can turn one on, and none is known to go with groups.)
            if (!groups) extension.configure(bootstrap, console);
        }
        if (localRateLimit != null) {
            // After the scripts, so a key a script computes (a header it sets) is there to read,
            // and in place of a limiter from the properties file.
            bootstrap.withFiltersSource(withRateLimiterLast(bootstrap.getFiltersSource(),
                    localRateLimit.shadow(localRateLimitShadow).build(), false));
        } else {
            // A limiter from the properties file goes after the scripts too, in shadow mode with
            // --local-rate-limit-shadow.
            bootstrap.withFiltersSource(withRateLimiterLast(bootstrap.getFiltersSource(), null, localRateLimitShadow));
        }
        if (!serverReplay.isEmpty()) {
            for (Path recording : serverReplay) replayOptions.load(recording);
            ServerReplay replay = replayOptions.build();
            bootstrap.plusFiltersSource(replay);
            console.println("Replaying " + replay.remaining() + " recorded responses");
        } else if (replayOption != null) {
            throw new IllegalArgumentException(replayOption + " needs --server-replay");
        }
        if (!mapRemote.isEmpty()) bootstrap.plusFiltersSource(MapRemote.of(mapRemote.toArray(String[]::new)));
        if (!mapLocal.isEmpty()) bootstrap.plusFiltersSource(MapLocal.of(mapLocal.toArray(String[]::new)));
        if (!modifyBody.isEmpty()) bootstrap.plusFiltersSource(ModifyBody.of(modifyBody.toArray(String[]::new)));
        if (!modifyHeaders.isEmpty()) bootstrap.plusFiltersSource(ModifyHeaders.of(modifyHeaders.toArray(String[]::new)));
        if (stickyCookieShared && stickyCookie == null) {
            throw new IllegalArgumentException("--stickycookie-shared needs --stickycookie <filter>");
        }
        if (stickyCookie != null) {
            StickyCookie sticky = StickyCookie.of(stickyCookie);
            bootstrap.plusFiltersSource(stickyCookieShared ? sticky.sharedByAllClients() : sticky);
        }
        // After the filters, whichever order they come in; it replaces a mirror from the properties file.
        if (mirror != null) bootstrap.withRequestMirror(mirror);
        ClientReplayPlan plan = null;
        if (!clientReplay.isEmpty()) {
            plan = new ClientReplayPlan(List.copyOf(clientReplay), clientReplayConcurrency, keepServing);
        } else if (keepServing || clientReplayConcurrency != 1) {
            throw new IllegalArgumentException("--keepserving and --client-replay-concurrency need --client-replay");
        }
        // Last among the filters, after scripts and addons too, so it compresses finished bodies.
        ResponseCompressor compressor = null;
        if (compressMinLength >= 0) {
            ResponseCompressor.Builder b = ResponseCompressor.builder().minContentLength(compressMinLength);
            if (compressCodings != null) b.codings(compressCodings.split(","));
            compressor = b.build();
        } else if (compressCodings != null) {
            // The properties file may have turned compression on: the flag gives its codings.
            ResponseCompressor fromFile = compressorOf(bootstrap.getFiltersSource());
            if (fromFile == null) {
                throw new IllegalArgumentException("--compress-responses-codings needs --compress-responses"
                        + " (or compress_responses=true in the properties file)");
            }
            // (Every other setting stays the file's.)
            compressor = fromFile.toBuilder().codings(compressCodings.split(",")).build();
        }
        bootstrap.withFiltersSource(withCompressorLast(bootstrap.getFiltersSource(), compressor));
        // For the admin's /server_info, which redacts the secrets among them.
        bootstrap.withCommandLineOptions(List.of(args));
        boolean withGroups = groups;
        ConfigReloader reloader = configFile == null ? null : new ConfigReloader(Path.of(configFile), atStart, parsed, bootstrap,
                file -> parse(args, console, file, withGroups).bootstrap(), loginFiles, looks);
        return new Parsed(bootstrap, List.copyOf(resources), plan, reloader, configWatch);
    }

    /** {@code host:port} as a socket address ({@code [::1]:9901} for IPv6). */
    private static InetSocketAddress address(String value, String option) {
        int colon = value.lastIndexOf(':');
        if (colon <= 0 || colon == value.length() - 1) throw new IllegalArgumentException(option + " needs host:port, got: " + value);
        String host = value.substring(0, colon);
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
        try {
            return new InetSocketAddress(host, Integer.parseInt(value.substring(colon + 1)));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(option + " needs host:port, got: " + value);
        }
    }

    /**
     * Parses {@code --stats-paths} and the {@code stats_paths} property: {@code
     * /metrics=/stats/prometheus,/health/liveness=/live}.
     *
     * @param value the paths, comma-separated {@code <path>=<stats path>} pairs
     * @return each path to the stats listener path it answers as, in order
     */
    public static java.util.Map<String, String> statsPaths(String value) {
        java.util.Map<String, String> paths = new java.util.LinkedHashMap<>();
        for (String pair : value.split(",")) {
            if (pair.isBlank()) continue;
            int eq = pair.indexOf('=');
            if (eq < 0) throw new IllegalArgumentException("--stats-paths: expected <path>=<stats path>: " + pair.strip());
            paths.put(pair.substring(0, eq).strip(), pair.substring(eq + 1).strip());
        }
        return paths;
    }

    /** The first line of {@code file}, stripped: a secret kept off the command line. */
    private static String firstLine(Path file, String option) throws IOException {
        try (var lines = java.nio.file.Files.lines(file)) {
            String line = lines.findFirst().orElse("").strip();
            if (line.isEmpty()) throw new IllegalArgumentException(option + ": " + file + " is empty");
            return line;
        }
    }

    /**
     * The first line of {@code file} as it is, with the spaces a password may have, but for a byte order mark.
     *
     * @param again not null for a reload, which has no use for it: the file may be gone since the start
     */
    private static String password(Path file, String option, java.util.Properties again) throws IOException {
        if (again != null) return "-";
        try (var lines = java.nio.file.Files.newBufferedReader(file)) {
            String line = lines.readLine();
            if (line != null && line.startsWith("\uFEFF")) line = line.substring(1);
            if (line == null || line.isEmpty()) throw new IllegalArgumentException(option + ": " + file + " is empty");
            return line;
        }
    }

    private static String usage(List<LauncherExtension> extensions) {
        if (extensions.isEmpty()) return USAGE;
        StringBuilder sb = new StringBuilder(USAGE).append(EXTENSION_HEADER);
        for (LauncherExtension extension : extensions) {
            sb.append(extension.usage().stripTrailing()).append('\n');
        }
        return sb.toString();
    }

    /** A comma-separated option value as an array, blanks dropped. */
    private static String[] list(String value) {
        return Arrays.stream(value.split(",")).map(String::strip).filter(v -> !v.isEmpty()).toArray(String[]::new);
    }

    private static String value(Deque<String> queue, String option) {
        String v = queue.poll();
        if (v == null) throw new IllegalArgumentException(option + " needs a value");
        return v;
    }

    private static int intValue(Deque<String> queue, String option) {
        String v = value(queue, option);
        try {
            return Integer.parseInt(v.strip());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(option + " needs a number, got: " + v);
        }
    }

    /** A connection limit: a number of connections, or 0 for no limit. */
    private static int connectionLimit(Deque<String> queue, String option) {
        int n = intValue(queue, option);
        if (n < 0) throw new IllegalArgumentException(option + " needs a number of connections (0 = no limit), got: " + n);
        return n;
    }

    /** UDP ports, comma-separated, or {@code any} for every port (none). */
    private static int[] ports(String list, String option) {
        String trimmed = list.strip();
        if (trimmed.equalsIgnoreCase("any")) return new int[0];
        String[] parts = trimmed.split(",");
        int[] ports = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            try {
                ports[i] = Integer.parseInt(parts[i].strip());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(option + " needs ports (443,8443) or any, got: " + list);
            }
        }
        return ports;
    }

    /** A non-negative number of milliseconds. */
    private static Duration millis(Deque<String> queue, String option) {
        long millis = longValue(queue, option);
        if (millis < 0) throw new IllegalArgumentException(option + " needs non-negative milliseconds, got: " + millis);
        return Duration.ofMillis(millis);
    }

    private static long longValue(Deque<String> queue, String option) {
        String v = value(queue, option);
        try {
            return Long.parseLong(v.strip());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(option + " needs a number, got: " + v);
        }
    }

    /**
     * Sets the protocol policy fields of {@code --policy} (or {@code --http1-policy}, ...) on
     * {@code policy}: comma-separated {@code field=value} pairs, applied left to right.
     */
    private static void policyFields(ProtocolPolicy.Builder policy, String v, String option) {
        for (String pair : v.split(",")) {
            if (pair.isBlank()) continue;
            int eq = pair.indexOf('=');
            if (eq < 0) throw new IllegalArgumentException(option + " takes field=value pairs, got: " + pair.strip());
            try {
                policy.set(pair.substring(0, eq), pair.substring(eq + 1));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(option + ": " + e.getMessage(), e);
            }
        }
    }

    /**
     * Applies {@code --chained-proxy-backoff <initial-ms>[:<max-ms>]} (with full jitter) or {@code
     * --chained-proxy-backoff-deterministic} (without): the maximum defaults to 8 x the initial
     * wait, as {@code chained_proxy_backoff_max_ms} does, and 0 turns waiting off.
     */
    /** {@code --circuit-breakers-for} and {@code --circuit-breakers-for-proxy}: {@code host:port=<thresholds>}. */
    private static void circuitBreakersFor(HttpProxyServerBootstrap bootstrap, String v, String option, boolean proxy) {
        int eq = v.indexOf('=');
        if (eq <= 0) throw new IllegalArgumentException(option + " needs <host:port>=<thresholds>, got: " + v);
        String hostAndPort = v.substring(0, eq).strip();
        CircuitBreakers.Thresholds thresholds = CircuitBreakers.Thresholds.parse(v.substring(eq + 1));
        CircuitBreakers breakers = bootstrap.getCircuitBreakers();
        bootstrap.withCircuitBreakers(proxy ? breakers.forChainedProxy(hostAndPort, thresholds)
                : breakers.forHost(hostAndPort, thresholds));
    }

    /** {@code --circuit-breakers-for-cluster}: {@code <name>=<thresholds>}. */
    private static void circuitBreakersForCluster(HttpProxyServerBootstrap bootstrap, String v, String option) {
        int eq = v.indexOf('=');
        if (eq <= 0) throw new IllegalArgumentException(option + " needs <cluster>=<thresholds>, got: " + v);
        CircuitBreakers.Thresholds thresholds = CircuitBreakers.Thresholds.parse(v.substring(eq + 1));
        bootstrap.withCircuitBreakers(bootstrap.getCircuitBreakers().forCluster(v.substring(0, eq).strip(), thresholds));
    }

    /** {@code --retry-budget}: {@code off} (or {@code none}) for none, else as {@link RetryPolicy.Budget#parse} reads it. */
    private static RetryPolicy.Budget parseRetryBudget(String spec) {
        String s = spec.strip();
        return s.equalsIgnoreCase("off") || s.equalsIgnoreCase("none") ? null : RetryPolicy.Budget.parse(s);
    }

    /** Changes the retry policy set so far (or a new one) with {@code change}: {@code --retry-on} and the flags beside it. */
    private static void retryPolicy(HttpProxyServerBootstrap bootstrap, Consumer<RetryPolicy.Builder> change) {
        RetryPolicy policy = bootstrap.getRetryPolicy();
        RetryPolicy.Builder b = policy == null ? RetryPolicy.builder() : policy.toBuilder();
        change.accept(b);
        bootstrap.withRetryPolicy(b.build());
    }

    /** A number of milliseconds, at least 0. */
    private static long millis(String v, String option) {
        try {
            long ms = Long.parseLong(v.strip());
            if (ms >= 0) return ms;
        } catch (NumberFormatException e) {
            // below
        }
        throw new IllegalArgumentException(option + " needs a number of milliseconds, got: " + v);
    }

    private static void chainedProxyBackoff(HttpProxyServerBootstrap bootstrap, String v, String option, boolean jitter) {
        int colon = v.indexOf(':');
        long initial = millis(colon < 0 ? v : v.substring(0, colon), v, option);
        long max = colon < 0 ? initial * 8 : millis(v.substring(colon + 1), v, option);
        if (initial == 0) {
            if (colon >= 0) throw new IllegalArgumentException(option + " 0 turns the backoff off and takes no maximum, got: " + v);
            bootstrap.withChainedProxyRetryBackoff(RetryBackoff.none());
        } else if (max < initial) {
            throw new IllegalArgumentException(option + " maximum " + max + " ms is below the initial " + initial + " ms");
        } else {
            bootstrap.withChainedProxyRetryBackoff(jitter
                    ? RetryBackoff.exponentialWithJitter(Duration.ofMillis(initial), Duration.ofMillis(max))
                    : RetryBackoff.exponential(Duration.ofMillis(initial), Duration.ofMillis(max)));
        }
    }

    private static long millis(String part, String v, String option) {
        long ms;
        try {
            ms = Long.parseLong(part.strip());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(option + " needs a number, got: " + v);
        }
        // Bounded so that 8 x initial cannot overflow, and the Duration stays representable.
        if (ms < 0 || ms > Long.MAX_VALUE / 8 / 1_000_000) {
            throw new IllegalArgumentException(option + " needs a non-negative number, got: " + v);
        }
        return ms;
    }

    private static LogFormat logFormat(String name) {
        try {
            return LogFormat.valueOf(name.strip().toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("unknown --activity-log-format: " + name + "; expected one of "
                    + java.util.Arrays.toString(LogFormat.values()));
        }
    }

    private static HttpLogger.Level logHttpLevel(String name) {
        try {
            return HttpLogger.Level.valueOf(name.strip().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("unknown --log-http: " + name + "; expected basic, headers or body");
        }
    }

    private static HttpLogger findHttpLogger(HttpFiltersSource source) {
        if (source instanceof HttpLogger logger) return logger;
        if (source instanceof HttpFiltersChain chain) {
            for (HttpFiltersSource s : chain.sources()) {
                if (s instanceof HttpLogger logger) return logger;
            }
        }
        return null;
    }

    private static HttpFiltersSource withoutHttpLoggers(HttpFiltersSource source) {
        if (source instanceof HttpLogger) return null;
        if (source instanceof HttpFiltersChain chain) {
            return HttpFiltersChain.of(chain.sources().stream().filter(s -> !(s instanceof HttpLogger))
                    .toArray(HttpFiltersSource[]::new));
        }
        return source;
    }

    /** {@code options}, or a new builder of stats options if it is null. */
    private static StatsRegistry.Builder statsOptions(StatsRegistry.Builder options) {
        return options != null ? options : StatsRegistry.builder();
    }

    /** The overload manager the flags build: {@code options}, or the one from {@code --config} to add to, or a new one. */
    private static OverloadManager.Builder overloadOptions(OverloadManager.Builder options, HttpProxyServerBootstrap bootstrap) {
        if (options != null) return options;
        OverloadManager fromConfig = bootstrap.getOverloadManager();
        return fromConfig != null ? fromConfig.toBuilder() : OverloadManager.builder();
    }

    /** {@code source} with {@code limiter} replacing its concurrency limiters, or first if it has none. */
    private static HttpFiltersSource withLimiter(HttpFiltersSource source, ConcurrencyLimiter limiter) {
        List<HttpFiltersSource> sources = source instanceof HttpFiltersChain chain
                ? new ArrayList<>(chain.sources()) : new ArrayList<>(List.of(source));
        int at = -1;
        for (int i = sources.size() - 1; i >= 0; i--) {
            if (sources.get(i) instanceof ConcurrencyLimiter) {
                sources.remove(i);
                at = i;
            }
        }
        sources.add(Math.max(at, 0), limiter);
        return HttpFiltersChain.of(sources.toArray(HttpFiltersSource[]::new));
    }

    /**
     * {@code source} with its local rate limiters moved to the end, or replaced there by {@code
     * limiter} when it is not null; {@code shadow} puts the limiters moved in shadow mode.
     */
    private static HttpFiltersSource withRateLimiterLast(HttpFiltersSource source, LocalRateLimiter limiter,
            boolean shadow) {
        List<HttpFiltersSource> sources = source instanceof HttpFiltersChain chain
                ? new ArrayList<>(chain.sources()) : new ArrayList<>(List.of(source));
        List<HttpFiltersSource> limiters = new ArrayList<>();
        sources.removeIf(s -> s instanceof LocalRateLimiter && limiters.add(s));
        if (shadow && limiter == null && limiters.isEmpty()) {
            throw new IllegalArgumentException("--local-rate-limit-shadow needs --local-rate-limit or local_rate_limit");
        }
        if (limiter == null && limiters.isEmpty()) return source;
        if (limiter != null) {
            sources.add(limiter);
        } else {
            for (HttpFiltersSource s : limiters) {
                LocalRateLimiter l = (LocalRateLimiter) s;
                sources.add(shadow && !l.shadow() ? l.toBuilder().shadow(true).build() : l);
            }
        }
        return HttpFiltersChain.of(sources.toArray(HttpFiltersSource[]::new));
    }

    /**
     * {@code source} with its fault filter changed by the {@code --fault-*} flags, or with a new
     * one after its concurrency limiters and its {@link ExternalAuthorization} (first if it has
     * neither), where the properties file and {@link ExternalAuthorization#placeIn} put it too.
     */
    private static HttpFiltersSource withFaults(HttpFiltersSource source, String delay, String abort,
            boolean headerControl) {
        List<HttpFiltersSource> sources = source == null ? new ArrayList<>()
                : source instanceof HttpFiltersChain chain ? new ArrayList<>(chain.sources())
                : new ArrayList<>(List.of(source));
        int at = -1;
        for (int i = 0; i < sources.size() && at < 0; i++) {
            if (sources.get(i) instanceof FaultInjection) at = i;
        }
        FaultInjection.Builder faults = at >= 0 ? ((FaultInjection) sources.remove(at)).toBuilder()
                : FaultInjection.builder();
        if (delay != null) faults.delay(delay);
        if (abort != null) faults.abort(abort);
        if (headerControl) faults.headerControl(true);
        if (at < 0) {
            at = 0;
            for (int i = 0; i < sources.size(); i++) {
                if (sources.get(i) instanceof ConcurrencyLimiter || sources.get(i) instanceof ExternalAuthorization) {
                    at = i + 1;
                }
            }
        }
        sources.add(at, faults.build());
        return HttpFiltersChain.of(sources.toArray(HttpFiltersSource[]::new));
    }

    /** The last {@link ResponseCompressor} among {@code source}'s filters (the properties file's), or null. */
    private static ResponseCompressor compressorOf(HttpFiltersSource source) {
        List<HttpFiltersSource> sources = source instanceof HttpFiltersChain chain ? chain.sources() : List.of(source);
        for (int i = sources.size() - 1; i >= 0; i--) {
            if (sources.get(i) instanceof ResponseCompressor compressor) return compressor;
        }
        return null;
    }

    /**
     * {@code source} with its response compressor moved last, or with {@code replacement} last in
     * place of any it has; {@code source} itself when it has none and there is no replacement.
     */
    private static HttpFiltersSource withCompressorLast(HttpFiltersSource source, ResponseCompressor replacement) {
        List<HttpFiltersSource> sources = source instanceof HttpFiltersChain chain
                ? new ArrayList<>(chain.sources()) : new ArrayList<>(List.of(source));
        ResponseCompressor compressor = replacement;
        for (int i = sources.size() - 1; i >= 0; i--) {
            if (sources.get(i) instanceof ResponseCompressor existing) {
                sources.remove(i);
                if (compressor == null) compressor = existing;
            }
        }
        if (compressor == null) return source;
        sources.add(compressor);
        return HttpFiltersChain.of(sources.toArray(HttpFiltersSource[]::new));
    }

    private static String stripExtension(String name) {
        int dot = name.lastIndexOf('.');
        return dot > 0 ? name.substring(0, dot) : name;
    }
}
