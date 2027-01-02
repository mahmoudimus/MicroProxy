# Command-line flags

Every flag of `java -jar microproxy.jar`, with the [property](properties.md) that sets the same thing in a `--config`
file. `--help` prints the same list.

<div class="mp-explorer-source" markdown data-pick="flags" data-search="Search flags, such as timeout, cache or http2">

## General and listener

See [Quick start](../getting-started/quick-start.md), [configuration properties](properties.md), [TLS listener](../guides/forward-proxy.md#tls-listener), [TLS protocol versions](../guides/mitm.md#tls-protocol-versions), [LittleProxy compatibility](../migrating-from-littleproxy.md).

| Flag | Meaning | Property |
|---|---|---|
| `--config <file>` | one properties file (docs/reference/properties.md); flags override it |  |
| `--config-watch` | read the `--config` file again whenever it, its `proxy_auth_file`, or a file of its [groups](../guides/groups.md), has changed and stayed the same for a second ([Changing settings while the proxy runs](../guides/reloading.md)) |  |
| `--port <port>` | listen port (default 8080) | `port` |
| `--address <host:port>` | listen address | `address` |
| `--server` | listen on all interfaces, not just loopback; a forward proxy then needs a login ([Who can use the proxy](../security.md#exposure-who-can-use-the-proxy)) | `allow_local_only=false` |
| `--allow-open-proxy` | start without that login: anyone who can connect may use the proxy (logs a warning) | `allow_open_proxy` |
| `--name <name>` | server name for logs and threads | `name` |
| `--idle-timeout <seconds>` | idle connection timeout (default 70, 0 = none). With 0, an HTTP/1 client that sent more than 64 KB ahead and left keeps its server's connection until the server answers | `idle_connection_timeout` |
| `--connect-timeout <millis>` | outbound connect timeout, for all addresses of a name together (default 40000). A request [waits for an HTTP/2 or HTTP/3 stream](../guides/upstream-resilience.md#a-server-that-gives-no-stream) as long, at most | `connect_timeout` |
| `--no-happy-eyeballs` | connect only to the first address of a name, not to the [others](../guides/upstream-resilience.md#names-with-several-addresses) when it fails | `happy_eyeballs=false` |
| `--happy-eyeballs-delay <millis>` | how long an address has to connect before the name's next one is tried beside it (default 250, at least 10) | `happy_eyeballs_delay` |
| `--socket-upstream-receive-buffer <bytes>` | `SO_RCVBUF` of the connections to servers and chained proxies, set before they connect (default unset: the system's autotuning; see [bounding the kernel's share](../project/performance.md#bounding-the-kernels-share-of-a-slow-readers-memory)) | `socket_upstream_receive_buffer` |
| `--socket-upstream-send-buffer <bytes>` | `SO_SNDBUF` of those connections (default unset) | `socket_upstream_send_buffer` |
| `--socket-client-send-buffer <bytes>` | `SO_SNDBUF` of accepted client connections (default unset) | `socket_client_send_buffer` |
| `--socket-client-receive-buffer <bytes>` | `SO_RCVBUF` of accepted client connections, set on the listening socket before it binds (default unset) | `socket_client_receive_buffer` |
| `--request-head-timeout <millis>` | longest HTTP/1 request head (default 30000, 0 = none); expired heads receive 408 and the connection closes | `request_head_timeout` |
| `--max-requests-per-connection <n>` | requests a client connection may carry; after them HTTP/1 answers `Connection: close` and HTTP/2 and HTTP/3 send GOAWAY (default 0 = no limit; see [connection, stream and header limits](../guides/protocol-policies.md#connection-stream-and-header-limits)) | `max_requests_per_connection` |
| `--max-connection-duration <millis>` | longest a client connection lives before it closes gracefully, once its requests in progress are done or after `--drain-timeout` (default 0 = no limit; see [connection lifetime](../guides/protocol-policies.md#connection-lifetime)) | `max_connection_duration` |
| `--drain-timeout <millis>` | how long a client connection those two limits close keeps its requests in progress before they are reset with `DT` (default 5000, Envoy's); not `--drain-time`, which drains the whole proxy | `drain_timeout` |
| `--request-timeout <millis>` | longest a whole request, head and body, may take to arrive, from its first byte; `408` after, `request_overall_timeout` (default 0 = no limit, as in Envoy; see [request and stream timeouts](../guides/protocol-policies.md#request-and-stream-timeouts)) | `request_timeout` |
| `--stream-idle-timeout <millis>` | longest an HTTP/2 or HTTP/3 stream's client may send nothing while its request body is read (tunnels keep the idle connection timeout); `408` (`SI`) before the response, else a reset (default unset: the idle connection timeout; 0 = none; Envoy's is 300000) | `stream_idle_timeout` |
| `--max-stream-duration <millis>` | longest a whole exchange may take, from the request's first byte to the response's last; `408` (`DT`, `max_duration_timeout`) before the response starts, the stream reset or the HTTP/1 connection closed after; a `CONNECT` or an upgrade is under it until it is answered (default 0 = no limit, as in Envoy; see [max_stream_duration](../guides/protocol-policies.md#max_stream_duration)) | `max_stream_duration` |
| `--max-headers-count <n>` | header fields a request head may have, pseudo-header fields not counted; `431` over, and a server's response with more gets `502` (`UPE`) (default 100, Envoy's; 0 = no limit, the default with `--littleproxy-compat` for HTTP/1) ([Header limits](../guides/protocol-policies.md#header-limits)) | `max_headers_count` |
| `--max-request-headers-kb <KiB>` | largest request head in KiB, 1 to 8192, for every protocol; `431` over (default unset: each protocol's own limit; Envoy's is 60) ([Header limits](../guides/protocol-policies.md#header-limits)) | `max_request_headers_kb` |
| `--headers-with-underscores <action>` | request headers whose names contain an underscore, over HTTP/1, HTTP/2 and HTTP/3: `allow`, `drop` (removed before the trackers and filters see the request) or `reject` (`400`, flag `DPE`, details `unexpected_underscore`); default `drop` for a reverse proxy and a relay, else `allow`; see [Security](../security.md#header-names-with-underscores) | `headers_with_underscores_action` |
| `--fit-memory-limit` | keep connections and the buffers of their sockets within the memory limit of the container or service: as many connections as fit, idle ones too, with buffers of 256 KB each. Other limits and sizes that are set stand. Not for an agent. Off by default, with a warning where they may not fit (see [How much memory](../getting-started/docker.md#how-much-memory)) | `fit_memory_limit` |
| `--global-downstream-max-connections <n>` | most client connections at once, on all listeners together (default: from the heap and the file descriptors; `0` = no limit, on their memory neither, with a warning); more are closed as accepted, before any read, and counted in `downstream_cx_overflow` (see [Client connection limits](../security.md#client-connection-limits)) | `global_downstream_max_connections` |
| `--max-connections-per-client <n>` | most connections at once from one client address or IPv6 `/64` (default: [its share](../security.md#a-clients-share), a quarter of the limit above at most, without clients on this machine and `--trusted-proxies`; `0` = no limit); more are closed as accepted and counted in `downstream_cx_overflow_per_client` | `max_connections_per_client` |
| `--max-held-body-bytes <n>` | most bytes of bodies held whole for filters, scripts, body rules, retries and the cache, all together (default: a quarter of the heap; `0` = no limit; see [Bodies held whole](../security.md#bodies-held-whole)) | `max_held_body_bytes` |
| `--shared-client-addresses <list>` | addresses that many clients share, such as a NAT gateway's, as IPs or CIDRs separated by commas: no limit per client for them (see [Client connection limits](../security.md#client-connection-limits)) | `shared_client_addresses` |
| `--tls-handshake-timeout <millis>` | longest TLS handshake, over QUIC too (default 10000, 0 = none) | `tls_handshake_timeout` |
| `--tls-protocols <list>` | TLS versions allowed on every TLS connection (default TLSv1.3,TLSv1.2; "" = JDK defaults) | `tls_protocols` |
| `--tls-retry-without-sni` | retry TLS with a server once without SNI when it rejects the name (unrecognized_name alert), for every client protocol; default for HTTP/1 clients with --littleproxy-compat | `tls_retry_without_sni=true` |
| `--no-tls-retry-without-sni` | never retry without SNI, for every client protocol, even with --littleproxy-compat | `tls_retry_without_sni=false` |
| `--littleproxy-compat` | make LittleProxy's behaviour HTTP/1 clients' default where MicroProxy differs (the `littleproxy` [protocol policy](../guides/protocol-policies.md) preset) | `littleproxy_compatibility` |
| `--policy <field=value,...>` | [protocol policy](../guides/protocol-policies.md) fields for every client protocol: `preset` (`littleproxy`, `microproxy`), `resolve_before_proxy_to_server_request`, `filter_connect_answer`, `serve_plain_http_after_connect`, `proxy_protocol_destination` (`local_address`, `server_address`), `tls_retry_without_sni`, `request_head_timeout` (milliseconds; HTTP/1 only), `generated_responses` (`replaceable`, `in_place`, `skip`), `mitm_server_handshake` (`deferred`, `eager`), and the [limits](../guides/protocol-policies.md#connection-stream-and-header-limits) `max_requests_per_connection`, `max_connection_duration`, `drain_timeout`, `request_timeout`, `stream_idle_timeout`, `max_stream_duration` (milliseconds), `max_headers_count`, `max_request_headers_kb` and `headers_with_underscores_action` (`allow`, `drop_header`, `reject_request`); applied left to right | `policy.<field>` |
| `--http1-policy <field=value,...>` | the same for HTTP/1.x clients only, which also take `allow_chunked_length` | `policy.http1.<field>` |
| `--http2-policy <field=value,...>` | the same for HTTP/2 clients only | `policy.http2.<field>` |
| `--http3-policy <field=value,...>` | the same for HTTP/3 clients only | `policy.http3.<field>` |
| `--proxy-alias <alias>` | name used in Via headers, the proxy's pseudonym: a request whose Via already names it is refused with `508`; default `microproxy-` and random hex, per run | `proxy_alias` |
| `--protected-headers <list>` | also keep these comma-separated headers when a `Connection` token names them; `X-Forwarded-For`, `Via`, `Authorization` and many others are. `X-Acme-*` stands for all that start so, and `-X-Request-Id` takes one that load balancers write off the list ([Security](../security.md#connection-tokens-and-protected-headers)) | `protected_headers` |
| `--allow-trace` | forward `TRACE` requests, which are refused with `405` by default ([Security](../security.md#loops-trace-and-max-forwards)) | `allow_trace` |
| `--decompress-requests` | decompress request bodies sent with `gzip`, `deflate`, `br` or (with its module) `zstd` before the filters and the server get them ([Request decompression](../guides/request-decompression.md)) | `decompress_requests` |
| `--decompress-requests-max-bytes <n>` | the largest body when decompressed (default 67108864); a larger one gets `413` | `decompress_requests_max_bytes` |
| `--decompress-requests-max-ratio <n>` | how many times its compressed size a body may become, past its first 64 KiB (default 100; 0 for any); one beyond it gets `413` | `decompress_requests_max_ratio` |
| `--decompress-requests-ignore-no-transform` | decompress also when the request's `Cache-Control` says `no-transform` | `decompress_requests_ignore_no_transform` |
| `--listener-cert <file>` | serve TLS on the listener with this PEM certificate chain (HTTPS, HTTP/2, and the certificate `--http3` presents); read again when it changes. Repeatable, each with its `--listener-key`: the client's SNI [chooses](../guides/forward-proxy.md#several-certificates), else the first | `listener_cert` |
| `--listener-key <file>` | the PEM private key, not encrypted, of the `--listener-cert` at the same place | `listener_key` |
| `--listener-require-sni-match` | refuse clients that ask for a name no certificate has, or for none, instead of presenting the first certificate | `listener_require_sni_match` |
| `--listener-client-ca <file>` | require a [client certificate](../guides/forward-proxy.md#client-certificates) from one of these CAs (PEM or DER), over HTTP/3 too | `listener_client_ca` |
| `--listener-keystore <file>` | serve TLS on the listener with this PKCS#12 or JKS key store's first key entry (HTTPS, HTTP/2, and the certificate --http3 presents); read again when it changes; not with `--listener-cert` | `listener_keystore` |
| `--listener-keystore-password <pw>` | the key store's password (default empty) | `listener_keystore_password` |
| `--listener-keystore-password-file <file>` | the same, the file's first line as it is: spaces at its ends belong to the password |  |
| `--check-ready [<host:port>]` | alone: ask the `/ready` of a running proxy's [stats or admin listener](../observability/admin.md), print the answer, and exit with 0 if it is `200`, else with 1. For health checks without curl. It takes 4 seconds at most. Without an address it asks the one in the environment variable `MICROPROXY_READY`, else `127.0.0.1:9902`. An IPv6 address goes in brackets, `[::1]:9902` |  |
| `--help` | show this help |  |
| `-h` | the same as `--help` | |

## Modes

See [Transparent mode](../guides/transparent-mode.md), [Reverse proxy](../guides/reverse-proxy.md), [SOCKS](../guides/socks.md), [TLS origination](../guides/forward-proxy.md#tls-origination-https-uris-without-connect).

| Flag | Meaning | Property |
|---|---|---|
| `--mode <mode>` | regular, transparent, socks5, reverse:<scheme>://<host>[:<port>] (scheme http, https, h2c (HTTP/2 with prior knowledge) or tcp; default https), relay (a reverse-tunnel relay) or agent:<uri>[,<uri>...] (a reverse-tunnel agent dialing those relays; see [Reverse tunnels](#reverse-tunnels)) | `mode` |
| `--transparent` | do not add Via / strip hop-by-hop headers (but no `Connection` token may name a protected header), and route TLS that arrives without CONNECT by its SNI | `transparent` |
| `--transparent-tls-port <port>` | port SNI-routed TLS and QUIC go to (default 443) | `transparent_tls_port` |
| `--allow-requests-to-origin-server` | accept origin-form requests, routed by Host (for transparent HTTP) | `allow_requests_to_origin_server` |
| `--allow-chunked-length` | accept HTTP/1.1 requests with both Transfer-Encoding and Content-Length (the Content-Length is dropped and the connection closes after the response) | `allow_chunked_length` |
| `--half-closed-clients` | keep the request of an HTTP/1 client that ended its output while waiting for a slow answer, or for more of it (by default it counts as gone after a second or two, and its request ends). Over TLS 1.2 a client's reset goes unnoticed then too | `half_closed_clients` |
| `--reverse <spec>` | reverse proxy to one upstream: [scheme://]host[:port] | `mode=reverse:...` |
| `--reverse-cluster <cluster>` | reverse proxy to several upstreams: a named group of servers (repeatable), `<name>=<scheme>://<host>:<port>[*<weight>][,<host>:<port>[*<weight>]...] [balance:<policy>] [discovery:<discovery>] [dns_refresh_ms:<ms>] [dns_family:<family>] [health_check:<check>] [healthy_panic_threshold:<percent>] [minimum_ring_size:<n>] [maximum_ring_size:<n>] [maglev_table_size:<prime>]`, scheme http, https or h2c, policy round_robin (the default), least_request, random, ring_hash or maglev ([Balancing by hash](../guides/reverse-proxy.md#balancing-by-hash)), discovery static (the default) or strict_dns (every address of each name, looked up again every dns_refresh_ms, 5000 by default; dns_family v4_preferred, the default, auto, v4_only, v6_only or all), `connect_timeout_ms:<ms>` for the cluster's own connect timeout, and health_check `type=http,path=<path>[,<setting>=<value>...]`, `type=tcp[,...]` or, for an h2c or https cluster, `type=grpc[,service_name=<name>][,authority=<authority>][,...]`, which checks each member, below healthy_panic_threshold percent healthy (50 by default) setting health aside ([Active health checks](../guides/reverse-proxy.md#active-health-checks)); replaces the `--config` file's cluster of that name; see [Writing clusters and routes](../guides/reverse-proxy.md#writing-clusters-and-routes) | `reverse_cluster.<name>` |
| `--reverse-route <route>` | which requests go to which clusters (repeatable; the first that matches decides): conditions, ` -> `, clusters with their weights, as in `'host:api.example.com prefix:/v2 -> api*95, canary*5'`; conditions are `host:`, `path:`, `prefix:`, `regex:`, `scheme:`, `header:<name>[=<value>]`, or `any` alone; after the clusters, the route's own `retry_on:`, `num_retries:`, `per_try_timeout_ms:`, `retriable_status_codes:` and `max_stream_duration_ms:`, and `hash_policy:<policy>` tokens (`header=<name>`, `cookie=<name>[;ttl_ms=<ms>][;path=<path>]`, `source_ip`, `query_parameter=<name>`, each with `;terminal` last if terminal) for the clusters that balance by hash, the [rewrites and header changes](../guides/reverse-proxy.md#change-requests-on-their-way), and `jwt:<rule>` for the [tokens](../guides/jwt.md) it asks for; in place of clusters, a [redirect or a fixed response](../guides/reverse-proxy.md#answer-without-a-server); replaces all the routes of the `--config` file; see [Writing clusters and routes](../guides/reverse-proxy.md#writing-clusters-and-routes) | `reverse_route.<n>` |
| `--jwt-provider <provider>` | an issuer whose [JSON Web Tokens](../guides/jwt.md) routes ask for with `jwt:<name>` (repeatable): `<name>=issuer:<iss> audiences:<aud>[,...]`, `remote_jwks:<https url>` or `local_jwks:<file>`, and [options](../guides/jwt.md#options-of-a-provider); replaces the `--config` file's of its name | `jwt_provider.<name>` |
| `--jwt-bypass-cors-preflight` | let [CORS preflights](../guides/jwt.md#browsers) reach the servers without a token | `jwt_bypass_cors_preflight` |
| `--keep-host-header` | in reverse mode, keep the client's Host | `keep_host_header` |
| `--normalize-path`, `--no-normalize-path` | remove dot segments and needless escapes from request paths (`/a/../%62` is `/b`) before the health check, routing, filters and scripts see them ([Path normalization](../guides/reverse-proxy.md#path-normalization)); on by default for a reverse proxy and a relay | `normalize_path` |
| `--merge-slashes`, `--no-merge-slashes` | merge runs of slashes in request paths (`//a//b` is `/a/b`); on by default for a reverse proxy and a relay | `merge_slashes` |
| `--hook-failure-mode-allow` | pass on WebSocket, frame, TCP, UDP and QUIC traffic unjudged when the hook that is to judge it fails, and tunnel HTTPS unseen when the decision to open it fails. Unsafe: a client can make most hooks fail ([When a hook fails](../guides/filters.md#when-a-hook-fails)) | `hook_failure_mode_allow` |
| `--path-with-escaped-slashes <action>` | for paths with `%2F` or `%5C`: `keep` (the default of a forward proxy), `reject` (`400`; the default of a reverse proxy and a relay), `redirect` (`307` to the unescaped path) or `unescape` (and forward) | `path_with_escaped_slashes_action` |
| `--socks` | also serve SOCKS5 and SOCKS4(a) clients on the listener, told apart by their first byte | `socks` |
| `--no-originate-tls` | refuse https:// requests sent without CONNECT (absolute URIs over plain HTTP, :scheme https on h2c) instead of opening TLS to the server for them, which --originate-tls (the default) does | `originate_tls=false` |
| `--originate-tls` | fetch `https://` requests sent without CONNECT over TLS the proxy opens to the server (the default; overrides `originate_tls=false` from `--config`) | `originate_tls=true` |

## Reverse tunnels

A relay (`--mode relay`) serves users and takes tunnels from agents. An agent (`--mode agent:https://relay.example.com`)
runs next to a service and dials out to one or more relays. See
[Reverse tunnels](../guides/reverse-tunnels.md).

- A `--tunnel-*` flag needs the mode it belongs to, given here or in the `--config` file.
- A flag replaces the file's setting of the same name. A token flag replaces the file's token, however that is given.
- Giving another mode than the file's drops the file's tunnel settings.
- The file and the flags are checked together, so a shared file may leave `--tunnel-tokens` or `--tunnel-backend` to each
  machine.
- A relay needs `--tunnel-port`, `--tunnel-same-listener` or both.

```bash
# The relay: users on its TLS listener, agents on its tunnel port at /.well-known/microproxy-tunnel.
java -jar microproxy.jar --server --port 443 --listener-keystore relay.p12 \
    --mode relay --tunnel-port 8443 --tunnel-tokens tunnel-tokens --tunnel-default-backend notebooks
# The agent, next to the backend.
java -jar microproxy.jar --mode agent:https://relay.example.com:8443 --tunnel-backend notebooks \
    --tunnel-to http://localhost:8080 --tunnel-token-file notebooks.token
```

| Flag | Meaning | Property |
|---|---|---|
| `--tunnel-port <port>` | with --mode relay (required unless `--tunnel-same-listener`: a relay with neither does not start), the port agents connect on, with the listener's TLS (0 = any free port) | `tunnel_port` |
| `--tunnel-path <path>` | with --mode relay, the path agents upgrade at (default /.well-known/microproxy-tunnel); in normal form: no `.` or `..` segments, upper-case percent-encodings | `tunnel_path` |
| `--tunnel-tokens <file>` | with --mode relay (required unless `--tunnel-agent-ca`), the agents' tokens: `backend=token` entries, one per line or comma-separated, `#` comments; several tokens per backend for rotation, a token for one backend only | `tunnel_tokens` |
| `--tunnel-agent-ca <file>` | with --mode relay (needs `--tunnel-port`), PEM or DER CA certificates that verify agents' TLS client certificates (matched by SAN URI `urn:microproxy:backend:<name>`); alone requires a client certificate, combined with `--tunnel-tokens` accepts either; see [Client certificates](../guides/reverse-tunnels.md#client-certificates) | `tunnel_agent_ca` |
| `--tunnel-default-backend <name>` | with --mode relay, the backend of user requests that routing gives none (default: answer 502) | `tunnel_default_backend` |
| `--tunnel-routes <routes>` | with --mode relay, the routes that pick each user request's backend, tried in order and separated by commas or spaces (repeatable): `host-suffix:.relay.example.com` (`<backend>.relay.example.com`), `host:<host>=<backend>`, `path:<prefix>=<backend>`, `path-strip:<prefix>=<backend>` (the agent gets the path without the prefix), `header` (`MicroProxy-Backend`, which a filter or script may set; no cache with it), `header:<name>` or `flow` (the backend a filter or script asks for, `ctx.tunnel_backend`; no cache with it); see [Routing](../guides/reverse-tunnels.md#routing) | `tunnel_routes` |
| `--tunnel-backends <names>` | with --mode relay, known backend names, separated by commas or spaces (repeatable), so `host-suffix`, `header` or `flow` routes answer `503` rather than `404` for backends not in a token file (such as client-certificate agents) | `tunnel_backends` |
| `--tunnel-user-auth <file>` | with --mode relay, UTF-8 file of `user:password` lines (`#` comment lines and blank lines skipped; split on the first `:`) for per-backend origin-style HTTP Basic authentication (`401` with `WWW-Authenticate`); see [Per-backend user access](../guides/reverse-tunnels.md#per-backend-user-access) | `tunnel_user_auth` |
| `--tunnel-backend-access <rules>` | with --mode relay, per-backend user access rules (`<backend>=public`, `<backend>=authenticated`, or `<backend>=users:<u1>[,<u2>...]`), separated by `;` or spaces (repeatable); see [Per-backend user access](../guides/reverse-tunnels.md#per-backend-user-access) | `tunnel_backend_access` |
| `--tunnel-hash-policy <backend>=<policy>` | with --mode relay, balance the backend's requests over its agent instances by hash (repeatable, the policies in order): `header=<name>`, `cookie=<name>[;ttl_ms=<ms>][;path=<path>]`, `source_ip` or `query_parameter=<name>`, each with `;terminal` last if terminal; see [Affinity](../guides/reverse-tunnels.md#affinity) | `tunnel_hash_policy` |
| `--tunnel-max-tunnels [<backend>=]<n>` | with --mode relay, the tunnels a backend may have at once, for every backend or the one named (repeatable); more upgrades are refused `503`. Default: 1024 for a backend with hash policies, else no limit | `tunnel_max_tunnels` |
| `--tunnel-max-tunnels-per-agent <n>` | with --mode relay, the tunnels one agent identity (one credential) may have at once over all its backends; more upgrades are refused `503`. Default: no limit | `tunnel_max_tunnels_per_agent` |
| `--tunnel-inverting-proxy-port <port>` | with --mode relay, a port of its own for agents of google/inverting-proxy, with the tunnel port's TLS and tokens; 0 for any free port; see [Agents of google/inverting-proxy](../guides/reverse-tunnels.md#agents-of-googleinverting-proxy). Default: off | `tunnel_inverting_proxy_port` |
| `--tunnel-inverting-proxy-backends <names>` | with --tunnel-inverting-proxy-port, the backends those agents serve, and no other agent, separated by commas or spaces (repeatable) | `tunnel_inverting_proxy_backends` |
| `--tunnel-inverting-proxy-path <path>` | with --tunnel-inverting-proxy-port, the path of those agents' `-proxy` URL. Default: `/` | `tunnel_inverting_proxy_path` |
| `--tunnel-same-listener` | with --mode relay, agents may also upgrade on the TLS listener, at `--tunnel-path`; users get 404 there, over any protocol, and it is never routed to a backend; needs `--listener-keystore` (or `--tunnel-allow-plaintext`); see [Agents on the user listener](../guides/reverse-tunnels.md#agents-on-the-user-listener) | `tunnel_same_listener` |
| `--tunnel-backend <name>` | with --mode agent: (required), the backend the agent serves: 1 to 63 of a-z, 0-9 and `-`, starting with a letter or digit (no `_`, which a relay's token file allows: `MicroProxy-Backend` does not carry it) | `tunnel_backend` |
| `--tunnel-instance <id>` | with --mode agent:, a stable name for this agent instance, 1 to 64 token characters (letters, digits and ``!#$%&'*+-.^_`|~``), sent as `MicroProxy-Agent-Instance`: a relay that balances the backend by hash keeps its requests on the instance across reconnects; see [Affinity](../guides/reverse-tunnels.md#affinity) | `tunnel_instance` |
| `--tunnel-to <spec>` | with --mode agent:, where the agent sends the requests from its tunnels: [scheme://]host[:port], scheme http, https or h2c (HTTP/2 with prior knowledge, which needs HTTP/2 to servers on: no `--no-http2-upstream`) (default https; tcp is refused); without it, the upstream of a `--reverse` given after `--mode` | `tunnel_to` |
| `--tunnel-connections <n>` | with --mode agent:, how many tunnels the agent keeps open, spread over its relays (1 to 64, default 2) | `tunnel_connections` |
| `--tunnel-token <token>` | with --mode agent:, the bearer token the agent sends; prints a warning, since other users of the machine can read a command line (`ps`); prefer the next two | `tunnel_token` |
| `--tunnel-token-file <file>` | the same, read from the file's first line for each tunnel the agent opens, so the file can change without a restart | `tunnel_token_file` |
| `--tunnel-token-env <name>` | the same, read from this environment variable | `tunnel_token_env` |
| `--tunnel-client-cert <file>` | with --mode agent:, client certificate presented to relays: PEM chain (paired with `--tunnel-client-key`), combined PEM (cert and key in one file), or PKCS#12/JKS key store (with optional `--tunnel-client-key-password`); see [Client certificates](../guides/reverse-tunnels.md#client-certificates) | `tunnel_client_cert` |
| `--tunnel-client-key <file>` | with --mode agent:, PEM private key (unencrypted or encrypted PKCS#8, SEC1 EC, or PKCS#1 RSA) or DER PKCS#8 key for `--tunnel-client-cert` | `tunnel_client_key` |
| `--tunnel-client-key-password <pw>` | with --mode agent:, password for an encrypted PKCS#8 `--tunnel-client-key` or a PKCS#12/JKS `--tunnel-client-cert` | `tunnel_client_key_password` |
| `--tunnel-client-key-password-file <file>` | the same, the file's first line as it is: spaces at its ends belong to the password |  |
| `--tunnel-via <url|env|off>` | with --mode agent:, outbound HTTP/HTTPS proxy the agent dials relays through with `CONNECT` (`http(s)://[user:pw@]host[:port]`), `env` to read `HTTPS_PROXY`/`NO_PROXY`, or `off`/`direct` to clear a `--config` file's proxy; see [Agent](../guides/reverse-tunnels.md#agent) | `tunnel_via` |
| `--tunnel-no-proxy <list>` | with --mode agent:, relays dialed directly despite `--tunnel-via` (`NO_PROXY` syntax, e.g. `localhost,.corp,10.0.0.0/8`) | `tunnel_no_proxy` |
| `--tunnel-health-check <spec>` | with --mode agent:, probe the target with `GET <path>`: `<path>[,interval=<d>][,timeout=<d>][,unhealthy=<n>][,healthy=<n>]` (defaults: `interval=5s`, `timeout=2s`, `unhealthy=3`, `healthy=2`; units `ms`, `s`, `m`, `h`), or `off`; pauses tunnels while unhealthy; see [Several agents and draining](../guides/reverse-tunnels.md#several-agents-and-draining) | `tunnel_health_check` |
| `--tunnel-http2` | with --mode agent:, offer the relays HTTP/2 for the tunnels (an extended `CONNECT`, RFC 8441), for a way out that lets only HTTP/2 through; a relay that chooses HTTP/1.1 is asked with the upgrade as before. Needs `https://` relays; see [Over HTTP/2](../guides/reverse-tunnels.md#over-http2) | `tunnel_http2` |
| `--tunnel-forward-user` | with --mode agent:, pass `MicroProxy-User`, which the relay sets to the user it authenticated, on to the backend (default: the agent removes it); see [User identity](../guides/reverse-tunnels.md#user-identity) | `tunnel_forward_user` |
| `--tunnel-strip-authorization` | with --mode agent:, remove `Authorization` from each request before the agent's filters, so the user's credentials never reach the backend | `tunnel_strip_authorization` |
| `--tunnel-tcp-ports <ports>` | with --mode agent:, the TCP ports the relay may open on the agent's host (the `--tunnel-to` host) with `CONNECT`, separated by commas or spaces, each 1 to 65535; default none, so every `CONNECT` from the relay is answered 403. See [TCP](../guides/reverse-tunnels.md#tcp) | `tunnel_tcp_ports` |
| `--tunnel-allow-plaintext` | for tests only: let a relay take agents without TLS, and an agent dial `http://` relays, which sends the tokens in the clear | `tunnel_allow_plaintext` |

Only one of `--tunnel-token`, `--tunnel-token-file` and `--tunnel-token-env` may be given. A
token is an RFC 6750 bearer token (letters, digits and `-._~+/`, then any `=` padding), as the
relay's token file takes; errors name the file or variable and never quote the token. The admin
API's `/server_info` and `/config_dump` redact `--tunnel-token*` and `--tunnel-client-key-password`
values as `[redacted]` (whatever they start with), and strip user credentials from `--tunnel-via`
URLs.

## Upstreams and routing

See [Chained proxies](../guides/chained-proxies.md), [DNSSEC](../guides/dnssec.md), [Forward proxy](../guides/forward-proxy.md), [Concurrency limiting](../guides/concurrency-limiting.md), [Rate limiting](../guides/rate-limiting.md), [Fault injection](../guides/fault-injection.md), [External authorization](../guides/external-authorization.md).

| Flag | Meaning | Property |
|---|---|---|
| `--upstream-proxy <url>` | chain to http(s)://[user:pw@]host:port or socks5://...; h2://... (TLS, ALPN h2) or h2c://... (prior knowledge) speaks HTTP/2 to it, tunnels and requests as streams ([HTTP/2 to chained proxies](../guides/chained-proxies.md#http2-to-chained-proxies)). Several with commas, each with its scheme: the next is tried when one fails | `upstream_proxy` |
| `--upstream-https-proxy <url>` | different upstream for HTTPS / CONNECT, or several | `upstream_https_proxy` |
| `--chained-proxy-health-check <spec>` | [check that the chained proxies get through](../guides/chained-proxies.md#health-checks), and try those that do not last: `target=<host>:<port>[;<host>:<port>...][,interval_ms=<ms>][,timeout_ms=<ms>][,unhealthy_threshold=<n>][,healthy_threshold=<n>][,uneject=true\|false][,to_direct=true\|false]` (defaults: 10000, 5000, 3, 2, `true`, `false`) | `chained_proxy_health_check` |
| `--chained-proxy-health-check-for <urls>` | more proxies to check, those that a script chooses; several with commas | `chained_proxy_health_check_for` |
| `--no-proxy <list>` | hosts to reach directly (NO_PROXY syntax) | `no_proxy` |
| `--env-proxy` | take upstream proxies from http_proxy/https_proxy/no_proxy | `use_env_proxy` |
| `--chained-proxy-backoff` | <initial>[:<max>]  millis to wait between failed chained proxy attempts, doubling up to max (default 8 x initial; 0 = no waiting, the default), with full jitter | `chained_proxy_backoff_initial_ms`, `chained_proxy_backoff_max_ms` |
| `--chained-proxy-backoff-deterministic` | <initial>[:<max>]  the same, without jitter: exactly initial, 2 x initial, 4 x initial, ... up to max | `chained_proxy_backoff_initial_ms`, `chained_proxy_backoff_max_ms`, `chained_proxy_backoff_jitter=false` |
| `--allow-internal <cidr\|host>` | allow connections to a destination that is [denied by default](../security.md#which-servers-clients-can-reach-ssrf) (repeatable): an address or CIDR block (`10.0.0.0/8`, `fd00::/8`) or a host name (`api.internal`, `*.corp.example`; a name never opens instance metadata addresses, only a CIDR does) | `allow_internal` (comma-separated) |
| `--allow-all-destinations` | judge no destination by its address: the proxy may reach loopback, private networks and instance metadata, but never its own ports or what `--deny-destination` names (not recommended). What `CONNECT` may ask for stays limited (`--connect-port`, `--connect-ip-literals`) | `allow_all_destinations` |
| `--deny-destination <cidr\|host>` | never connect to the platform's own hosts (repeatable): an address or CIDR block (`198.51.100.0/24`), a host name (`auth.example.com`) or a suffix (`*.api.example.com` or `.api.example.com`, the domain and everything under it). Names are judged before they are resolved, addresses after; the list beats every allowance, `--allow-all-destinations` too. Only the proxy's own connection to a server it is configured with is exempt, never what a client, filter or script asks for ([security](../security.md#which-servers-clients-can-reach-ssrf)) | `deny_destination` (comma-separated) |
| `--connect-port <port\|range>` | allow `CONNECT` (and SOCKS `CONNECT`) to this port or range (`8443`, `8000-8100`) besides `443`, which is the only port by default (repeatable) | `connect_port` (comma-separated) |
| `--connect-any-port` | allow `CONNECT` to every port | `connect_any_port` |
| `--connect-udp-port <port\|range>` | allow CONNECT-UDP (MASQUE) to this port or range besides `443` (repeatable) | `connect_udp_port` (comma-separated) |
| `--connect-udp-any-port` | allow CONNECT-UDP to every port | `connect_udp_any_port` |
| `--connect-ip-literals` | allow `CONNECT` to an IP address (`203.0.113.7:443`), which is refused unless an `--allow-internal` block covers it | `connect_ip_literals` |
| `--dnssec` | resolve server names with DNSSEC validation | `dnssec` |
| `--dnssec-resolver <spec>` | DoH URL or comma-separated resolver IPs for --dnssec | `dnssec_resolver` |
| `--shared-pool` | share server connections between clients | `use_shared_server_connection_pool` |
| `--upstream-max-requests-per-connection <n>` | requests a connection to a server or chained proxy may carry before it is retired: it takes no new request and closes once its requests in progress are done (default 0 = no limit; see [upstream connection limits](../guides/forward-proxy.md#upstream-connection-limits)) | `upstream_max_requests_per_connection` |
| `--upstream-max-connection-duration <millis>` | longest a connection to a server or chained proxy lives before it is retired, as above (default 0 = no limit) | `upstream_max_connection_duration` |
| `--upstream-drain-timeout <millis>` | how long an HTTP/2 or HTTP/3 connection to a server retired for its age keeps its requests in progress before it closes with them; tunnels and WebSockets are not cut (default 5000; 0 = until they are done) | `upstream_drain_timeout` |
| `--circuit-breakers <spec>` | Envoy's [circuit breakers](../guides/upstream-resilience.md#circuit-breakers) per upstream (destination `host:port`, or chained proxy): `max_connections=N,max_pending_requests=N,max_requests=N,max_retries=N` (one left out takes Envoy's default: `1024`, `1024`, `1024`, `3`), `default` for Envoy's, or `unlimited` for none (the default: off); over one, `503` at once with `UO` | `circuit_breakers` |
| `--circuit-breakers-for <host:port>=<spec>` | the thresholds of one destination server (repeatable) | `circuit_breakers.<host>_<port>` |
| `--circuit-breakers-for-proxy <host:port>=<spec>` | the thresholds of one chained proxy, by its address (repeatable) | `circuit_breakers_proxy.<host>_<port>` |
| `--circuit-breakers-for-cluster <name>=<spec>` | the thresholds of one `--reverse-cluster` as a whole, across its endpoints, on top of each endpoint's (repeatable; see [A reverse proxy's clusters](../guides/upstream-resilience.md#a-reverse-proxys-clusters)) | `circuit_breakers_cluster.<name>` |
| `--retry-on <list>` | Envoy's [retry policy](../guides/upstream-resilience.md#retry-policy): retry requests to servers on `connect-failure`, `reset`, `refused-stream`, `5xx`, `gateway-error`, `retriable-status-codes`, `retriable-4xx` (idempotent methods and replayable bodies only; off by default) | `retry_on` |
| `--num-retries <n>` | retries per request after its first attempt (default `1`) | `num_retries` |
| `--per-try-timeout <millis>` | limit on each attempt's wait for the response head; the last one's is `504` with `UT` (default none) | `per_try_timeout` |
| `--retriable-status-codes <list>` | the statuses `retriable-status-codes` retries, such as `503,429` | `retriable_status_codes` |
| `--retry-backoff <base>[,<max>]` | milliseconds between retries, each a random time up to a ceiling doubling from `<base>` to `<max>` (default `25,250`; `<max>` defaults to 10 × `<base>`; `0` retries at once) | `retry_backoff` |
| `--retry-non-idempotent` | retry `POST`, `PATCH` and other non-idempotent methods too | `retry_non_idempotent` |
| `--outlier-detection <spec>` | Envoy's [outlier detection](../guides/upstream-resilience.md#outlier-detection): eject an upstream (chained proxy, or destination `host:port`) after consecutive failures, or by its group's success rate or failure percentage: `consecutive_5xx=N,consecutive_gateway_failure=N,enforcing_consecutive_5xx=N,enforcing_consecutive_gateway_failure=N,base_ejection_time=ms,max_ejection_time=ms,interval=ms,max_ejection_percent=N,always_eject_one_host=true,success_rate_minimum_hosts=N,success_rate_request_volume=N,success_rate_stdev_factor=N,enforcing_success_rate=N,failure_percentage_threshold=N,failure_percentage_minimum_hosts=N,failure_percentage_request_volume=N,enforcing_failure_percentage=N` (one left out takes Envoy's default: `5`, `5`, `100`, `0`, `30000`, `300000`, `10000`, `10`, `false`, `5`, `100`, `1900`, `100`, `85`, `5`, `50`, `0`), `default` for Envoy's, or `off` (the default); an ejected chained proxy is passed over, a request whose every route is ejected gets `503` with `UH` | `outlier_detection` |
| `--retry-max-replay-bytes <n>` | the largest request body read ahead so the request can be sent again (default `65536`); larger ones are streamed and not retried | `retry_max_replay_bytes` |
| `--retry-budget <percent>[,<min>]` | Envoy's [retry budget](../guides/upstream-resilience.md#retry-budget): the retries in progress to an upstream may be at most `<percent>` of its requests in progress, and always `<min>` (`<min>` defaults to `3`; `default` is Envoy's `20,3`; `off` for none, the default); a retry over it is not sent (`UO`, `upstream_rq_retry_overflow`) | `retry_budget` |
| `--accept-proxy-protocol` | require a PROXY protocol header on inbound connections; needs `--proxy-protocol-trusted-sources` | `allow_proxy_protocol` |
| `--proxy-protocol-mode <mode>` | `off`, `required` or `optional` (a header is read if one comes); needs `--proxy-protocol-trusted-sources` | `allow_proxy_protocol` |
| `--proxy-protocol-trusted-sources <list>` | IP addresses or CIDR ranges of the load balancers, whose PROXY headers count. Insecure: `any`, with which whoever can connect can claim any address; logs a warning | `proxy_protocol_trusted_sources` |
| `--send-proxy-protocol` | send a PROXY protocol v1 header upstream | `send_proxy_protocol` |
| `--trusted-proxies <list>` | IP addresses or CIDR ranges of the hops in front of the proxy whose `X-Forwarded-For` (or `Forwarded`, per `--trusted-proxy-header`) names the client: from such a peer the client is the right-most address that is not itself trusted, never a value from another peer. That address is what logs, stats, limiters, filters and credential source blocks see ([Who the client is](../security.md#who-the-client-is)). Default: none | `trusted_proxies` |
| `--trusted-proxy-header <header>` | the one header the trusted hops write to name the client: `x-forwarded-for` (default) or `forwarded`; the other is never read; a reverse proxy and a relay write the same one to their servers ([Who the client is](../security.md#who-the-client-is)) | `trusted_proxy_header` |
| `--forwarded-headers <action>` | what a reverse proxy and a relay tell the servers of the client: `set` (default) replaces what the client says of itself in `X-Forwarded-*`, `Forwarded` and `X-Real-IP` with its address and scheme, `none` sends no such header. Insecure: `keep`, which passes on the client's word; logs a warning ([What your servers are told](../security.md#what-your-servers-are-told)) | `forwarded_headers` |
| `--forwarded-host` | also tell them the `Host` the client asked for, whatever it is, in `X-Forwarded-Host`; one that a route is for is always sent | `forwarded_host` |
| `--proxy-auth-file <file>` | clients authenticate with `Proxy-Authorization: Basic`: UTF-8 file of `user:password` lines (`#` comments, blank lines skipped), each optionally followed by `source=<cidr,...>`, `upstream=<host,*.suffix,cidr,...>` and `ports=<port,range,...>` that bind the credential ([Credential binding](../security.md#credential-binding)) | `proxy_auth_file` |
| `--reload-max-login-checks <n>` | how many logins a reload with another authenticator checks at a time, 1 to 1000 (default 64) ([Changing the check](../guides/reloading.md#many-logins-or-a-slow-login-service)) | `reload_max_login_checks` |
| `--reload-login-timeout <millis>` | how long a reload waits for those checks in all; what is open of a login not confirmed by then ends (default 10000) | `reload_login_timeout` |
| `--throttle <read> <write>` | global server bandwidth limits in bytes/s | `throttle_read_bytes_per_second`, `throttle_write_bytes_per_second` |
| `--max-concurrent-per-client <n>` | exchanges each client IP may run at once; more get 429 (CONNECT tunnels count while open) | `max_concurrent_per_client` |
| `--local-rate-limit <spec>` | a token bucket per key: `<tokens>/<interval>` (`100/1s`, `5/500ms`, `6000/m`), then optionally `,key=` `client` (the default), `host`, `user`, `header:<name>` or `jwt:<provider>.<claim>`, `,burst=<n>` and `,headers` (`x-ratelimit-*` headers); requests over it get 429 with the `RL` flag; runs after scripts, which may set the key header ([Rate limiting](../guides/rate-limiting.md)) | `local_rate_limit` |
| `--local-rate-limit-shadow` | count the requests over `--local-rate-limit` (or `local_rate_limit` from `--config`) but refuse none | `local_rate_limit_shadow` |
| `--fault-delay <percent>:<millis>` | delay that percentage of requests by that many milliseconds before forwarding them, with the `DI` flag (see [Fault injection](../guides/fault-injection.md)) | `fault_delay` |
| `--fault-abort <percent>:<status>` | answer that percentage of requests with that status (200 to 599) instead of forwarding them, with the `FI` flag (never a `CONNECT` with a 2xx) | `fault_abort` |
| `--fault-header-control` | let the `x-envoy-fault-*` request headers add faults to a request, never remove the configured ones (off by default: any client could then delay or fail its requests) | `fault_header_control` |
| `--compress-responses [min-length]` | compress text responses the server sent uncompressed with br, gzip, deflate or (with its module) zstd (the best the client accepts), as they stream; only bodies of at least min-length bytes (default 30). See [Response compression](../guides/compression.md) | `compress_responses`, `compress_responses_min_length` |
| `--compress-responses-codings <list>` | with `--compress-responses` (or `compress_responses=true` in the properties file, whose minimum length stays), the codings to use, comma-separated, in order of preference for clients that have none: some of `br`, `gzip`, `deflate` and `zstd`, which needs the `zstd-encoder` jar (default `br,gzip,deflate`, then `zstd` if it is there) | `compress_responses_codings` |
| `--ext-authz <url>` | ask an authorization service about each request, over HTTP or (`grpc://host:port`, `grpcs://host:port`) Envoy's gRPC protocol: a 200 or `OK` lets it through, any other answer is the client's ([External authorization](../guides/external-authorization.md)) | `ext_authz` |
| `--ext-authz-timeout <millis>` | longest wait for the service's answer before a 403 (default 200) | `ext_authz_timeout` |
| `--ext-authz-failure-mode-allow` | let requests through when the service times out or fails | `ext_authz_failure_mode_allow` |
| `--ext-authz-allowed-headers <names>` | client request headers sent to the service, comma-separated (default none) | `ext_authz_allowed_headers` |
| `--ext-authz-allowed-upstream-headers <names>` | headers of a 200 answer set on the request, comma-separated (default none) | `ext_authz_allowed_upstream_headers` |
| `--ext-authz-cache-key-headers <names>` | cache answers by server and these request headers, **not by method or path** (needs `--ext-authz-cache-ttl`) | `ext_authz_cache_key_headers` |
| `--ext-authz-cache-ttl <millis>` | how long a cached answer is used (default 0 = no cache) | `ext_authz_cache_ttl` |
| `--ext-authz-cache-max-entries <n>` | answers cached at most (default 10000) | `ext_authz_cache_max_entries` |
| `--strip-tracing-headers` | remove traceparent, tracestate, baggage, B3 and other tracing headers from requests sent upstream | `strip_tracing_headers` |
| `--strip-request-headers <list>` | also remove these comma-separated request headers | `strip_request_headers` |

## Interception

See [Open HTTPS](../guides/mitm.md), [TCP hosts](../guides/tcp-hooks.md#tcp-hosts), [Alt-Svc](../guides/http3.md#alt-svc-which-clients-may-move-to-http3).

| Flag | Meaning | Property |
|---|---|---|
| `--mitm` | intercept HTTPS with a generated CA |  |
| `--mitm-ca <file.p12>` | CA key store for --mitm (created if missing; default ./microproxy-ca.p12) |  |
| `--mitm-ca-password <pw>` | key store password (default "microproxy") |  |
| `--mitm-ca-password-file <file>` | the same, the file's first line as it is: spaces at its ends belong to the password |  |
| `--mitm-trust-all` | do not validate upstream server certificates |  |
| `--ignore-hosts <regex>` | tunnel TLS to matching host:port names (CONNECT target or SNI) untouched; repeatable | `ignore_hosts` |
| `--allow-hosts <regex>` | intercept only TLS to matching host:port names; repeatable | `allow_hosts` |
| `--tcp-hosts <regex>` | relay matching hosts (target host or SNI) as raw TCP even when they look like HTTP; TLS is still intercepted; repeatable | `tcp_hosts` |
| `--no-alt-svc-h3` | remove h3 (HTTP/3, QUIC) alternatives from Alt-Svc response headers, so clients stay on TCP through the proxy (default with --mitm or --transparent) | `strip_alt_svc_h3=true` |
| `--keep-alt-svc-h3` | pass Alt-Svc h3 alternatives on even with --mitm or --transparent | `strip_alt_svc_h3=false` |

## HTTP/2

See [HTTP/2](../guides/http2.md).

| Flag | Meaning | Property |
|---|---|---|
| `--http2` | serve HTTP/2 to clients that offer it (ALPN h2) on intercepted TLS and the proxy TLS listener (the default); needs the http2-codec jar: without it the default falls back to HTTP/1.1, the flag fails to start the proxy; overrides `http2=false` from `--config` | `http2=true` |
| `--no-http2` | serve clients HTTP/1.1 only | `http2=false` |
| `--http2-upstream` | speak HTTP/2 to servers that offer it over TLS (ALPN h2), one shared connection per server (the default); needs the http2-codec jar, as --http2 does | `http2_upstream=true` |
| `--no-http2-upstream` | speak HTTP/1.1 only to servers | `http2_upstream=false` |
| `--http2-cleartext` | serve HTTP/2 with prior knowledge (h2c) on the plain listener (off by default); needs the http2-codec jar | `http2_cleartext` |
| `--http2-cleartext-only` | serve only h2c on the plain listener: a connection without the HTTP/2 preface gets GOAWAY PROTOCOL_ERROR instead of HTTP/1.x (implies --http2-cleartext; [h2c-only listener](../guides/http2.md#h2c-only-listener)) | `http2_cleartext_only` |
| `--http2-max-streams <n>` | concurrent HTTP/2 streams per client connection (default 100) | `http2_max_concurrent_streams` |
| `--http2-coalesce` | with HTTP/2 to servers, let an HTTP/2 connection to a server carry requests for other names its certificate covers that resolve to its address, or that it names in an ORIGIN frame (RFC 9113 9.1.1, RFC 8336) | `http2_coalesce` |

## HTTP/3, QUIC and CONNECT-UDP

See [HTTP/3 and QUIC](../guides/http3.md), [Transparent QUIC](../guides/transparent-mode.md#transparent-quic), [CONNECT-UDP (MASQUE)](../guides/masque.md), [QUIC stream hooks](../guides/quic-hooks.md).

| Flag | Meaning | Property |
|---|---|---|
| `--http3` | also serve HTTP/3 (QUIC) on the UDP port with the listener's number: in reverse mode, advertised with Alt-Svc on TCP responses; in forward mode next to the TLS listener (--listener-keystore), with CONNECT, WebSockets and CONNECT-UDP (MASQUE); needs the quic and http3-codec jars, and a certificate (--listener-keystore, or --mitm's CA in reverse mode) | `http3` |
| `--http3-upstream` | speak HTTP/3 to servers that advertise it (Alt-Svc h3), one shared QUIC connection per server, falling back to TCP; needs the quic and http3-codec jars | `http3_upstream` |
| `--http3-upstream-hosts <regex>` | reach matching host:port names over HTTP/3 without waiting for Alt-Svc (with --http3-upstream); repeatable | `http3_upstream_hosts` |
| `--http3-max-streams <n>` | concurrent HTTP/3 requests per client connection (default 100) | `http3_max_concurrent_streams` |
| `--no-http3-alt-svc` | with --http3, do not advertise it with Alt-Svc | `http3_alt_svc=false` |
| `--http3-retry` | validate QUIC clients' addresses with a Retry first (--http3 and --transparent-quic-port) | `http3_retry` |
| `--http3-0rtt` | accept 0-RTT early data from resuming HTTP/3 clients (--http3, --transparent-quic-port and --masque-intercept-quic): replayable, so unsafe methods get 425 and the rest go on with Early-Data: 1 | `http3_0rtt` |
| `--quic-without-proxy-protocol` | with `--accept-proxy-protocol`, serve `--http3` and `--transparent-quic-port` clients all the same: QUIC has [no PROXY header](../guides/http3.md#serving-http3-in-reverse-mode), so whoever reaches the UDP port goes round the load balancer; refused at start without this | `quic_without_proxy_protocol` |
| `--no-http3-upstream-0rtt` | never send requests to HTTP/3 servers as 0-RTT data (by default GET, HEAD and OPTIONS without a body may go) | `http3_upstream_0rtt=false` |
| `--quic-congestion <name>` | congestion control of the proxy's QUIC connections: cubic (default), newreno or bbr (experimental) | `quic_congestion` |
| `--transparent-quic-port <port>` | with --transparent, also take QUIC (UDP) redirected to this UDP port: route it by the SNI of its ClientHello, intercept HTTP/3 (with --mitm) or relay it untouched; needs the quic and http3-codec jars | `transparent_quic_port` |
| `--transparent-quic-relay-idle-timeout <seconds>` | close a relayed QUIC flow after this long without a datagram (default 60) | `transparent_quic_relay_idle_timeout` |
| `--masque` | serve CONNECT-UDP (MASQUE) on the TCP listener, also without --http3: over HTTP/2 (h2, --http2-cleartext) and as HTTP/1.1 Upgrade: connect-udp, in DATAGRAM capsules; a forward proxy with --http3 serves it there anyway; needs the quic and http3-codec jars | `masque` |
| `--masque-udp-template <t>` | the URI template of CONNECT-UDP requests (default /.well-known/masque/udp/{target_host}/{target_port}/) | `masque_udp_template` |
| `--masque-udp-idle-timeout <seconds>` | close a CONNECT-UDP flow after this long without a datagram either way (default 60) | `masque_udp_idle_timeout` |
| `--masque-max-udp-flows <n>` | CONNECT-UDP flows at once (default 4096) | `masque_max_udp_flows` |
| `--masque-max-udp-flows-per-connection <n>` | CONNECT-UDP flows of one client connection (default 64) | `masque_max_udp_flows_per_connection` |
| `--masque-release-wait <millis>` | how long a CONNECT-UDP request that finds --masque-max-udp-flows reached waits for flows already ending to give their places back (default 250, 0 = none) | `masque_release_wait` |
| `--masque-intercept-quic` | decide on QUIC inside CONNECT-UDP flows as on transparent QUIC: intercept HTTP/3 (and other QUIC with the QUIC hooks) unless the host rules or hooks decline, else relay | `masque_intercept_quic` |
| `--masque-quic-ports <list>` | the target ports whose flows --masque-intercept-quic inspects: comma-separated, or "any" (default 443) | `masque_quic_ports` |
| `--quic-hosts <regex>` | relay matching hosts' intercepted QUIC (server host or SNI) stream by stream through the QUIC hooks, even HTTP/3, and intercept their other QUIC; repeatable | `quic_hosts` |
| `--quic-framing <rules>` | cut intercepted QUIC streams into messages for the message hooks, by ALPN or host: key=framer pairs, such as doq=u16,myproto=varint,*=none; framers u16, u32, varint, lf, crlf, none, script (default doq=u16) | `quic_framing` |
| `--quic-max-message-size <n>` | the largest QUIC message framed, in bytes (default 1048576); a larger one resets its stream | `quic_max_message_size` |
| `--quic-message-error-code <n>` | the error code of that reset (default 2) | `quic_message_error_code` |

## Logs, metrics and admin

See [Access logs](../observability/access-logs.md), [Request/response logging](../observability/request-logging.md), [Metrics](../observability/metrics.md), [qlog](../observability/qlog.md), [Admin, readiness and draining](../observability/admin.md).

| Flag | Meaning | Property |
|---|---|---|
| `--activity-log-format <fmt>` | access log to the System.Logger: CLF, ELF, JSON, JSON_EXTENDED, SQUID, W3C, LTSV, CSV, HAPROXY, ENVOY | `activity_log_format` |
| `--access-log <path|->` | write an access log line per exchange or flow to a file, or - for standard output (Envoy's default format unless --access-log-format or -json says) | `access_log` |
| `--log-query-values` | show the values in URLs' queries in the access log, `--log-http` and OpenTelemetry; without it only the names are there ([Queries](access-log-format.md#queries)); logs a warning | `log_query_values` |
| `--access-log-format <fmt>` | a preset name, or an Envoy format string such as '%START_TIME% %REQ(:METHOD)% %RESPONSE_CODE% %RESPONSE_FLAGS%' | `access_log_format` |
| `--access-log-json <dict>` | a JSON object of keys and Envoy format strings, one JSON line per exchange | `access_log_json` |
| `--access-log-filter <expr>` | log only what passes, e.g. 'status>=500 \|\| response_flag' (repeatable: all must pass) | `access_log_filter` |
| `--log-http <level>` | log whole requests and responses: basic, headers or body (to the System.Logger org.microproxy.http) | `log_http` |
| `--log-http-json` | write --log-http as JSON lines (headers if no level) | `log_http_format=json` |
| `--log-http-view <name>` | render logged bodies through content views: auto (the best view per body), or grpc, protobuf, json, msgpack, ... (body if no level) | `log_http_view` |
| `--proto-descriptors <file>` | a protobuf FileDescriptorSet (protoc --descriptor_set_out) for field names in the protobuf and gRPC views (implies --log-http-view auto) | `proto_descriptors` |
| `--metrics` | keep Envoy-style stats (http.*, cluster.*, listener.*, server.*; docs/reference/stats.md) for Prometheus, statsd, scripts | `metrics` |
| `--statsd <host:port>` | push the stats to statsd over UDP every 5 seconds (implies --metrics) |  |
| `--dogstatsd <host:port>` | the same, with DogStatsD tags |  |
| `--stats-prefix <prefix>` | prefix of exported stat names (default envoy: envoy_http_downstream_rq_total, envoy.http....) | `stats_prefix` |
| `--stats-max-clusters <n>` | clusters with stats of their own (default 100); more share cluster "other" unless --stats-cluster-lru |  |
| `--stats-cluster-lru` | evict the least recently used cluster's stats instead |  |
| `--stats-per-host` | a cluster per server of direct connections (host_port), not one "direct" cluster, bounded by --stats-max-clusters |  |
| `--qlog-dir <dir>` | write a qlog file (JSON-SEQ, .sqlog) per QUIC connection, to clients and to servers, into <dir> (for debugging) | `qlog_dir` |
| `--qlog-max-files <n>` | qlog files the directory keeps, the oldest deleted past it (default 1000) | `qlog_max_files` |
| `--admin-port <port>` | serve Envoy's admin API (/stats, /stats/prometheus, /ready, /server_info, /config_dump, /drain_listeners, ...; see docs/reference/admin-api.md) on this port of 127.0.0.1 (implies --metrics) | `admin_port` |
| `--admin-address <host:port>` | the same on another address, such as 0.0.0.0:9901; an address that is not loopback needs --admin-token (or --admin-token-file), else the proxy refuses to start | `admin_address` |
| `--admin-insecure` | allow that address without a token (logs a warning) | `admin_insecure` |
| `--admin-token <token>` | require this bearer token (or basic password) on every admin path but /ready | `admin_token` |
| `--admin-token-file <file>` | the same, read from the file's first line |  |
| `--stats-port <port>` | serve only /stats, /stats/prometheus, /ready and /live (read-only, no token) on this port of 127.0.0.1, for Prometheus and probes (implies --metrics) | `stats_port` |
| `--stats-address <host:port>` | the same on this address; if it is not loopback, whoever can reach it can read them, and the proxy logs a warning | `stats_address` |
| `--stats-paths <paths>` | more paths for them: /metrics=/stats/prometheus,/health/liveness=/live | `stats_paths` |
| `--drain-time <seconds>` | how long a drain lasts, and how long stopping (SIGTERM) lets exchanges in progress finish (default 10) | `drain_time` |
| `--drain-strategy <strategy>` | gradual (default: more and more new requests are told to go elsewhere) or immediate (all at once) | `drain_strategy` |
| `--health-check-path <path>` | answer health checks on the proxy's listener: 200, or 503 when failed (admin /healthcheck/fail) or draining | `health_check_path` |
| `--health-check-pass-through` | forward a healthy health check to the server instead | `health_check_pass_through` |
| `--overload-heap-max <size>` | [overload manager](../guides/overload-manager.md): monitor the heap against this maximum, bytes (1073741824, 1024m, 1g) or a percentage of the JVM's maximum (90%) | `overload.heap_max` |
| `--overload-connections` | overload manager: monitor the client connections against --global-downstream-max-connections, which it needs | `overload.connections=true` |
| `--overload-max-active-requests <n>` | overload manager: monitor the requests in progress against n | `overload.max_active_requests` |
| `--overload-action <action>=<threshold>[:<saturation>][@<monitor>]` | an overload action (reduce_timeouts, disable_http_keepalive, stop_accepting_requests, stop_accepting_connections, reject_incoming_connections) and its threshold trigger, or scaled trigger with a saturation threshold, on every monitor or on heap, connections or active_requests; repeatable, and replaces a `--config` file's trigger on the same action and monitor | `overload.action.<action>` |
| `--overload-refresh-interval <millis>` | how often the overload manager measures the pressures (default 1000) | `overload.refresh_interval` |
| `--overload-fail-readiness` | /ready answers 503 OVERLOADED while stop_accepting_requests is saturated; needs a trigger for stop_accepting_requests | `overload.fail_readiness=true` |
| `--overload-timer-minimum <timer>=<millis\|percent%>` | how short reduce_timeouts makes a timer (`idle_connection`, `request_head`, `stream_idle`) at full scale: milliseconds, or a percentage of the configured timeout (default 2000; Envoy has none); repeatable, and replaces a `--config` file's minimum for that timer | `overload.timer_minimum.<timer>` |

## Cache and recording

See [HTTP cache](../guides/caching.md), [WARC recording](../guides/warc.md), [HAR files](../guides/addons.md#har-files).

| Flag | Meaning | Property |
|---|---|---|
| `--cache-dir <dir>` | cache responses on disk (RFC 9111); survives restarts | `cache_dir` |
| `--cache-size <MB>` | disk cache limit (default 1024) | `cache_max_mb` |
| `--cache-memory <MB>` | cache responses in memory instead | `cache_memory_mb` |
| `--offline` | answer only from the cache (needs --cache-dir or --cache-memory) | `offline` |
| `--cache-harmless-headers <names>` | request headers that do not keep a request from the cache though they begin with `X-` (comma-separated); see [behind a load balancer](../guides/caching.md#behind-a-load-balancer) before you use it | `cache_harmless_headers` |
| `--cache-single-user` | the cache is one person's: it also keeps pages that belong to a login or a cookie, and [every client gets them](../guides/caching.md#one-persons-cache). Refused where the proxy may have more users | `cache_single_user` |
| `--warc-dir <dir>` | record traffic with servers as WARC files |  |
| `--save-har <file>` | record exchanges as a HAR file, written on exit (.zhar: zlib-compressed) |  |
| `--save-har-filter <filter>` | record only the exchanges a filter expression matches |  |
| `--save-har-stream` | write HAR entries as they complete, not on exit |  |
| `--save-har-max-body <bytes>` | bytes kept of each body (default 1048576; 0 = none) |  |

## Addons and replay

See [Addons, HAR and replay](../guides/addons.md).

| Flag | Meaning | Property |
|---|---|---|
| `--map-local <spec>` | answer from local files: [\|filter]\|url-regex\|file-or-dir |  |
| `--map-remote <spec>` | send requests elsewhere: [\|filter]\|url-regex\|replacement |  |
| `--modify-body <spec>` | replace in bodies: [\|filter]\|regex\|[@]replacement |  |
| `--modify-headers <spec>` | set headers: [\|filter]\|name\|[@]value (empty removes) |  |
| `--block-list <spec>` | answer \|filter\|status (444: close without a response) |  |
| `--anticache` | remove If-None-Match and If-Modified-Since from requests |  |
| `--stickycookie <filter>` | add the cookies servers set to the later requests of the same user that the filter matches; beyond loopback it needs a login (`--proxy-auth-file`) ([addons](../guides/addons.md)) |  |
| `--stickycookie-shared` | insecure: one cookie jar for all clients, each of which then acts with the logins of every other; logs a warning |  |
| `--server-replay <path>` | answer from responses recorded in HAR or WARC files (a file or a directory of them) |  |
| `--server-replay-reuse` | let each recording answer any number of times |  |
| `--server-replay-nopop` | the same as `--server-replay-reuse` (mitmproxy's older name) | |
| `--server-replay-extra <x>` | unmatched requests: forward (default), kill or a status |  |
| `--server-replay-kill-extra` | the same as --server-replay-extra kill |  |
| `--server-replay-no-refresh` | keep the recorded Date, Expires, Last-Modified and cookie expiry instead of shifting them to now |  |
| `--server-replay-ignore-content` | match without comparing request bodies |  |
| `--server-replay-ignore-host` | match without comparing hosts |  |
| `--server-replay-ignore-port` | match without comparing ports |  |
| `--server-replay-ignore-params <list>` | query parameters left out of the match |  |
| `--server-replay-ignore-payload-params <list>` | form fields left out of the match |  |
| `--server-replay-use-headers <list>` | request headers that must match too |  |
| `--client-replay <path>` | send the requests recorded in HAR or WARC files through the proxy once it runs, then exit |  |
| `--client-replay-concurrency <n>` | requests replayed at once (default 1) |  |
| `--keepserving` | keep running after --client-replay |  |
| `--mirror <url>[,<percent>]` | copy a share of requests (default 100%) to a second server, `http://host:port`; its replies are discarded and its `Host` gets `-shadow` (see [Request mirroring](../guides/mirroring.md)) | `mirror` |

## Scripting (microproxy-starlark)

See [Scripting with Starlark](../guides/scripting.md), [Budgets and measurements](starlark-api.md#script-budgets).

| Flag | Meaning | Property |
|---|---|---|
| `--script <file.star>` | drive the proxy with a Starlark script (docs/guides/scripting.md) |  |
| `--script-no-reload` | do not re-read the script when it changes |  |
| `--script-allow-ambiguous-paths` | give filter_config a path a server may read as another (%2F, //, ;) instead of answering 400 |  |
| `--script-var <NAME=VALUE>` | a string constant for the script (repeatable) |  |
| `--script-var-file <file>` | string constants for the script, from a properties file |  |
| `--script-name <name>` | the name the script's hooks.starlark stats are tagged with |  |
| `--script-max-steps <n>` | interpreter steps a hook call may run (default 10000000) |  |
| `--script-max-time <time>` | wall-clock budget of a hook call: 250ms, 5s, 1m (default 5s; 0 = none) |  |
| `--script-max-alloc <bytes>` | bytes of values a hook call may create, an estimate: 512k, 64m, 1g (default 256m; 0 = no limit) |  |

## OpenTelemetry (microproxy-otel)

See [OpenTelemetry](../observability/opentelemetry.md).

| Flag | Meaning | Property |
|---|---|---|
| `--otel` | trace with OpenTelemetry and export traces, metrics and access logs over OTLP/HTTP; OTEL_* variables configure it, and OTEL_EXPORTER_OTLP_ENDPOINT alone turns it on (docs/observability/opentelemetry.md) |  |
| `--otel-endpoint <url>` | the collector's OTLP/HTTP base URL (http://localhost:4318) |  |
| `--otel-protocol <p>` | http/protobuf (default) or http/json |  |
| `--otel-header <name=value>` | a header on every export, e.g. for authentication (repeatable) |  |
| `--otel-compression <c>` | gzip or none |  |
| `--otel-service-name <name>` | service.name (microproxy) |  |
| `--otel-resource <k=v,...>` | more resource attributes |  |
| `--otel-signals <list>` | what to export: traces,metrics,logs (default all of them) |  |
| `--otel-sampler <name[:arg]>` | parentbased_always_on (default), always_on, always_off, traceidratio:<r>, parentbased_traceidratio:<r>, ... |  |
| `--otel-propagators <list>` | tracecontext (default), b3, b3multi, jaeger, baggage, none |  |
| `--otel-force-trace-header <h>` | sample every request that has this header |  |
| `--otel-request-id <mode>` | keep (default: add X-Request-Id when missing), replace, off |  |
| `--otel-when-stripped <mode>` | with --strip-tracing-headers, send the proxy's own context (own, the default) or none |  |
| `--otel-ignore-incoming` | start a new trace per request, ignoring the clients' context |  |
| `--otel-redact-query` | leave the query of URLs out of spans and log attributes ([Keep secrets out](../observability/opentelemetry.md#keep-secrets-out)) |  |
| `--otel-redact-query-params <list>` | replace the values of these query parameters there, comma-separated |  |
| `--otel-redact-user-agent` | leave the User-Agent out of them |  |
| `--otel-metric-interval <ms>` | how often metrics are exported (60000) |  |
| `--otel-log-format <format>` | the body of exported access-log records: a preset or an Envoy format string (Envoy's default) |  |

</div>

## How flags work

- A value is the next argument: `--port 8080`, not `--port=8080`.
- A flag marked *repeatable* may be given more than once. Of any other, the last one counts.
- Flags win over the `--config` file.
- A flag without a value is a switch. Its property takes `true`, `on` or `1`.
- *Scripting* and *OpenTelemetry* flags need the `microproxy-starlark` or `microproxy-otel` jar. The `-all` jar has both.
- The addon, HAR and replay flags have no properties.
