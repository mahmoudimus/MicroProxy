# Configuration properties

Every key a MicroProxy properties file accepts, with its meaning and default. Use this page when
writing a `--config` file or calling `MicroProxy.bootstrapFromFile(path)`; the [command-line
flags](cli.md) set the same options, and the linked guides explain them.

## Properties file

Pass a properties file with `--config file.properties` or `MicroProxy.bootstrapFromFile(path)`.
Command-line flags override values from the file.

```properties
# proxy.properties
port = 8080
allow_local_only = false
proxy_auth_file = users.txt
http2_cleartext = true
access_log = -
metrics = true
admin_port = 9901
```

```bash
java -jar microproxy.jar --config proxy.properties --mitm
```

Boolean keys take `true`, `on` or `1`; anything else is false. Lists are comma-separated. The
addon, HAR and replay options are command-line flags only (see [Addons, HAR and
replay](../guides/addons.md)), and so are `--mitm` and its CA options.

<div class="mp-explorer-source" markdown data-search="Search keys, such as timeout or cache">

## Keys

| key | meaning | default |
|---|---|---|
| `name` | thread / log name | `MicroProxy` |
| `port` / `address` | listen port / `host:port` | `8080` |
| `allow_local_only` | listen on loopback only; with `false` a forward proxy needs a login, or the next key | `true` |
| `allow_open_proxy` | start a forward proxy that anyone who can connect may use without a login (see [Who can use the proxy](../security.md#exposure-who-can-use-the-proxy)) | `false` |
| `transparent` | don't add `Via` or strip hop-by-hop headers, and route TLS that arrives without `CONNECT` by its SNI (see [Transparent mode](../guides/transparent-mode.md)) | `false` |
| `transparent_tls_port` | the port SNI-routed transparent TLS (and QUIC) goes to | `443` |
| `transparent_quic_port` | with `transparent`, a UDP port for redirected QUIC, intercepted or relayed by its SNI (see [Transparent QUIC](../guides/transparent-mode.md#transparent-quic)) | none |
| `transparent_quic_relay_idle_timeout` | seconds a relayed QUIC flow lives without a datagram | `60` |
| `mode` | `regular`, `transparent`, `socks5` (see [SOCKS5 mode](../guides/socks.md#socks5-mode)), `reverse:<scheme>://<host>[:<port>]` with `http`, `https`, `h2c` or `tcp` (see [Reverse proxy mode](../guides/reverse-proxy.md#reverse-proxy-mode)), or the reverse-tunnel modes `relay` and `agent:<uri>[,<uri>...]` (see [Reverse tunnels](cli.md#reverse-tunnels)) | `regular` |
| `socks` | also serve SOCKS5 and SOCKS4(a) clients on the regular listener, told apart by their first byte | `false` |
| `reverse_cluster.<name>` | a reverse proxy's cluster of that name, a group of servers: `<scheme>://<host>:<port>[*<weight>][,<host>:<port>[*<weight>]...] [balance:<policy>] [discovery:<discovery>] [dns_refresh_ms:<ms>] [dns_family:<family>] [health_check:<check>] [healthy_panic_threshold:<percent>] [minimum_ring_size:<n>] [maximum_ring_size:<n>] [maglev_table_size:<prime>]`, with `http`, `https` or `h2c`, `round_robin` (the default), `least_request`, `random`, `ring_hash` or `maglev` ([Balancing by hash](../guides/reverse-proxy.md#balancing-by-hash)), and `static` (the default) or `strict_dns`, whose `dns_refresh_ms` is 5000 and `dns_family` `v4_preferred` unless given, `connect_timeout_ms:<ms>`, and `health_check` and `healthy_panic_threshold` (50 unless given) as in [Active health checks](../guides/reverse-proxy.md#active-health-checks) (see [Writing clusters and routes](../guides/reverse-proxy.md#writing-clusters-and-routes)) | none |
| `reverse_route.<n>` | a reverse proxy's route, tried in the order of the numbers: `<conditions> -> <cluster>[*<weight>][, ...]`, with the conditions `host:<host>`, `path:<path>`, `prefix:<prefix>`, `regex:<regex>`, `scheme:<scheme>` and `header:<name>[=<value>]`, or `any`, and after the clusters the route's own `retry_on:`, `num_retries:`, `per_try_timeout_ms:`, `retriable_status_codes:` and `max_stream_duration_ms:`, any `hash_policy:<policy>` tokens, and the [rewrites and header changes](../guides/reverse-proxy.md#change-requests-on-their-way); in place of clusters, a [redirect or a fixed response](../guides/reverse-proxy.md#answer-without-a-server); backslashes are written twice, as everywhere in this file (see [Writing clusters and routes](../guides/reverse-proxy.md#writing-clusters-and-routes)) | none |
| `jwt_provider.<name>` | an issuer whose [JSON Web Tokens](../guides/jwt.md) routes ask for with `jwt:<name>`: `issuer:<iss> audiences:<aud>[,...]`, `remote_jwks:<https url>` or `local_jwks:<file>`, and [options](../guides/jwt.md#options-of-a-provider) | none |
| `jwt_bypass_cors_preflight` | let [CORS preflights](../guides/jwt.md#browsers) reach the servers without a token | `false` |
| `keep_host_header` | in reverse mode, keep the client's `Host` | `false` |
| `normalize_path` | remove dot segments from request paths (RFC 3986; `/a/../b` is `/b`) before the health check, routing, authentication, filters and scripts see them (see [Path normalization](../guides/reverse-proxy.md#path-normalization)) | `true` for a reverse proxy and a relay, else `false` |
| `merge_slashes` | merge runs of slashes in request paths (`//a//b` is `/a/b`) | `true` for a reverse proxy and a relay, else `false` |
| `hook_failure_mode_allow` | pass on traffic unjudged when the hook that is to judge it fails (unsafe; [When a hook fails](../guides/filters.md#when-a-hook-fails)) | `false` |
| `path_with_escaped_slashes_action` | for request paths holding `%2F` or `%5C`: `keep`, `reject` (`400`), `redirect` (`307` to the unescaped path) or `unescape` (and forward); Envoy's names (`keep_unchanged`, `reject_request`, `unescape_and_redirect`, `unescape_and_forward`) work too | `reject_request` for a reverse proxy and a relay, else `keep_unchanged` |
| `tunnel_port` | with `mode=relay` (required unless `tunnel_same_listener`), the port agents connect on (`0` = any free port) | none: a relay does not start without it or `tunnel_same_listener` |
| `tunnel_path` | with `mode=relay`, the path agents upgrade at | `/.well-known/microproxy-tunnel` |
| `tunnel_tokens` | with `mode=relay` (required unless `tunnel_agent_ca`), a file of the agents' `backend=token` entries | none |
| `tunnel_agent_ca` | with `mode=relay` (needs `tunnel_port`), a PEM or DER file of CA certificates that verify agents' TLS client certificates (SAN URI `urn:microproxy:backend:<name>`); may be combined with `tunnel_tokens` (see [Client certificates](../guides/reverse-tunnels.md#client-certificates)) | none |
| `tunnel_default_backend` | with `mode=relay`, the backend of user requests that routing gives none | none: `502` |
| `tunnel_routes` | with `mode=relay`, the routes that pick each user request's backend, in order, separated by commas or spaces: `host-suffix:<.suffix>`, `host:<host>=<backend>`, `path:<prefix>=<backend>`, `path-strip:<prefix>=<backend>`, `header[:<name>]`, `flow` (see [Routing](../guides/reverse-tunnels.md#routing)) | none: the default backend |
| `tunnel_backends` | with `mode=relay`, known backend names separated by commas or spaces, so `host-suffix`, `header` or `flow` routes answer `503` rather than `404` when no token file lists them | none |
| `tunnel_user_auth` | with `mode=relay`, UTF-8 file of `user:password` lines (`#` comments and blank lines skipped) for per-backend origin-style HTTP Basic authentication (see [Per-backend user access](../guides/reverse-tunnels.md#per-backend-user-access)) | none |
| `tunnel_backend_access` | with `mode=relay`, per-backend access rules (`<backend>=public`, `<backend>=authenticated`, or `<backend>=users:<u1>[,<u2>...]`), separated by `;` or spaces (see [Per-backend user access](../guides/reverse-tunnels.md#per-backend-user-access)) | none: `authenticated` if `tunnel_user_auth` is set, else `public` |
| `tunnel_hash_policy` | with `mode=relay`, `<backend>=<policy>` entries separated by spaces, a backend's policies in order, as `--tunnel-hash-policy` (see [Affinity](../guides/reverse-tunnels.md#affinity)) | none: fewest streams |
| `tunnel_max_tunnels` | with `mode=relay`, entries separated by spaces: `<n>`, the tunnels any backend may have at once, or `<backend>=<n>`, one backend's; 1 to 16384 (see [Relay](../guides/reverse-tunnels.md#relay)) | `1024` for a backend with hash policies, else no limit |
| `tunnel_max_tunnels_per_agent` | with `mode=relay`, the tunnels one agent identity (one credential) may have at once over all its backends, 1 to 16384 | no limit |
| `tunnel_inverting_proxy_port` | with `mode=relay`, a port of its own for agents of google/inverting-proxy (see [Agents of google/inverting-proxy](../guides/reverse-tunnels.md#agents-of-googleinverting-proxy)); `0` for any free port | off |
| `tunnel_inverting_proxy_backends` | with `tunnel_inverting_proxy_port`, the backends those agents serve, separated by commas or spaces | none |
| `tunnel_inverting_proxy_path` | with `tunnel_inverting_proxy_port`, the path of those agents' `-proxy` URL | `/` |
| `tunnel_same_listener` | with `mode=relay`, agents may also upgrade on the TLS listener at `tunnel_path`, which users get `404` at (see [Agents on the user listener](../guides/reverse-tunnels.md#agents-on-the-user-listener)) | `false` |
| `tunnel_backend` | with `mode=agent:<uri>` (required), the backend the agent serves | none |
| `tunnel_instance` | with `mode=agent:<uri>`, a stable name for this agent instance, 1 to 64 token characters, sent as `MicroProxy-Agent-Instance` (see [Affinity](../guides/reverse-tunnels.md#affinity)) | none |
| `tunnel_to` | with `mode=agent:<uri>`, where the agent sends requests: `[scheme://]host[:port]`, `http`, `https` or `h2c` | none |
| `tunnel_connections` | with `mode=agent:<uri>`, tunnels kept open, 1 to 64 | `2` |
| `tunnel_token` / `tunnel_token_file` / `tunnel_token_env` | with `mode=agent:<uri>`, the agent's bearer token: the value / the first line of a file, read for each tunnel / an environment variable; one of the three | none |
| `tunnel_client_cert` / `tunnel_client_key` / `tunnel_client_key_password` | with `mode=agent:<uri>`, client certificate PEM chain (with `tunnel_client_key`: PKCS#8, encrypted PKCS#8, SEC1 EC, or PKCS#1 RSA), combined PEM, or PKCS#12/JKS key store, and its password if encrypted (see [Client certificates](../guides/reverse-tunnels.md#client-certificates)) | none |
| `tunnel_via` | with `mode=agent:<uri>`, outbound HTTP/HTTPS proxy for `CONNECT` to relays (`http(s)://[user:pw@]host[:port]`), `env` for `HTTPS_PROXY`/`NO_PROXY`, or `off`/`direct` | direct |
| `tunnel_no_proxy` | with `mode=agent:<uri>`, relays dialed directly despite `tunnel_via` (`NO_PROXY` syntax) | none |
| `tunnel_health_check` | with `mode=agent:<uri>`, target health probe: `<path>[,interval=<d>][,timeout=<d>][,unhealthy=<n>][,healthy=<n>]` (defaults: `5s`, `2s`, `3`, `2`; units `ms`, `s`, `m`, `h`), or `off` (see [Several agents and draining](../guides/reverse-tunnels.md#several-agents-and-draining)) | off |
| `tunnel_http2` | with `mode=agent:<uri>`, offer the relays HTTP/2 for the tunnels (see [Over HTTP/2](../guides/reverse-tunnels.md#over-http2)) | `false` |
| `tunnel_forward_user` | with `mode=agent:<uri>`, pass `MicroProxy-User` (the user the relay authenticated) on to the backend (see [User identity](../guides/reverse-tunnels.md#user-identity)) | `false`: removed |
| `tunnel_strip_authorization` | with `mode=agent:<uri>`, remove `Authorization` from requests before the agent's filters | `false` |
| `tunnel_tcp_ports` | with `mode=agent:<uri>`, the TCP ports of the `tunnel_to` host that the relay may open with `CONNECT`, separated by commas or spaces | none: `403` |
| `tunnel_allow_plaintext` | for tests only: a relay takes agents without TLS, an agent dials `http://` relays | `false` |
| `ignore_hosts` / `allow_hosts` | comma-separated regular expressions for `host:port` names (CONNECT target, SNI) whose TLS is tunnelled untouched / the only ones intercepted (see [Ignoring and allowing hosts](../guides/mitm.md#ignoring-and-allowing-hosts)) | none |
| `tcp_hosts` | comma-separated regular expressions for host names (CONNECT target, SNI) relayed as raw TCP even when they look like HTTP (see [Raw TCP streams](../guides/tcp-hooks.md#raw-tcp-streams)) | none |
| `quic_hosts` | comma-separated regular expressions for host names (server, SNI) whose intercepted QUIC is relayed stream by stream, even HTTP/3 (see [QUIC stream hooks](../guides/quic-hooks.md)) | none |
| `quic_framing` | comma-separated `key=framer` rules choosing, by ALPN or host, how the streams of QUIC intercepted stream by stream are cut into messages for the message hooks (see [QUIC message framing](../guides/quic-hooks.md#quic-message-framing)); added to the default | `doq=u16` |
| `quic_max_message_size` / `quic_message_error_code` | the largest framed QUIC message, in bytes, and the error code of the reset of a stream that sends a larger one | `1048576` / `2` |
| `idle_connection_timeout` | seconds, 0 = none | `70` |
| `happy_eyeballs` | whether the other addresses of a name are tried when one does not connect ([names with several addresses](../guides/upstream-resilience.md#names-with-several-addresses)) | `true` |
| `happy_eyeballs_delay` | milliseconds an address has to connect before the next one is tried beside it; at least `10` | `250` |
| `connect_timeout` | milliseconds, for all addresses of a name together; filters can shorten it per request (`proxyToServerConnectTimeout`). A request [waits for an HTTP/2 or HTTP/3 stream](../guides/upstream-resilience.md#a-server-that-gives-no-stream) as long, at most | `40000` |
| `socket_upstream_receive_buffer` / `socket_upstream_send_buffer` | bytes: `SO_RCVBUF` / `SO_SNDBUF` of the connections to servers and chained proxies, set before they connect; `0` = the system's autotuning (see [bounding the kernel's share](../project/performance.md#bounding-the-kernels-share-of-a-slow-readers-memory)) | unset |
| `socket_client_send_buffer` / `socket_client_receive_buffer` | bytes: `SO_SNDBUF` of accepted client connections / `SO_RCVBUF`, set on the listening socket before it binds; `0` = the system's autotuning | unset |
| `request_head_timeout` | milliseconds for the whole HTTP/1 request head, from its first byte (`0` = none); expired heads receive `408` and the connection closes | `30000` |
| `max_requests_per_connection` | requests a client connection may carry, then `Connection: close` or GOAWAY (`0` = no limit); for every client protocol, as `policy.max_requests_per_connection` (see [connection, stream and header limits](../guides/protocol-policies.md#connection-stream-and-header-limits)) | `0` |
| `max_connection_duration` | milliseconds a client connection lives before it closes gracefully, once its requests in progress are done or after `drain_timeout` (`0` = no limit) | `0` |
| `drain_timeout` | milliseconds a client connection those two limits close keeps its requests in progress before they are reset with `DT` (Envoy's default); not `drain_time` | `5000` |
| `request_timeout` | milliseconds a whole request, head and body, may take to arrive, from its first byte; `408` after (`0` = no limit, as in Envoy) | `0` |
| `stream_idle_timeout` | milliseconds an HTTP/2 or HTTP/3 stream's client may send nothing while its request body is read (tunnels keep the idle connection timeout); `408` (`SI`) (`0` = none; Envoy's default is `300000`) | the idle connection timeout |
| `max_stream_duration` | milliseconds a whole exchange may take, response included, from the request's first byte; `408` before the response starts, reset after; a `CONNECT` or an upgrade is under it until it is answered (`0` = no limit, as in Envoy) | `0` |
| `max_headers_count` | header fields a request head may have, pseudo-header fields not counted; `431` over, and a server's response with more gets `502` (`0` = no limit, HTTP/1's default with `littleproxy_compatibility`) | `100` |
| `max_request_headers_kb` | largest request head in KiB, `1` to `8192`, for every protocol; `431` over; `max_header_size`, if set, stays HTTP/1's (Envoy's default is `60`) | each protocol's own limit |
| `headers_with_underscores_action` | request headers whose names contain an underscore ([Security](../security.md#header-names-with-underscores)): `allow`, `drop_header` (or `drop`) or `reject_request` (or `reject`, `400`) | `drop_header` for a reverse proxy and a relay, else `allow` |
| `littleproxy_compatibility` | make LittleProxy's behaviour HTTP/1 clients' default where MicroProxy differs: the `littleproxy` [protocol policy](../guides/protocol-policies.md) preset, under every field set explicitly | `false` |
| `tls_handshake_timeout` | milliseconds for a whole TLS handshake, with clients or servers (`0` = none); filters can change it per request for upstream handshakes (`proxyToServerTlsHandshakeTimeout`) | `10000` |
| `tls_protocols` | TLS versions allowed on every TLS connection the proxy makes (empty = each context's defaults; see [TLS protocol versions](../guides/mitm.md#tls-protocol-versions)) | `TLSv1.3,TLSv1.2` |
| `tls_retry_without_sni` | retry TLS with a server once, without SNI, when it rejects the name with an `unrecognized_name` alert (see [Server TLS failures](../guides/mitm.md#server-tls-failures)); for every client protocol, as `policy.tls_retry_without_sni`; default `true` for HTTP/1 clients with `littleproxy_compatibility` | `false` |
| `max_initial_line_length` / `max_header_size` / `max_chunk_size` | parser limits in bytes | `8192` / `16384` / `16384` |
| `nic` | local address for outbound connections | any |
| `proxy_alias` | name in `Via`, the proxy's pseudonym: a request whose `Via` already names it is refused with `508` ([Security](../security.md#loops-trace-and-max-forwards)) | `microproxy-` and eight random hex digits, per run |
| `protected_headers` | comma-separated header fields that a `Connection` token cannot remove, besides the defaults; `X-Acme-*` for all that start so, `-X-Request-Id` for one of the defaults that it can ([Security](../security.md#connection-tokens-and-protected-headers)) | none |
| `allow_trace` | forward `TRACE` requests instead of answering them `405` | `false` |
| `decompress_requests` | decompress request bodies sent with `gzip`, `deflate`, `br` or (with its module) `zstd` before the filters and the server get them ([Request decompression](../guides/request-decompression.md)) | `false` |
| `decompress_requests_max_bytes` | the largest body when decompressed; a larger one gets `413` | `67108864` |
| `decompress_requests_max_ratio` | how many times its compressed size a body may become, past its first 64 KiB (`0` for any); one beyond it gets `413` | `100` |
| `decompress_requests_ignore_no_transform` | decompress also when the request's `Cache-Control` says `no-transform` | `false` |
| `allow_requests_to_origin_server` | accept origin-form requests | `false` |
| `originate_tls` | fetch `https://` URIs that clients ask a forward proxy for without `CONNECT` over TLS the proxy opens itself; `false` refuses them with `400` (see [TLS origination](../guides/forward-proxy.md#tls-origination-https-uris-without-connect)) | `true` |
| `allow_proxy_protocol` / `send_proxy_protocol` | PROXY protocol in / out | `false` |
| `allow_proxy_protocol` = `off` / `required` / `optional` | the incoming mode by name (`required` is `true`); `optional` reads a header only when a connection starts with one (see [PROXY protocol](../guides/forward-proxy.md#proxy-protocol)). Any value other than these and the booleans is an error | `off` |
| `proxy_protocol_trusted_sources` | comma-separated IP addresses or CIDR ranges (the load balancers) whose PROXY headers count; a header from another peer closes its connection. Needed with `allow_proxy_protocol`. `any`, alone, is every peer: insecure, with a warning | none: the proxy does not start |
| `trusted_proxies` | comma-separated IP addresses or CIDR ranges of the hops whose `X-Forwarded-For` or `Forwarded` name the client (the right-most untrusted address) | none |
| `trusted_proxy_header` | the header the trusted hops write, `x-forwarded-for` or `forwarded`; the other is ignored | `x-forwarded-for` |
| `forwarded_headers` | what a reverse proxy and a relay tell the servers of the client: `set`, `none` or, insecure, `keep` ([What your servers are told](../security.md#what-your-servers-are-told)) | `set` |
| `forwarded_host` | also tell them the `Host` the client asked for, whatever it is | `false` |
| `proxy_auth_file` | a file of Basic proxy credentials, `user:password` lines with optional `source=`, `upstream=` and `ports=` bindings ([Credential binding](../security.md#credential-binding)) | none |
| `reload_max_login_checks` | how many logins a reload with another authenticator checks at a time, 1 to 1000 ([Changing the check](../guides/reloading.md#many-logins-or-a-slow-login-service)) | `64` |
| `reload_login_timeout` | milliseconds a reload waits for those checks in all; what is open of a login not confirmed by then ends | `10000` |
| `groups` | the operator's file of [groups](../guides/groups.md) that must not learn about each other; needs `groups_direction`, a TLS listener and Java 25 | |
| `groups_direction` | `inbound` (from outside to the groups' own servers, by TLS server name) or `outbound` (from the groups' clients to servers outside, by login) | |
| `allow_chunked_length` | accept HTTP/1.1 requests with both `Transfer-Encoding: chunked` and `Content-Length`: the `Content-Length` is removed and the connection closes after the response ([Request parsing](../security.md#request-parsing)) | `false` |
| `half_closed_clients` | keep the request of an HTTP/1 client that ended its output (a TCP half-close, or a TLS `close_notify`) while waiting for a slow answer, or for more of it; otherwise such a client counts as gone after a second or two, and its request ends. With `true`, a client that resets its connection still ends its request, but not over TLS 1.2 or older, where the proxy does not read a client that waits | `false` |
| `throttle_read_bytes_per_second` / `throttle_write_bytes_per_second` | global server bandwidth | `0` (unlimited) |
| `use_shared_server_connection_pool` | share server connections between clients | `false` |
| `server_connection_pool_type` | pool implementation (`CONCURRENT_MAP`) | `CONCURRENT_MAP` |
| `max_connections_per_host` / `max_total_connections` | pool limits | `10` / `200` |
| `fit_memory_limit` | `true`: keep connections and the buffers of their sockets within the memory limit of the container or service, with as many connections as fit; not for an agent (see [How much memory](../getting-started/docker.md#how-much-memory)) | `false` |
| `global_downstream_max_connections` | Envoy's limit on client connections held at once, on all listeners together; more are closed as accepted, before any read (see [Client connection limits](../security.md#client-connection-limits)); `0` = no limit, on their memory neither | from the heap and the file descriptors |
| `max_connections_per_client` | the most connections one client may hold at once: an address, or an IPv6 `/64`; the PROXY header's source when there is one; `0` = no limit | [its share](../security.md#a-clients-share), a quarter of the limit above at most |
| `max_held_body_bytes` | the most bytes of bodies held whole, all together (see [Bodies held whole](../security.md#bodies-held-whole)); `0` = no limit | a quarter of the heap |
| `shared_client_addresses` | addresses that many clients share, such as a NAT gateway's, as IPs or CIDRs separated by commas: no limit per client for them | none |
| `circuit_breakers` | Envoy's [circuit breakers](../guides/upstream-resilience.md#circuit-breakers) for every upstream: `max_connections=N,max_pending_requests=N,max_requests=N,max_retries=N` (one left out takes Envoy's default: `1024`, `1024`, `1024`, `3`; a value or the whole setting may be `unlimited`; `default` sets Envoy's four); over a threshold, `503` at once with `UO` | `unlimited` (off) |
| `circuit_breakers.<host>_<port>` | the thresholds of one destination server, as `circuit_breakers` (the port after the last underscore, or `host\:port` with the colon escaped) | `circuit_breakers` |
| `circuit_breakers_proxy.<host>_<port>` | the thresholds of one chained proxy, by its address | `circuit_breakers` |
| `circuit_breakers_cluster.<name>` | the thresholds of one reverse proxy cluster (`reverse_cluster.<name>`) as a whole, across its endpoints, as `circuit_breakers` | none |
| `retry_on` | Envoy's [retry policy](../guides/upstream-resilience.md#retry-policy): the conditions that retry a request to a server, by Envoy's names separated by commas (`connect-failure`, `reset`, `refused-stream`, `5xx`, `gateway-error`, `retriable-status-codes`, `retriable-4xx`) | none (off) |
| `num_retries` | retries per request after its first attempt | `1` |
| `per_try_timeout` | milliseconds each attempt may wait for the response head | none |
| `retriable_status_codes` | statuses `retriable-status-codes` retries, separated by commas | none |
| `retry_backoff` | `<base>[,<max>]` milliseconds between retries, jittered (`<max>` defaults to 10 × `<base>`; `0` retries at once) | `25,250` |
| `retry_non_idempotent` | `true` retries non-idempotent methods (`POST`, `PATCH`, ...) too | `false` |
| `outlier_detection` | Envoy's [outlier detection](../guides/upstream-resilience.md#outlier-detection): `name=value` pairs separated by commas (`consecutive_5xx`, `consecutive_gateway_failure`, `enforcing_consecutive_5xx`, `enforcing_consecutive_gateway_failure`, `max_ejection_percent`; `base_ejection_time`, `max_ejection_time`, `interval` in milliseconds; `always_eject_one_host`; `success_rate_minimum_hosts`, `success_rate_request_volume`, `success_rate_stdev_factor`, `enforcing_success_rate`, `failure_percentage_threshold`, `failure_percentage_minimum_hosts`, `failure_percentage_request_volume`, `enforcing_failure_percentage`), one left out taking Envoy's default; `default` for all of Envoy's; `off` for none | none (off) |
| `retry_max_replay_bytes` | the largest request body read ahead so the request can be sent again; larger ones are not retried | `65536` |
| `retry_budget` | Envoy's [retry budget](../guides/upstream-resilience.md#retry-budget): `<percent>[,<min_retry_concurrency>]`, the share of an upstream's requests in progress that may be retries and the retries always allowed (`<min>` defaults to `3`; `default` is Envoy's `20,3`); `off` for none | none (off) |
| `max_concurrent_per_client` | exchanges each client IP may run at once; more get `429` (see [Concurrency limiting](../guides/concurrency-limiting.md)) | off |
| `local_rate_limit` | a token bucket per key, as `--local-rate-limit` takes it (`100/1s,key=header:x-api-key,headers`); requests over it get `429` (see [Rate limiting](../guides/rate-limiting.md)) | off |
| `local_rate_limit_shadow` | count the requests over `local_rate_limit` but refuse none | `false` |
| `fault_delay` | `<percent>:<millis>`: delay that percentage of requests by that many milliseconds, with the `DI` flag (see [Fault injection](../guides/fault-injection.md)) | off |
| `fault_abort` | `<percent>:<status>`: answer that percentage of requests with that status (200 to 599) instead of forwarding them, with the `FI` flag (never a `CONNECT` with a 2xx) | off |
| `fault_header_control` | let the `x-envoy-fault-*` request headers add faults to a request, never remove the configured ones | `false` |
| `compress_responses` | compress text responses the server sent uncompressed with `br`, `gzip`, `deflate` or (with the `zstd-encoder` jar) `zstd`, as they stream (see [Response compression](../guides/compression.md)) | `false` |
| `compress_responses_min_length` | the smallest `Content-Length` compressed; needs `compress_responses=true` | `30` |
| `compress_responses_codings` | the codings to use, comma-separated, in order of preference for clients that have none; needs `compress_responses=true`. The `--compress-responses-codings` flag replaces them, and keeps the file's other compression settings | `br,gzip,deflate`, then `zstd` if the `zstd-encoder` jar is there |
| `ext_authz` | URL of an authorization service asked about each request, over HTTP or (`grpc://host:port`, `grpcs://host:port`) Envoy's gRPC protocol: a `200` or `OK` lets it through, any other answer is the client's (see [External authorization](../guides/external-authorization.md)) | off |
| `ext_authz_timeout` | milliseconds to wait for the service's answer before a `403` | `200` |
| `ext_authz_failure_mode_allow` | let requests through when the service times out or fails | `false` |
| `ext_authz_allowed_headers` | client request headers sent to the service, comma-separated | none |
| `ext_authz_allowed_upstream_headers` | headers of a `200` answer set on the request, comma-separated | none |
| `ext_authz_cache_key_headers` | cache answers by server and these request headers, **not by method or path** (needs `ext_authz_cache_ttl`) | none |
| `ext_authz_cache_ttl` | milliseconds a cached answer is used | `0` (no cache) |
| `ext_authz_cache_max_entries` | answers cached at most | `10000` |
| `pool_idle_timeout` | seconds before idle pooled connections close | none |
| `upstream_max_requests_per_connection` | requests a connection to a server or chained proxy may carry before it is retired (`0` = no limit; see [upstream connection limits](../guides/forward-proxy.md#upstream-connection-limits)) | `0` |
| `upstream_max_connection_duration` | milliseconds a connection to a server or chained proxy lives before it is retired (`0` = no limit) | `0` |
| `upstream_drain_timeout` | milliseconds an HTTP/2 or HTTP/3 upstream connection retired for its age keeps its requests in progress (`0` = until they are done) | `5000` |
| `pool_shared_mitm_connections` / `pool_per_request_in_mitm` | pool intercepted TLS connections, per session / per request | `false` |
| `upstream_proxy` / `upstream_https_proxy` | chain to `http(s)://[user:pw@]host:port`, `h2://...` or `h2c://...` ([HTTP/2 to the proxy](../guides/chained-proxies.md#http2-to-chained-proxies)) or `socks4/5://...` (HTTPS / CONNECT may use a different upstream). Several with commas, each with its scheme: the next is tried when one fails | none |
| `chained_proxy_health_check` | [check that the chained proxies get through](../guides/chained-proxies.md#health-checks), and try those that do not last: `target=<host>:<port>[;<host>:<port>...][,interval_ms=<ms>][,timeout_ms=<ms>][,unhealthy_threshold=<n>][,healthy_threshold=<n>][,uneject=true\|false][,to_direct=true\|false]` | off |
| `chained_proxy_health_check_for` | more proxies to check, those that a script chooses; several with commas | none |
| `no_proxy` | hosts reached directly, curl `NO_PROXY` syntax | none |
| `use_env_proxy` | take upstreams from `http_proxy` / `https_proxy` / `all_proxy` / `no_proxy` | `false` |
| `upstream_fallback_to_direct` | connect directly if the upstream is unreachable, or all of them | `false` |
| `chained_proxy_backoff_initial_ms` / `chained_proxy_backoff_max_ms` | wait between failed chained proxy attempts, doubling from the initial value up to the maximum (see [Retries and backoff](../guides/chained-proxies.md#retries-and-backoff)) | off / 8 × initial |
| `chained_proxy_backoff_budget_ms` | with `chained_proxy_backoff_initial_ms`: the most all waits of one request may add up to, in milliseconds, or `unlimited` for no limit (`RetryBackoff.withBudget`, `RetryBackoff.unbudgeted`) | the connect timeout, at most 30000 |
| `chained_proxy_backoff_jitter` | with `chained_proxy_backoff_initial_ms`: `true` waits a random time up to each doubling wait ("full jitter", `RetryBackoff.exponentialWithJitter`); `false` waits exactly the doubling waits (`RetryBackoff.exponential`) | `true` |
| `strip_tracing_headers` | remove `traceparent`, `tracestate`, `baggage`, B3 and other tracing headers from requests sent upstream (see [Removing tracing headers](../guides/forward-proxy.md#removing-tracing-headers)) | `false` |
| `strip_request_headers` | comma-separated request headers to remove as well | none |
| `strip_alt_svc_h3` | remove `h3` (HTTP/3) alternatives from `Alt-Svc` response headers (see [Alt-Svc](../guides/http3.md#alt-svc-which-clients-may-move-to-http3)) | `true` with interception or `transparent`, except for redirected clients with `transparent_quic_port`; else `false` |
| `http2` | serve HTTP/2 to clients that offer `h2` on intercepted TLS and the proxy TLS listener; `false` serves them HTTP/1.1 only (needs the `http2-codec` jar: unset, it falls back to HTTP/1.1 without it, while `true` fails to start; see [HTTP/2](../guides/http2.md)) | `true` (with the `http2-codec` jar) |
| `http2_upstream` | speak HTTP/2 to servers that negotiate `h2` on TLS, sharing connections between exchanges; `false` speaks HTTP/1.1 only (the `http2-codec` jar as for `http2`; see [HTTP/2 to servers](../guides/http2.md#http2-to-servers)) | `true` (with the `http2-codec` jar) |
| `http2_coalesce` | with HTTP/2 to servers, let an HTTP/2 connection to a server carry requests for other names its certificate covers that resolve to its address or that it names in an ORIGIN frame (see [Connection coalescing](../guides/http2.md#connection-coalescing)) | `false` |
| `http2_cleartext` | serve HTTP/2 with prior knowledge (`h2c`) on the plain listener (see [h2c](../guides/http2.md#h2c-with-prior-knowledge)) | `false` |
| `http2_cleartext_only` | serve only `h2c` on the plain listener: a connection without the HTTP/2 preface gets `GOAWAY` `PROTOCOL_ERROR` instead of HTTP/1.x (implies `http2_cleartext`; see [h2c-only listener](../guides/http2.md#h2c-only-listener)) | `false` |
| `http2_max_concurrent_streams` | streams an HTTP/2 client may have open at once | `100` |
| `http2_initial_window_size` / `http2_connection_window_size` | request bytes buffered per HTTP/2 stream / per connection | `262144` / `1048576` |
| `http3` | serve HTTP/3 on the UDP port with the listener's number: in reverse mode, or in forward mode next to the TLS listener (`listener_keystore`) for `CONNECT`, WebSockets and CONNECT-UDP (needs the `quic` and `http3-codec` jars and a certificate; see [HTTP/3 and QUIC](../guides/http3.md)) | `false` |
| `http3_upstream` | speak HTTP/3 to servers known to support it, from `Alt-Svc` or `http3_upstream_hosts` (see [HTTP/3 to servers](../guides/http3.md#http3-to-servers)) | `false` |
| `http3_upstream_hosts` | comma-separated regular expressions for `host:port` names reached over HTTP/3 without waiting for `Alt-Svc` | none |
| `http3_max_concurrent_streams` | request streams an HTTP/3 client may have open at once | `100` |
| `http3_alt_svc` | with `http3`, advertise it with `Alt-Svc: h3=":<port>"` on TCP responses | `true` |
| `http3_retry` | validate QUIC clients' addresses with a Retry first (`http3` and intercepted `transparent_quic_port` clients) | `false` |
| `masque` | serve CONNECT-UDP on a forward proxy's TCP listener, also without `http3`: over HTTP/2 (`h2`, `http2_cleartext`) and as an HTTP/1.1 upgrade (needs the `quic` and `http3-codec` jars; see [CONNECT-UDP](../guides/masque.md)); a forward proxy with `http3` serves it there anyway | `false` |
| `masque_udp_template` | the URI template CONNECT-UDP requests name their target with (see [CONNECT-UDP](../guides/masque.md)) | `/.well-known/masque/udp/{target_host}/{target_port}/` |
| `masque_udp_idle_timeout` | seconds a CONNECT-UDP flow lives without a datagram either way | `60` |
| `masque_max_udp_flows` / `masque_max_udp_flows_per_connection` | CONNECT-UDP flows at once, and per client connection | `4096` / `64` |
| `masque_release_wait` | milliseconds a CONNECT-UDP request that finds `masque_max_udp_flows` reached waits for flows already ending to give their places back (see [CONNECT-UDP](../guides/masque.md); `0` = none) | `250` |
| `masque_intercept_quic` | decide on the QUIC inside CONNECT-UDP flows as on transparent QUIC (see [QUIC inside CONNECT-UDP flows](../guides/masque.md#quic-inside-connect-udp-flows)) | `false` |
| `masque_quic_ports` | the target ports of the flows `masque_intercept_quic` inspects: comma-separated, or `any` | `443` |
| `http3_0rtt` | accept 0-RTT early data from resuming HTTP/3 clients (`http3`, and HTTP/3 intercepted from `transparent_quic_port` clients or inside CONNECT-UDP flows; see [Session resumption and 0-RTT](../guides/http3.md#session-resumption-and-0-rtt)) | `false` |
| `quic_without_proxy_protocol` | with `allow_proxy_protocol=true`, serve clients over QUIC (`http3`, `transparent_quic_port`) all the same: they have no PROXY header, and go round the load balancer; without this the proxy does not start | `false` |
| `http3_upstream_0rtt` | send requests safe to replay (`GET`, `HEAD`, `OPTIONS` without a body) to HTTP/3 servers as 0-RTT data when resuming | `true` |
| `quic_congestion` | congestion control of the proxy's QUIC connections, to clients and to servers: `cubic`, `newreno` or `bbr` (experimental; see [Congestion control](../guides/http3.md#http3-congestion-control)) | `cubic` |
| `qlog_dir` / `qlog_max_files` | write a qlog file per QUIC connection into this directory (see [qlog](../observability/qlog.md#qlog-files)) / how many it keeps | off / `1000` |
| `listener_cert` / `listener_key` | serve TLS on the listener with these PEM certificate chains and their keys, comma-separated, in the same order (see [Several certificates](../guides/forward-proxy.md#several-certificates)); read again when they change | none |
| `listener_require_sni_match` | refuse clients that ask for a name no certificate has, or for none | `false` |
| `listener_client_ca` | require a [client certificate](../guides/forward-proxy.md#client-certificates) from one of these CAs (PEM or DER), over HTTP/3 too | none |
| `listener_keystore` / `listener_keystore_password` | serve TLS on the listener with this PKCS#12 or JKS key store's first key entry (HTTPS, HTTP/2 unless `http2=false`, and the certificate `http3` presents); read again when it changes; not with `listener_cert` | none / empty |
| `allow_internal` | addresses, CIDR blocks and host names the proxy may connect to although they are [denied by default](../security.md#which-servers-clients-can-reach-ssrf) (comma-separated: `10.0.0.0/8,api.internal`) | none |
| `allow_all_destinations` | judge no destination by its address, as `--allow-all-destinations` | `false` |
| `deny_destination` | addresses, CIDR blocks, host names and suffixes (`*.api.example.com`, `.api.example.com`) the proxy never connects to, whatever else is allowed (comma-separated) | none |
| `connect_port` | ports and ranges `CONNECT` may go to besides `443` (comma-separated: `8443,8000-8100`) | none |
| `connect_any_port` | allow `CONNECT` to every port | `false` |
| `connect_udp_port` | ports and ranges CONNECT-UDP may go to besides `443` (comma-separated) | none |
| `connect_udp_any_port` | allow CONNECT-UDP to every port | `false` |
| `connect_ip_literals` | allow `CONNECT` to an IP address | `false` |
| `dnssec` | resolve server names with DNSSEC validation | `false` |
| `dnssec_resolver` | DoH URL or comma-separated resolver IPs for `dnssec` | `/etc/resolv.conf` |
| `activity_log_format` | access log to the `System.Logger`: `CLF`, `ELF`, `JSON`, `JSON_EXTENDED`, `SQUID`, `W3C`, `LTSV`, `CSV`, `HAPROXY`, `ENVOY` | off |
| `log_query_values` | show the values in URLs' queries in the access log, `log_http` and OpenTelemetry; without it only the names are there ([Queries](access-log-format.md#queries)) | `false` |
| `access_log` | write the access log to this file, or `-` for standard output (see [Access logs](../observability/access-logs.md#access-logs-envoy-compatible)) | off |
| `access_log_format` | an Envoy format string, or a preset's name, for the access log | Envoy's default |
| `access_log_json` | a JSON object of keys and Envoy format strings: one JSON line per exchange | off |
| `access_log_filter` | log only what passes, e.g. `status>=500 \|\| response_flag` | everything |
| `metrics` | keep Envoy-style stats for Prometheus and statsd (see [Metrics](../observability/metrics.md#metrics-envoy-compatible-stats)) | `false` |
| `stats_prefix` | prefix of exported stat names (implies `metrics`) | `envoy` |
| `admin_port` / `admin_address` | serve the [admin API](../observability/admin.md#admin-interface) on this port of `127.0.0.1` / on this `host:port` (implies `metrics`) | off |
| `admin_token` | the token the admin API requires on every path but `/ready` | none |
| `admin_insecure` | allow an `admin_address` that is not loopback without an `admin_token`; startup logs a warning (without it, the proxy refuses to start) | `false` |
| `stats_port` / `stats_address` | serve the read-only [stats listener](admin-api.md#stats-listener) (`/stats`, `/stats/prometheus`, `/ready`, `/live`, no token) on this port of `127.0.0.1` / on this `host:port` (implies `metrics`) | off |
| `stats_paths` | more paths for the stats listener: `/metrics=/stats/prometheus, /health/liveness=/live` | none |
| `drain_time` | seconds a drain lasts, and stopping lets exchanges finish (see [Lifecycle, draining and shutdown](../observability/admin.md#lifecycle-draining-and-shutdown)) | `10` |
| `drain_strategy` | `gradual` or `immediate` | `gradual` |
| `health_check_path` / `health_check_pass_through` | answer health checks on the proxy's listener / forward healthy ones to the server | off / `false` |
| `overload.heap_max` | the [overload manager](../guides/overload-manager.md)'s heap monitor: the heap that counts as full, bytes (`1g`, `1024m`) or a percentage of the JVM's maximum (`90%`) | off |
| `overload.connections` | `true`: the overload manager's client connections monitor, against `global_downstream_max_connections` (which it needs) | `false` |
| `overload.max_active_requests` | the overload manager's active requests monitor: the requests in progress that count as full | off |
| `overload.action.reduce_timeouts`, `overload.action.disable_http_keepalive`, `overload.action.stop_accepting_requests`, `overload.action.stop_accepting_connections`, `overload.action.reject_incoming_connections` | the action's trigger: `<threshold>` or `<scaling>:<saturation>`, each 0 to 1, optionally `@heap`, `@connections` or `@active_requests` to watch that monitor only | off |
| `overload.refresh_interval` | milliseconds between the overload manager's measurements | `1000` |
| `overload.fail_readiness` | `true`: `/ready` answers `503 OVERLOADED` while `stop_accepting_requests` is saturated; needs `overload.action.stop_accepting_requests` in the same file | `false` |
| `overload.timer_minimum.idle_connection`, `overload.timer_minimum.request_head`, `overload.timer_minimum.stream_idle` | how short `reduce_timeouts` makes the timer at full scale: milliseconds (`2000`) or a percentage of the configured timeout (`10%`) | `2000` |
| `log_http` | log whole requests and responses: `basic`, `headers` or `body` (see [Request/response logging](../observability/request-logging.md)) | off |
| `log_http_format` | `text` or `json` (one object per line) for `log_http` | `text` |
| `log_http_view` | render bodies logged by `log_http` through [content views](../guides/content-views.md#content-views): `auto` or a view's name | off |
| `proto_descriptors` | a protobuf `FileDescriptorSet` (`protoc --descriptor_set_out`) for field names in the protobuf and gRPC views of `log_http` (turns `log_http_view` on) | none |
| `cache_dir` / `cache_max_mb` | cache responses on disk (see [HTTP cache](../guides/caching.md)) / its size | off / `1024` |
| `cache_memory_mb` | cache responses in memory instead | off |
| `cache_max_entry_mb` | largest response body cached | `8` |
| `offline` | answer only from the cache | `false` |
| `cache_harmless_headers` | request headers that do not keep a request from the cache though they begin with `X-` (comma-separated); see [behind a load balancer](../guides/caching.md#behind-a-load-balancer) before you use it | none |
| `cache_single_user` | the cache is one person's: it also keeps pages that belong to a login or a cookie, and [every client gets them](../guides/caching.md#one-persons-cache). Refused where the proxy may have more users | `false` |
| `mirror` | `<url>[,<percent>]`: copy a share of requests to a second server and discard its replies (see [Request mirroring](../guides/mirroring.md)); `--mirror` replaces it | off |

## Protocol policy keys

[Protocol policies](../guides/protocol-policies.md) choose, per client protocol, where MicroProxy can
behave in more than one way. `policy.<field>` sets a field for every client protocol (under
`littleproxy_compatibility`'s preset for HTTP/1 clients), and `policy.http1.<field>`,
`policy.http2.<field>` and `policy.http3.<field>` for one protocol, over the former. An unknown
`policy.` key is an error. Booleans take `true` or `false`.

| field | every protocol | HTTP/1 | HTTP/2 | HTTP/3 | default |
|---|---|---|---|---|---|
| a preset, applied before the scope's other fields: `littleproxy` or `microproxy` | `policy.preset` | `policy.http1.preset` | `policy.http2.preset` | `policy.http3.preset` | none |
| resolve the server before `proxyToServerRequest` | `policy.resolve_before_proxy_to_server_request` | `policy.http1.resolve_before_proxy_to_server_request` | `policy.http2.resolve_before_proxy_to_server_request` | `policy.http3.resolve_before_proxy_to_server_request` | `false` |
| pass the `CONNECT`'s `200` through the response filters | `policy.filter_connect_answer` | `policy.http1.filter_connect_answer` | `policy.http2.filter_connect_answer` | `policy.http3.filter_connect_answer` | `true` |
| serve plain HTTP sent after a `CONNECT` as HTTP rather than relay it | `policy.serve_plain_http_after_connect` | `policy.http1.serve_plain_http_after_connect` | `policy.http2.serve_plain_http_after_connect` | `policy.http3.serve_plain_http_after_connect` | `true` |
| the destination of a PROXY header sent to a server: `local_address` or `server_address` | `policy.proxy_protocol_destination` | `policy.http1.proxy_protocol_destination` | `policy.http2.proxy_protocol_destination` | `policy.http3.proxy_protocol_destination` | `local_address` |
| retry TLS with a server without SNI after its `unrecognized_name` alert | `policy.tls_retry_without_sni` | `policy.http1.tls_retry_without_sni` | `policy.http2.tls_retry_without_sni` | `policy.http3.tls_retry_without_sni` | `false` |
| whole HTTP/1 request-head deadline in milliseconds (`0` = none; other protocols ignore it) | `policy.request_head_timeout` | `policy.http1.request_head_timeout` | `policy.http2.request_head_timeout` | `policy.http3.request_head_timeout` | `30000` |
| what `proxyToClientResponse` may do with the proxy's own responses: `replaceable`, `in_place` or `skip` | `policy.generated_responses` | `policy.http1.generated_responses` | `policy.http2.generated_responses` | `policy.http3.generated_responses` | `replaceable` |
| when the server's TLS handshake runs for an intercepted `CONNECT`: `deferred` or `eager` | `policy.mitm_server_handshake` | `policy.http1.mitm_server_handshake` | `policy.http2.mitm_server_handshake` | `policy.http3.mitm_server_handshake` | `deferred` |
| requests a client connection may carry (`0` = no limit) | `policy.max_requests_per_connection` | `policy.http1.max_requests_per_connection` | `policy.http2.max_requests_per_connection` | `policy.http3.max_requests_per_connection` | `0` |
| milliseconds a client connection lives (`0` = no limit) | `policy.max_connection_duration` | `policy.http1.max_connection_duration` | `policy.http2.max_connection_duration` | `policy.http3.max_connection_duration` | `0` |
| milliseconds a connection those two limits close keeps its requests in progress | `policy.drain_timeout` | `policy.http1.drain_timeout` | `policy.http2.drain_timeout` | `policy.http3.drain_timeout` | `5000` |
| milliseconds a whole request may take to arrive (`0` = no limit) | `policy.request_timeout` | `policy.http1.request_timeout` | `policy.http2.request_timeout` | `policy.http3.request_timeout` | `0` |
| milliseconds an HTTP/2 or HTTP/3 stream's client may send nothing (`0` = none; HTTP/1 ignores it) | `policy.stream_idle_timeout` | `policy.http1.stream_idle_timeout` | `policy.http2.stream_idle_timeout` | `policy.http3.stream_idle_timeout` | the idle connection timeout |
| milliseconds a whole exchange may take, response included; a `CONNECT` until it is answered (`0` = no limit) | `policy.max_stream_duration` | `policy.http1.max_stream_duration` | `policy.http2.max_stream_duration` | `policy.http3.max_stream_duration` | `0` |
| header fields a request head may have (`0` = no limit); HTTP/1's also limits servers' responses | `policy.max_headers_count` | `policy.http1.max_headers_count` | `policy.http2.max_headers_count` | `policy.http3.max_headers_count` | `100` (`0` in the `littleproxy` preset) |
| largest request head in KiB, `1` to `8192` | `policy.max_request_headers_kb` | `policy.http1.max_request_headers_kb` | `policy.http2.max_request_headers_kb` | `policy.http3.max_request_headers_kb` | each protocol's own limit |
| request headers whose names contain an underscore: `allow`, `drop_header` or `reject_request` | `policy.headers_with_underscores_action` | `policy.http1.headers_with_underscores_action` | `policy.http2.headers_with_underscores_action` | `policy.http3.headers_with_underscores_action` | by mode, as `headers_with_underscores_action` |
| accept requests with both `Transfer-Encoding` and `Content-Length` (HTTP/1 only) | | `policy.http1.allow_chunked_length` | | | `allow_chunked_length` |

</div>
